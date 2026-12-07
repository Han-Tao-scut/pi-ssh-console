import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as OTPAuth from "otpauth";
import ssh2 from "ssh2";
import type {
  AuthContext,
  Connection as SshServerConnection,
  FileEntry,
  KeyboardAuthContext,
  Server as SshServer,
  SFTPWrapper,
} from "ssh2";

import {
  execCommand,
  listDirectory,
  type Connection,
} from "../src/clients/ssh-client.ts";
import { generateKeyPair } from "../src/keys.ts";
import { deleteProfile, saveProfile, updateProfile } from "../src/config.ts";
import { getHostMonitor, type HostMonitorSnapshot } from "../src/host-monitor.ts";
import { startTunnel, stopTunnel } from "../src/tunnels.ts";
import {
  DEFAULT_SESSION_IDLE_LIFETIME_MS,
  SessionConnections,
  connectionExpiresAt,
} from "../src/session-connections.ts";
import { SshDownloadTool } from "../src/tools/ssh-download.ts";
import { SshListTool } from "../src/tools/ssh-list.ts";
import { SshUploadTool } from "../src/tools/ssh-upload.ts";
import type { SshProfile } from "../src/types.ts";
import { startTestServer } from "./sshd.ts";

const { Server } = ssh2;
const SFTP_STATUS_CODE = ssh2.utils.sftp.STATUS_CODE;
const TEST_PARENT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "dist",
  "session-connections-tests",
);
fs.mkdirSync(TEST_PARENT, { recursive: true });
const RUN_ROOT = fs.mkdtempSync(path.join(TEST_PARENT, `run-${process.pid}-`));
const TEST_HOME = path.join(RUN_ROOT, "home");
const TEST_TMP = path.join(RUN_ROOT, "tmp");
fs.mkdirSync(TEST_HOME, { recursive: true, mode: 0o700 });
fs.mkdirSync(TEST_TMP, { recursive: true, mode: 0o700 });

const ORIGINAL_ENV = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  TMPDIR: process.env.TMPDIR,
};
process.env.HOME = TEST_HOME;
process.env.USERPROFILE = TEST_HOME;
process.env.TMPDIR = TEST_TMP;

const PASSWORD = "session pool password";
let knownHostsCounter = 0;

interface TotpIdentity {
  readonly totp: OTPAuth.TOTP;
  readonly secretFile: string;
  readonly contents: string;
}

interface MfaServer {
  readonly port: number;
  readonly user: string;
  readonly totp: OTPAuth.TOTP;
  readonly secretFile: string;
  readonly connections: number;
  readonly activeConnections: number;
  readonly authentications: number;
  readonly keyboardChallenges: number;
  /** Highest number of keyboard-interactive prompts open at the same time. */
  readonly peakChallenges: number;
  readonly heldAuthentications: number;
  readonly sftpRequests: number;
  readonly sftpChannelsOpened: number;
  readonly sftpChannelsClosed: number;
  readonly activeSftpChannels: number;
  readonly execCommands: readonly string[];
  releaseAuthentication(): void;
  dropConnections(): void;
  stop(): Promise<void>;
}

interface Deferred<T> {
  readonly promise: Promise<T>;
  resolve(value: T): void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(
  condition: () => boolean,
  description: string,
  timeoutMs = 4_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) return;
    await delay(10);
  }
  assert.fail(`Timed out waiting for ${description}`);
}

function makeWorkspace(name: string): string {
  return fs.mkdtempSync(path.join(RUN_ROOT, `${name}-`));
}

function writePrivateFile(file: string, contents: string): void {
  fs.writeFileSync(file, contents, { encoding: "utf8", mode: 0o600 });
  fs.chmodSync(file, 0o600);
}

function makeTotp(workspace: string, name: string): TotpIdentity {
  const totp = new OTPAuth.TOTP({
    issuer: "Session connection test",
    label: `${name}@loopback`,
    secret: new OTPAuth.Secret({ size: 20 }),
  });
  const contents = `${OTPAuth.URI.stringify(totp)}\n`;
  const secretFile = path.join(workspace, `${name}.txt`);
  writePrivateFile(secretFile, contents);
  return { totp, secretFile, contents };
}

function validTotp(totp: OTPAuth.TOTP, token: string | undefined): boolean {
  return typeof token === "string" && totp.validate({ token, window: 1 }) !== null;
}

interface SftpFileHandle {
  readonly kind: "file";
  readonly fd: number;
}

interface SftpDirectoryHandle {
  readonly kind: "directory";
  readonly entries: readonly FileEntry[];
  next: number;
}

type SftpHandle = SftpFileHandle | SftpDirectoryHandle;

function isWithinDirectory(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return relative === ""
    || (relative !== ".."
      && !relative.startsWith(`..${path.sep}`)
      && !path.isAbsolute(relative));
}

function resolveSftpPath(root: string, requested: string): string {
  const target = path.resolve(root, requested);
  const existing = fs.existsSync(target) ? target : path.dirname(target);
  if (!isWithinDirectory(root, fs.realpathSync(existing))) {
    const error = new Error("SFTP path is outside the test workspace.") as NodeJS.ErrnoException;
    error.code = "EACCES";
    throw error;
  }
  return target;
}

function sftpAttributes(stat: fs.Stats): FileEntry["attrs"] {
  return {
    mode: stat.mode,
    uid: stat.uid,
    gid: stat.gid,
    size: stat.size,
    atime: Math.floor(stat.atimeMs / 1000),
    mtime: Math.floor(stat.mtimeMs / 1000),
  };
}

function writeAll(fd: number, data: Buffer, offset: number): void {
  let written = 0;
  while (written < data.length) {
    const count = fs.writeSync(fd, data, written, data.length - written, offset + written);
    if (count === 0) throw new Error("SFTP file write made no progress.");
    written += count;
  }
}

function serveRealSftp(sftp: SFTPWrapper, workspaceRoot: string): void {
  const root = fs.realpathSync(workspaceRoot);
  const handles = new Map<number, SftpHandle>();
  let nextHandle = 1;

  const allocate = (state: SftpHandle): Buffer => {
    const id = nextHandle;
    nextHandle += 1;
    handles.set(id, state);
    const handle = Buffer.alloc(4);
    handle.writeUInt32BE(id, 0);
    return handle;
  };

  const stateFor = (handle: Buffer): SftpHandle => {
    if (handle.length !== 4) throw new Error("Invalid SFTP handle.");
    const state = handles.get(handle.readUInt32BE(0));
    if (!state) throw new Error("Unknown SFTP handle.");
    return state;
  };

  const fileStateFor = (handle: Buffer): SftpFileHandle => {
    const state = stateFor(handle);
    if (state.kind !== "file") throw new Error("SFTP handle is not a file.");
    return state;
  };

  sftp.on("OPEN", (reqId, filename, flags, attrs) => {
    const target = resolveSftpPath(root, filename);
    const mode = typeof attrs.mode === "number" ? attrs.mode & 0o777 : 0o666;
    const access = ssh2.utils.sftp.flagsToString(flags);
    assert.ok(access, "the SFTP open flags must be supported");
    const fd = fs.openSync(target, access, mode);
    sftp.handle(reqId, allocate({ kind: "file", fd }));
  });

  sftp.on("FSTAT", (reqId, handle) => {
    const { fd } = fileStateFor(handle);
    sftp.attrs(reqId, sftpAttributes(fs.fstatSync(fd)));
  });

  sftp.on("STAT", (reqId, filename) => {
    const target = resolveSftpPath(root, filename);
    sftp.attrs(reqId, sftpAttributes(fs.statSync(target)));
  });

  sftp.on("LSTAT", (reqId, filename) => {
    const target = resolveSftpPath(root, filename);
    sftp.attrs(reqId, sftpAttributes(fs.lstatSync(target)));
  });

  sftp.on("READ", (reqId, handle, offset, length) => {
    const { fd } = fileStateFor(handle);
    const data = Buffer.alloc(length);
    const count = fs.readSync(fd, data, 0, length, offset);
    if (count === 0) sftp.status(reqId, SFTP_STATUS_CODE.EOF);
    else sftp.data(reqId, data.subarray(0, count));
  });

  sftp.on("WRITE", (reqId, handle, offset, data) => {
    const { fd } = fileStateFor(handle);
    writeAll(fd, data, offset);
    sftp.status(reqId, SFTP_STATUS_CODE.OK);
  });

  sftp.on("OPENDIR", (reqId, filename) => {
    const target = resolveSftpPath(root, filename);
    const entries = fs.readdirSync(target).map((name): FileEntry => {
      const stat = fs.lstatSync(path.join(target, name));
      return { filename: name, longname: name, attrs: sftpAttributes(stat) };
    });
    sftp.handle(reqId, allocate({ kind: "directory", entries, next: 0 }));
  });

  sftp.on("READDIR", (reqId, handle) => {
    const state = stateFor(handle);
    if (state.kind !== "directory") throw new Error("SFTP handle is not a directory.");
    if (state.next > 0) {
      sftp.status(reqId, SFTP_STATUS_CODE.EOF);
      return;
    }
    state.next += 1;
    sftp.name(reqId, [...state.entries]);
  });

  sftp.on("CLOSE", (reqId, handle) => {
    if (handle.length !== 4) throw new Error("Invalid SFTP handle.");
    const id = handle.readUInt32BE(0);
    const state = stateFor(handle);
    handles.delete(id);
    if (state.kind === "file") fs.closeSync(state.fd);
    sftp.status(reqId, SFTP_STATUS_CODE.OK);
  });

  sftp.once("close", () => {
    for (const state of handles.values()) {
      if (state.kind === "file") fs.closeSync(state.fd);
    }
    handles.clear();
  });
}

function profileFor(server: MfaServer, overrides: Partial<SshProfile> = {}): SshProfile {
  knownHostsCounter += 1;
  return {
    host: "127.0.0.1",
    port: server.port,
    user: server.user,
    password: PASSWORD,
    totpSecretFile: server.secretFile,
    knownHostsFile: path.join(
      RUN_ROOT,
      `known_hosts-${process.pid}-${knownHostsCounter}`,
    ),
    strictHostKey: true,
    ...overrides,
  };
}

async function startMfaServer(
  workspace: string,
  options: {
    readonly delayedAuthentication?: boolean;
    readonly realSftp?: boolean;
    readonly rejectReusedTotp?: boolean;
    /** Reject a challenge that overlaps another one, like the real gateway. */
    readonly rejectConcurrentTotp?: boolean;
  } = {},
): Promise<MfaServer> {
  const hostKey = generateKeyPair("session connection test host");
  const identity = makeTotp(workspace, "server-totp");
  const clients = new Set<SshServerConnection>();
  const held: Array<() => void> = [];
  let released = !options.delayedAuthentication;
  let connectionCount = 0;
  let activeConnectionCount = 0;
  let authenticationCount = 0;
  let keyboardChallengeCount = 0;
  let sftpRequests = 0;
  let sftpChannelsOpened = 0;
  let sftpChannelsClosed = 0;
  let activeSftpChannels = 0;
  const usedTotpTokens = new Set<string>();
  let openChallenges = 0;
  let peakChallenges = 0;
  const commands: string[] = [];

  const server: SshServer = new Server(
    { hostKeys: [hostKey.privateKey] },
    (connection) => {
      connectionCount += 1;
      activeConnectionCount += 1;
      clients.add(connection);
      connection.once("close", () => {
        clients.delete(connection);
        activeConnectionCount -= 1;
      });
      connection.on("error", () => undefined);
      connection.on("authentication", (ctx: AuthContext) => {
        if (ctx.method === "none") {
          ctx.reject(["keyboard-interactive"]);
          return;
        }
        if (ctx.method !== "keyboard-interactive") {
          ctx.reject(["keyboard-interactive"]);
          return;
        }

        const keyboard = ctx as KeyboardAuthContext;
        keyboardChallengeCount += 1;
        openChallenges += 1;
        peakChallenges = Math.max(peakChallenges, openChallenges);
        const overlapped = options.rejectConcurrentTotp === true && openChallenges > 1;
        keyboard.prompt(
          [
            { prompt: "Password: ", echo: false },
            { prompt: "Verification code: ", echo: false },
          ],
          (answers) => {
            const finish = () => {
              openChallenges -= 1;
              const token = answers[1];
              const valid = !overlapped
                && answers[0] === PASSWORD
                && validTotp(identity.totp, token);
              const reused = options.rejectReusedTotp
                && typeof token === "string"
                && usedTotpTokens.has(token);
              if (valid && !reused) {
                if (typeof token === "string") usedTotpTokens.add(token);
                authenticationCount += 1;
                ctx.accept();
              } else {
                ctx.reject(["keyboard-interactive"]);
              }
            };
            if (!released) held.push(finish);
            else finish();
          },
        );
      });
      connection.on("tcpip", (accept, reject, info) => {
        const upstream = net.connect(info.destPort, info.destIP);
        let accepted = false;
        upstream.once("error", () => { if (!accepted) reject(); });
        upstream.once("connect", () => {
          accepted = true;
          const stream = accept();
          stream.on("error", () => upstream.destroy());
          stream.on("close", () => upstream.destroy());
          upstream.pipe(stream).pipe(upstream);
        });
      });
      connection.on("session", (accept) => {
        const session = accept();
        session.once("sftp", (acceptSftp) => {
          const sftp = acceptSftp();
          sftpChannelsOpened += 1;
          activeSftpChannels += 1;
          sftp.once("close", () => {
            activeSftpChannels -= 1;
            sftpChannelsClosed += 1;
          });
          sftp.on("error", () => undefined);
          sftp.on("OPENDIR", () => { sftpRequests += 1; });
          if (options.realSftp) serveRealSftp(sftp, workspace);
        });
        session.once("exec", (acceptExec, _reject, info) => {
          commands.push(info.command);
          const stream = acceptExec();
          const child = spawn("/bin/sh", ["-c", info.command], {
            cwd: TEST_TMP,
            env: process.env,
          });
          stream.once("close", () => {
            if (child.exitCode === null) child.kill("SIGKILL");
          });
          child.stdout.pipe(stream, { end: false });
          child.stderr.pipe(stream.stderr, { end: false });
          child.once("error", () => {
            stream.exit(127);
            stream.end();
          });
          child.once("close", (code) => {
            stream.exit(code ?? 1);
            stream.end();
          });
        });
      });
    },
  );

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once("error", onError);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", onError);
      resolve();
    });
  });

  const address = server.address();
  assert.ok(address && typeof address !== "string", "the SSH test server did not bind");

  return {
    port: address.port,
    user: "session-test",
    totp: identity.totp,
    secretFile: identity.secretFile,
    get connections() {
      return connectionCount;
    },
    get activeConnections() {
      return activeConnectionCount;
    },
    get authentications() {
      return authenticationCount;
    },
    get keyboardChallenges() {
      return keyboardChallengeCount;
    },
    get peakChallenges() {
      return peakChallenges;
    },
    get heldAuthentications() {
      return held.length;
    },
    get sftpRequests() {
      return sftpRequests;
    },
    get sftpChannelsOpened() {
      return sftpChannelsOpened;
    },
    get sftpChannelsClosed() {
      return sftpChannelsClosed;
    },
    get activeSftpChannels() {
      return activeSftpChannels;
    },
    get execCommands() {
      return commands;
    },
    releaseAuthentication() {
      released = true;
      for (const accept of held.splice(0)) accept();
    },
    dropConnections() {
      for (const connection of clients) connection.end();
    },
    async stop() {
      for (const connection of clients) connection.end();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function assertNoSensitiveText(error: Error, sensitive: readonly string[]): void {
  const rendered = [error.name, error.message, error.stack ?? ""].join("\n");
  for (const value of sensitive) {
    assert.ok(!rendered.includes(value), "connection error exposed credential material");
  }
}

after(() => {
  if (ORIGINAL_ENV.HOME === undefined) delete process.env.HOME;
  else process.env.HOME = ORIGINAL_ENV.HOME;
  if (ORIGINAL_ENV.USERPROFILE === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = ORIGINAL_ENV.USERPROFILE;
  if (ORIGINAL_ENV.TMPDIR === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = ORIGINAL_ENV.TMPDIR;
  fs.rmSync(RUN_ROOT, { recursive: true, force: true });
});

describe("session connection lifetime", () => {
  it("uses the 180000ms idle deadline and no deadline while active", () => {
    assert.strictEqual(DEFAULT_SESSION_IDLE_LIFETIME_MS, 180_000);
    assert.strictEqual(connectionExpiresAt(null), Number.POSITIVE_INFINITY);
    assert.strictEqual(connectionExpiresAt(1_000), 181_000);
    assert.strictEqual(connectionExpiresAt(10, 40), 50);
  });

  it("serializes new handshakes that spend the same TOTP secret", async () => {
    const workspace = makeWorkspace("totp-gate");
    const leg = await startMfaServer(workspace, {
      delayedAuthentication: true,
      rejectConcurrentTotp: true,
    });
    const target = await startTestServer();
    if (!target) {
      await leg.stop();
      assert.ok(true, "sshd is not available on this machine");
      return;
    }
    const pool = new SessionConnections();
    const legProfile = profileFor(leg);
    saveProfile("gate-leg", legProfile);
    const throughProfile: SshProfile = {
      host: "127.0.0.1",
      port: target.port,
      user: target.user,
      privateKeyPath: target.clientKeyPath,
      knownHostsFile: path.join(RUN_ROOT, `known_hosts-gate-${process.pid}`),
      strictHostKey: true,
      jump: "gate-leg",
    };
    saveProfile("gate-through", throughProfile);
    const options = { acceptNewHostKey: true };

    try {
      // Both start in the same tick. The server holds every challenge, so an
      // ungated run leaves two open at once and rejects both.
      const runs = Promise.all([
        pool.run(legProfile, options, async (connection) => connection),
        pool.run(throughProfile, options, async (connection, reused) => {
          assert.strictEqual(reused, false);
          const result = await execCommand(connection, "printf behind-the-gate");
          assert.strictEqual(result.stdout, "behind-the-gate");
          return connection;
        }),
      ]);

      await waitFor(() => leg.heldAuthentications === 1, "the first held challenge");
      await delay(200);
      assert.strictEqual(
        leg.heldAuthentications,
        1,
        "a second TOTP challenge was opened while the first was still pending",
      );

      leg.releaseAuthentication();

      // Releasing the server lets every later challenge through at once, so
      // an overlapping second challenge would still be counted in
      // peakChallenges but would no longer be held.
      const results = await runs;
      assert.strictEqual(results.length, 2);
      assert.strictEqual(leg.peakChallenges, 1, "two TOTP challenges overlapped");
      assert.strictEqual(leg.keyboardChallenges, 2);
      assert.strictEqual(leg.authentications, 2);
    } finally {
      pool.close();
      await leg.stop();
      target.stop();
    }
  });

  it("shares one TOTP jump connection with work on the jump host and behind it", async () => {
    const workspace = makeWorkspace("totp-jump-sharing");
    const leg = await startMfaServer(workspace, { rejectReusedTotp: true });
    const target = await startTestServer();
    if (!target) {
      await leg.stop();
      assert.ok(true, "sshd is not available on this machine");
      return;
    }
    const pool = new SessionConnections({ idleMs: 100 });
    const legProfile = profileFor(leg);
    const throughProfile: SshProfile = {
      host: "127.0.0.1",
      port: target.port,
      user: target.user,
      privateKeyPath: target.clientKeyPath,
      knownHostsFile: path.join(RUN_ROOT, `known_hosts-shared-jump-${process.pid}`),
      strictHostKey: true,
      jump: "shared-jump-leg",
    };
    saveProfile("shared-jump-leg", legProfile);
    saveProfile("shared-jump-target", throughProfile);

    try {
      const [direct, behind] = await Promise.all([
        pool.run(
          legProfile,
          { acceptNewHostKey: true, profileName: "shared-jump-leg" },
          async (connection, reused) => {
            assert.strictEqual(reused, false);
            const result = await execCommand(connection, "printf direct-leg");
            return { connection, result };
          },
        ),
        pool.run(
          throughProfile,
          { acceptNewHostKey: true, profileName: "shared-jump-target" },
          async (connection, reused) => {
            assert.strictEqual(reused, false);
            // The direct operation releases its lease first. The target's
            // dependency must still keep the shared jump connection alive.
            await delay(200);
            const result = await execCommand(connection, "printf behind-shared-leg");
            return { connection, result };
          },
        ),
      ]);

      assert.strictEqual(direct.result.stdout, "direct-leg");
      assert.strictEqual(behind.result.stdout, "behind-shared-leg");
      assert.strictEqual(behind.connection.parent?.client, direct.connection.client);
      assert.strictEqual(leg.connections, 1);
      assert.strictEqual(leg.authentications, 1);
      assert.strictEqual(leg.keyboardChallenges, 1);
      assert.deepStrictEqual(pool.snapshot().map(({ profile, count }) => ({ profile, count })), [
        { profile: "shared-jump-leg", count: 1 },
        { profile: "shared-jump-target", count: 1 },
      ]);

      pool.close();
      await waitFor(() => leg.activeConnections === 0, "the shared jump chain to close");
    } finally {
      pool.close();
      await leg.stop();
      target.stop();
      deleteProfile("shared-jump-leg");
      deleteProfile("shared-jump-target");
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("shares one TOTP jump with isolated targets that own their connection", async () => {
    const workspace = makeWorkspace("totp-isolated-jump-sharing");
    const leg = await startMfaServer(workspace, { rejectReusedTotp: true });
    const target = await startTestServer();
    if (!target) {
      await leg.stop();
      assert.ok(true, "sshd is not available on this machine");
      return;
    }
    const pool = new SessionConnections({ idleMs: 100 });
    const legProfile = profileFor(leg);
    const throughProfile: SshProfile = {
      host: "127.0.0.1",
      port: target.port,
      user: target.user,
      privateKeyPath: target.clientKeyPath,
      knownHostsFile: path.join(RUN_ROOT, `known_hosts-isolated-jump-${process.pid}`),
      strictHostKey: true,
      jump: "isolated-jump-leg",
    };
    saveProfile("isolated-jump-leg", legProfile);
    saveProfile("isolated-jump-target", throughProfile);

    try {
      const [direct, isolated] = await Promise.all([
        pool.run(
          legProfile,
          { acceptNewHostKey: true, profileName: "isolated-jump-leg" },
          async (connection) => {
            const result = await execCommand(connection, "printf direct-isolated-leg");
            return { connection, result };
          },
        ),
        pool.openIsolated(
          throughProfile,
          { acceptNewHostKey: true, profileName: "isolated-jump-target" },
        ),
      ]);

      try {
        assert.strictEqual(direct.result.stdout, "direct-isolated-leg");
        assert.strictEqual(isolated.connection.parent?.client, direct.connection.client);
        assert.strictEqual(leg.connections, 1);
        assert.strictEqual(leg.authentications, 1);
      } finally {
        isolated.release();
      }

      const second = await pool.openIsolated(
        throughProfile,
        { acceptNewHostKey: true, profileName: "isolated-jump-target" },
      );
      try {
        assert.strictEqual(second.connection.parent?.client, direct.connection.client);
        assert.strictEqual(leg.connections, 1);
        assert.strictEqual(leg.authentications, 1);
      } finally {
        second.release();
      }
    } finally {
      pool.close();
      await waitFor(() => leg.activeConnections === 0, "the isolated jump chain to close");
      await leg.stop();
      target.stop();
      deleteProfile("isolated-jump-leg");
      deleteProfile("isolated-jump-target");
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("shares one TOTP jump between direct work and a tunnel", async () => {
    const workspace = makeWorkspace("totp-tunnel-jump-sharing");
    const leg = await startMfaServer(workspace, { rejectReusedTotp: true });
    const target = await startTestServer();
    if (!target) {
      await leg.stop();
      assert.ok(true, "sshd is not available on this machine");
      return;
    }
    const pool = new SessionConnections();
    const legProfile = profileFor(leg);
    const throughProfile: SshProfile = {
      host: "127.0.0.1",
      port: target.port,
      user: target.user,
      privateKeyPath: target.clientKeyPath,
      knownHostsFile: path.join(RUN_ROOT, `known_hosts-tunnel-jump-${process.pid}`),
      strictHostKey: true,
      jump: "tunnel-jump-leg",
    };
    saveProfile("tunnel-jump-leg", legProfile);
    saveProfile("tunnel-jump-target", throughProfile);

    try {
      const [direct, tunnel] = await Promise.all([
        pool.run(
          legProfile,
          { acceptNewHostKey: true, profileName: "tunnel-jump-leg" },
          async (connection) => {
            const result = await execCommand(connection, "printf direct-tunnel-leg");
            return { connection, result };
          },
        ),
        startTunnel({
          profileName: "tunnel-jump-target",
          profile: throughProfile,
          name: "through-totp-jump",
          acceptNewHostKey: true,
          pool,
          definition: {
            kind: "local",
            listenPort: 0,
            destHost: "127.0.0.1",
            destPort: target.port,
          },
        }),
      ]);

      assert.strictEqual(direct.result.stdout, "direct-tunnel-leg");
      assert.match(tunnel.listenAddress, /^127\.0\.0\.1:\d+$/);
      assert.strictEqual(leg.connections, 1);
      assert.strictEqual(leg.authentications, 1);
      await stopTunnel("tunnel-jump-target", "through-totp-jump");
    } finally {
      await stopTunnel("tunnel-jump-target", "through-totp-jump").catch(() => false);
      pool.close();
      await waitFor(() => leg.activeConnections === 0, "the tunnel jump chain to close");
      await leg.stop();
      target.stop();
      deleteProfile("tunnel-jump-leg");
      deleteProfile("tunnel-jump-target");
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("snapshots established clients and aggregates several per profile", async () => {
    const workspace = makeWorkspace("connection-snapshot");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const profileName = "connection-snapshot";
    saveProfile(profileName, profile);

    try {
      assert.deepStrictEqual(pool.snapshot(), []);
      const counts: number[] = [];
      const unsubscribe = pool.onChange(() => {
        counts.push(pool.snapshot()[0]?.count ?? 0);
      });
      const first = await pool.openIsolated(
        profile,
        { acceptNewHostKey: true, profileName },
      );
      const second = await pool.openIsolated(
        profile,
        { acceptNewHostKey: true, profileName },
      );
      assert.deepStrictEqual(pool.snapshot(), [{
        profile: profileName,
        host: profile.host,
        port: profile.port,
        user: profile.user,
        count: 2,
        clients: [{ activity: "held" }, { activity: "held" }],
      }]);
      assert.deepStrictEqual(counts, [1, 2]);

      first.release();
      await waitFor(() => pool.snapshot()[0]?.count === 1, "one isolated connection to remain");
      second.release();
      await waitFor(() => pool.snapshot().length === 0, "all isolated connections to close");
      assert.deepStrictEqual(counts, [1, 2, 1, 0]);
      unsubscribe();
    } finally {
      pool.close();
      await server.stop();
      deleteProfile(profileName);
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("reports the idle deadline per pooled client", async () => {
    const workspace = makeWorkspace("connection-countdown");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections({ idleMs: 5_000 });
    const profile = profileFor(server);
    const profileName = "connection-countdown";
    saveProfile(profileName, profile);

    try {
      const started = Date.now();
      await pool.run(
        profile,
        { acceptNewHostKey: true, profileName },
        (connection) => execCommand(connection, "printf ready"),
      );
      const idle = pool.snapshot()[0];
      assert.strictEqual(idle.count, 1);
      assert.strictEqual(idle.clients[0].activity, "idle");
      assert.ok((idle.clients[0].idleDeadlineAt ?? 0) >= started + 4_000);
      assert.ok((idle.clients[0].idleDeadlineAt ?? 0) <= Date.now() + 5_000);

      await pool.run(
        profile,
        { acceptNewHostKey: true, profileName },
        async (connection) => {
          assert.strictEqual(pool.snapshot()[0].clients[0].activity, "active");
          await execCommand(connection, "printf in-use");
        },
      );
      await waitFor(
        () => pool.snapshot()[0]?.clients[0]?.activity === "idle",
        "the reused connection to become idle again",
      );
      assert.ok((pool.snapshot()[0].clients[0].idleDeadlineAt ?? 0) > Date.now());
    } finally {
      pool.close();
      await server.stop();
      deleteProfile(profileName);
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("reuses one authenticated real SSH connection for sequential operations", async () => {
    const workspace = makeWorkspace("reuse");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };

    try {
      const first = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        const result = await execCommand(connection, "printf first");
        assert.strictEqual(result.stdout, "first");
        return connection;
      });
      const second = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, true);
        const result = await execCommand(connection, "printf second");
        assert.strictEqual(result.stdout, "second");
        return connection;
      });

      assert.strictEqual(first.client, second.client);
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("reuses one TOTP connection for real SFTP upload, listing and download", async () => {
    const workspace = makeWorkspace("sftp-reuse");
    const server = await startMfaServer(workspace, {
      realSftp: true,
      rejectReusedTotp: true,
    });
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const profileName = "sftp-reuse";
    const signal = new AbortController().signal;
    const localDirectory = path.join(workspace, "local");
    const remoteDirectory = path.join(workspace, "remote");
    const downloadDirectory = path.join(workspace, "downloaded");
    const fileName = "random-payload.bin";
    fs.mkdirSync(localDirectory, { recursive: true, mode: 0o700 });
    fs.mkdirSync(remoteDirectory, { recursive: true, mode: 0o700 });

    try {
      saveProfile(profileName, profile);
      const localFile = path.join(localDirectory, fileName);
      const remoteFile = path.join(remoteDirectory, fileName);
      const downloadedFile = path.join(downloadDirectory, fileName);
      const expected = randomBytes(96 * 1024 + 37);
      fs.writeFileSync(localFile, expected);

      const uploaded = await SshUploadTool.execute(
        "upload",
        {
          localPath: localFile,
          remotePath: remoteFile,
          profile: profileName,
          acceptNewHostKey: true,
        },
        signal,
        pool,
      );
      assert.strictEqual(uploaded.details.size, expected.length);
      assert.deepStrictEqual(fs.readFileSync(remoteFile), expected);

      const listed = await SshListTool.execute(
        "list",
        { path: remoteDirectory, profile: profileName, acceptNewHostKey: true },
        signal,
        pool,
      );
      assert.strictEqual(listed.details.count, 1);
      assert.match(listed.content[0].text, new RegExp(fileName));

      const downloaded = await SshDownloadTool.execute(
        "download",
        {
          remotePath: remoteFile,
          localPath: downloadedFile,
          profile: profileName,
          acceptNewHostKey: true,
        },
        signal,
        pool,
      );
      assert.strictEqual(downloaded.details.size, expected.length);
      assert.deepStrictEqual(fs.readFileSync(downloadedFile), expected);

      await waitFor(
        () => server.activeSftpChannels === 0 && server.sftpChannelsClosed === 3,
        "the three SFTP channels to close",
      );
      assert.strictEqual(server.sftpChannelsOpened, 3);
      assert.strictEqual(server.sftpRequests, 1);

      const continued = await pool.run(
        profile,
        { acceptNewHostKey: true, profileName },
        async (connection, reused) => {
          assert.strictEqual(reused, true);
          return execCommand(connection, "printf after-sftp");
        },
      );
      assert.strictEqual(continued.stdout, "after-sftp");
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
      assert.strictEqual(server.keyboardChallenges, 1);
    } finally {
      pool.close();
      await server.stop();
      deleteProfile(profileName);
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("keeps connections isolated between session pools", async () => {
    const workspace = makeWorkspace("session-isolation");
    const server = await startMfaServer(workspace);
    const first = new SessionConnections();
    const second = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    try {
      const firstConnection = await first.run(profile, options, async (connection) => connection);
      const secondConnection = await second.run(profile, options, async (connection) => connection);
      assert.notStrictEqual(firstConnection.client, secondConnection.client);
      assert.strictEqual(server.authentications, 2);
      first.close();
      const reused = await second.run(profile, options, async (connection, wasReused) => {
        assert.strictEqual(wasReused, true);
        return connection;
      });
      assert.strictEqual(reused.client, secondConnection.client);
      assert.strictEqual(server.authentications, 2);
    } finally {
      first.close();
      second.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not close a separate TOTP port forward when the session pool closes", async () => {
    const workspace = makeWorkspace("tunnel-isolation");
    const server = await startMfaServer(workspace);
    const echo = net.createServer((socket) => socket.pipe(socket));
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
      const address = echo.address();
      assert.ok(address && typeof address !== "string");
      await pool.run(profile, { acceptNewHostKey: true }, async () => undefined);
      const tunnel = await startTunnel({
        profileName: "tunnel-session-test",
        profile,
        name: "echo",
        definition: { kind: "local", listenPort: 0, destHost: "127.0.0.1", destPort: address.port },
        acceptNewHostKey: true,
      });
      pool.close();
      const port = Number(tunnel.listenAddress.slice(tunnel.listenAddress.lastIndexOf(":") + 1));
      const reply = await new Promise<string>((resolve, reject) => {
        const socket = net.connect(port, "127.0.0.1", () => socket.write("echo"));
        socket.once("error", reject);
        socket.once("data", (data) => { resolve(data.toString("utf8")); socket.end(); });
      });
      assert.strictEqual(reply, "echo");
      assert.strictEqual(server.authentications, 2);
    } finally {
      await stopTunnel("tunnel-session-test", "echo");
      pool.close();
      await new Promise<void>((resolve) => echo.close(() => resolve()));
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("shares a session connection with host resource sampling", async () => {
    const workspace = makeWorkspace("monitor-reuse");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const profileName = "monitor-reuse";
    const monitor = getHostMonitor();
    let snapshot: HostMonitorSnapshot | undefined;
    let unsubscribe: (() => void) | undefined;
    try {
      saveProfile(profileName, profile);
      await pool.run(profile, { acceptNewHostKey: true, profileName },
        (connection) => execCommand(connection, "printf session-ready"));
      unsubscribe = monitor.subscribe((value) => { snapshot = value; });
      monitor.refreshNow(pool);
      await waitFor(() => Boolean(snapshot && !snapshot.busy && snapshot.checkedAt), "host metrics");
      const host = snapshot!.hosts.find((item) => item.name === profileName);
      assert.strictEqual(host?.resourceState, "ready");
      assert.ok(host.resources && host.resources.cpuThreads > 0);
      assert.strictEqual(server.authentications, 1);
    } finally {
      unsubscribe?.();
      pool.close();
      await server.stop();
      deleteProfile(profileName);
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not reuse a connection when only is set", async () => {
    const workspace = makeWorkspace("only");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true, only: "password" as const };

    try {
      const first = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });
      const second = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });

      assert.notStrictEqual(first.client, second.client);
      assert.strictEqual(server.connections, 2);
      assert.strictEqual(server.authentications, 2);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("reuses a trusted host key across acceptance options", async () => {
    const workspace = makeWorkspace("host-key-policy");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);

    try {
      const accepting = await pool.run(
        profile,
        { acceptNewHostKey: true },
        async (connection, reused) => {
          assert.strictEqual(reused, false);
          return connection;
        },
      );
      const strict = await pool.run(
        profile,
        { acceptNewHostKey: false },
        async (connection, reused) => {
          assert.strictEqual(reused, true);
          return connection;
        },
      );
      const strictAgain = await pool.run(
        profile,
        { acceptNewHostKey: false },
        async (connection, reused) => {
          assert.strictEqual(reused, true);
          return connection;
        },
      );

      assert.strictEqual(accepting.client, strict.client);
      assert.strictEqual(strict.client, strictAgain.client);
      assert.strictEqual(server.connections, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects a stricter request when the trusted host key has been removed", async () => {
    const workspace = makeWorkspace("host-key-removed");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      await pool.run(profile, { acceptNewHostKey: true }, async () => undefined);
      fs.unlinkSync(profile.knownHostsFile!);
      await assert.rejects(
        pool.run(profile, { acceptNewHostKey: false }, async () => assert.fail("must not use an untrusted connection")),
        /host key .* is not in/i,
      );
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("records a newly accepted host key when a cached connection is reused", async () => {
    const workspace = makeWorkspace("host-key-rerecord");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      const first = await pool.run(profile, { acceptNewHostKey: true }, async (connection) => connection);
      fs.unlinkSync(profile.knownHostsFile!);
      const second = await pool.run(profile, { acceptNewHostKey: true }, async (connection, reused) => {
        assert.strictEqual(reused, true);
        return connection;
      });
      assert.strictEqual(first.client, second.client);
      assert.ok(fs.existsSync(profile.knownHostsFile!));
      assert.strictEqual(server.connections, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects reuse after auth settings or credential file stats change", async () => {
    const workspace = makeWorkspace("config-change");
    const key = generateKeyPair("session connection test client");
    const keyPath = path.join(workspace, "client_ed25519");
    writePrivateFile(keyPath, key.privateKey);
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const base = profileFor(server, { privateKeyPath: keyPath });
    const options = { acceptNewHostKey: true };

    try {
      const first = await pool.run(base, options, async (connection) => connection);

      const changedTimeout = { ...base, connectTimeoutMs: 5_000 };
      const second = await pool.run(changedTimeout, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });

      await delay(10);
      writePrivateFile(keyPath, key.privateKey);
      const third = await pool.run(changedTimeout, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });

      await delay(10);
      writePrivateFile(server.secretFile, fs.readFileSync(server.secretFile, "utf-8"));
      const fourth = await pool.run(changedTimeout, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });

      assert.notStrictEqual(first.client, second.client);
      assert.notStrictEqual(second.client, third.client);
      assert.notStrictEqual(third.client, fourth.client);
      assert.strictEqual(server.connections, 4);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("revalidates and reuses the connection after an unrelated known_hosts change", async () => {
    const workspace = makeWorkspace("known-hosts-change");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };

    try {
      const first = await pool.run(profile, options, async (connection) => connection);
      fs.appendFileSync(profile.knownHostsFile!, "# state changed\n");
      const second = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, true);
        return connection;
      });

      assert.strictEqual(first.client, second.client);
      assert.strictEqual(server.connections, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects a host key revoked after authentication", async () => {
    const workspace = makeWorkspace("known-host-revoked");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      await pool.run(profile, { acceptNewHostKey: true }, async () => undefined);
      const knownKey = fs.readFileSync(profile.knownHostsFile!, "utf8").trim();
      fs.writeFileSync(profile.knownHostsFile!, `@revoked ${knownKey}\n`);
      await assert.rejects(
        pool.run(profile, { acceptNewHostKey: true }, async () => assert.fail("must not use a revoked key")),
        /host key .* is revoked/i,
      );
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects a revoked host key during an in-flight authentication", async () => {
    const workspace = makeWorkspace("host-revoked-pending");
    const server = await startMfaServer(workspace, { delayedAuthentication: true });
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      const operation = pool.run(profile, { acceptNewHostKey: true }, async () => {
        assert.fail("must not execute after the host key is revoked");
      });
      await waitFor(() => server.heldAuthentications === 1, "the handshake to reach authentication");
      const key = fs.readFileSync(profile.knownHostsFile!, "utf8").trim();
      fs.writeFileSync(profile.knownHostsFile!, `@revoked ${key}\n`);
      server.releaseAuthentication();
      await assert.rejects(operation, /host key .* is revoked/i);
      assert.strictEqual(server.authentications, 1);
      assert.deepStrictEqual(server.execCommands, []);
    } finally {
      server.releaseAuthentication();
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects credential file changes during an in-flight authentication", async () => {
    const workspace = makeWorkspace("credentials-changed-pending");
    const server = await startMfaServer(workspace, { delayedAuthentication: true });
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      const operation = pool.run(profile, { acceptNewHostKey: true }, async () => {
        assert.fail("must not execute after the credentials change");
      });
      await waitFor(() => server.heldAuthentications === 1, "the handshake to reach authentication");
      await delay(10);
      writePrivateFile(server.secretFile, fs.readFileSync(server.secretFile, "utf8"));
      server.releaseAuthentication();
      await assert.rejects(operation, /credentials changed during authentication/i);
      assert.deepStrictEqual(server.execCommands, []);
    } finally {
      server.releaseAuthentication();
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects a profile changed during an in-flight authentication", async () => {
    const workspace = makeWorkspace("profile-changed-pending");
    const server = await startMfaServer(workspace, { delayedAuthentication: true });
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const profileName = "changing-profile";
    try {
      saveProfile(profileName, profile);
      const operation = pool.run(profile, { acceptNewHostKey: true, profileName }, async () => {
        assert.fail("must not execute after the profile changes");
      });
      await waitFor(() => server.heldAuthentications === 1, "the handshake to reach authentication");
      updateProfile(profileName, { connectTimeoutMs: 12_345 });
      server.releaseAuthentication();
      await assert.rejects(operation, /profile changed during authentication/i);
      assert.deepStrictEqual(server.execCommands, []);
    } finally {
      server.releaseAuthentication();
      pool.close();
      await server.stop();
      deleteProfile(profileName);
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects an unavailable TOTP secret before connecting", async () => {
    const workspace = makeWorkspace("missing-secret");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    try {
      fs.unlinkSync(server.secretFile);
      await assert.rejects(pool.run(profile, { acceptNewHostKey: true }, async () => undefined), /TOTP secret/i);
      assert.strictEqual(server.connections, 0);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not expose a malformed secret file path before connecting", async () => {
    const workspace = makeWorkspace("secret-path-redaction");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const malformed = path.join(server.secretFile, "not-a-directory");
    const profile = profileFor(server, { totpSecretFile: malformed });
    try {
      const error = await pool.run(profile, { acceptNewHostKey: true }, async () => undefined).then(
        () => assert.fail("a malformed secret path must fail"),
        (failure: unknown) => failure,
      );
      assert.ok(error instanceof Error);
      assert.match(error.message, /TOTP secret/i);
      assertNoSensitiveText(error, [malformed, server.secretFile]);
      assert.strictEqual(server.connections, 0);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not expose a malformed private key path before connecting", async () => {
    const workspace = makeWorkspace("private-key-path-redaction");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const malformed = path.join(server.secretFile, "not-a-directory");
    const profile = profileFor(server, { privateKeyPath: malformed });
    try {
      const error = await pool.run(profile, { acceptNewHostKey: true }, async () => undefined).then(
        () => assert.fail("a malformed private key path must fail"),
        (failure: unknown) => failure,
      );
      assert.ok(error instanceof Error);
      assert.match(error.message, /private key/i);
      assertNoSensitiveText(error, [malformed, server.secretFile]);
      assert.strictEqual(server.connections, 0);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("closes an idle connection after the configured idle interval using real timers", async () => {
    const workspace = makeWorkspace("idle");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections({ idleMs: 200 });
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };

    try {
      await pool.run(profile, options, async (_connection, reused) => {
        assert.strictEqual(reused, false);
      });
      await pool.run(profile, options, async (_connection, reused) => {
        assert.strictEqual(reused, true);
      });

      await waitFor(() => server.activeConnections === 0, "the idle connection to close");

      await pool.run(profile, options, async (_connection, reused) => {
        assert.strictEqual(reused, false);
      });
      assert.strictEqual(server.connections, 2);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("shares one active connection with concurrent work and never closes it mid-task", async () => {
    const workspace = makeWorkspace("active-shared");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections({ idleMs: 1_000 });
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    const started = deferred<void>();
    const finish = deferred<void>();
    let firstClosed = false;

    try {
      const firstRun = pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        connection.client.once("close", () => {
          firstClosed = true;
        });
        started.resolve();
        await finish.promise;
        return connection;
      });
      await started.promise;
      await delay(180);
      assert.strictEqual(firstClosed, false, "an active connection must never be closed mid-task");
      assert.strictEqual(server.activeConnections, 1);

      const second = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, true);
        const result = await execCommand(connection, "printf next");
        assert.strictEqual(result.stdout, "next");
        return connection;
      });

      finish.resolve();
      const first = await firstRun;
      assert.strictEqual(first.client, second.client);
      assert.strictEqual(firstClosed, false);
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      finish.resolve();
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("reuses the same connection for later work after a long-running command", async () => {
    const workspace = makeWorkspace("long-command-reuse");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections({ idleMs: 1_000 });
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    const command = "sleep 1; printf completed-after-long-run";
    let firstClosed = false;

    try {
      const firstRun = pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        connection.client.once("close", () => { firstClosed = true; });
        const result = await execCommand(connection, command);
        return { connection, result };
      });
      await waitFor(() => server.execCommands.includes(command), "the real sleep command to start");
      await delay(180);
      assert.strictEqual(firstClosed, false, "the active command connection must not be cut off");

      const first = await firstRun;
      assert.strictEqual(first.result.stdout, "completed-after-long-run");

      const second = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, true);
        const result = await execCommand(connection, "printf opened-after-long-run");
        return { connection, result };
      });
      assert.strictEqual(second.result.stdout, "opened-after-long-run");
      assert.strictEqual(second.connection.client, first.connection.client);
      assert.strictEqual(firstClosed, false);
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("shares one pending handshake and lets one waiter abort without closing it", async () => {
    const workspace = makeWorkspace("shared-handshake");
    const server = await startMfaServer(workspace, { delayedAuthentication: true });
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    const controller = new AbortController();

    try {
      const first = pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });
      await waitFor(
        () => server.connections === 1 && server.heldAuthentications === 1,
        "the handshake to reach authentication",
      );

      // The first connection has already recorded its host key, but the
      // handshake is still pending and must remain joinable.
      assert.strictEqual(fs.existsSync(profile.knownHostsFile!), true);
      const second = pool.run(
        profile,
        { ...options, signal: controller.signal },
        async () => {
          assert.fail("the aborted waiter must not run its operation");
        },
      );
      assert.strictEqual(server.connections, 1);

      controller.abort();
      await assert.rejects(second, /cancelled/i);

      server.releaseAuthentication();
      const connection = await first;
      assert.ok(connection.client);
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      server.releaseAuthentication();
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("cancels one active channel without closing the shared connection", async () => {
    const workspace = makeWorkspace("active-abort");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    const controller = new AbortController();
    const firstStarted = deferred<void>();
    const secondStarted = deferred<void>();
    const finishSecond = deferred<void>();

    try {
      const first = pool.run(
        profile,
        { ...options, signal: controller.signal },
        async (connection, reused) => {
          assert.strictEqual(reused, false);
          firstStarted.resolve();
          await execCommand(connection, "sleep 1", { signal: controller.signal });
        },
      );
      await firstStarted.promise;
      await waitFor(
        () => server.execCommands.includes("sleep 1"),
        "the first channel to start",
      );

      const second = pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, true);
        secondStarted.resolve();
        await finishSecond.promise;
        return connection;
      });
      await secondStarted.promise;

      controller.abort();
      await assert.rejects(first, /cancelled/i);
      assert.strictEqual(server.activeConnections, 1);

      finishSecond.resolve();
      const secondConnection = await second;
      const third = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, true);
        return connection;
      });
      assert.strictEqual(secondConnection.client, third.client);
      assert.strictEqual(server.connections, 1);
    } finally {
      finishSecond.resolve();
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("cancels a stalled SFTP channel without closing the shared connection", async () => {
    const workspace = makeWorkspace("sftp-abort");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const controller = new AbortController();
    try {
      const operation = pool.run(profile, { acceptNewHostKey: true, signal: controller.signal },
        (connection) => listDirectory(connection, ".", controller.signal));
      await waitFor(() => server.sftpRequests === 1, "the SFTP directory request");
      const first = await pool.run(profile, { acceptNewHostKey: true },
        (connection) => execCommand(connection, "printf available"));
      assert.strictEqual(first.stdout, "available");

      controller.abort();
      await assert.rejects(operation, /SFTP operation cancelled/i);
      const second = await pool.run(profile, { acceptNewHostKey: true },
        (connection) => execCommand(connection, "printf still-available"));
      assert.strictEqual(second.stdout, "still-available");
      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.authentications, 1);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("aborts an unfinished handshake when its last waiter cancels", async () => {
    const workspace = makeWorkspace("last-waiter");
    const server = await startMfaServer(workspace, { delayedAuthentication: true });
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const controller = new AbortController();

    try {
      const run = pool.run(
        profile,
        { acceptNewHostKey: true, signal: controller.signal },
        async () => assert.fail("the cancelled operation must not start"),
      );
      await waitFor(
        () => server.connections === 1 && server.heldAuthentications === 1,
        "the handshake to reach authentication",
      );

      controller.abort();
      await assert.rejects(run, /cancelled/i);
      await waitFor(() => server.activeConnections === 0, "the aborted handshake to close");
      assert.strictEqual(server.authentications, 0);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("aborts pending handshakes and blocks new work when the pool closes", async () => {
    const workspace = makeWorkspace("close-pending");
    const server = await startMfaServer(workspace, { delayedAuthentication: true });
    const pool = new SessionConnections();
    const profile = profileFor(server);

    try {
      const run = pool.run(
        profile,
        { acceptNewHostKey: true },
        async () => assert.fail("the closed pool must not start the operation"),
      );
      await waitFor(
        () => server.connections === 1 && server.heldAuthentications === 1,
        "the handshake to reach authentication",
      );

      pool.close();
      await assert.rejects(run, /closed/i);
      await waitFor(() => server.activeConnections === 0, "the pending handshake to close");
      await assert.rejects(
        pool.run(profile, { acceptNewHostKey: true }, async () => undefined),
        /closed/i,
      );
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("closes idle connections and drains active connections when the pool closes", async () => {
    const workspace = makeWorkspace("close-lifecycle");
    const server = await startMfaServer(workspace);
    const idlePool = new SessionConnections();
    const activePool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    const started = deferred<void>();
    const finish = deferred<void>();

    try {
      await idlePool.run(profile, options, async (_connection, reused) => {
        assert.strictEqual(reused, false);
      });
      idlePool.close();
      await waitFor(() => server.activeConnections === 0, "the idle connection to close");

      const activeRun = activePool.run(profile, options, async (_connection, reused) => {
        assert.strictEqual(reused, false);
        started.resolve();
        await finish.promise;
      });
      await started.promise;

      activePool.close();
      await delay(50);
      assert.strictEqual(server.activeConnections, 1, "an active connection must drain");

      finish.resolve();
      await activeRun;
      await waitFor(() => server.activeConnections === 0, "the drained connection to close");
    } finally {
      finish.resolve();
      idlePool.close();
      activePool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("removes a dropped connection without replaying work", async () => {
    const workspace = makeWorkspace("disconnect");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server);
    const options = { acceptNewHostKey: true };
    const started = deferred<void>();
    const finish = deferred<void>();

    try {
      const firstRun = pool.run(profile, options, async (_connection) => {
        started.resolve();
        await finish.promise;
      });
      await started.promise;
      assert.strictEqual(server.connections, 1);

      server.dropConnections();
      await waitFor(() => server.activeConnections === 0, "the dropped connection to close");
      assert.strictEqual(server.connections, 1, "a disconnect must not be replayed automatically");

      const second = await pool.run(profile, options, async (connection, reused) => {
        assert.strictEqual(reused, false);
        return connection;
      });
      assert.strictEqual(server.connections, 2);
      assert.ok(second.client);

      finish.resolve();
      await firstRun;
    } finally {
      finish.resolve();
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not retry an authentication failure or expose credentials", async () => {
    const workspace = makeWorkspace("auth-failure");
    const server = await startMfaServer(workspace);
    const pool = new SessionConnections();
    const profile = profileFor(server, { password: "wrong-password" });

    try {
      await assert.rejects(
        pool.run(
          profile,
          { acceptNewHostKey: true },
          async () => assert.fail("failed authentication must not run the operation"),
        ),
        (error: Error) => {
          assertNoSensitiveText(error, ["wrong-password", server.totp.secret.base32]);
          return true;
        },
      );

      assert.strictEqual(server.connections, 1);
      assert.strictEqual(server.keyboardChallenges, 1);
      assert.strictEqual(server.authentications, 0);
    } finally {
      pool.close();
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("reuses one ordinary key-authenticated connection on real OpenSSH", async (t) => {
    const server = await startTestServer();
    if (!server) return t.skip("no local OpenSSH sshd is available");

    const pool = new SessionConnections();
    const knownHostsFile = path.join(RUN_ROOT, `openssh-known-hosts-${process.pid}`);
    const profile: SshProfile = {
      host: "127.0.0.1",
      port: server.port,
      user: server.user,
      privateKeyPath: server.clientKeyPath,
      knownHostsFile,
      strictHostKey: true,
    };

    try {
      const first = await pool.run(
        profile,
        { acceptNewHostKey: true },
        async (connection, reused) => {
          assert.strictEqual(reused, false);
          const result = await execCommand(connection, "printf openssh-one");
          assert.strictEqual(result.stdout, "openssh-one");
          return connection;
        },
      );
      const second = await pool.run(
        profile,
        { acceptNewHostKey: true },
        async (connection, reused) => {
          assert.strictEqual(reused, true);
          const result = await execCommand(connection, "printf openssh-two");
          assert.strictEqual(result.stdout, "openssh-two");
          return connection;
        },
      );

      assert.strictEqual(first.client, second.client);
    } finally {
      pool.close();
      server.stop();
    }
  });
});