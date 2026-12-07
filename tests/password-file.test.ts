/**
 * Password files: the password lives in a private file, the config holds
 * only the path.
 *
 * The point of the feature is secrecy from anything that reads the config,
 * so the tests check that the password never reaches ssh-config.json or a
 * tool result, that the file gets the same owner-only treatment as a TOTP
 * seed, and that the SSH layer still authenticates -- including a pooled
 * connection that must be re-authenticated after the file changes.
 */
import { after, afterEach, before, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { fileURLToPath } from "node:url";
import * as OTPAuth from "otpauth";
import ssh2 from "ssh2";
import type { AuthContext, Connection as SshServerConnection, KeyboardAuthContext } from "ssh2";

import { buildAuthMethods, execCommand, type Connection } from "../src/clients/ssh-client.ts";
import { expandPath } from "../src/config.ts";
import { needsKeyUpgrade } from "../src/auto-key.ts";
import { readPasswordFile, writePasswordFile } from "../src/password-file.ts";
import { SessionConnections } from "../src/session-connections.ts";
import { describeAuth } from "../src/formatting/formatters.ts";
import { describeAuthMethod } from "../src/host-status.ts";
import { SshAuthError, type SshProfile } from "../src/types.ts";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const testRoot = path.join(projectRoot, "dist", "password-file-tests");
fs.mkdirSync(testRoot, { recursive: true });
const testHome = fs.mkdtempSync(path.join(testRoot, "run-"));

const configDir = path.join(testHome, ".pi");
const configFile = path.join(configDir, "ssh-config.json");
const originalHome = process.env.HOME;
const originalUserProfile = process.env.USERPROFILE;
process.env.HOME = testHome;
process.env.USERPROFILE = testHome;
fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });

const { SshSetupTool } = await import("../src/tools/ssh-setup.ts");
const { SshProfileTool } = await import("../src/tools/ssh-profile.ts");
const config = await import("../src/config.ts");
const { runChecks } = await import("../src/doctor.ts");

const signal = new AbortController().signal;
let workspace = "";
let prompts: string[] = [];
let answer: string | undefined;

beforeEach(() => {
  fs.rmSync(configFile, { force: true });
  config._resetForTesting();
  workspace = fs.mkdtempSync(path.join(testHome, "case-"));
  prompts = [];
  answer = undefined;
});

afterEach(() => {
  if (workspace) fs.rmSync(workspace, { recursive: true, force: true });
  workspace = "";
});

after(() => {
  if (originalHome === undefined) delete process.env.HOME;
  else process.env.HOME = originalHome;
  if (originalUserProfile === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = originalUserProfile;
  fs.rmSync(testHome, { recursive: true, force: true });
});

const rpcUi = {
  hasUI: true,
  mode: "rpc",
  ui: {
    input: async (title: string) => {
      prompts.push(title);
      return answer;
    },
    custom: async () => assert.fail("RPC mode must use the input dialog"),
  },
} as any;

function passwordFile(name = "host.passwd"): string {
  return path.join(workspace, name);
}

function configText(): string {
  return fs.readFileSync(configFile, "utf8");
}

function modeOf(file: string): number {
  return fs.statSync(file).mode & 0o777;
}

describe("password file contents", () => {
  it("is the whole file minus one trailing newline, byte for byte", () => {
    const file = passwordFile();
    writePasswordFile(file, "trailing space ");
    assert.strictEqual(readPasswordFile(file), "trailing space ");
    fs.writeFileSync(file, "no newline at all", { mode: 0o600 });
    assert.strictEqual(readPasswordFile(file), "no newline at all");
    fs.writeFileSync(file, "crlf\r\n", { mode: 0o600 });
    assert.strictEqual(readPasswordFile(file), "crlf");
  });

  it("is written 0600 into a new private directory", () => {
    const file = path.join(workspace, "nested", "dir", "host.passwd");
    const recorded = writePasswordFile(file, "s3cret");
    assert.strictEqual(recorded, file);
    if (process.platform !== "win32") {
      assert.strictEqual(modeOf(file), 0o600);
      assert.strictEqual(modeOf(path.dirname(file)), 0o700);
    }
    assert.strictEqual(readPasswordFile(file), "s3cret");
  });

  it("replaces a loose file with a 0600 one", () => {
    const file = passwordFile();
    fs.writeFileSync(file, "old", { mode: 0o644 });
    fs.chmodSync(file, 0o644);
    writePasswordFile(file, "new");
    if (process.platform !== "win32") assert.strictEqual(modeOf(file), 0o600);
    assert.strictEqual(readPasswordFile(file), "new");
    assert.strictEqual(fs.readdirSync(workspace).length, 1);
  });

  it("refuses group- or world-readable files without echoing them", () => {
    for (const mode of [0o640, 0o604, 0o666]) {
      const file = passwordFile(`mode-${mode.toString(8)}`);
      fs.writeFileSync(file, "hunter2", { mode });
      fs.chmodSync(file, mode);
      assert.throws(() => readPasswordFile(file), (error: Error) =>
        error instanceof SshAuthError && !error.message.includes("hunter2"));
    }
  });

  it("refuses an empty file and a missing file", () => {
    const empty = passwordFile("empty");
    fs.writeFileSync(empty, "\n", { mode: 0o600 });
    assert.throws(() => readPasswordFile(empty), SshAuthError);
    assert.throws(() => readPasswordFile(passwordFile("missing")), SshAuthError);
  });
});

describe("ssh_setup with passwordFile", () => {
  it("prompts once, writes the file and stores only the path", async () => {
    answer = "pw-with-$pecial-chars";
    const file = passwordFile();
    const result = await SshSetupTool.execute(
      "1",
      { name: "nas", host: "nas.example", user: "penguin", passwordFile: file },
      signal,
      rpcUi,
    );

    assert.deepStrictEqual(prompts, ["SSH password for penguin@nas.example"]);
    assert.strictEqual(result.details.hasPassword, true);
    assert.strictEqual(result.details.passwordFile, file);
    assert.ok(!JSON.stringify(result).includes(answer), "tool result leaks the password");

    const saved = config.getProfile("nas")!;
    assert.strictEqual(saved.password, undefined);
    assert.strictEqual(saved.passwordFile, file);
    assert.strictEqual(saved.autoKey, false);
    assert.ok(!configText().includes(answer), "config leaks the password");
    assert.strictEqual(readPasswordFile(file), answer);
    if (process.platform !== "win32") assert.strictEqual(modeOf(file), 0o600);
    assert.match(result.content[0].text, /kept in .*host\.passwd/);
  });

  it("uses an existing valid file without prompting, even without UI", () => {
    const file = passwordFile();
    writePasswordFile(file, "already-there");
    const result = SshSetupTool.execute(
      "1",
      { name: "nas", host: "nas.example", user: "penguin", passwordFile: `~/${path.relative(testHome, file)}` },
      signal,
    );
    assert.strictEqual(prompts.length, 0);
    assert.strictEqual(config.getProfile("nas")!.passwordFile, file);
    assert.strictEqual(result.details.hasPassword, true);
  });

  it("rejects an existing file with a loose mode instead of overwriting it", () => {
    const file = passwordFile();
    fs.writeFileSync(file, "keep-me", { mode: 0o644 });
    fs.chmodSync(file, 0o644);
    assert.throws(
      () => SshSetupTool.execute("1", { name: "nas", host: "nas", user: "u", passwordFile: file }, signal, rpcUi),
      /password file/,
    );
    assert.strictEqual(fs.readFileSync(file, "utf8"), "keep-me");
    assert.strictEqual(config.getProfile("nas"), null);
  });

  it("refuses automatic key installation", () => {
    assert.throws(
      () => SshSetupTool.execute(
        "1",
        { name: "nas", host: "nas", user: "u", passwordFile: passwordFile(), autoKey: true },
        signal,
        rpcUi,
      ),
      /must be disabled/,
    );
  });

  it("does not accept the password as an argument next to passwordFile", () => {
    assert.throws(
      () => SshSetupTool.execute(
        "1",
        { name: "nas", host: "nas", user: "u", passwordFile: passwordFile(), password: "x" } as any,
        signal,
        rpcUi,
      ),
      /not accepted/,
    );
  });

  it("can be combined with a TOTP secret file for password + OTP hosts", async () => {
    const secret = new OTPAuth.Secret({ size: 20 });
    const seed = path.join(workspace, "seed.txt");
    fs.writeFileSync(seed, `${secret.base32}\n`, { mode: 0o600 });
    answer = "pw";
    await SshSetupTool.execute(
      "1",
      { name: "mfa", host: "mfa.example", user: "penguin", passwordFile: passwordFile(), totpSecretFile: seed },
      signal,
      rpcUi,
    );
    const saved = config.getProfile("mfa")!;
    assert.strictEqual(saved.password, undefined);
    assert.ok(saved.passwordFile && saved.totpSecretFile);
    assert.strictEqual(saved.autoKey, false);
    assert.strictEqual(needsKeyUpgrade(saved), false);
    assert.strictEqual(describeAuth(saved), `password file ${saved.passwordFile}, TOTP`);
    assert.strictEqual(describeAuthMethod(saved), "password+TOTP");
  });
});

describe("ssh_profile with a password file", () => {
  function seededProfile(): SshProfile {
    const profile: SshProfile = {
      host: "nas.example",
      port: 22,
      user: "penguin",
      passwordFile: writePasswordFile(passwordFile(), "first"),
      autoKey: false,
    };
    config.saveProfile("nas", profile);
    return profile;
  }

  it("password rewrites the file and leaves the config untouched", async () => {
    const profile = seededProfile();
    const before = configText();
    answer = "second";
    const result = await SshProfileTool.execute(
      "1",
      { action: "password", name: "nas" },
      signal,
      rpcUi,
    );
    assert.strictEqual(readPasswordFile(profile.passwordFile!), "second");
    assert.strictEqual(configText(), before);
    assert.strictEqual(config.getProfile("nas")!.password, undefined);
    assert.ok(!JSON.stringify(result).includes("second"));
  });

  it("password-file attaches an existing file without prompting", async () => {
    const file = writePasswordFile(passwordFile("other.passwd"), "from-file");
    config.saveProfile("nas", { host: "nas.example", port: 22, user: "penguin", password: "in-config" });
    const result = await SshProfileTool.execute(
      "1",
      { action: "password-file", name: "nas", passwordFile: file },
      signal,
      rpcUi,
    );
    assert.strictEqual(prompts.length, 0);
    const saved = config.getProfile("nas")!;
    assert.strictEqual(saved.password, undefined);
    assert.strictEqual(saved.passwordFile, file);
    assert.strictEqual(saved.autoKey, false);
    assert.match(result.content[0].text, /existing file/);
  });

  it("password-file prompts for a file that does not exist yet", async () => {
    config.saveProfile("nas", { host: "nas.example", port: 22, user: "penguin", password: "in-config" });
    answer = "fresh";
    const file = path.join(workspace, "new.passwd");
    await SshProfileTool.execute("1", { action: "password-file", name: "nas", passwordFile: file }, signal, rpcUi);
    assert.strictEqual(readPasswordFile(file), "fresh");
    assert.strictEqual(config.getProfile("nas")!.passwordFile, file);
  });

  it("clear-password drops the reference and keeps the file", () => {
    const profile = seededProfile();
    config.updateProfile("nas", { privateKeyPath: "/keys/id_ed25519" });
    const result = SshProfileTool.execute("1", { action: "clear-password", name: "nas" }, signal);
    const saved = config.getProfile("nas")!;
    assert.strictEqual(saved.passwordFile, undefined);
    assert.strictEqual(saved.password, undefined);
    assert.strictEqual(fs.readFileSync(profile.passwordFile!, "utf8"), "first\n");
    assert.match(result.content[0].text, /left in place/);
  });

  it("refuses a profile that holds both a password and a password file", () => {
    assert.throws(
      () => config.saveProfile("both", { host: "h", port: 22, user: "u", password: "a", passwordFile: "/x" }),
      /cannot hold a password and a password file/,
    );
  });
});

describe("authentication reads the file at connect time", () => {
  it("hands the file's password to ssh2 unchanged", () => {
    const file = writePasswordFile(passwordFile(), "pass word ");
    const methods = buildAuthMethods(
      { host: "h", port: 22, user: "u", passwordFile: file },
      undefined,
    );
    assert.strictEqual(methods.length, 1);
    assert.strictEqual(methods[0].type, "password");
    assert.strictEqual(methods[0].password, "pass word ");
  });

  it("fails before connecting when the file is not usable", () => {
    const methodsProfile: SshProfile = { host: "h", port: 22, user: "u", passwordFile: passwordFile("gone") };
    assert.throws(() => buildAuthMethods(methodsProfile, undefined), SshAuthError);
  });
});

describe("ssh_doctor", () => {
  it("checks the mode of every password file", () => {
    const good = writePasswordFile(passwordFile("good.passwd"), "a");
    const bad = passwordFile("bad.passwd");
    fs.writeFileSync(bad, "b", { mode: 0o644 });
    // writeFileSync's mode is masked by the process umask.
    fs.chmodSync(bad, 0o644);
    config.saveProfile("one", { host: "h", port: 22, user: "u", passwordFile: good });
    config.saveProfile("two", { host: "h", port: 22, user: "u", passwordFile: bad });

    const check = runChecks().find((entry) => entry.name === "Password files");
    assert.ok(check);
    if (process.platform === "win32") {
      assert.notStrictEqual(check.status, "problem");
      return;
    }
    assert.strictEqual(check.status, "problem");
    assert.match(check.detail!, /bad\.passwd/);
    assert.match(check.remedy!, /chmod 600/);

    config.updateProfile("two", { passwordFile: undefined });
    const fixed = runChecks().find((entry) => entry.name === "Password files")!;
    assert.strictEqual(fixed.status, "ok");
    assert.match(fixed.detail, /1 file/);
  });
});

// End to end against an in-process SSH server that asks for the password
// and a TOTP code through keyboard-interactive, as a password + OTP host does.
const { Server } = ssh2;
const PASSWORD = `pw-${randomBytes(12).toString("base64url")}`;

describe("pooled connection with a password file", () => {
  let runRoot = "";
  let pool: SessionConnections | null = null;

  before(() => {
    runRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pi-ssh-pwfile-"));
  });

  afterEach(() => {
    pool?.close();
    pool = null;
  });

  after(() => {
    if (runRoot) fs.rmSync(runRoot, { recursive: true, force: true });
  });

  async function withServer(
    setup: (connection: SshServerConnection) => void,
    run: (port: number) => Promise<void>,
  ): Promise<void> {
    const { generateKeyPair } = await import("../src/keys.ts");
    const hostKey = generateKeyPair("password file test host");
    const clients = new Set<SshServerConnection>();
    const server = new Server({ hostKeys: [hostKey.privateKey] }, (connection) => {
      clients.add(connection);
      connection.once("close", () => clients.delete(connection));
      connection.on("error", () => undefined);
      setup(connection);
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", reject);
        resolve();
      });
    });
    // A stuck client must not keep the test process alive.
    server.unref();
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    try {
      await run(address.port);
    } finally {
      for (const connection of clients) connection.end();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }

  it("authenticates with password + TOTP and re-authenticates after the file changes", { timeout: 15_000 }, async () => {
    const totp = new OTPAuth.TOTP({ secret: new OTPAuth.Secret({ size: 20 }) });
    const secretFile = path.join(runRoot, "seed.txt");
    fs.writeFileSync(secretFile, `${totp.secret.base32}\n`, { mode: 0o600 });

    const file = path.join(runRoot, "mfa.passwd");
    writePasswordFile(file, PASSWORD);
    const profile: SshProfile = {
      host: "127.0.0.1",
      port: 0,
      user: "penguin",
      passwordFile: file,
      totpSecretFile: secretFile,
      knownHostsFile: path.join(runRoot, "known_hosts"),
      strictHostKey: false,
      autoKey: false,
    };
    config.saveProfile("mfa", profile);

    let attempts = 0;
    let authentications = 0;
    await withServer(
      (connection) => {
        connection.on("authentication", (ctx: AuthContext) => {
          if (ctx.method === "none") return ctx.reject(["keyboard-interactive"]);
          if (ctx.method !== "keyboard-interactive") return ctx.reject(["keyboard-interactive"]);
          attempts += 1;
          const keyboard = ctx as KeyboardAuthContext;
          keyboard.prompt("Password: ", (answers) => {
            if (answers[0] !== PASSWORD) return ctx.reject(["keyboard-interactive"]);
            keyboard.prompt("Verification code: ", (codes) => {
              if (totp.validate({ token: codes[0], window: 1 }) === null) return ctx.reject(["keyboard-interactive"]);
              authentications += 1;
              ctx.accept();
            });
          });
        });
        connection.on("session", (accept) => {
          const session = accept();
          session.once("exec", (acceptExec) => {
            const stream = acceptExec();
            stream.exit(0);
            stream.end();
          });
        });
      },
      async (port) => {
        pool = new SessionConnections({ idleMs: 60_000 });
        config.updateProfile("mfa", { port });

        // First use authenticates; the second reuses the pooled connection.
        const runTrue = (connection: Connection) => execCommand(connection, "true");
        for (let i = 0; i < 2; i += 1) {
          const result = await pool.run(config.getProfile("mfa")!, {}, runTrue);
          assert.strictEqual(result.code, 0);
        }
        assert.strictEqual(attempts, 1);

        // Changing the file invalidates the pooled connection, so the next
        // command has to authenticate again. The server still expects the
        // old password, so that handshake must fail rather than reuse the
        // stale connection -- and the error must not carry the new value.
        const changed = `${PASSWORD}-rotated`;
        writePasswordFile(file, changed);
        let failure: unknown;
        await pool.run(config.getProfile("mfa")!, {}, runTrue).catch((error) => { failure = error; });
        assert.ok(failure instanceof Error, "the stale connection was reused");
        assert.ok(!String((failure as Error).message).includes(changed), "error leaks the password");
        assert.strictEqual(attempts, 2);
        assert.strictEqual(authentications, 1);

        // Restoring the file lets the next command authenticate again.
        writePasswordFile(file, PASSWORD);
        await pool.run(config.getProfile("mfa")!, {}, runTrue);
        assert.strictEqual(attempts, 3);
        assert.strictEqual(authentications, 2);
      },
    );
  });
});
