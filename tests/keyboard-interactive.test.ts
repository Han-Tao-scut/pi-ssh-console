import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as OTPAuth from "otpauth";
import ssh2 from "ssh2";
import type {
  AuthContext,
  Connection as SshServerConnection,
  KeyboardAuthContext,
  PasswordAuthContext,
  PublicKeyAuthContext,
  Server as SshServer,
} from "ssh2";

import { connect, type ConnectOptions } from "../src/clients/ssh-client.ts";
import { loadConfig, saveProfile } from "../src/config.ts";
import { collectHostResources } from "../src/host-metrics.ts";
import { generateKeyPair, type GeneratedKeyPair } from "../src/keys.ts";
import { SshExecTool } from "../src/tools/ssh-exec.ts";
import { SshStatusTool } from "../src/tools/ssh-status.ts";
import { SessionConnections } from "../src/session-connections.ts";
import type { SshProfile } from "../src/types.ts";

const { Server, utils } = ssh2;
const TEST_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "dist",
  "keyboard-interactive-tests",
);
const PASSWORD = "correct horse battery staple";
const PROMPT_TEXT = "server prompt text that must stay private";

let runRoot = "";
let knownHostsCounter = 0;

interface ClientIdentity {
  readonly pair: GeneratedKeyPair;
  readonly privateKeyPath: string;
}

interface TotpIdentity {
  readonly totp: OTPAuth.TOTP;
  readonly secretFile: string;
}

interface LoopbackServer {
  readonly port: number;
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

function makeWorkspace(name: string): string {
  return fs.mkdtempSync(path.join(runRoot, `${name}-`));
}

function writePrivateFile(file: string, contents: string): void {
  fs.writeFileSync(file, contents, { encoding: "utf8", mode: 0o600 });
  if (process.platform !== "win32") fs.chmodSync(file, 0o600);
}

function makeClientIdentity(workspace: string): ClientIdentity {
  const pair = generateKeyPair("keyboard-interactive test client");
  const privateKeyPath = path.join(workspace, "client_ed25519");
  writePrivateFile(privateKeyPath, pair.privateKey);
  return { pair, privateKeyPath };
}

function makeTotp(workspace: string, name = "totp"): TotpIdentity {
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: "Spider Nano Test",
    label: `${name}@loopback`,
    secret,
  });
  const secretFile = path.join(workspace, `${name}.txt`);
  writePrivateFile(secretFile, `${OTPAuth.URI.stringify(totp)}\n`);
  return { totp, secretFile };
}

function profileFor(
  port: number,
  privateKeyPath: string | undefined,
  overrides: Partial<SshProfile> = {},
): SshProfile {
  knownHostsCounter += 1;
  const knownHostsFile = path.join(
    runRoot,
    `known_hosts-${process.pid}-${knownHostsCounter}`,
  );
  return {
    host: "127.0.0.1",
    port,
    user: "totp-test",
    strictHostKey: false,
    knownHostsFile,
    privateKeyPath,
    ...overrides,
  };
}

function validTotp(totp: OTPAuth.TOTP, token: string | undefined): boolean {
  return typeof token === "string" && totp.validate({ token, window: 1 }) !== null;
}

function answerArray(value: unknown): string[] | null {
  return Array.isArray(value) ? (value as string[]) : null;
}

async function startLoopbackServer(
  setup: (connection: SshServerConnection) => void,
): Promise<LoopbackServer> {
  const hostKey = generateKeyPair("keyboard-interactive test host");
  const clients = new Set<SshServerConnection>();
  const server: SshServer = new Server(
    { hostKeys: [hostKey.privateKey] },
    (connection) => {
      clients.add(connection);
      connection.once("close", () => clients.delete(connection));
      connection.on("error", () => undefined);
      setup(connection);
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
  assert.ok(address && typeof address !== "string", "the loopback SSH server did not bind");

  return {
    port: address.port,
    async stop() {
      for (const connection of clients) connection.end();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function withLoopbackServer(
  setup: (connection: SshServerConnection) => void,
  run: (port: number) => Promise<void>,
): Promise<void> {
  const server = await startLoopbackServer(setup);
  try {
    await run(server.port);
  } finally {
    await server.stop();
  }
}

async function connectionOutcome(
  profile: SshProfile,
  options: ConnectOptions = {},
): Promise<{ readonly ok: true; readonly client: Awaited<ReturnType<typeof connect>> } | { readonly ok: false; readonly error: Error }> {
  try {
    const client = await connect(profile, options);
    return { ok: true, client };
  } catch (error) {
    assert.ok(error instanceof Error, "connect rejected with a non-Error value");
    return { ok: false, error };
  }
}

async function expectFailure(profile: SshProfile, options: ConnectOptions = {}): Promise<Error> {
  const outcome = await connectionOutcome(profile, options);
  if (outcome.ok) {
    outcome.client.client.end();
    assert.fail("the connection unexpectedly authenticated");
  }
  return outcome.error;
}

function assertNoSensitiveText(error: Error, sensitiveValues: Array<string | undefined>): void {
  const rendered = [error.name, error.message, error.stack ?? ""].join("\n");
  for (const value of sensitiveValues) {
    if (value) {
      assert.ok(!rendered.includes(value), "an authentication error exposed sensitive data");
    }
  }
}

function rejectNoneFor(ctx: AuthContext, methods: AuthContext["method"][]): boolean {
  if (ctx.method !== "none") return false;
  ctx.reject(methods);
  return true;
}

function acceptVerifiedPublicKey(ctx: PublicKeyAuthContext, identity: ClientIdentity): void {
  const parsed = utils.parseKey(identity.pair.publicKey);
  assert.ok(parsed && !(parsed instanceof Error), "the generated public key could not be parsed");
  if (!ctx.signature) {
    ctx.accept();
    return;
  }
  assert.ok(ctx.blob, "the signed public-key request did not include its signed blob");
  assert.ok(parsed.verify(ctx.blob, ctx.signature, ctx.hashAlgo), "the client's public-key signature was invalid");
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      assert.ok(address && typeof address !== "string", "could not allocate a loopback port");
      const port = address.port;
      server.close(() => resolve(port));
    });
  });
}

function waitForPort(port: number, timeoutMs = 5_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  return (async () => {
    while (Date.now() < deadline) {
      const connected = await new Promise<boolean>((resolve) => {
        const socket = net.connect(port, "127.0.0.1");
        socket.once("connect", () => {
          socket.destroy();
          resolve(true);
        });
        socket.once("error", () => {
          socket.destroy();
          resolve(false);
        });
      });
      if (connected) return true;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return false;
  })();
}

function findSshd(): string | null {
  for (const candidate of ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

interface OpenSshServer {
  readonly port: number;
  readonly user: string;
  readonly clientKeyPath: string;
  stop(): Promise<void>;
}

async function startOpenSshServer(workspace: string): Promise<OpenSshServer | null> {
  const sshd = findSshd();
  if (!sshd) return null;

  const identity = makeClientIdentity(workspace);
  const hostKey = generateKeyPair("OpenSSH compatibility test host");
  const hostKeyPath = path.join(workspace, "host_ed25519");
  const authorizedKeysPath = path.join(workspace, "authorized_keys");
  const configPath = path.join(workspace, "sshd_config");
  const pidFile = path.join(workspace, "sshd.pid");
  writePrivateFile(hostKeyPath, hostKey.privateKey);
  writePrivateFile(authorizedKeysPath, `${identity.pair.publicKey}\n`);

  const port = await freePort();
  fs.writeFileSync(
    configPath,
    [
      `Port ${port}`,
      "ListenAddress 127.0.0.1",
      `HostKey ${hostKeyPath}`,
      `PidFile ${pidFile}`,
      `AuthorizedKeysFile ${authorizedKeysPath}`,
      "StrictModes no",
      "UsePAM no",
      "PasswordAuthentication no",
      "KbdInteractiveAuthentication no",
      "ChallengeResponseAuthentication no",
      "PubkeyAuthentication yes",
      "LogLevel ERROR",
    ].join("\n") + "\n",
  );

  let child: ChildProcess | null = null;
  try {
    child = spawn(sshd, ["-D", "-f", configPath, "-e"], { stdio: "ignore" });
  } catch {
    return null;
  }

  if (!(await waitForPort(port))) {
    child.kill("SIGKILL");
    return null;
  }

  return {
    port,
    user: os.userInfo().username,
    clientKeyPath: identity.privateKeyPath,
    async stop() {
      if (!child || child.exitCode !== null) return;
      const exited = new Promise<void>((resolve) => child!.once("exit", () => resolve()));
      child.kill("SIGKILL");
      await exited;
    },
  };
}

before(() => {
  fs.mkdirSync(TEST_ROOT, { recursive: true });
  runRoot = fs.mkdtempSync(path.join(TEST_ROOT, "run-"));
});

after(() => {
  if (runRoot) fs.rmSync(runRoot, { recursive: true, force: true });
});

describe("TOTP keyboard-interactive authentication", () => {
  it("handles password-only TOTP in separate interactive rounds", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("split");
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];
    const rounds: number[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt("Password: ", (passwordAnswers) => {
              rounds.push(passwordAnswers.length);
              if (passwordAnswers[0] !== PASSWORD) {
                keyboard.reject(["keyboard-interactive"]);
                return;
              }
              keyboard.prompt(
                [{ prompt: "Enter OTP: ", echo: false }],
                (totpAnswers) => {
                  rounds.push(totpAnswers.length);
                  if (validTotp(totpIdentity.totp, totpAnswers[0])) {
                    keyboard.accept();
                  } else {
                    keyboard.reject(["keyboard-interactive"]);
                  }
                },
              );
            });
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(
            profileFor(port, undefined, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.ok(outcome.ok, "split keyboard-interactive authentication failed");
          assert.strictEqual(outcome.client.identity.authMethod, "keyboard-interactive");
          outcome.client.client.end();
        },
      );

      assert.deepStrictEqual(methods, ["none", "keyboard-interactive"]);
      assert.deepStrictEqual(rounds, [1, 1]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("continues after keyboard-interactive password partial success", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("keyboard-partial");
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];
    let rounds = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") return ctx.reject(["keyboard-interactive"]);
            const keyboard = ctx as KeyboardAuthContext;
            rounds += 1;
            if (rounds === 1) {
              keyboard.prompt("Password: ", (answers) => {
                if (answers[0] === PASSWORD) keyboard.reject(["keyboard-interactive"], true);
                else keyboard.reject(["keyboard-interactive"]);
              });
              return;
            }
            keyboard.prompt("Verification code: ", (answers) => {
              if (validTotp(totpIdentity.totp, answers[0])) keyboard.accept();
              else keyboard.reject(["keyboard-interactive"]);
            });
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(profileFor(port, undefined, {
            password: PASSWORD,
            totpSecretFile: totpIdentity.secretFile,
          }));
          assert.ok(outcome.ok, "keyboard-interactive partial success followed by OTP failed");
          outcome.client.client.end();
        },
      );
      assert.deepStrictEqual(methods, ["none", "keyboard-interactive", "keyboard-interactive"]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("returns same-round answers in prompt order", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("same-round");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt(
              [
                { prompt: "(totp-test@127.0.0.1) Verification code: ", echo: false },
                { prompt: "(totp-test@127.0.0.1) Password: ", echo: false },
              ],
              (answers) => {
                const orderedPair = answers.length === 2 &&
                  answers[1] === PASSWORD &&
                  validTotp(totpIdentity.totp, answers[0]);
                if (orderedPair) keyboard.accept();
                else keyboard.reject(["keyboard-interactive"]);
              },
            );
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.ok(outcome.ok, "same-round keyboard-interactive authentication failed");
          assert.strictEqual(outcome.client.identity.authMethod, "keyboard-interactive");
          outcome.client.client.end();
        },
      );

      assert.deepStrictEqual(methods, ["none", "keyboard-interactive"]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("accepts an OTP-only round after a password first factor", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("password-partial");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["password"])) return;
            if (ctx.method === "password") {
              if (ctx.password === PASSWORD) {
                ctx.reject(["keyboard-interactive"], true);
              } else {
                ctx.reject(["keyboard-interactive"]);
              }
              return;
            }
            if (ctx.method === "keyboard-interactive") {
              const keyboard = ctx as KeyboardAuthContext;
              keyboard.prompt(
                [{ prompt: "Verification code: ", echo: false }],
                (answers) => {
                  if (validTotp(totpIdentity.totp, answers[0])) keyboard.accept();
                  else keyboard.reject(["keyboard-interactive"]);
                },
              );
              return;
            }
            ctx.reject(["keyboard-interactive"]);
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.ok(outcome.ok, "password partial-success followed by TOTP failed");
          assert.strictEqual(outcome.client.identity.authMethod, "keyboard-interactive");
          outcome.client.client.end();
        },
      );

      assert.deepStrictEqual(methods, ["none", "password", "keyboard-interactive"]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("accepts publickey partial success followed by password and TOTP", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("publickey-partial");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["publickey"])) return;
            if (ctx.method === "publickey") {
              const publicKey = ctx as PublicKeyAuthContext;
              acceptVerifiedPublicKey(publicKey, identity);
              if (publicKey.signature) {
                publicKey.reject(["keyboard-interactive"], true);
              }
              return;
            }
            if (ctx.method === "keyboard-interactive") {
              const keyboard = ctx as KeyboardAuthContext;
              keyboard.prompt(
                [
                  { prompt: "Password: ", echo: false },
                  { prompt: "Verification code: ", echo: false },
                ],
                (answers) => {
                  const valid = answers.length === 2 &&
                    answers[0] === PASSWORD &&
                    validTotp(totpIdentity.totp, answers[1]);
                  if (valid) keyboard.accept();
                  else keyboard.reject(["keyboard-interactive"]);
                },
              );
              return;
            }
            ctx.reject(["keyboard-interactive"]);
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.ok(outcome.ok, "publickey partial-success followed by TOTP failed");
          assert.strictEqual(outcome.client.identity.authMethod, "keyboard-interactive");
          outcome.client.client.end();
        },
      );

      assert.strictEqual(methods[0], "none");
      assert.ok(methods.includes("publickey"), "the client did not try the configured key");
      assert.strictEqual(methods.at(-1), "keyboard-interactive");
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("accepts public-key authentication followed by an OTP-only prompt", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("publickey-otp");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["publickey", "keyboard-interactive"])) return;
            if (ctx.method === "publickey") {
              const publicKey = ctx as PublicKeyAuthContext;
              acceptVerifiedPublicKey(publicKey, identity);
              if (publicKey.signature) publicKey.reject(["keyboard-interactive"], true);
              return;
            }
            if (ctx.method === "keyboard-interactive") {
              (ctx as KeyboardAuthContext).prompt("Verification code: ", (answers) => {
                if (validTotp(totpIdentity.totp, answers[0])) ctx.accept();
                else ctx.reject(["keyboard-interactive"]);
              });
              return;
            }
            ctx.reject(["publickey", "keyboard-interactive"]);
          });
        },
        async (port) => {
          for (const password of [undefined, PASSWORD]) {
            const outcome = await connectionOutcome(profileFor(port, identity.privateKeyPath, {
              password,
              totpSecretFile: totpIdentity.secretFile,
            }));
            assert.ok(outcome.ok, "public-key authentication followed by OTP failed");
            outcome.client.client.end();
          }
        },
      );
      assert.strictEqual(methods.filter((method) => method === "none").length, 2);
      assert.strictEqual(methods.filter((method) => method === "keyboard-interactive").length, 2);
      assert.ok(methods.includes("publickey"));
      assert.strictEqual(methods.at(-1), "keyboard-interactive");
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not retry after a wrong TOTP", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("wrong-totp");
    const identity = makeClientIdentity(workspace);
    const clientTotp = makeTotp(workspace, "client");
    const serverTotp = makeTotp(workspace, "server");
    const methods: string[] = [];
    let receivedCode = "";
    let rounds = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt("Password: ", (passwordAnswers) => {
              rounds += 1;
              if (passwordAnswers[0] !== PASSWORD) {
                keyboard.reject(["keyboard-interactive"]);
                return;
              }
              keyboard.prompt(
                [{ prompt: "Verification code: ", echo: false }],
                (totpAnswers) => {
                  rounds += 1;
                  receivedCode = totpAnswers[0] ?? "";
                  if (validTotp(serverTotp.totp, totpAnswers[0])) keyboard.accept();
                  else keyboard.reject(["keyboard-interactive"]);
                },
              );
            });
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: clientTotp.secretFile,
            }),
          );
          assert.match(error.message, /not retried automatically/i);
          assertNoSensitiveText(error, [
            PASSWORD,
            clientTotp.totp.secret.base32,
            serverTotp.totp.secret.base32,
            receivedCode,
            PROMPT_TEXT,
          ]);
        },
      );

      assert.deepStrictEqual(methods, ["none", "keyboard-interactive"]);
      assert.strictEqual(rounds, 2);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("does not retry after a wrong password", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("wrong-password");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];
    let rounds = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt("Password: ", (answers) => {
              rounds += 1;
              if (answers[0] === PASSWORD) keyboard.accept();
              else keyboard.reject(["keyboard-interactive"]);
            });
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: "not-the-password",
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.match(error.message, /not retried automatically/i);
          assertNoSensitiveText(error, [
            "not-the-password",
            totpIdentity.totp.secret.base32,
            PROMPT_TEXT,
          ]);
        },
      );

      assert.deepStrictEqual(methods, ["none", "keyboard-interactive"]);
      assert.strictEqual(rounds, 1);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("sends no response to an unknown prompt", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("unknown-prompt");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const closed = deferred<void>();
    let responseCount = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt(
              [
                { prompt: "Password: ", echo: false },
                { prompt: "Security question: ", echo: false },
              ],
              (answers) => {
                const values = answerArray(answers);
                responseCount = values?.length ?? 0;
                if (values) keyboard.reject(["keyboard-interactive"]);
              },
            );
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.match(error.message, /unsupported keyboard-interactive prompt/i);
          await closed.promise;
          assertNoSensitiveText(error, [PASSWORD, totpIdentity.totp.secret.base32, PROMPT_TEXT]);
        },
      );

      assert.strictEqual(responseCount, 0);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("sends no response to duplicate prompts", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("duplicate-prompt");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const closed = deferred<void>();
    let responseCount = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt(
              ["Password: ", "Password: "],
              (answers) => {
                const values = answerArray(answers);
                responseCount = values?.length ?? 0;
                if (values) keyboard.reject(["keyboard-interactive"]);
              },
            );
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.match(error.message, /unsupported keyboard-interactive prompt/i);
          await closed.promise;
          assertNoSensitiveText(error, [PASSWORD, totpIdentity.totp.secret.base32, PROMPT_TEXT]);
        },
      );

      assert.strictEqual(responseCount, 0);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("fails a verification-code prompt when no password was provided", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("missing-password");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const closed = deferred<void>();
    let responseCount = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt(
              [{ prompt: "Verification code: ", echo: false }],
              (answers) => {
                const values = answerArray(answers);
                responseCount = values?.length ?? 0;
                if (values) keyboard.reject(["keyboard-interactive"]);
              },
            );
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.match(error.message, /before a first factor was authenticated/i);
          await closed.promise;
          assertNoSensitiveText(error, [PASSWORD, totpIdentity.totp.secret.base32]);
        },
      );

      assert.strictEqual(responseCount, 0);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("refuses authentication success without a TOTP prompt", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("downgrade");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const methods: string[] = [];
    let passwordAnswers = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt("Password: ", (answers) => {
              passwordAnswers = answers.length;
              if (answers[0] === PASSWORD) keyboard.accept();
              else keyboard.reject(["keyboard-interactive"]);
            });
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.match(error.message, /TOTP|MFA/i);
          assertNoSensitiveText(error, [PASSWORD, totpIdentity.totp.secret.base32]);
        },
      );

      assert.deepStrictEqual(methods, ["none", "keyboard-interactive"]);
      assert.strictEqual(passwordAnswers, 1);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("fails a password-change request without attempting a new password", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("password-expired");
    let newPasswordReceived = false;
    let requestChangeSent = false;
    const closed = deferred<void>();

    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (ctx.method !== "password") {
              ctx.reject(["password"]);
              return;
            }
            const password = ctx as PasswordAuthContext;
            if (password.password !== PASSWORD) {
              password.reject(["password"]);
              return;
            }
            requestChangeSent = true;
            password.requestChange(`${PROMPT_TEXT}: current password expired`, () => {
              newPasswordReceived = true;
              password.reject(["password"]);
            });
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, undefined, { password: PASSWORD }),
          );
          assert.match(error.message, /change it manually/i);
          assertNoSensitiveText(error, [PASSWORD, PROMPT_TEXT]);
          await closed.promise;
        },
      );

      assert.strictEqual(requestChangeSent, true);
      assert.strictEqual(newPasswordReceived, false);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("fails current/new/retype keyboard-interactive password changes", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("interactive-password-change");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const closed = deferred<void>();
    let responseCount = 0;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") {
              ctx.reject(["keyboard-interactive"]);
              return;
            }
            const keyboard = ctx as KeyboardAuthContext;
            keyboard.prompt(
              [
                { prompt: "Current password: ", echo: false },
                { prompt: "New password: ", echo: false },
                { prompt: "Retype new password: ", echo: false },
              ],
              (answers) => {
                const values = answerArray(answers);
                responseCount = values?.length ?? 0;
                if (values) keyboard.reject(["keyboard-interactive"]);
              },
            );
          });
        },
        async (port) => {
          const error = await expectFailure(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
          );
          assert.match(error.message, /change it manually/i);
          await closed.promise;
          assertNoSensitiveText(error, [PASSWORD, totpIdentity.totp.secret.base32, PROMPT_TEXT]);
        },
      );

      assert.strictEqual(responseCount, 0);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("stops when the server reports an expired password in its instructions", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("expired-instructions");
    const totpIdentity = makeTotp(workspace);
    const closed = deferred<void>();
    let responded = false;
    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") return ctx.reject(["keyboard-interactive"]);
            (ctx as KeyboardAuthContext).prompt(
              "Password: ",
              "SSH authentication",
              "Your password is expired.",
              () => { responded = true; },
            );
          });
        },
        async (port) => {
          const error = await expectFailure(profileFor(port, undefined, {
            password: PASSWORD,
            totpSecretFile: totpIdentity.secretFile,
          }));
          assert.match(error.message, /change it manually/i);
          await closed.promise;
        },
      );
      assert.strictEqual(responded, false);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("leaves only:key as a standalone public-key login", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("only-key");
    const identity = makeClientIdentity(workspace);
    const methods: string[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (ctx.method === "publickey") {
              const publicKey = ctx as PublicKeyAuthContext;
              acceptVerifiedPublicKey(publicKey, identity);
              if (publicKey.signature) publicKey.accept();
              return;
            }
            ctx.reject(["publickey"]);
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: path.join(workspace, "must-not-be-read.txt"),
            }),
            { only: "key" },
          );
          assert.ok(outcome.ok, "only:key did not authenticate with the public key");
          assert.strictEqual(outcome.client.identity.authMethod, "key");
          outcome.client.client.end();
        },
      );

      assert.deepStrictEqual(methods, ["publickey", "publickey"]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("keeps a password-only profile working without TOTP", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("password-only");
    const methods: string[] = [];

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            methods.push(ctx.method);
            if (ctx.method === "password" && ctx.password === PASSWORD) ctx.accept();
            else ctx.reject(["password"]);
          });
        },
        async (port) => {
          const outcome = await connectionOutcome(
            profileFor(port, undefined, { password: PASSWORD }),
            { only: "password" },
          );
          assert.ok(outcome.ok, "the original password-only login no longer works");
          assert.strictEqual(outcome.client.identity.authMethod, "password");
          outcome.client.client.end();
        },
      );

      assert.deepStrictEqual(methods, ["password"]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("runs an SSH tool and collects real host metrics after TOTP authentication", { timeout: 15_000 }, async (t) => {
    if (process.platform !== "linux") return t.skip("Linux /proc metrics are required");
    const workspace = makeWorkspace("tool-and-metrics");
    const totpIdentity = makeTotp(workspace);
    const originalHome = process.env.HOME;
    const pool = new SessionConnections();
    let authentications = 0;

    try {
      process.env.HOME = workspace;
      loadConfig();
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") return ctx.reject(["keyboard-interactive"]);
            (ctx as KeyboardAuthContext).prompt("Password: ", (passwordAnswers) => {
              if (passwordAnswers[0] !== PASSWORD) return ctx.reject(["keyboard-interactive"]);
              (ctx as KeyboardAuthContext).prompt("Verification code: ", (answers) => {
                if (!validTotp(totpIdentity.totp, answers[0])) return ctx.reject(["keyboard-interactive"]);
                authentications += 1;
                ctx.accept();
              });
            });
          });
          connection.on("session", (accept) => {
            const session = accept();
            session.once("exec", (acceptExec, _reject, info) => {
              const stream = acceptExec();
              const child = spawn("/bin/sh", ["-c", info.command], { cwd: workspace });
              child.stdout.pipe(stream, { end: false });
              child.stderr.pipe(stream.stderr, { end: false });
              child.once("close", (code) => {
                stream.exit(code ?? 1);
                stream.end();
              });
            });
          });
        },
        async (port) => {
          const profile = profileFor(port, undefined, {
            password: PASSWORD,
            totpSecretFile: totpIdentity.secretFile,
          });
          saveProfile("local-mfa", profile);
          const signal = new AbortController().signal;
          const result = await SshExecTool.execute("1", { command: "pwd", cwd: workspace, profile: "local-mfa" }, signal, pool);
          assert.strictEqual(result.details.exitCode, 0);
          assert.ok(result.content[0].text.includes(workspace));
          assertNoSensitiveText(new Error(JSON.stringify(result)), [PASSWORD, totpIdentity.totp.secret.base32]);

          const status = await SshStatusTool.execute("2", { profile: "local-mfa", connect: true }, signal, pool);
          assert.strictEqual(status.details.reachable, true);
          assert.strictEqual(status.details.reused, true);
          assert.match(status.content[0].text, /existing authenticated connection/);

          const resources = await collectHostResources(profile, { signal, pool, profileName: "local-mfa" });
          assert.ok(resources.cpuThreads > 0);
          assert.ok(resources.memoryTotalBytes > 0);
          assert.ok(resources.cpuPercent >= 0 && resources.cpuPercent <= 100);
        },
      );
      assert.strictEqual(authentications, 1);
    } finally {
      pool.close();
      if (originalHome === undefined) delete process.env.HOME;
      else process.env.HOME = originalHome;
      loadConfig();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects instead of hanging when the connection closes before ready", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("close-before-ready");
    const identity = makeClientIdentity(workspace);

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", () => {
            connection.end();
          });
        },
        async (port) => {
          const started = Date.now();
          const error = await expectFailure(profileFor(port, identity.privateKeyPath));
          assert.ok(Date.now() - started < 5_000, "pre-ready close did not reject promptly");
          assert.ok(error instanceof Error);
        },
      );
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("sends no credentials when cancelled after the server sends a prompt", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("abort-prompt");
    const totpIdentity = makeTotp(workspace);
    const controller = new AbortController();
    const closed = deferred<void>();
    let responded = false;

    try {
      await withLoopbackServer(
        (connection) => {
          connection.once("close", () => closed.resolve());
          connection.on("authentication", (ctx) => {
            if (rejectNoneFor(ctx, ["keyboard-interactive"])) return;
            if (ctx.method !== "keyboard-interactive") return ctx.reject(["keyboard-interactive"]);
            (ctx as KeyboardAuthContext).prompt("Password: ", () => { responded = true; });
            controller.abort();
          });
        },
        async (port) => {
          const error = await expectFailure(profileFor(port, undefined, {
            password: PASSWORD,
            totpSecretFile: totpIdentity.secretFile,
          }), { signal: controller.signal });
          assert.match(error.message, /cancelled/i);
          await closed.promise;
        },
      );
      assert.strictEqual(responded, false);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("rejects promptly when AbortSignal fires during authentication", { timeout: 10_000 }, async () => {
    const workspace = makeWorkspace("abort");
    const identity = makeClientIdentity(workspace);
    const totpIdentity = makeTotp(workspace);
    const authenticationReceived = deferred<void>();
    const controller = new AbortController();

    try {
      await withLoopbackServer(
        (connection) => {
          connection.on("authentication", () => {
            authenticationReceived.resolve();
          });
        },
        async (port) => {
          const outcomePromise = connectionOutcome(
            profileFor(port, identity.privateKeyPath, {
              password: PASSWORD,
              totpSecretFile: totpIdentity.secretFile,
            }),
            { signal: controller.signal },
          );
          await authenticationReceived.promise;
          controller.abort();
          const outcome = await outcomePromise;
          if (outcome.ok) {
            outcome.client.client.end();
            assert.fail("the aborted connection unexpectedly authenticated");
          }
          assert.match(outcome.error.message, /cancelled/i);
        },
      );
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });
});

describe("OpenSSH compatibility without MFA", () => {
  it("keeps a normal key login working and refuses an MFA downgrade", { timeout: 20_000 }, async (t) => {
    const workspace = makeWorkspace("openssh");
    const server = await startOpenSshServer(workspace);
    if (!server) {
      fs.rmSync(workspace, { recursive: true, force: true });
      t.skip("no local OpenSSH sshd is available");
      return;
    }

    try {
      const keyOnly = await connectionOutcome(
        profileFor(server.port, server.clientKeyPath, { user: server.user }),
      );
      assert.ok(keyOnly.ok, "the normal OpenSSH key login failed");
      assert.strictEqual(keyOnly.client.identity.authMethod, "key");
      keyOnly.client.client.end();

      const totpIdentity = makeTotp(workspace);
      const error = await expectFailure(
        profileFor(server.port, server.clientKeyPath, {
          user: server.user,
          password: PASSWORD,
          totpSecretFile: totpIdentity.secretFile,
        }),
      );
      assert.match(error.message, /TOTP|MFA/i);
      assertNoSensitiveText(error, [PASSWORD, totpIdentity.totp.secret.base32]);
    } finally {
      await server.stop();
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });
});