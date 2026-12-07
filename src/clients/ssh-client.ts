/**
 * SSH connection, command execution and SFTP.
 *
 * All I/O lives here. The connection lifecycle is owned by `withConnection`,
 * which is the single place that opens, hands over, and always closes a
 * connection -- an SSH session left open is a file descriptor and a server
 * side process that nobody will clean up.
 *
 * ssh2 is a pure JavaScript implementation, so nothing here depends on an
 * `ssh` binary being installed. That matters on Windows, where one often
 * is not.
 */

import * as fs from "node:fs";
import * as path from "node:path";
// ssh2 is CommonJS, so its exports come off the default object.
import ssh2 from "ssh2";
import type {
  AuthenticationType,
  Client as SshClient,
  ClientChannel,
  ConnectConfig,
  NextAuthHandler,
  Prompt,
  SFTPWrapper,
} from "ssh2";

const { Client } = ssh2;
import type {
  ExecResult,
  RemoteEntry,
  ServerIdentity,
  SshProfile,
  TransferResult,
} from "../types.ts";
import {
  HostKeyChangedError,
  RemoteCommandError,
  SshAuthError,
  UnknownHostKeyError,
} from "../types.ts";
import {
  addKnownHost,
  checkHostKey,
  defaultKnownHostsPath,
  describeChangedKey,
} from "../known-hosts.ts";
import { expandPath, getProfile } from "../config.ts";
import { resolvePassword } from "../password-file.ts";
import { generateTotp } from "../totp.ts";

const DEFAULT_CONNECT_TIMEOUT_MS = 20_000;
const PASSWORD_CHANGE_MESSAGE =
  "The server requires the account password to be changed. Change it manually on the server, update the profile password, then reconnect.";
const TOTP_AUTH_FAILED =
  "SSH authentication failed. Authentication is not retried automatically, to avoid locking the account.";
const TOTP_METHOD_UNAVAILABLE =
  "The server did not offer an authentication sequence that can complete password and TOTP verification.";
const TOTP_PROMPT_UNSUPPORTED =
  "The server sent an unsupported keyboard-interactive prompt. Authentication stopped without sending a response.";
const TOTP_PASSWORD_MISSING =
  "The server requested a verification code before a first factor was authenticated. Authentication stopped without sending the code.";
const TOTP_DOWNGRADE =
  "The server accepted authentication without requesting and receiving a TOTP verification code. Connection refused to prevent MFA downgrade.";
const TOTP_PROMPT_FAILURE =
  "TOTP keyboard-interactive authentication failed before a response could be sent.";

function passwordChangeNotice(value: string): boolean {
  return /\bpassword\s+(?:(?:has|is)\s+)?expired\b|\b(?:change|update|reset)\s+(?:(?:your|the)\s+)?password\b/i.test(value);
}

function classifyKeyboardPrompt(value: string):
  | "password"
  | "totp"
  | "password-change"
  | "unknown" {
  const prompt = value.trim().replace(/^\([^)]+\)\s*/, "").replace(/\s+/g, " ");
  if (
    passwordChangeNotice(prompt) ||
    /^(?:current|old)(?: unix)? password:$/i.test(prompt) ||
    /^new(?: unix)? password:$/i.test(prompt) ||
    /^(?:retype|re-enter|repeat)(?: new)?(?: unix)? password:$/i.test(prompt)
  ) {
    return "password-change";
  }
  if (/^(?:(?:enter|provide)(?: your)?\s+)?password\s*[:：]$/i.test(prompt)) return "password";
  if (/^(?:(?:enter|provide)(?: your)?\s+)?(?:verification code|authentication code|authenticator code|security code|otp(?: code)?|totp(?: code)?|one[- ]time (?:password|passcode|code))\s*[:：]$/i.test(prompt)) return "totp";
  return "unknown";
}
/**
 * SSH-level keepalives.
 *
 * ssh2 sends none by default. A connection that carries a tunnel can sit idle
 * for a long time, and anything doing NAT or stateful filtering in between
 * will eventually drop an idle flow without telling either end -- the tunnel
 * then looks alive and silently is not. Four unanswered probes at 15s means a
 * dead connection is noticed within about a minute and closed properly.
 */
const KEEPALIVE_INTERVAL_MS = 15_000;
const KEEPALIVE_COUNT_MAX = 4;
const DEFAULT_EXEC_TIMEOUT_MS = 120_000;
/** Enough to be useful, small enough not to swamp a context window. */
const MAX_OUTPUT_CHARS = 200_000;

export interface ConnectOptions {
  /** Record an unknown host key instead of refusing. Trust on first use. */
  readonly acceptNewHostKey?: boolean;
  /** Restrict authentication to one method, e.g. to force a password login. */
  readonly only?: "password" | "key";
  readonly signal?: AbortSignal;
  /** Profile identity for validating session-scoped reuse. */
  readonly profileName?: string;
}

export interface Connection {
  readonly client: SshClient;
  readonly identity: ServerIdentity;
  readonly profile: SshProfile;
  readonly hostKey: Buffer;
  /** The authenticated jump host this connection rides on, when any. */
  readonly parent: Connection | null;
}

export interface IsolatedConnection {
  readonly connection: Connection;
  /** End the target connection and release its shared jump-host lease. */
  release(): void;
}

export interface ConnectionPool {
  run<T>(
    profile: SshProfile,
    options: ConnectOptions,
    fn: (connection: Connection, reused: boolean) => Promise<T>,
  ): Promise<T>;
  /**
   * Open a target connection that is owned by the caller while borrowing its
   * authentication jump from the session pool. Without a jump this is an
   * ordinary direct connection.
   */
  openIsolated(profile: SshProfile, options: ConnectOptions): Promise<IsolatedConnection>;
}

function readPrivateKey(profile: SshProfile): Buffer | null {
  if (!profile.privateKeyPath) return null;
  const resolved = expandPath(profile.privateKeyPath);
  try {
    return fs.readFileSync(resolved);
  } catch {
    throw new SshAuthError(
      `Private key not readable: ${resolved}. Check the path, or use ssh_authorize to create one.`,
    );
  }
}

/** The authentication methods to offer, in the order they should be tried. */
export function buildAuthMethods(
  profile: SshProfile,
  only: ConnectOptions["only"],
): Array<{ type: string; label: string; key?: Buffer; passphrase?: string; password?: string }> {
  const methods: Array<{
    type: string;
    label: string;
    key?: Buffer;
    passphrase?: string;
    password?: string;
  }> = [];

  const key = only === "password" ? null : readPrivateKey(profile);
  if (key) {
    methods.push({
      type: "publickey",
      label: "key",
      key,
      passphrase: profile.passphrase,
    });
  }
  const password = only === "key" ? undefined : resolvePassword(profile);
  if (password) {
    methods.push({ type: "password", label: "password", password });
  }

  if (methods.length === 0) {
    throw new SshAuthError(
      only === "key"
        ? "This profile has no private key configured."
        : "This profile has neither a password nor a private key. Add one with ssh_setup.",
    );
  }
  return methods;
}

export interface JumpChainEntry {
  readonly name: string | null;
  readonly profile: SshProfile;
}

/**
 * Resolve a profile's jump chain: [outermost jump, ..., target].
 *
 * Jump profiles are looked up by name in the config, so a chain is whatever
 * the profiles currently say it is. Cycles are refused here rather than
 * during the connection, where they would loop forever.
 */
export function resolveJumpChainEntries(
  profile: SshProfile,
  profileName?: string,
): JumpChainEntry[] {
  const chain: JumpChainEntry[] = [];
  const seen = new Set<string>();
  let current: SshProfile = profile;
  let currentName: string | null = profileName ?? null;

  while (true) {
    chain.unshift({ name: currentName, profile: current });
    const jumpName = current.jump?.trim();
    if (!jumpName) break;
    if (jumpName === currentName || seen.has(jumpName)) {
      throw new SshAuthError(`The jump chain through "${jumpName}" is a cycle. Fix the jump settings of the profiles involved.`);
    }
    seen.add(jumpName);
    const hop = getProfile(jumpName);
    if (!hop) {
      throw new SshAuthError(`Jump profile "${jumpName}" not found. Create it with ssh_setup first.`);
    }
    current = hop;
    currentName = jumpName;
  }
  return chain;
}

export function resolveJumpChain(profile: SshProfile, profileName?: string): SshProfile[] {
  return resolveJumpChainEntries(profile, profileName).map((entry) => entry.profile);
}

/** Open a direct-tcpip channel to host:port through an authenticated client. */
function forwardOut(client: SshClient, host: string, port: number): Promise<ClientChannel> {
  return new Promise((resolve, reject) => {
    client.forwardOut("127.0.0.1", 0, host, port, (err, stream) => {
      if (err) reject(err);
      else resolve(stream!);
    });
  });
}

/**
 * Open a connection, verifying the host key of every hop.
 *
 * A profile with a `jump` setting is connected through that profile: the jump
 * connection is opened first, a direct-tcpip channel to the target is opened
 * on it, and the target's handshake runs over that channel -- ssh -J, minus
 * the terminal. Closing the returned connection closes the whole chain.
 */
export function connect(
  profile: SshProfile,
  options: ConnectOptions = {},
): Promise<Connection> {
  const chain = resolveJumpChain(profile, options.profileName);
  return connectChain(chain, options);
}

async function connectChain(
  chain: SshProfile[],
  options: ConnectOptions,
): Promise<Connection> {
  const target = chain[chain.length - 1];
  if (chain.length === 1) {
    return handshake(target, options, null, null, false);
  }

  // The `only` restriction applies to the target's authentication, not to the
  // jump legs in front of it.
  const parent = await connectChain(chain.slice(0, -1), {
    acceptNewHostKey: options.acceptNewHostKey,
    signal: options.signal,
  });

  let stream: ClientChannel;
  try {
    stream = await forwardOut(parent.client, target.host, target.port);
  } catch (err) {
    parent.client.end();
    throw new SshAuthError(
      `The jump host ${chain[chain.length - 2].host} did not forward to ${target.host}:${target.port}: ${(err as Error).message}`,
    );
  }

  try {
    return await handshake(target, options, stream, parent, false);
  } catch (err) {
    parent.client.end();
    throw err;
  }
}

/**
 * Open one authenticated target over an existing jump connection.
 *
 * The parent is borrowed, not owned: closing the returned target (or a failed
 * target handshake) leaves it usable for other channels. The connection pool
 * uses this to share one authenticated jump hop between its direct work and
 * every target reached through it.
 */
export async function connectThrough(
  profile: SshProfile,
  parent: Connection,
  options: ConnectOptions = {},
): Promise<Connection> {
  let stream: ClientChannel;
  try {
    stream = await forwardOut(parent.client, profile.host, profile.port);
  } catch (err) {
    throw new SshAuthError(
      `The jump host ${parent.profile.host} did not forward to ${profile.host}:${profile.port}: ${(err as Error).message}`,
    );
  }
  return handshake(profile, options, stream, parent, true);
}

/**
 * One SSH handshake, verifying the host key first.
 *
 * The host key check happens during the handshake, so its outcome is captured
 * in a closure and turned into a proper error afterwards -- ssh2 itself only
 * reports a generic handshake failure. When `sock` is given the handshake
 * runs over an existing channel (a jump leg) instead of a fresh TCP socket.
 */
function handshake(
  profile: SshProfile,
  options: ConnectOptions,
  sock: ClientChannel | null,
  parent: Connection | null,
  parentShared: boolean,
): Promise<Connection> {
  const knownHostsFile = profile.knownHostsFile
    ? expandPath(profile.knownHostsFile)
    : defaultKnownHostsPath();
  const strict = profile.strictHostKey !== false;
  const methods = buildAuthMethods(profile, options.only);
  const totpMode = Boolean(profile.totpSecretFile) && options.only !== "key";

  return new Promise((resolve, reject) => {
    const client = new Client();
    // A privately owned jump connection closes with this target. A pooled
    // jump connection is borrowed by this target and may carry other work.
    if (parent && !parentShared) {
      const closeParent = () => parent.client.end();
      client.once("close", closeParent);
      client.once("end", closeParent);
    }
    let hostKeyError: Error | null = null;
    let identity: Omit<ServerIdentity, "authMethod"> | null = null;
    let hostKey: Buffer | null = null;
    let usedMethod = methods[0]?.label ?? "unknown";
    let settled = false;
    let abortHandler: (() => void) | undefined;

    const cleanup = () => {
      if (abortHandler && options.signal) {
        options.signal.removeEventListener("abort", abortHandler);
      }
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      client.end();
      reject(err);
    };

    const queue = [...methods];
    const passwordMethod = methods.find((method) => method.type === "password");
    const password = passwordMethod?.password;
    const keyMethod = methods.find((method) => method.type === "publickey");
    const totpState = {
      probeSent: false,
      credentialStarted: false,
      firstFactorUsed: false,
      firstFactorVerified: false,
      keyboardStarted: false,
      passwordSent: false,
      totpSent: false,
    };

    const handleKeyboardInteractive = (
      name: string,
      instructions: string,
      _lang: string,
      prompts: Prompt[],
      finish: (answers: string[]) => void,
    ) => {
      if (settled) return;
      try {
        if (passwordChangeNotice(name) || passwordChangeNotice(instructions)) {
          fail(new SshAuthError(PASSWORD_CHANGE_MESSAGE));
          return;
        }
        const kinds = prompts.map((prompt) => classifyKeyboardPrompt(prompt.prompt));
        if (kinds.includes("password-change")) {
          fail(new SshAuthError(PASSWORD_CHANGE_MESSAGE));
          return;
        }
        if (kinds.includes("unknown")) {
          fail(new SshAuthError(TOTP_PROMPT_UNSUPPORTED));
          return;
        }

        const seen = new Set<string>();
        for (const kind of kinds) {
          if (
            seen.has(kind) ||
            (kind === "password" && totpState.passwordSent) ||
            (kind === "totp" && totpState.totpSent)
          ) {
            fail(new SshAuthError(TOTP_PROMPT_UNSUPPORTED));
            return;
          }
          seen.add(kind);
        }

        const passwordHere = kinds.includes("password");
        const totpHere = kinds.includes("totp");
        if (passwordHere && !password) {
          fail(new SshAuthError("The server requested a password, but this profile has none configured."));
          return;
        }
        if (totpHere && !totpState.firstFactorVerified && !totpState.passwordSent && !passwordHere) {
          fail(new SshAuthError(TOTP_PASSWORD_MISSING));
          return;
        }

        let totpCode: string | undefined;
        if (totpHere) {
          try {
            totpCode = generateTotp(profile.totpSecretFile!).code;
          } catch (err) {
            fail(err as Error);
            return;
          }
        }

        const answers = kinds.map((kind) =>
          kind === "password" ? password! : totpCode!,
        );
        finish(answers);
        if (passwordHere) totpState.passwordSent = true;
        if (totpHere) totpState.totpSent = true;
      } catch {
        fail(new SshAuthError(TOTP_PROMPT_FAILURE));
      }
    };
    const config: ConnectConfig = {
      ...(sock ? { sock } : { host: profile.host, port: profile.port }),
      username: profile.user,
      readyTimeout: profile.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
      keepaliveInterval: KEEPALIVE_INTERVAL_MS,
      keepaliveCountMax: KEEPALIVE_COUNT_MAX,

      hostVerifier: (key: Buffer, verify: (ok: boolean) => void) => {
        const check = checkHostKey(profile.host, profile.port, key, knownHostsFile);
        hostKey = Buffer.from(key);
        identity = {
          host: profile.host,
          port: profile.port,
          user: profile.user,
          fingerprint: check.fingerprint,
          keyType: check.keyType,
          hostKeyVerdict: check.verdict,
        };

        if (check.verdict === "match") {
          verify(true);
          return;
        }
        if (check.verdict === "changed") {
          hostKeyError = new HostKeyChangedError(
            describeChangedKey(check, profile.host),
            check.fingerprint,
          );
          verify(false);
          return;
        }
        if (check.verdict === "revoked") {
          hostKeyError = new HostKeyChangedError(
            `The host key for ${profile.host} is marked as revoked in ${check.file}. Refusing to connect.`,
            check.fingerprint,
          );
          verify(false);
          return;
        }

        // Unknown host.
        if (!strict || options.acceptNewHostKey) {
          try {
            addKnownHost(profile.host, profile.port, key, knownHostsFile);
          } catch {
            /* an unwritable known_hosts must not block the connection */
          }
          verify(true);
          return;
        }

        hostKeyError = new UnknownHostKeyError(
          [
            `The host key of ${profile.host}:${profile.port} is not in ${check.file}.`,
            "",
            `Offered: ${check.keyType} ${check.fingerprint}`,
            "",
            "Check that fingerprint against the server, then re-run with acceptNewHostKey to record it.",
          ].join("\n"),
          check.fingerprint,
        );
        verify(false);
      },

      // Controlling the order also reveals which method succeeded: whatever
      // was offered last is what the server accepted.
      authHandler: (
        authsLeft: AuthenticationType[] | null,
        partialSuccess: boolean | null,
        next: NextAuthHandler,
      ) => {
        if (settled) return;
        if (!totpMode) {
          const method = queue.shift();
          if (!method) {
            // ssh2 accepts false here, although its type declaration omits it.
            next(false as never);
            return;
          }
          usedMethod = method.label;
          if (method.type === "publickey") {
            next({
              type: "publickey",
              username: profile.user,
              key: method.key!,
              ...(method.passphrase ? { passphrase: method.passphrase } : {}),
            });
            return;
          }
          next({ type: "password", username: profile.user, password: method.password! });
          return;
        }

        try {
          if (!totpState.probeSent) {
            totpState.probeSent = true;
            next({ type: "none", username: profile.user });
            return;
          }

          const available = Array.isArray(authsLeft) ? authsLeft : [];
          if (partialSuccess === true) {
            if (
              !totpState.firstFactorUsed ||
              totpState.firstFactorVerified ||
              totpState.totpSent ||
              (totpState.keyboardStarted && !totpState.passwordSent) ||
              !available.includes("keyboard-interactive")
            ) {
              fail(new SshAuthError(TOTP_METHOD_UNAVAILABLE));
              return;
            }
            totpState.firstFactorVerified = true;
            totpState.keyboardStarted = true;
            usedMethod = "keyboard-interactive";
            next({
              type: "keyboard-interactive",
              username: profile.user,
              prompt: handleKeyboardInteractive,
            });
            return;
          }

          if (totpState.credentialStarted) {
            fail(new SshAuthError(TOTP_AUTH_FAILED));
            return;
          }
          totpState.credentialStarted = true;

          if (available.includes("publickey") && keyMethod) {
            totpState.firstFactorUsed = true;
            usedMethod = "key";
            next({
              type: "publickey",
              username: profile.user,
              key: keyMethod.key!,
              ...(keyMethod.passphrase ? { passphrase: keyMethod.passphrase } : {}),
            });
            return;
          }

          if (available.includes("keyboard-interactive")) {
            totpState.firstFactorUsed = true;
            totpState.keyboardStarted = true;
            usedMethod = "keyboard-interactive";
            next({
              type: "keyboard-interactive",
              username: profile.user,
              prompt: handleKeyboardInteractive,
            });
            return;
          }

          if (available.includes("password") && passwordMethod) {
            totpState.firstFactorUsed = true;
            totpState.passwordSent = true;
            usedMethod = "password";
            next({
              type: "password",
              username: profile.user,
              password: passwordMethod.password!,
            });
            return;
          }

          fail(new SshAuthError(TOTP_METHOD_UNAVAILABLE));
        } catch {
          fail(new SshAuthError(TOTP_AUTH_FAILED));
        }
      },
    };

    client.on("ready", () => {
      if (settled) return;
      if (totpMode && !totpState.totpSent) {
        fail(new SshAuthError(TOTP_DOWNGRADE));
        return;
      }
      settled = true;
      cleanup();
      resolve({
        client,
        profile,
        hostKey: hostKey!,
        parent,
        identity: { ...(identity as Omit<ServerIdentity, "authMethod">), authMethod: usedMethod },
      });
    });

    client.on("change password", () => {
      fail(new SshAuthError(PASSWORD_CHANGE_MESSAGE));
    });

    client.on("error", (err: Error & { level?: string }) => {
      // A rejected host key surfaces as a handshake error, so the specific
      // reason captured above wins over ssh2's generic message.
      if (hostKeyError) {
        fail(hostKeyError);
        return;
      }
      if (err.level === "client-authentication") {
        if (totpMode) {
          fail(new SshAuthError(TOTP_AUTH_FAILED));
          return;
        }
        const tried = methods.map((method) => method.label).join(" and ");
        fail(
          new SshAuthError(
            `${profile.user}@${profile.host} rejected the credentials (tried ${tried}). Check the user name, password or key.`,
          ),
        );
        return;
      }
      if ((err as NodeJS.ErrnoException).code === "ECONNREFUSED") {
        fail(new Error(`${profile.host}:${profile.port} refused the connection. Is sshd running and the port right?`));
        return;
      }
      if ((err as NodeJS.ErrnoException).code === "ENOTFOUND") {
        fail(new Error(`Host not found: ${profile.host}.`));
        return;
      }
      fail(err);
    });

    client.once("end", () => {
      fail(hostKeyError ?? new Error("Connection ended before SSH authentication completed."));
    });
    client.once("close", () => {
      fail(hostKeyError ?? new Error("Connection closed before SSH authentication completed."));
    });

    if (options.signal) {
      abortHandler = () => fail(new Error("Connection cancelled."));
      if (options.signal.aborted) {
        abortHandler();
        return;
      }
      options.signal.addEventListener("abort", abortHandler, { once: true });
    }

    try {
      client.connect(config);
    } catch (err) {
      fail(err as Error);
    }
  });
}

export async function withConnection<T>(
  profile: SshProfile,
  options: ConnectOptions,
  fn: (connection: Connection, reused: boolean) => Promise<T>,
  pool?: ConnectionPool,
): Promise<T> {
  // Every jump hop is pooled, regardless of whether it authenticates with a
  // password, a key or TOTP. Direct work on the same profile and every target
  // behind it then share one authenticated connection.
  if (pool && !options.only) {
    return pool.run(profile, options, fn);
  }
  if (pool && options.only) {
    const opened = await pool.openIsolated(profile, options);
    try {
      return await fn(opened.connection, false);
    } finally {
      opened.release();
    }
  }
  const connection = await connect(profile, options);
  try {
    return await fn(connection, false);
  } finally {
    connection.client.end();
  }
}

// --- Commands -------------------------------------------------------------

function clamp(text: string): { text: string; truncated: boolean } {
  if (text.length <= MAX_OUTPUT_CHARS) return { text, truncated: false };
  return {
    text: `${text.slice(0, MAX_OUTPUT_CHARS)}\n[output truncated at ${MAX_OUTPUT_CHARS} characters]`,
    truncated: true,
  };
}

export interface ExecOptions {
  readonly timeoutMs?: number;
  readonly cwd?: string;
  readonly signal?: AbortSignal;
}

/** Quote a path for a POSIX shell, so a space or quote cannot break out. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'"'"'`)}'`;
}

export function execCommand(
  connection: Connection,
  command: string,
  options: ExecOptions = {},
): Promise<ExecResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS;
  const full = options.cwd ? `cd ${shellQuote(options.cwd)} && ${command}` : command;
  const started = Date.now();

  return new Promise((resolve, reject) => {
    connection.client.exec(full, (err, stream) => {
      if (err) {
        reject(err);
        return;
      }

      let stdout = "";
      let stderr = "";
      let code: number | null = null;
      let signalName: string | undefined;
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        stream.close();
        reject(
          new RemoteCommandError(
            `Command timed out after ${Math.round(timeoutMs / 1000)}s: ${command}`,
            {
              command,
              stdout: clamp(stdout).text,
              stderr: clamp(stderr).text,
              code: null,
              durationMs: Date.now() - started,
              truncated: false,
            },
          ),
        );
      }, timeoutMs);

      const onAbort = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        stream.close();
        reject(new Error("Command cancelled."));
      };
      options.signal?.addEventListener("abort", onAbort, { once: true });

      stream.on("data", (chunk: Buffer) => {
        if (stdout.length < MAX_OUTPUT_CHARS * 2) stdout += chunk.toString("utf-8");
      });
      stream.stderr.on("data", (chunk: Buffer) => {
        if (stderr.length < MAX_OUTPUT_CHARS * 2) stderr += chunk.toString("utf-8");
      });

      stream.on("exit", (exitCode: number | null, exitSignal?: string) => {
        code = exitCode;
        signalName = exitSignal;
      });

      stream.on("close", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);

        const out = clamp(stdout);
        const errOut = clamp(stderr);
        resolve({
          command,
          stdout: out.text,
          stderr: errOut.text,
          code,
          signal: signalName,
          durationMs: Date.now() - started,
          truncated: out.truncated || errOut.truncated,
        });
      });
    });
  });
}

// --- SFTP -----------------------------------------------------------------

export function openSftp(connection: Connection): Promise<SFTPWrapper> {
  return new Promise((resolve, reject) => {
    connection.client.sftp((err, sftp) => (err ? reject(err) : resolve(sftp)));
  });
}

async function withSftp<T>(
  connection: Connection,
  signal: AbortSignal | undefined,
  operation: (sftp: SFTPWrapper) => Promise<T>,
): Promise<T> {
  if (signal?.aborted) throw new Error("SFTP operation cancelled.");
  let onAbort: (() => void) | undefined;
  const cancelled = new Promise<never>((_resolve, reject) => {
    if (!signal) return;
    onAbort = () => reject(new Error("SFTP operation cancelled."));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  const opening = openSftp(connection).then((sftp) => {
    if (signal?.aborted) {
      sftp.on("error", () => undefined);
      sftp.destroy();
      throw new Error("SFTP operation cancelled.");
    }
    return sftp;
  });
  let sftp: SFTPWrapper | undefined;
  let onError: ((error: Error) => void) | undefined;
  try {
    sftp = await Promise.race([opening, cancelled]);
    const channelError = new Promise<never>((_resolve, reject) => {
      onError = (error) => reject(error);
      sftp!.once("error", onError);
    });
    return await Promise.race([operation(sftp), cancelled, channelError]);
  } finally {
    if (onAbort && signal) signal.removeEventListener("abort", onAbort);
    if (sftp) {
      if (onError) sftp.removeListener("error", onError);
      // A destroyed SFTP channel may report an error after its operation has settled.
      sftp.on("error", () => undefined);
      if (signal?.aborted) sftp.destroy();
      else sftp.end();
    }
  }
}

function describeType(entry: { attrs: { isDirectory(): boolean; isSymbolicLink(): boolean; isFile(): boolean } }): RemoteEntry["type"] {
  if (entry.attrs.isDirectory()) return "directory";
  if (entry.attrs.isSymbolicLink()) return "symlink";
  if (entry.attrs.isFile()) return "file";
  return "other";
}

/** Render a mode as the rwx string people expect from ls. */
export function formatMode(mode: number): string {
  const bits = "rwxrwxrwx";
  let out = "";
  for (let i = 0; i < 9; i += 1) {
    out += mode & (1 << (8 - i)) ? bits[i] : "-";
  }
  return out;
}

export async function listDirectory(
  connection: Connection,
  remotePath: string,
  signal?: AbortSignal,
): Promise<RemoteEntry[]> {
  return withSftp(connection, signal, (sftp) => new Promise<RemoteEntry[]>((resolve, reject) => {
    sftp.readdir(remotePath, (err, list) => {
      if (err) {
        reject(new Error(`Cannot list ${remotePath}: ${err.message}`));
        return;
      }
      const entries = list.map((entry) => ({
        name: entry.filename,
        type: describeType(entry),
        size: entry.attrs.size,
        modified: entry.attrs.mtime
          ? new Date(entry.attrs.mtime * 1000).toISOString()
          : undefined,
        mode: formatMode(entry.attrs.mode),
      }));
      entries.sort((a, b) => a.name.localeCompare(b.name));
      resolve(entries);
    });
  }));
}

export async function uploadFile(
  connection: Connection,
  localPath: string,
  remotePath: string,
  signal?: AbortSignal,
): Promise<TransferResult> {
  const local = expandPath(localPath);
  const stat = fs.statSync(local);
  if (!stat.isFile()) {
    throw new Error(`Not a file: ${local}`);
  }

  return withSftp(connection, signal, (sftp) => new Promise<TransferResult>((resolve, reject) => {
    sftp.fastPut(local, remotePath, (err) => {
      if (err) {
        reject(new Error(`Upload to ${remotePath} failed: ${err.message}`));
        return;
      }
      resolve({ localPath: local, remotePath, size: stat.size });
    });
  }));
}

export async function downloadFile(
  connection: Connection,
  remotePath: string,
  localPath: string,
  signal?: AbortSignal,
): Promise<TransferResult> {
  const local = expandPath(localPath);
  fs.mkdirSync(path.dirname(local), { recursive: true });

  return withSftp(connection, signal, (sftp) => new Promise<TransferResult>((resolve, reject) => {
    sftp.fastGet(remotePath, local, (err) => {
      if (err) {
        reject(new Error(`Download of ${remotePath} failed: ${err.message}`));
        return;
      }
      resolve({ localPath: local, remotePath, size: fs.statSync(local).size });
    });
  }));
}
