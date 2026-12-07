import * as fs from "node:fs";
import { performance } from "node:perf_hooks";

import {
  connect,
  connectThrough,
  resolveJumpChainEntries,
  type ConnectOptions,
  type Connection,
  type JumpChainEntry,
} from "./clients/ssh-client.ts";
import { expandPath, getProfile } from "./config.ts";
import { addKnownHost, checkHostKey, defaultKnownHostsPath, describeChangedKey } from "./known-hosts.ts";
import { readPasswordFile } from "./password-file.ts";
import { loadTotp } from "./totp.ts";
import { HostKeyChangedError, SshAuthError, UnknownHostKeyError, type SshProfile } from "./types.ts";

export const DEFAULT_SESSION_IDLE_LIFETIME_MS = 180_000;

const POOL_CLOSED_MESSAGE = "SSH session connection pool is closed.";
const WAIT_CANCELLED_MESSAGE = "SSH connection wait cancelled.";

export interface SessionConnectionsOptions {
  readonly idleMs?: number;
}

export type SessionConnectionActivity = "idle" | "active" | "held";

export interface SessionConnectionClientState {
  readonly activity: SessionConnectionActivity;
  /** Epoch milliseconds when the idle reaper will close this client. */
  readonly idleDeadlineAt?: number;
}

export interface SessionConnectionSummary {
  readonly profile: string | null;
  readonly host: string;
  readonly port: number;
  readonly user: string;
  /** Number of authenticated SSH clients currently open to this profile. */
  readonly count: number;
  /** One entry per underlying client, so grouped rows can count down independently. */
  readonly clients: ReadonlyArray<SessionConnectionClientState>;
}

interface AuthConfig {
  readonly host: string;
  readonly port: number;
  readonly user: string;
  readonly password: string | null;
  readonly passwordFile: string | null;
  readonly passwordPath: string | null;
  readonly privateKeyPath: string | null;
  readonly privateKeyFile: string | null;
  readonly passphrase: string | null;
  readonly totpSecretFile: string | null;
  readonly totpSecretPath: string | null;
  readonly knownHostsFile: string | null;
  readonly knownHostsPath: string;
  readonly strictHostKey: boolean | null;
  readonly connectTimeoutMs: number | null;
  readonly jump: string | null;
}

interface FileStamp {
  readonly dev: bigint;
  readonly ino: bigint;
  readonly mode: bigint;
  readonly size: bigint;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
}

/**
 * One hop of a jump chain: its profile settings plus the file stamps of its
 * credential files. A pooled entry stores the whole chain, so a change to
 * any hop's profile or files invalidates it.
 */
interface HopState {
  readonly auth: AuthConfig;
  readonly password: FileStamp | null;
  readonly privateKey: FileStamp | null;
  readonly totpSecret: FileStamp | null;
}

interface Lease {
  readonly entry: PooledConnection;
  readonly reused: boolean;
}

interface Waiter {
  readonly reused: boolean;
  readonly signal: AbortSignal | undefined;
  resolve(lease: Lease): void;
  reject(error: Error): void;
  abortHandler: (() => void) | null;
  done: boolean;
}

interface PendingConnection {
  readonly key: string;
  readonly profile: SshProfile;
  readonly auth: AuthConfig;
  readonly acceptNewHostKey: boolean;
  readonly profileName: string | null;
  readonly hopAtStart: HopState;
  readonly chainAtStart: HopState[];
  readonly controller: AbortController;
  parentLease: Lease | null;
  waiters: Waiter[];
  closed: boolean;
}

interface PooledConnection {
  readonly key: string;
  readonly profileName: string | null;
  readonly auth: AuthConfig;
  readonly connection: Connection;
  readonly chainAtReady: HopState[];
  readonly parent: PooledConnection | null;
  readonly children: Set<PooledConnection>;
  dependents: number;
  parentReleased: boolean;
  active: number;
  idleSince: number | null;
  retired: boolean;
  closed: boolean;
  timer: ReturnType<typeof setTimeout> | null;
}

interface IsolatedConnectionRecord {
  readonly profileName: string | null;
  readonly auth: AuthConfig;
  readonly connection: Connection;
}

/** A null idleSince means the connection is active and has no expiry. */
export function connectionExpiresAt(
  idleSince: number | null,
  idleMs = DEFAULT_SESSION_IDLE_LIFETIME_MS,
): number {
  return idleSince === null ? Number.POSITIVE_INFINITY : idleSince + idleMs;
}

function fileStamp(
  file: string | null,
  sensitive?: "TOTP secret" | "SSH private key" | "password",
): FileStamp | null {
  if (!file) return null;
  try {
    const stat = fs.statSync(file, { bigint: true });
    return {
      dev: stat.dev,
      ino: stat.ino,
      mode: stat.mode,
      size: stat.size,
      mtimeNs: stat.mtimeNs,
      ctimeNs: stat.ctimeNs,
    };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    if (sensitive) throw new SshAuthError(`Unable to access the private ${sensitive} file.`);
    throw error;
  }
}

function sameFileStamp(left: FileStamp | null, right: FileStamp | null): boolean {
  if (left === null || right === null) return left === right;
  return left.dev === right.dev
    && left.ino === right.ino
    && left.mode === right.mode
    && left.size === right.size
    && left.mtimeNs === right.mtimeNs
    && left.ctimeNs === right.ctimeNs;
}

function resolvedPath(value: string | undefined): string | null {
  return value ? expandPath(value) : null;
}

function authConfig(profile: SshProfile): AuthConfig {
  return {
    host: profile.host,
    port: profile.port,
    user: profile.user,
    password: profile.password ?? null,
    passwordFile: profile.passwordFile ?? null,
    passwordPath: resolvedPath(profile.passwordFile),
    privateKeyPath: profile.privateKeyPath ?? null,
    privateKeyFile: resolvedPath(profile.privateKeyPath),
    passphrase: profile.passphrase ?? null,
    totpSecretFile: profile.totpSecretFile ?? null,
    totpSecretPath: resolvedPath(profile.totpSecretFile),
    knownHostsFile: profile.knownHostsFile ?? null,
    knownHostsPath: profile.knownHostsFile
      ? expandPath(profile.knownHostsFile)
      : defaultKnownHostsPath(),
    strictHostKey: profile.strictHostKey ?? null,
    connectTimeoutMs: profile.connectTimeoutMs ?? null,
    jump: profile.jump ?? null,
  };
}

function sameAuthConfig(left: AuthConfig, right: AuthConfig): boolean {
  return left.host === right.host
    && left.port === right.port
    && left.user === right.user
    && left.password === right.password
    && left.passwordFile === right.passwordFile
    && left.passwordPath === right.passwordPath
    && left.privateKeyPath === right.privateKeyPath
    && left.privateKeyFile === right.privateKeyFile
    && left.passphrase === right.passphrase
    && left.totpSecretFile === right.totpSecretFile
    && left.totpSecretPath === right.totpSecretPath
    && left.knownHostsFile === right.knownHostsFile
    && left.knownHostsPath === right.knownHostsPath
    && left.strictHostKey === right.strictHostKey
    && left.connectTimeoutMs === right.connectTimeoutMs
    && left.jump === right.jump;
}

function hopState(profile: SshProfile): HopState {
  const auth = authConfig(profile);
  return {
    auth,
    password: fileStamp(auth.passwordPath, "password"),
    privateKey: fileStamp(auth.privateKeyFile, "SSH private key"),
    totpSecret: fileStamp(auth.totpSecretPath, "TOTP secret"),
  };
}

function chainState(profile: SshProfile, profileName?: string): HopState[] {
  return resolveJumpChainEntries(profile, profileName).map((entry) => hopState(entry.profile));
}

function sameHopState(left: HopState, right: HopState): boolean {
  return sameAuthConfig(left.auth, right.auth)
    && sameFileStamp(left.password, right.password)
    && sameFileStamp(left.privateKey, right.privateKey)
    && sameFileStamp(left.totpSecret, right.totpSecret);
}

function sameChainState(left: HopState[], right: HopState[]): boolean {
  return left.length === right.length
    && left.every((hop, index) => sameHopState(hop, right[index]));
}

/**
 * Identifies the one-time passwords a chain will spend, or null when it
 * spends none.
 *
 * Two chains that end at different hosts can still authenticate with the same
 * TOTP secret on a shared jump leg. The server accepts one authentication per
 * code, so those handshakes must not overlap -- not even in the same window.
 */
function totpGateKey(chain: HopState[]): string | null {
  const keys = chain
    .filter((hop) => hop.auth.totpSecretFile)
    .map((hop) => [hop.auth.host, hop.auth.port, hop.auth.user, hop.auth.totpSecretPath]);
  return keys.length === 0 ? null : JSON.stringify(keys);
}

function connectionKey(profile: SshProfile, acceptNewHostKey: boolean, profileName?: string): string {
  return JSON.stringify([profileName ?? null, profile.host, profile.port, profile.user, acceptNewHostKey]);
}

function canReuse(options: ConnectOptions): boolean {
  return options.only === undefined;
}

function assertHostTrust(connection: Connection, auth: AuthConfig, acceptNewHostKey: boolean): void {
  const check = checkHostKey(auth.host, auth.port, connection.hostKey, auth.knownHostsPath);
  if (check.verdict === "changed") {
    throw new HostKeyChangedError(describeChangedKey(check, auth.host), check.fingerprint);
  }
  if (check.verdict === "revoked") {
    throw new HostKeyChangedError(`The host key for ${auth.host} is revoked. Refusing to connect.`, check.fingerprint);
  }
  if (check.verdict === "unknown" && auth.strictHostKey !== false && !acceptNewHostKey) {
    throw new UnknownHostKeyError(
      `The host key of ${auth.host}:${auth.port} is not in ${check.file}. Offered: ${check.keyType} ${check.fingerprint}. Verify it before recording it.`,
      check.fingerprint,
    );
  }
  if (check.verdict === "unknown" && acceptNewHostKey) {
    addKnownHost(auth.host, auth.port, connection.hostKey, auth.knownHostsPath);
  }
}

function poolClosedError(): Error {
  return new Error(POOL_CLOSED_MESSAGE);
}

function waitCancelledError(): Error {
  return new Error(WAIT_CANCELLED_MESSAGE);
}

/** Reuses authenticated SSH sessions for one extension session only. */
export class SessionConnections {
  private readonly idleMs: number;
  private readonly ready = new Map<string, PooledConnection[]>();
  /** Every authenticated client currently open, including active retired ones. */
  private readonly live = new Set<PooledConnection>();
  /** Target clients owned by tunnels and isolated verification operations. */
  private readonly isolated = new Set<IsolatedConnectionRecord>();
  private readonly changeListeners = new Set<() => void>();
  /** Tail of the queue of handshakes per TOTP identity. See totpGateKey. */
  private readonly totpGates = new Map<string, Promise<void>>();
  private pending: PendingConnection[] = [];
  private readonly directHandshakes = new Set<AbortController>();
  private closed = false;

  constructor(options: SessionConnectionsOptions = {}) {
    this.idleMs = options.idleMs ?? DEFAULT_SESSION_IDLE_LIFETIME_MS;
    if (!Number.isFinite(this.idleMs) || this.idleMs <= 0) {
      throw new Error("idleMs must be a positive finite number.");
    }
  }

  /** Reuse one snapshot change subscription for the status card. */
  onChange(listener: () => void): () => void {
    this.changeListeners.add(listener);
    return () => this.changeListeners.delete(listener);
  }

  /** Established SSH clients grouped by profile and endpoint. */
  snapshot(): SessionConnectionSummary[] {
    type MutableSummary = {
      profile: string | null;
      host: string;
      port: number;
      user: string;
      clients: SessionConnectionClientState[];
    };
    const groups = new Map<string, MutableSummary>();
    const add = (
      profile: string | null,
      auth: AuthConfig,
      client: SessionConnectionClientState,
    ) => {
      const key = JSON.stringify([profile, auth.host, auth.port, auth.user]);
      const current = groups.get(key);
      if (current) {
        current.clients.push(client);
      } else {
        groups.set(key, {
          profile,
          host: auth.host,
          port: auth.port,
          user: auth.user,
          clients: [client],
        });
      }
    };

    const now = Date.now();
    for (const entry of this.live) {
      if (entry.closed) continue;
      if (entry.active > 0 || entry.dependents > 0 || entry.idleSince === null) {
        add(entry.profileName, entry.auth, { activity: "active" });
        continue;
      }
      const remainingMs = Math.max(0, connectionExpiresAt(entry.idleSince, this.idleMs) - performance.now());
      add(entry.profileName, entry.auth, {
        activity: "idle",
        idleDeadlineAt: now + Math.ceil(remainingMs),
      });
    }
    for (const entry of this.isolated) {
      add(entry.profileName, entry.auth, { activity: "held" });
    }

    return [...groups.values()]
      .map((group) => {
        const clients = [...group.clients].sort((left, right) => {
          const leftAt = left.idleDeadlineAt ?? Number.POSITIVE_INFINITY;
          const rightAt = right.idleDeadlineAt ?? Number.POSITIVE_INFINITY;
          return leftAt - rightAt;
        });
        return { ...group, count: clients.length, clients };
      })
      .sort((left, right) =>
        (left.profile ?? "").localeCompare(right.profile ?? "")
        || left.host.localeCompare(right.host)
        || left.port - right.port
        || left.user.localeCompare(right.user),
      );
  }

  private emitChanged(): void {
    for (const listener of [...this.changeListeners]) {
      try {
        listener();
      } catch {
        /* a display failure must not affect SSH connections */
      }
    }
  }

  private trackIsolated(
    profileName: string | null,
    auth: AuthConfig,
    connection: Connection,
  ): () => void {
    const record: IsolatedConnectionRecord = { profileName, auth, connection };
    this.isolated.add(record);
    let removed = false;
    const remove = () => {
      if (removed) return;
      removed = true;
      if (this.isolated.delete(record)) this.emitChanged();
    };
    connection.client.once("close", remove);
    this.emitChanged();
    return remove;
  }

  async run<T>(
    profile: SshProfile,
    options: ConnectOptions,
    fn: (connection: Connection, reused: boolean) => Promise<T>,
  ): Promise<T> {
    if (this.closed) throw poolClosedError();

    if (!canReuse(options)) {
      return this.runDirect(profile, options, fn);
    }

    const entries = resolveJumpChainEntries(profile, options.profileName);
    const chain = entries.map((entry) => hopState(entry.profile));
    this.validateChain(chain, profile, options.profileName);

    const lease = await this.acquire(entries, chain, entries.length - 1, options);
    return this.runLease(lease, options, fn);
  }

  /**
   * Open a connection whose target is owned by the caller while reusing an
   * authenticated jump chain from this pool.
   *
   * Tunnels and `only` verification need a dedicated target client so closing
   * it cannot disturb other work. Their jump hop has the opposite requirement:
   * it must be shared, otherwise every tunnel or verification spends another
   * TOTP code. This method satisfies both by holding a parent lease until the
   * returned connection is released.
   */
  async openIsolated(
    profile: SshProfile,
    options: ConnectOptions,
  ): Promise<{ connection: Connection; release(): void }> {
    if (this.closed) throw poolClosedError();

    const entries = resolveJumpChainEntries(profile, options.profileName);
    const chain = entries.map((entry) => hopState(entry.profile));
    this.validateChain(chain, profile, options.profileName);

    if (entries.length === 1) {
      const connection = await connect(profile, options);
      if (options.signal?.aborted) {
        connection.client.end();
        throw waitCancelledError();
      }
      const remove = this.trackIsolated(
        options.profileName ?? null,
        authConfig(profile),
        connection,
      );
      let released = false;
      return {
        connection,
        release: () => {
          if (released) return;
          released = true;
          connection.client.end();
          remove();
        },
      };
    }

    const parentLease = await this.acquire(entries, chain, entries.length - 2, options);
    if (options.signal?.aborted) {
      this.release(parentLease.entry);
      throw waitCancelledError();
    }

    let connection: Connection | null = null;
    try {
      const targetHop = chain[chain.length - 1];
      connection = await this.withTotpGate(totpGateKey([targetHop]), () => {
        if (this.closed || options.signal?.aborted) throw waitCancelledError();
        return connectThrough(profile, parentLease.entry.connection, options);
      });
      assertHostTrust(connection, authConfig(profile), Boolean(options.acceptNewHostKey));

      const chainAfterConnect = chainState(profile, options.profileName);
      if (!sameChainState(chain, chainAfterConnect)) {
        throw new Error("SSH credentials changed during authentication.");
      }
    } catch (error) {
      connection?.client.end();
      this.release(parentLease.entry);
      throw error;
    }

    let released = false;
    const remove = this.trackIsolated(
      options.profileName ?? null,
      authConfig(profile),
      connection!,
    );
    return {
      connection: connection!,
      release: () => {
        if (released) return;
        released = true;
        connection!.client.end();
        remove();
        this.release(parentLease.entry);
      },
    };
  }

  private validateChain(chain: HopState[], profile: SshProfile, profileName?: string): void {
    for (const hop of chain) {
      if (hop.auth.totpSecretFile) loadTotp(hop.auth.totpSecretFile);
      if (hop.auth.passwordPath) readPasswordFile(hop.auth.passwordPath);
      if (hop.auth.privateKeyFile && !hop.privateKey) {
        throw new SshAuthError(
          `Private key not readable for ${hop.auth.user}@${hop.auth.host}. Check the configured path.`,
        );
      }
    }
    const currentProfile = profileName ? getProfile(profileName) : undefined;
    if (
      profileName
      && (!currentProfile || !sameAuthConfig(authConfig(profile), authConfig(currentProfile)))
    ) {
      throw new Error("SSH profile changed before the operation started.");
    }
  }

  /**
   * Acquire the outermost connection first, then open each target over the
   * pooled parent. A direct profile and a target reached through it therefore
   * share the same authenticated SSH connection instead of spending its TOTP
   * code twice.
   */
  private async acquire(
    entries: JumpChainEntry[],
    chain: HopState[],
    index: number,
    options: ConnectOptions,
  ): Promise<Lease> {
    const entry = entries[index];
    const hop = chain[index];
    const hopChain = chain.slice(0, index + 1);
    const acceptNewHostKey = Boolean(options.acceptNewHostKey);
    const key = connectionKey(entry.profile, acceptNewHostKey, entry.name ?? undefined);
    const alternativeKey = connectionKey(entry.profile, !acceptNewHostKey, entry.name ?? undefined);

    while (true) {
      if (this.closed) throw poolClosedError();

      const ready = this.findReady(key, hop.auth, hopChain, acceptNewHostKey)
        ?? this.findReady(alternativeKey, hop.auth, hopChain, acceptNewHostKey);
      if (ready) {
        const lease = this.leaseReady(ready);
        if (lease) return lease;
        continue;
      }

      const pending = this.findPending(key, hop.auth, hopChain)
        ?? this.findPending(alternativeKey, hop.auth, hopChain);
      if (pending) return this.waitForPending(pending, options.signal, true);

      let parentLease: Lease | null = null;
      if (index > 0) {
        parentLease = await this.acquire(entries, chain, index - 1, options);
        if (options.signal?.aborted) {
          this.release(parentLease.entry);
          throw waitCancelledError();
        }

        // Another caller may have created this target while the parent was
        // being acquired. Prefer it and return the parent lease immediately.
        const readyAfterParent = this.findReady(key, hop.auth, hopChain, acceptNewHostKey)
          ?? this.findReady(alternativeKey, hop.auth, hopChain, acceptNewHostKey);
        if (readyAfterParent) {
          const lease = this.leaseReady(readyAfterParent);
          this.release(parentLease.entry);
          if (lease) return lease;
          continue;
        }
        const pendingAfterParent = this.findPending(key, hop.auth, hopChain)
          ?? this.findPending(alternativeKey, hop.auth, hopChain);
        if (pendingAfterParent) {
          this.release(parentLease.entry);
          return this.waitForPending(pendingAfterParent, options.signal, true);
        }
      }

      const created = this.createPending(
        key,
        entry.profile,
        hop.auth,
        hop,
        hopChain,
        acceptNewHostKey,
        entry.name,
        parentLease,
      );
      const waiting = this.waitForPending(created, options.signal, false);
      if (!created.closed) this.startHandshake(created);
      return waiting;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;

    for (const pending of [...this.pending]) {
      this.cancelPending(pending);
      for (const waiter of pending.waiters.splice(0)) {
        this.rejectWaiter(waiter, poolClosedError());
      }
    }

    for (const controller of this.directHandshakes) {
      controller.abort();
    }
    this.directHandshakes.clear();

    const entries = [...this.ready.values()].flat();
    this.ready.clear();
    for (const entry of entries) {
      this.retire(entry);
    }
  }

  private async runDirect<T>(
    profile: SshProfile,
    options: ConnectOptions,
    fn: (connection: Connection, reused: boolean) => Promise<T>,
  ): Promise<T> {
    if (options.signal?.aborted) throw waitCancelledError();

    const controller = new AbortController();
    const abort = () => controller.abort();
    options.signal?.addEventListener("abort", abort, { once: true });
    this.directHandshakes.add(controller);

    let connection: Connection;
    try {
      connection = await connect(profile, {
        acceptNewHostKey: options.acceptNewHostKey,
        only: options.only,
        signal: controller.signal,
      });
    } finally {
      options.signal?.removeEventListener("abort", abort);
      this.directHandshakes.delete(controller);
    }

    if (options.signal?.aborted) {
      connection.client.end();
      throw waitCancelledError();
    }

    try {
      return await fn(connection, false);
    } finally {
      connection.client.end();
    }
  }

  private async runLease<T>(
    lease: Lease,
    options: ConnectOptions,
    fn: (connection: Connection, reused: boolean) => Promise<T>,
  ): Promise<T> {
    if (options.signal?.aborted) {
      this.release(lease.entry);
      throw waitCancelledError();
    }

    try {
      try {
        assertHostTrust(lease.entry.connection, lease.entry.auth, Boolean(options.acceptNewHostKey));
      } catch (error) {
        this.retire(lease.entry);
        throw error;
      }
      return await fn(lease.entry.connection, lease.reused);
    } finally {
      this.release(lease.entry);
    }
  }

  private findReady(
    key: string,
    auth: AuthConfig,
    chain: HopState[],
    acceptNewHostKey: boolean,
  ): PooledConnection | null {
    const entries = this.ready.get(key);
    if (!entries) return null;

    const now = performance.now();
    for (const entry of [...entries]) {
      if (entry.retired || entry.closed) {
        this.removeReady(entry);
        continue;
      }
      if (!sameChainState(entry.chainAtReady, chain)) {
        this.retire(entry);
        continue;
      }
      if (chain.length > 1) {
        if (!entry.parent || entry.parent.retired || entry.parent.closed) {
          this.retire(entry);
          continue;
        }
        if (!sameChainState(entry.parent.chainAtReady, chain.slice(0, -1))) {
          this.retire(entry.parent);
          this.retire(entry);
          continue;
        }
      } else if (entry.parent) {
        this.retire(entry);
        continue;
      }
      try {
        assertHostTrust(entry.connection, auth, acceptNewHostKey);
      } catch (error) {
        this.retire(entry);
        throw error;
      }
      if (now >= connectionExpiresAt(entry.idleSince, this.idleMs)) {
        this.retire(entry);
        continue;
      }
      return entry;
    }
    return null;
  }

  private findPending(
    key: string,
    auth: AuthConfig,
    chain: HopState[],
  ): PendingConnection | null {
    return this.pending.find((entry) =>
      !entry.closed
      && entry.key === key
      && sameAuthConfig(entry.auth, auth)
      && sameHopState(entry.hopAtStart, chain[chain.length - 1])
      && sameChainState(entry.chainAtStart, chain),
    ) ?? null;
  }

  private leaseReady(entry: PooledConnection): Lease | null {
    const now = performance.now();
    if (entry.retired || entry.closed || now >= connectionExpiresAt(entry.idleSince, this.idleMs)) {
      if (!entry.retired) this.retire(entry);
      return null;
    }

    entry.active += 1;
    entry.idleSince = null;
    this.armTimer(entry);
    this.emitChanged();
    return { entry, reused: true };
  }

  private createPending(
    key: string,
    profile: SshProfile,
    auth: AuthConfig,
    hopAtStart: HopState,
    chain: HopState[],
    acceptNewHostKey: boolean,
    profileName: string | null,
    parentLease: Lease | null,
  ): PendingConnection {
    const pending: PendingConnection = {
      key,
      profile,
      auth,
      acceptNewHostKey,
      profileName,
      hopAtStart,
      chainAtStart: chain,
      controller: new AbortController(),
      parentLease,
      waiters: [],
      closed: false,
    };
    this.pending.push(pending);
    return pending;
  }

  private waitForPending(
    pending: PendingConnection,
    signal: AbortSignal | undefined,
    reused: boolean,
  ): Promise<Lease> {
    return new Promise<Lease>((resolve, reject) => {
      const waiter: Waiter = {
        reused,
        signal,
        resolve,
        reject,
        abortHandler: null,
        done: false,
      };
      pending.waiters.push(waiter);

      if (signal) {
        waiter.abortHandler = () => this.abortWaiter(pending, waiter);
        if (signal.aborted) {
          waiter.abortHandler();
          return;
        }
        signal.addEventListener("abort", waiter.abortHandler, { once: true });
      }
    });
  }

  private abortWaiter(pending: PendingConnection, waiter: Waiter): void {
    if (waiter.done) return;
    this.rejectWaiter(waiter, waitCancelledError());
    pending.waiters = pending.waiters.filter((entry) => entry !== waiter);

    if (pending.waiters.length === 0 && !pending.closed) {
      this.cancelPending(pending);
    }
  }

  private cancelPending(pending: PendingConnection): void {
    if (pending.closed) return;
    pending.closed = true;
    this.removePending(pending);
    const parentLease = pending.parentLease;
    pending.parentLease = null;
    if (parentLease) this.release(parentLease.entry);
    pending.controller.abort();
  }

  /**
   * Run one handshake at a time per TOTP identity.
   *
   * Pooled jump hops are shared, so the normal HUD refresh needs only one
   * authentication. The gate still covers two distinct pools or profile
   * names that happen to spend the same secret against the same endpoint.
   */
  private async withTotpGate<T>(key: string | null, run: () => Promise<T>): Promise<T> {
    if (key === null) return run();

    const previous = this.totpGates.get(key) ?? Promise.resolve();
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => held);
    this.totpGates.set(key, tail);

    await previous;
    try {
      return await run();
    } finally {
      release();
      if (this.totpGates.get(key) === tail) this.totpGates.delete(key);
    }
  }

  private startHandshake(pending: PendingConnection): void {
    const gate = totpGateKey([pending.hopAtStart]);
    let attempt: Promise<Connection>;
    try {
      attempt = this.withTotpGate(gate, () => {
        // Waiting for the gate may outlast the caller.
        if (pending.closed || pending.controller.signal.aborted) {
          throw waitCancelledError();
        }
        const options: ConnectOptions = {
          acceptNewHostKey: pending.acceptNewHostKey,
          signal: pending.controller.signal,
        };
        if (pending.parentLease) {
          if (pending.parentLease.entry.retired || pending.parentLease.entry.closed) {
            throw new SshAuthError("The jump connection closed before the target connected.");
          }
          return connectThrough(pending.profile, pending.parentLease.entry.connection, options);
        }
        return connect(pending.profile, options);
      });
    } catch (error) {
      this.failHandshake(pending, error);
      return;
    }
    void attempt.then(
      (connection) => {
        try {
          this.finishHandshake(pending, connection);
        } catch (error) {
          connection.client.end();
          this.failHandshake(pending, error);
        }
      },
      (error: unknown) => this.failHandshake(pending, error),
    );
  }

  private finishHandshake(pending: PendingConnection, connection: Connection): void {
    const parentLease = pending.parentLease;
    pending.parentLease = null;
    this.removePending(pending);

    try {
      if (pending.closed || pending.waiters.length === 0) {
        connection.client.end();
        return;
      }

      const chainAtReady = chainState(pending.profile, pending.profileName ?? undefined);
      const currentProfile = pending.profileName ? getProfile(pending.profileName) : undefined;
      if (
        pending.profileName
        && (!currentProfile || !sameAuthConfig(pending.auth, authConfig(currentProfile)))
      ) {
        connection.client.end();
        this.failHandshake(pending, new Error("SSH profile changed during authentication."));
        return;
      }
      if (!sameChainState(pending.chainAtStart, chainAtReady)) {
        connection.client.end();
        this.failHandshake(pending, new Error("SSH credentials changed during authentication."));
        return;
      }

      try {
        assertHostTrust(connection, pending.auth, pending.acceptNewHostKey);
      } catch (error) {
        connection.client.end();
        this.failHandshake(pending, error);
        return;
      }

      const entry: PooledConnection = {
        key: pending.key,
        profileName: pending.profileName,
        auth: pending.auth,
        connection,
        chainAtReady,
        parent: parentLease?.entry ?? null,
        children: new Set(),
        dependents: 0,
        parentReleased: false,
        active: pending.waiters.length,
        idleSince: null,
        retired: this.closed,
        closed: false,
        timer: null,
      };

      this.adoptParent(entry);
      this.watchConnection(entry);
      this.live.add(entry);
      this.emitChanged();
      if (!entry.retired) {
        this.addReady(entry);
        this.armTimer(entry);
      }

      const waiters = pending.waiters.splice(0);
      pending.closed = true;
      for (const waiter of waiters) {
        this.resolveWaiter(waiter, {
          entry,
          reused: waiter.reused,
        });
      }
    } finally {
      if (parentLease) this.release(parentLease.entry);
    }
  }

  private failHandshake(pending: PendingConnection, error: unknown): void {
    this.removePending(pending);
    pending.closed = true;
    const parentLease = pending.parentLease;
    pending.parentLease = null;
    if (parentLease) this.release(parentLease.entry);
    const failure = error instanceof Error
      ? error
      : new Error("SSH connection failed.");
    for (const waiter of pending.waiters.splice(0)) {
      this.rejectWaiter(waiter, failure);
    }
  }

  private resolveWaiter(waiter: Waiter, lease: Lease): void {
    if (waiter.done) return;
    waiter.done = true;
    this.detachAbort(waiter);
    waiter.resolve(lease);
  }

  private rejectWaiter(waiter: Waiter, error: Error): void {
    if (waiter.done) return;
    waiter.done = true;
    this.detachAbort(waiter);
    waiter.reject(error);
  }

  private detachAbort(waiter: Waiter): void {
    if (waiter.abortHandler && waiter.signal) {
      waiter.signal.removeEventListener("abort", waiter.abortHandler);
    }
    waiter.abortHandler = null;
  }

  private removePending(pending: PendingConnection): void {
    this.pending = this.pending.filter((entry) => entry !== pending);
  }

  private addReady(entry: PooledConnection): void {
    const entries = this.ready.get(entry.key);
    if (entries) entries.push(entry);
    else this.ready.set(entry.key, [entry]);
  }

  private removeReady(entry: PooledConnection): void {
    const entries = this.ready.get(entry.key);
    if (!entries) return;
    const next = entries.filter((candidate) => candidate !== entry);
    if (next.length === 0) this.ready.delete(entry.key);
    else this.ready.set(entry.key, next);
  }

  private watchConnection(entry: PooledConnection): void {
    entry.connection.client.once("end", () => this.connectionDropped(entry));
    entry.connection.client.once("close", () => this.connectionDropped(entry));
    entry.connection.client.once("error", () => {
      entry.connection.client.end();
      this.connectionDropped(entry);
    });
  }

  private connectionDropped(entry: PooledConnection): void {
    if (entry.closed) return;
    this.clearTimer(entry);
    this.removeReady(entry);
    entry.retired = true;
    entry.closed = true;
    if (this.live.delete(entry)) this.emitChanged();
    for (const child of [...entry.children]) this.retire(child);
    this.releaseParent(entry);
  }

  private armTimer(entry: PooledConnection): void {
    this.clearTimer(entry);
    if (entry.retired || entry.closed) return;
    // Active work and dependent target connections keep a hop alive.
    if (entry.active > 0 || entry.dependents > 0) {
      entry.idleSince = null;
      return;
    }
    if (entry.idleSince === null) return;

    const now = performance.now();
    const deadline = connectionExpiresAt(entry.idleSince, this.idleMs);
    if (now >= deadline) {
      this.retire(entry);
      return;
    }

    const delay = Math.max(1, Math.ceil(deadline - now));
    entry.timer = setTimeout(() => {
      entry.timer = null;
      this.timerExpired(entry);
    }, delay);
    entry.timer.unref();
  }

  private timerExpired(entry: PooledConnection): void {
    if (entry.retired || entry.closed) return;

    const now = performance.now();
    if (entry.idleSince === null || now < connectionExpiresAt(entry.idleSince, this.idleMs)) {
      this.armTimer(entry);
      return;
    }
    this.retire(entry);
  }

  private retire(entry: PooledConnection): void {
    this.clearTimer(entry);
    this.removeReady(entry);
    entry.retired = true;
    for (const child of [...entry.children]) this.retire(child);
    if (entry.active === 0 && entry.dependents === 0) this.endEntry(entry);
  }

  private release(entry: PooledConnection): void {
    if (entry.active > 0) entry.active -= 1;
    if (entry.active > 0 || entry.dependents > 0) {
      entry.idleSince = null;
      if (!entry.retired) this.armTimer(entry);
      this.emitChanged();
      return;
    }

    entry.idleSince = performance.now();
    if (entry.retired || entry.closed || this.closed) {
      this.endEntry(entry);
      return;
    }

    this.armTimer(entry);
    this.emitChanged();
  }

  private adoptParent(entry: PooledConnection): void {
    const parent = entry.parent;
    if (!parent) return;
    parent.children.add(entry);
    parent.dependents += 1;
    parent.idleSince = null;
    this.clearTimer(parent);
    this.emitChanged();
  }

  private releaseParent(entry: PooledConnection): void {
    if (entry.parentReleased) return;
    entry.parentReleased = true;
    const parent = entry.parent;
    if (!parent) return;
    parent.children.delete(entry);
    if (parent.dependents > 0) parent.dependents -= 1;
    if (parent.active > 0 || parent.dependents > 0) {
      this.emitChanged();
      return;
    }

    parent.idleSince = performance.now();
    if (parent.retired || parent.closed || this.closed) this.endEntry(parent);
    else {
      this.armTimer(parent);
      this.emitChanged();
    }
  }

  private endEntry(entry: PooledConnection): void {
    this.clearTimer(entry);
    if (entry.closed) return;
    entry.closed = true;
    entry.connection.client.end();
    if (this.live.delete(entry)) this.emitChanged();
    this.releaseParent(entry);
  }

  private clearTimer(entry: PooledConnection): void {
    if (entry.timer === null) return;
    clearTimeout(entry.timer);
    entry.timer = null;
  }
}