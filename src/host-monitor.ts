/**
 * One host monitor per process.
 *
 * A pi process can host several sessions, and every session draws the same
 * host widget. Giving each session its own 30-second probe loop multiplied the
 * TCP and SSH connections by the number of open sessions; against a stock
 * sshd (MaxStartups 10:30:100) that burst was indistinguishable from a
 * connection flood, and some samples were rejected before the handshake.
 *
 * The monitor owns the single refresh loop and broadcasts one snapshot to
 * every subscribed session. It also treats a successful metrics connection as
 * proof that the host is up, so healthy hosts do not need a second probe.
 */

import { getActiveProfile, getProfiles } from "./config.ts";
import { mapWithConcurrency } from "./concurrency.ts";
import {
  collectHostResources,
  describeHostMetricsError,
  hostMetricsBackoffMs,
  isPermanentHostMetricsError,
} from "./host-metrics.ts";
import {
  formatCheckedAt,
  initialHostStatuses,
  isAbortError,
  mergeHostResources,
  probeHosts,
  reconcileHostStatuses,
  type HostState,
  type HostStatus,
} from "./host-status.ts";
import type { SshProfile } from "./types.ts";

const REFRESH_INTERVAL_MS = 30_000;
const REFRESH_JITTER_MS = 5_000;
const INITIAL_JITTER_MS = 1_500;
const PROBE_CONCURRENCY = 2;
const METRICS_CONCURRENCY = 2;
/** How often a host without metrics is rechecked by TCP. */
const PROBE_INTERVAL_MS = 60_000;

export interface HostMonitorSnapshot {
  readonly hosts: ReadonlyArray<HostStatus>;
  readonly activeProfile: string | null;
  readonly checkedAt?: string;
}

export interface HostMonitor {
  /** Register a UI. The listener gets the current snapshot immediately. */
  subscribe(listener: (snapshot: HostMonitorSnapshot) => void): () => void;
  /** Refresh now, coalescing with a refresh that is already running. */
  refreshNow(options?: { readonly clearPermanentErrors?: boolean }): void;
  /** Stop timers and in-flight work. The next subscriber starts it again. */
  stop(): void;
}

export interface ShouldProbeOptions {
  readonly now: number;
  readonly lastProbeAt?: number;
  readonly probeIntervalMs?: number;
}

/**
 * Decide whether a TCP probe adds information this cycle.
 *
 * - A host that is not up needs a probe to recover.
 * - A ready metrics sample already proves reachability.
 * - A transient metrics failure should be retried by SSH, not preceded by a
 *   throwaway TCP connection that can trigger sshd's source penalty.
 * - Permanent metrics failures (auth, host key, unsupported) need an
 *   occasional TCP check so the host still has a reachability signal.
 */
export function shouldProbeHost(host: HostStatus, options: ShouldProbeOptions): boolean {
  if (host.state !== "up") return true;
  if (host.resourceState === "ready") return false;
  if (host.resourceState === "error" && isPermanentHostMetricsError(host.resourceError ?? "")) {
    return options.now - (options.lastProbeAt ?? 0) >= (options.probeIntervalMs ?? PROBE_INTERVAL_MS);
  }
  return false;
}

type MetricsResult =
  | { readonly name: string; readonly resources: Awaited<ReturnType<typeof collectHostResources>> }
  | { readonly name: string; readonly error: string; readonly state: HostState | null }
  | { readonly name: string; readonly aborted: true };

function hostStateForMetricsError(error: unknown): HostState | null {
  const code = String((error as { code?: unknown } | null | undefined)?.code ?? "");
  const message = error instanceof Error ? error.message : String(error);

  if (code === "ECONNREFUSED" || /refused the connection|econnrefused/i.test(message)) {
    return "refused";
  }
  if (
    code === "ENOTFOUND"
    || code === "EAI_AGAIN"
    || code === "EAI_FAIL"
    || /host not found|enotfound|eai_again|eai_fail/i.test(message)
  ) {
    return "dns-error";
  }
  if (code === "ENETUNREACH" || code === "EHOSTUNREACH" || /enetunreach|ehostunreach|unreachable/i.test(message)) {
    return "unreachable";
  }
  if (code === "ETIMEDOUT" || /^metrics timeout$/i.test(message)) return "timeout";
  return null;
}

function createHostMonitor(): HostMonitor {
  const listeners = new Set<(snapshot: HostMonitorSnapshot) => void>();
  let hosts: HostStatus[] = initialHostStatuses(getProfiles());
  let checkedAt: string | undefined;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let startTimer: ReturnType<typeof setTimeout> | null = null;
  let probeAbort: AbortController | null = null;
  let metricsAbort: AbortController | null = null;
  let refreshing = false;
  let refreshAgain = false;
  let pendingClearPermanent = false;
  const lastProbeAt = new Map<string, number>();
  const blockedUntil = new Map<string, number>();

  function snapshot(): HostMonitorSnapshot {
    return {
      hosts: [...hosts],
      activeProfile: getActiveProfile(),
      checkedAt,
    };
  }

  function emit(): void {
    if (listeners.size === 0) return;
    const next = snapshot();
    for (const listener of [...listeners]) {
      try {
        listener(next);
      } catch {
        /* one broken interface must not stop the others */
      }
    }
  }

  function pruneState(profiles: Readonly<Record<string, SshProfile>>): void {
    const names = new Set(Object.keys(profiles));
    for (const name of lastProbeAt.keys()) {
      if (!names.has(name)) lastProbeAt.delete(name);
    }
    for (const name of blockedUntil.keys()) {
      if (!names.has(name)) blockedUntil.delete(name);
    }
  }

  function clearPermanentErrors(): void {
    hosts = hosts.map((host) => (
      host.resourceState === "error"
      && host.resourceError
      && isPermanentHostMetricsError(host.resourceError)
        ? { ...host, resourceState: "loading" as const, resourceError: undefined }
        : host
    ));
  }

  async function refreshResources(): Promise<void> {
    const now = Date.now();
    const candidates = hosts.filter((host) => {
      if (host.state !== "up") return false;
      if (
        host.resourceState === "error"
        && host.resourceError
        && isPermanentHostMetricsError(host.resourceError)
      ) return false;
      if ((blockedUntil.get(host.name) ?? 0) > now) return false;
      return true;
    });
    if (candidates.length === 0) return;

    const candidateNames = new Set(candidates.map((candidate) => candidate.name));
    hosts = hosts.map((host) => (
      candidateNames.has(host.name) && host.resourceState !== "ready"
        ? { ...host, resourceState: "loading" as const, resourceError: undefined }
        : host
    ));
    emit();

    const controller = new AbortController();
    metricsAbort = controller;
    let results: MetricsResult[];
    try {
      results = await mapWithConcurrency(
        candidates,
        METRICS_CONCURRENCY,
        async (candidate): Promise<MetricsResult> => {
          try {
            const resources = await collectHostResources(candidate.profile, {
              signal: controller.signal,
            });
            return { name: candidate.name, resources };
          } catch (error) {
            if (isAbortError(error) || controller.signal.aborted) {
              return { name: candidate.name, aborted: true };
            }
            return {
              name: candidate.name,
              error: describeHostMetricsError(error),
              state: hostStateForMetricsError(error),
            };
          }
        },
      );
    } finally {
      if (metricsAbort === controller) metricsAbort = null;
    }

    if (controller.signal.aborted || listeners.size === 0) return;

    const byName = new Map(results.map((result) => [result.name, result]));
    const finishedAt = Date.now();
    hosts = hosts.map((host) => {
      const result = byName.get(host.name);
      if (!result || "aborted" in result) return host;

      if ("resources" in result) {
        blockedUntil.delete(host.name);
        return {
          ...host,
          state: "up" as const,
          resources: result.resources,
          resourceState: "ready" as const,
          resourceError: undefined,
        };
      }

      const backoff = hostMetricsBackoffMs(result.error);
      if (backoff > 0) blockedUntil.set(host.name, finishedAt + backoff);
      return {
        ...host,
        state: result.state ?? host.state,
        resources: undefined,
        resourceState: "error" as const,
        resourceError: result.error,
      };
    });
    emit();
  }

  async function refreshOnce(): Promise<void> {
    const profiles = getProfiles();
    hosts = reconcileHostStatuses(profiles, hosts);
    // A new or edited endpoint starts from checking and must not inherit the
    // backoff or probe timestamp of the profile it replaced.
    for (const host of hosts) {
      if (host.state === "checking") {
        lastProbeAt.delete(host.name);
        blockedUntil.delete(host.name);
      }
    }
    pruneState(profiles);
    emit();

    const now = Date.now();
    const probeNames = hosts
      .filter((host) => shouldProbeHost(host, {
        now,
        lastProbeAt: lastProbeAt.get(host.name),
      }))
      .map((host) => host.name);

    if (probeNames.length > 0) {
      const subset: Record<string, SshProfile> = {};
      for (const name of probeNames) {
        const profile = profiles[name];
        if (profile) subset[name] = profile;
      }

      const controller = new AbortController();
      probeAbort = controller;
      try {
        const next = await probeHosts(subset, {
          signal: controller.signal,
          concurrency: PROBE_CONCURRENCY,
        });
        if (controller.signal.aborted || listeners.size === 0) return;

        const probedAt = Date.now();
        for (const name of Object.keys(subset)) lastProbeAt.set(name, probedAt);
        const byName = new Map(next.map((status) => [status.name, status]));
        hosts = mergeHostResources(
          hosts.map((host) => byName.get(host.name) ?? host),
          hosts,
        );
        emit();
      } catch (error) {
        if (isAbortError(error) || controller.signal.aborted) return;
        const names = new Set(probeNames);
        hosts = hosts.map((host) => (
          names.has(host.name)
            ? { ...host, state: "error" as const, detail: "probe failed" }
            : host
        ));
        emit();
      } finally {
        if (probeAbort === controller) probeAbort = null;
      }
    }

    await refreshResources();
    checkedAt = formatCheckedAt(new Date());
    emit();
  }

  async function refresh(): Promise<void> {
    if (listeners.size === 0) return;
    if (refreshing) {
      refreshAgain = true;
      return;
    }

    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (startTimer) {
      clearTimeout(startTimer);
      startTimer = null;
    }

    refreshing = true;
    try {
      do {
        refreshAgain = false;
        if (pendingClearPermanent) {
          pendingClearPermanent = false;
          clearPermanentErrors();
        }
        await refreshOnce();
      } while (refreshAgain && listeners.size > 0);
    } catch {
      /* A background refresh must not escape into the session. */
    } finally {
      refreshing = false;
      scheduleNext();
    }
  }

  function scheduleNext(): void {
    if (listeners.size === 0 || timer !== null) return;
    const delay = REFRESH_INTERVAL_MS + Math.floor(Math.random() * REFRESH_JITTER_MS);
    timer = setTimeout(() => {
      timer = null;
      void refresh();
    }, delay);
    timer.unref?.();
  }

  function start(): void {
    if (listeners.size === 0 || timer !== null || startTimer !== null || refreshing) return;
    const delay = Math.floor(Math.random() * INITIAL_JITTER_MS);
    startTimer = setTimeout(() => {
      startTimer = null;
      void refresh();
    }, delay);
    startTimer.unref?.();
  }

  function stop(): void {
    if (timer) clearTimeout(timer);
    if (startTimer) clearTimeout(startTimer);
    timer = null;
    startTimer = null;
    probeAbort?.abort();
    probeAbort = null;
    metricsAbort?.abort();
    metricsAbort = null;
    refreshing = false;
    refreshAgain = false;
    pendingClearPermanent = false;
  }

  function refreshNow(options: { readonly clearPermanentErrors?: boolean } = {}): void {
    if (options.clearPermanentErrors) pendingClearPermanent = true;
    if (refreshing) {
      refreshAgain = true;
      return;
    }
    void refresh();
  }

  return {
    subscribe(listener) {
      listeners.add(listener);
      try {
        listener(snapshot());
      } catch {
        /* ignore a broken first paint */
      }
      if (listeners.size === 1) start();
      return () => {
        listeners.delete(listener);
        if (listeners.size === 0) stop();
      };
    },
    refreshNow,
    stop,
  };
}

/**
 * Pi may evaluate this module once per cwd (jiti moduleCache is disabled), so
 * a module-level variable is not enough. The process global is shared by every
 * evaluated copy and keeps one refresh loop for the whole node process.
 */
const MONITOR_KEY = Symbol.for("pi-ssh-console.host-monitor.v1");

/** The process-wide monitor shared by every session's widget. */
export function getHostMonitor(): HostMonitor {
  const store = globalThis as typeof globalThis & { [key: symbol]: unknown };
  const existing = store[MONITOR_KEY] as HostMonitor | undefined;
  if (existing) return existing;
  const monitor = createHostMonitor();
  store[MONITOR_KEY] = monitor;
  return monitor;
}