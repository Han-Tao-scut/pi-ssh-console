/**
 * On-demand host monitoring, scoped to a pi session.
 *
 * Cards in one session share a query; authenticated samples use only that
 * session's connection pool.
 */

import { getActiveProfile, getProfiles } from "./config.ts";
import type { ConnectionPool } from "./clients/ssh-client.ts";
import { mapWithConcurrency } from "./concurrency.ts";
import {
  collectHostResources,
  describeHostMetricsError,
} from "./host-metrics.ts";
import {
  formatCheckedAt,
  initialHostStatuses,
  isAbortError,
  probeHosts,
  type HostState,
  type HostStatus,
} from "./host-status.ts";

const PROBE_CONCURRENCY = 2;
const METRICS_CONCURRENCY = 2;

export interface HostMonitorSnapshot {
  readonly hosts: ReadonlyArray<HostStatus>;
  readonly activeProfile: string | null;
  readonly checkedAt?: string;
  readonly busy: boolean;
}

export interface HostMonitor {
  /** Register a UI without starting a query. */
  subscribe(listener: (snapshot: HostMonitorSnapshot) => void): () => void;
  /** Query now, sharing any query already in progress. */
  refreshNow(pool?: ConnectionPool): void;
  /** Cancel in-flight work. */
  stop(): void;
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
  let probeAbort: AbortController | null = null;
  let metricsAbort: AbortController | null = null;
  let refreshing = false;
  let refreshAgain = false;
  let nextPool: ConnectionPool | undefined;

  function snapshot(): HostMonitorSnapshot {
    return {
      hosts: [...hosts],
      activeProfile: getActiveProfile(),
      checkedAt,
      busy: refreshing,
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

  async function refreshResources(pool?: ConnectionPool): Promise<void> {
    const candidates = hosts.filter(
      (host) => host.state === "up" || host.state === "via-jump",
    );
    if (candidates.length === 0) return;

    const candidateNames = new Set(candidates.map((candidate) => candidate.name));
    hosts = hosts.map((host) => (
      candidateNames.has(host.name) && host.resourceState !== "ready"
        ? { ...host, resourceState: "loading" as const, resourceError: undefined }
        : host
    ));
    emit();
    if (listeners.size === 0) return;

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
              pool,
              profileName: candidate.name,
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
    hosts = hosts.map((host) => {
      const result = byName.get(host.name);
      if (!result || "aborted" in result) return host;

      if ("resources" in result) {
        return {
          ...host,
          state: "up" as const,
          resources: result.resources,
          resourceState: "ready" as const,
          resourceError: undefined,
        };
      }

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

  async function refreshOnce(pool?: ConnectionPool): Promise<void> {
    const profiles = getProfiles();
    hosts = initialHostStatuses(profiles);
    checkedAt = undefined;
    const controller = new AbortController();
    probeAbort = controller;
    emit();

    try {
      if (controller.signal.aborted || listeners.size === 0) return;
      const next = await probeHosts(profiles, {
        signal: controller.signal,
        concurrency: PROBE_CONCURRENCY,
      });
      if (controller.signal.aborted || listeners.size === 0) return;
      hosts = next.map((host) => ({ ...host, resourceState: "loading" as const }));
      emit();
    } catch (error) {
      if (isAbortError(error) || controller.signal.aborted) return;
      hosts = hosts.map((host) => ({ ...host, state: "error" as const, detail: "probe failed" }));
      emit();
    } finally {
      if (probeAbort === controller) probeAbort = null;
    }

    if (controller.signal.aborted || listeners.size === 0) return;
    await refreshResources(pool);
    if (listeners.size === 0) return;
    checkedAt = formatCheckedAt(new Date());
  }

  async function refresh(): Promise<void> {
    if (listeners.size === 0) return;
    refreshing = true;
    try {
      do {
        refreshAgain = false;
        const pool = nextPool;
        nextPool = undefined;
        await refreshOnce(pool);
      } while (refreshAgain && listeners.size > 0);
    } catch {
      hosts = hosts.map((host) => ({ ...host, state: "error" as const, detail: "query failed" }));
      checkedAt = formatCheckedAt(new Date());
    } finally {
      refreshing = false;
      emit();
    }
  }

  function stop(): void {
    probeAbort?.abort();
    metricsAbort?.abort();
    refreshAgain = false;
    nextPool = undefined;
  }

  function refreshNow(pool?: ConnectionPool): void {
    if (refreshing) {
      if (probeAbort?.signal.aborted || metricsAbort?.signal.aborted) {
        refreshAgain = true;
        nextPool = pool;
      }
      return;
    }
    nextPool = pool;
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
      return () => {
        listeners.delete(listener);
        if (listeners.size === 0) stop();
      };
    },
    refreshNow,
    stop,
  };
}

/** Keep the same session monitor when jiti evaluates this module more than once. */
const MONITOR_KEY = Symbol.for("pi-ssh-console.host-monitor.v4");

interface MonitorRegistry {
  readonly sessions: WeakMap<object, HostMonitor>;
  default?: HostMonitor;
}

export function getHostMonitor(owner?: object): HostMonitor {
  const store = globalThis as typeof globalThis & { [key: symbol]: unknown };
  let registry = store[MONITOR_KEY] as MonitorRegistry | undefined;
  if (!registry) {
    registry = { sessions: new WeakMap() };
    store[MONITOR_KEY] = registry;
  }
  if (!owner) {
    registry.default ??= createHostMonitor();
    return registry.default;
  }
  let monitor = registry.sessions.get(owner);
  if (!monitor) {
    monitor = createHostMonitor();
    registry.sessions.set(owner, monitor);
  }
  return monitor;
}