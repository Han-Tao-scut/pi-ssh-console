/** Format SSH status for the terminal and the Pi Web card. */

import { styled } from "./ansi.ts";
import { formatMemory } from "./host-metrics.ts";
import type { HostStatus } from "./host-status.ts";
import { describeAuthMethod, displayValue, formatLatency, renderHostLines } from "./host-status.ts";
import type { SessionConnectionSummary } from "./session-connections.ts";
import type { RunningTunnel } from "./types.ts";

interface TunnelRow {
  readonly identity: string;
  readonly route: string;
  readonly meta: string;
}

interface TunnelWidths {
  readonly identity: number;
  readonly route: number;
}

function tunnelRows(tunnels: ReadonlyArray<RunningTunnel>): TunnelRow[] {
  return tunnels.map((tunnel) => {
    const arrow = tunnel.definition.kind === "local" ? "→" : "←";
    const dest = `${displayValue(tunnel.definition.destHost)}:${tunnel.definition.destPort}`;
    const details: string[] = [];
    if (tunnel.connections > 0) {
      details.push(`${tunnel.connections} ${tunnel.connections === 1 ? "conn" : "conns"}`);
    }
    if (tunnel.expiresAt) details.push(`until ${tunnel.expiresAt.slice(11, 16)}Z`);
    return {
      identity: `${displayValue(tunnel.profile)}/${displayValue(tunnel.name)}`,
      route: `${displayValue(tunnel.listenAddress)} ${arrow} ${dest}`,
      meta: details.join(" · "),
    };
  });
}

function tunnelWidths(rows: ReadonlyArray<TunnelRow>): TunnelWidths {
  return {
    identity: Math.max(...rows.map((row) => row.identity.length)),
    route: Math.max(...rows.map((row) => row.route.length)),
  };
}

function plainTunnelRow(row: TunnelRow, widths: TunnelWidths): string {
  return [
    "●",
    row.identity.padEnd(widths.identity),
    row.route.padEnd(widths.route),
    row.meta,
  ].join("  ").trimEnd();
}

function styledTunnelRow(row: TunnelRow, widths: TunnelWidths): string {
  const identity = `${styled(row.identity, "bold")}${" ".repeat(widths.identity - row.identity.length)}`;
  return [
    styled("●", "bold", "green"),
    identity,
    row.route.padEnd(widths.route),
    row.meta ? styled(row.meta, "dim") : "",
  ].join("  ").trimEnd();
}

/** One styled line per tunnel. */
export function renderTunnelLines(tunnels: ReadonlyArray<RunningTunnel>): string[] {
  const rows = tunnelRows(tunnels);
  if (rows.length === 0) return [];
  const widths = tunnelWidths(rows);
  return rows.map((row) => styledTunnelRow(row, widths));
}

function renderTunnelSection(tunnels: ReadonlyArray<RunningTunnel>): string[] {
  const rows = tunnelRows(tunnels);
  if (rows.length === 0) return [];
  const widths = tunnelWidths(rows);
  const headerPlain = `Tunnels  ● ${rows.length} open`;
  const plainRows = rows.map((row) => plainTunnelRow(row, widths));
  const ruleWidth = Math.min(100, Math.max(headerPlain.length, ...plainRows.map((line) => line.length)));
  const header = [
    styled("Tunnels", "bold"),
    `${styled("●", "bold", "green")} ${styled(`${rows.length} open`, "green")}`,
  ].join("  ");
  return [
    header,
    styled("─".repeat(ruleWidth), "dim"),
    ...rows.map((row) => styledTunnelRow(row, widths)),
  ];
}

/** A single line for the footer, where there is only room for a count. */
export function renderTunnelStatus(tunnels: ReadonlyArray<RunningTunnel>): string {
  if (tunnels.length === 0) return "";
  if (tunnels.length === 1) {
    const [only] = tunnels;
    return `SSH tunnel ${displayValue(only.name)} on ${displayValue(only.listenAddress)}`;
  }
  return `${tunnels.length} SSH tunnels open`;
}

function connectionRows(connections: ReadonlyArray<SessionConnectionSummary>) {
  return connections.map((connection) => ({
    identity: displayValue(connection.profile ?? "") || "unnamed",
    endpoint: `${displayValue(connection.user)}@${displayValue(connection.host)}:${connection.port}`,
    count: connection.count,
    statuses: connection.clients.map(connectionClientLabel).join(" · "),
  }));
}

/** Compact countdown for an idle connection; never negative. */
export function formatConnectionCountdown(deadlineAt: number, now = Date.now()): string {
  const seconds = Math.max(0, Math.ceil((deadlineAt - now) / 1000));
  const minutes = Math.floor(seconds / 60);
  return `${minutes}:${String(seconds % 60).padStart(2, "0")}`;
}

function connectionClientLabel(client: SessionConnectionSummary["clients"][number]): string {
  if (client.activity === "active") return "in use";
  if (client.activity === "held") return "held";
  return client.idleDeadlineAt === undefined
    ? "idle"
    : `idle ${formatConnectionCountdown(client.idleDeadlineAt)}`;
}

/** One line per host with an established connection in this session. */
export function renderConnectionLines(
  connections: ReadonlyArray<SessionConnectionSummary>,
): string[] {
  if (connections.length === 0) return [];
  const rows = connectionRows(connections);
  const identityWidth = Math.max(...rows.map((row) => row.identity.length));
  return rows.map((row) => {
    const count = row.count > 1 ? `  ${styled(`×${row.count}`, "bold")}` : "";
    return `  ${styled("●", "green")} ${styled(row.identity.padEnd(identityWidth), "bold")}${count}  ${row.endpoint}  ${styled(row.statuses, "dim")}`;
  });
}

function renderConnectionSection(connections: ReadonlyArray<SessionConnectionSummary>): string[] {
  if (connections.length === 0) return [];
  const total = connections.reduce((sum, connection) => sum + connection.count, 0);
  const rows = connectionRows(connections);
  const plainRows = rows.map((row) =>
    `  ● ${row.identity}${row.count > 1 ? `  ×${row.count}` : ""}  ${row.endpoint}  ${row.statuses}`,
  );
  const headerPlain = `Connections  ● ${total} open`;
  const ruleWidth = Math.min(100, Math.max(headerPlain.length, ...plainRows.map((line) => line.length)));
  return [
    `${styled("Connections", "bold")}  ${styled("●", "bold", "green")} ${styled(`${total} open`, "green")}`,
    styled("─".repeat(ruleWidth), "dim"),
    ...renderConnectionLines(connections),
  ];
}

export interface SshUiSnapshot {
  readonly hosts: ReadonlyArray<HostStatus>;
  readonly activeProfile: string | null;
  readonly connections?: ReadonlyArray<SessionConnectionSummary>;
  readonly tunnels: ReadonlyArray<RunningTunnel>;
  readonly checkedAt?: string;
  readonly busy?: boolean;
}

/** Only these public fields may cross the Pi Web card boundary. */
export function toCardState(snapshot: SshUiSnapshot) {
  const state = {
    busy: Boolean(snapshot.busy),
    checkedAt: snapshot.checkedAt,
    error: undefined as string | undefined,
    hosts: snapshot.hosts.map((status) => ({
      name: displayValue(status.name) || "(unnamed)",
      user: displayValue(status.profile.user) || "?",
      host: displayValue(status.profile.host) || "?",
      port: Number.isInteger(status.profile.port) && status.profile.port > 0 && status.profile.port <= 65_535
        ? status.profile.port : "?" as const,
      address: status.address ? displayValue(status.address) : undefined,
      active: status.name === snapshot.activeProfile,
      auth: describeAuthMethod(status.profile),
      hostKeyOff: status.profile.strictHostKey === false,
      state: status.state,
      jump: displayValue(status.jumpHost ?? status.profile.jump ?? "") || undefined,
      detail: status.detail ? displayValue(status.detail) : undefined,
      latency: status.latencyMs === undefined ? undefined : formatLatency(status.latencyMs),
      resourceState: status.resourceState,
      resourceError: status.resourceError ? displayValue(status.resourceError) : undefined,
      resources: status.resources ? {
        cpuThreads: status.resources.cpuThreads,
        cpuPercent: status.resources.cpuPercent,
        memoryTotal: formatMemory(status.resources.memoryTotalBytes),
        memoryUsedPercent: status.resources.memoryUsedPercent,
      } : undefined,
    })),
    connections: (snapshot.connections ?? []).map((connection) => ({
      profile: displayValue(connection.profile ?? "") || "unnamed",
      user: displayValue(connection.user) || "?",
      host: displayValue(connection.host) || "?",
      port: Number.isInteger(connection.port) && connection.port > 0 && connection.port <= 65_535
        ? connection.port : "?" as const,
      count: connection.count,
      clients: connection.clients.map((client) => ({
        activity: client.activity,
        ...(client.idleDeadlineAt === undefined ? {} : { idleDeadlineAt: client.idleDeadlineAt }),
      })),
    })),
    tunnels: snapshot.tunnels.map((tunnel) => ({
      profile: displayValue(tunnel.profile),
      name: displayValue(tunnel.name),
      kind: tunnel.definition.kind,
      listenAddress: displayValue(tunnel.listenAddress),
      destHost: displayValue(tunnel.definition.destHost),
      destPort: tunnel.definition.destPort,
      connections: tunnel.connections,
      expiresAt: tunnel.expiresAt,
    })),
  };
  // Pi Web drops props larger than 64 KiB instead of delivering them to the card.
  if (JSON.stringify(state).length > 64 * 1024) {
    return {
      hosts: [],
      connections: [],
      tunnels: [],
      busy: false,
      checkedAt: undefined,
      error: "Status exceeds Pi Web's 64 KiB card limit. Run /ssh-status in the pi terminal to view all hosts.",
    };
  }
  return state;
}

/** Hosts, session connections and tunnels share the terminal view. */
export function renderSshLines(snapshot: SshUiSnapshot): string[] {
  const sections = [
    renderHostLines(snapshot.hosts, snapshot.activeProfile, snapshot.checkedAt),
    renderConnectionSection(snapshot.connections ?? []),
    renderTunnelSection(snapshot.tunnels),
  ].filter((section) => section.length > 0);
  return sections.flatMap((section, index) => index === 0 ? section : ["", ...section]);
}
