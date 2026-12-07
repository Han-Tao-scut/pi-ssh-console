// Pi Web loads this file directly after stripping types. Keep it self-contained.

type HostState =
  | "checking"
  | "up"
  | "via-jump"
  | "timeout"
  | "refused"
  | "dns-error"
  | "unreachable"
  | "invalid"
  | "error";

type Host = {
  name: string;
  user: string;
  host: string;
  port: number | "?";
  address?: string;
  active: boolean;
  auth: string;
  hostKeyOff: boolean;
  jump?: string;
  state: HostState;
  detail?: string;
  latency?: string;
  resourceState?: "loading" | "ready" | "error";
  resourceError?: string;
  resources?: {
    cpuThreads: number;
    cpuPercent: number;
    memoryTotal: string;
    memoryUsedPercent: number;
  };
};

type Tunnel = {
  profile: string;
  name: string;
  kind: "local" | "remote";
  listenAddress: string;
  destHost: string;
  destPort: number;
  connections: number;
  expiresAt?: string;
};

type ConnectionClient = {
  activity: "idle" | "active" | "held";
  idleDeadlineAt?: number;
};

type Connection = {
  profile: string;
  user: string;
  host: string;
  port: number | "?";
  count: number;
  clients: ConnectionClient[];
};

type State = {
  hosts: Host[];
  connections: Connection[];
  tunnels: Tunnel[];
  busy: boolean;
  checkedAt?: string;
  error?: string;
};

type Card = {
  el: HTMLElement;
  props: State | undefined;
  send(message: unknown): boolean;
  cancel(): boolean;
};

type CardHandle = {
  update(next: Card): void;
  dispose(): void;
};

const CSS = `
:root { --ssh-card-mono: ui-monospace, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", var(--font-mono); }
.ssh-card { box-sizing: border-box; width: 100%; max-width: 960px; margin: 0 auto; padding: 16px; color: var(--text, #1f2328); font: inherit; font-size: 13px; line-height: 1.5; -webkit-font-smoothing: antialiased; }
.ssh-card *, .ssh-card *::before, .ssh-card *::after { box-sizing: border-box; }

/* Toolbar */
.toolbar { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px 16px; flex-wrap: wrap; }
.heading { flex: 1 1 240px; min-width: 0; }
.title { margin: 0; color: var(--text, #1f2328); font-size: 16px; line-height: 1.3; font-weight: 600; letter-spacing: -0.01em; }
.summary { display: flex; align-items: center; gap: 8px; min-height: 18px; margin: 4px 0 0; color: var(--text-muted, #57606a); font-size: 12px; line-height: 1.5; }
.summary-text { min-width: 0; overflow-wrap: anywhere; }
.summary-dot { flex: none; width: 7px; height: 7px; border-radius: 50%; background: var(--text-dim, #8c959f); }
.ssh-card.busy .summary-dot { background: var(--accent, #0969da); animation: ssh-card-pulse 1.15s ease-in-out infinite; }
.actions { display: flex; align-items: center; gap: 8px; flex: none; }
.button { font: inherit; font-size: 12.5px; line-height: 1.2; padding: 6px 14px; border: 1px solid var(--border, #d0d7de); border-radius: 8px; background: var(--bg-panel, #fff); color: var(--text, #1f2328); cursor: pointer; transition: background 140ms ease, border-color 140ms ease, opacity 140ms ease; }
.button:hover:not(:disabled) { background: var(--bg-hover, #f3f4f6); }
.button:focus-visible { outline: 2px solid var(--accent, #0969da); outline-offset: 1px; }
.button.primary { border-color: var(--accent, #0969da); background: var(--accent, #0969da); color: var(--accent-contrast, #fff); }
.button.primary:hover:not(:disabled) { background: var(--accent-hover, var(--accent, #0969da)); }
.button:disabled { opacity: 0.45; cursor: default; }

/* Sections */
.sections { display: flex; flex-direction: column; gap: 16px; margin-top: 16px; }
.section { overflow: hidden; border: 1px solid var(--border, #d0d7de); border-radius: 10px; background: var(--bg-panel, #fff); }
.section-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 14px; border-bottom: 1px solid var(--border, #d0d7de); }
.section-title { margin: 0; color: var(--text, #1f2328); font-size: 13px; line-height: 1.3; font-weight: 600; }
.count { min-width: 24px; padding: 0 7px; border-radius: 999px; background: var(--bg-subtle, var(--bg-hover, #f6f8fa)); color: var(--text-muted, #57606a); font-size: 11px; line-height: 18px; text-align: center; font-variant-numeric: tabular-nums; }

/* Hosts */
.host-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)); gap: 10px; padding: 12px; }
.host-card { display: flex; flex-direction: column; gap: 8px; min-width: 0; padding: 12px 14px; border: 1px solid var(--border, #d0d7de); border-radius: 10px; background: var(--bg-subtle, var(--bg-hover, #f6f8fa)); }
.host-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-width: 0; }
.host-identity { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
.host-name { min-width: 0; color: var(--text, #1f2328); font-size: 14px; line-height: 1.3; font-weight: 600; letter-spacing: -0.01em; overflow-wrap: anywhere; }
.badge { flex: none; padding: 0 7px; border-radius: 999px; font-size: 10.5px; line-height: 18px; font-weight: 600; white-space: nowrap; }
.badge.active { color: var(--accent, #0969da); background: rgba(9, 105, 218, 0.08); }
.badge.jump { max-width: 100%; white-space: normal; color: var(--text-muted, #57606a); background: var(--bg-panel, #fff); box-shadow: inset 0 0 0 1px var(--border, #d0d7de); overflow-wrap: anywhere; }
.host-state { display: inline-flex; align-items: center; gap: 6px; flex: none; color: var(--state-color, var(--text-muted, #57606a)); font-size: 11.5px; line-height: 1.4; font-weight: 600; white-space: nowrap; }
.host-state.online { --state-color: var(--success, #1a7f37); }
.host-state.checking { --state-color: var(--warning, #9a6700); }
.host-state.failed { --state-color: var(--danger, #cf222e); }
.state-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.host-state.checking .state-dot { animation: ssh-card-pulse 1.15s ease-in-out infinite; }
.host-endpoint { margin: 0; color: var(--text, #1f2328); font-family: var(--ssh-card-mono); font-size: 12.5px; line-height: 1.5; overflow-wrap: anywhere; }
.host-meta { display: flex; flex-wrap: wrap; gap: 2px 0; margin: 0; padding: 0; list-style: none; color: var(--text-muted, #57606a); font-size: 12px; line-height: 1.5; }
.host-meta li { display: inline-flex; gap: 5px; min-width: 0; }
.host-meta li + li::before { content: "·"; margin: 0 7px 0 5px; color: var(--text-dim, #8c959f); }
.meta-label { flex: none; color: var(--text-dim, #8c959f); }
.meta-value { min-width: 0; overflow-wrap: anywhere; }
.meta-value.mono { font-family: var(--ssh-card-mono); font-size: 11.5px; }
.warning-note { padding: 4px 0 4px 10px; border-left: 2px solid var(--warning, #9a6700); color: var(--warning, #9a6700); font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; }
.host-detail { margin: 0; color: var(--danger, #cf222e); font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; }

/* Resources: anchored to the card bottom so meters line up across a row */
.resources { display: flex; flex-direction: column; gap: 10px; margin-top: auto; padding-top: 10px; border-top: 1px solid var(--border, #d0d7de); }
.metrics { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.metric { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.metric-head { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
.metric-label { color: var(--text-muted, #57606a); font-size: 11.5px; line-height: 1.4; font-weight: 500; }
.metric-value { color: var(--text, #1f2328); font-size: 15px; line-height: 1.2; font-weight: 600; letter-spacing: -0.01em; font-variant-numeric: tabular-nums; }
.metric-value.warning { color: var(--warning, #9a6700); }
.metric-value.danger { color: var(--danger, #cf222e); }
.metric-note { color: var(--text-muted, #57606a); font-size: 11.5px; line-height: 1.4; overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.meter { overflow: hidden; height: 4px; border-radius: 999px; background: var(--border, #d0d7de); }
.meter-fill { display: block; height: 100%; border-radius: inherit; background: var(--accent, #0969da); }
.meter-fill.warning { background: var(--warning, #9a6700); }
.meter-fill.danger { background: var(--danger, #cf222e); }
.resource-message { color: var(--text-muted, #57606a); font-size: 12px; line-height: 1.5; }
.resource-loading { display: flex; align-items: center; gap: 8px; }
.resource-loading .summary-dot { background: var(--accent, #0969da); animation: ssh-card-pulse 1.15s ease-in-out infinite; }
.resource-error { color: var(--warning, #9a6700); font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; }
.resource-error strong { display: block; font-weight: 600; }
.resource-error span { color: var(--text-muted, #57606a); }
.empty { padding: 20px 16px; color: var(--text-muted, #57606a); font-size: 12px; line-height: 1.5; text-align: center; }
.empty-title { margin: 0; color: var(--text, #1f2328); font-size: 13px; line-height: 1.4; font-weight: 600; }
.empty-copy { margin: 2px 0 0; }

/* Connections: one row per profile, status on the right */
.connection-list { display: flex; flex-direction: column; margin: 0; padding: 4px 8px; list-style: none; }
.connection { display: flex; flex-direction: row; align-items: center; justify-content: space-between; gap: 8px 16px; flex-wrap: wrap; min-width: 0; padding: 10px 10px; }
.connection + .connection { border-top: 1px solid var(--border, #d0d7de); }
.connection-identity { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.connection-head { display: flex; align-items: center; gap: 8px; min-width: 0; }
.connection-profile { min-width: 0; color: var(--text, #1f2328); font-size: 13px; line-height: 1.4; font-weight: 600; overflow-wrap: anywhere; }
.connection-count { flex: none; padding: 0 7px; border-radius: 999px; background: rgba(9, 105, 218, 0.08); color: var(--accent, #0969da); font-size: 10.5px; line-height: 18px; font-weight: 600; font-variant-numeric: tabular-nums; }
.connection-endpoint { color: var(--text-muted, #57606a); font-family: var(--ssh-card-mono); font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; }
.connection-meta { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 6px; margin-left: auto; }
.connection-state { min-width: 64px; padding: 1px 9px; border: 1px solid var(--border, #d0d7de); border-radius: 999px; background: var(--bg-subtle, #f6f8fa); color: var(--text-muted, #57606a); font-size: 11.5px; line-height: 18px; text-align: center; font-weight: 500; font-variant-numeric: tabular-nums; }
.connection-state.idle { border-color: rgba(154, 101, 0, 0.35); background: rgba(154, 101, 0, 0.08); color: var(--warning, #9a6700); }

/* Tunnels */
.tunnel-list { display: flex; flex-direction: column; margin: 0; padding: 4px 8px; list-style: none; }
.tunnel { display: flex; flex-direction: column; gap: 4px; min-width: 0; padding: 10px; }
.tunnel + .tunnel { border-top: 1px solid var(--border, #d0d7de); }
.tunnel-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.tunnel-identity { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; min-width: 0; }
.tunnel-name { color: var(--text, #1f2328); font-size: 13px; line-height: 1.4; font-weight: 600; overflow-wrap: anywhere; }
.tunnel-profile { color: var(--text-muted, #57606a); font-size: 12px; line-height: 1.4; overflow-wrap: anywhere; }
.kind { flex: none; padding: 0 7px; border-radius: 999px; background: var(--bg-subtle, #f6f8fa); box-shadow: inset 0 0 0 1px var(--border, #d0d7de); color: var(--text-muted, #57606a); font-size: 10.5px; line-height: 18px; font-weight: 600; }
.tunnel-route { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; color: var(--text-muted, #57606a); font-size: 12px; line-height: 1.5; }
.tunnel-route code { color: var(--text, #1f2328); font-family: var(--ssh-card-mono); font-size: 12px; overflow-wrap: anywhere; }
.route-arrow { color: var(--text-dim, #8c959f); }
.tunnel-meta { display: flex; flex-wrap: wrap; gap: 4px 12px; color: var(--text-muted, #57606a); font-size: 11.5px; line-height: 1.5; }

@keyframes ssh-card-pulse { 0%, 100% { opacity: 0.35; } 50% { opacity: 1; } }
@media (max-width: 480px) {
  .ssh-card { padding: 12px; }
  .heading, .actions { flex-basis: 100%; }
  .actions .button { flex: 1; padding: 8px 12px; }
  .host-grid { grid-template-columns: minmax(0, 1fr); padding: 10px; }
  .connection { align-items: flex-start; }
  .connection-meta { margin-left: 0; justify-content: flex-start; }
}
@media (max-width: 380px) {
  .metrics { grid-template-columns: minmax(0, 1fr); }
}
@media (prefers-reduced-motion: reduce) {
  .ssh-card *, .ssh-card *::before, .ssh-card *::after { animation: none !important; transition: none !important; }
}
`;

function node<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function textValue(value: string, missing: string): string {
  return value.trim() ? value : missing;
}

function bracketHost(host: string): string {
  if (host.includes(":") && !host.startsWith("[")) return `[${host}]`;
  return host;
}

function portLabel(port: number | "?"): string {
  if (port === "?") return "?";
  return Number.isInteger(port) ? String(port) : "?";
}

function endpoint(user: string, host: string, port: number | "?"): string {
  const shownHost = bracketHost(textValue(host, "?"));
  const shownUser = textValue(user, "?");
  return `${shownUser}@${shownHost}:${portLabel(port)}`;
}

function destination(host: string, port: number): string {
  const shownHost = bracketHost(textValue(host, "?"));
  return `${shownHost}:${portLabel(port)}`;
}

function stateLabel(state: HostState): string {
  switch (state) {
    case "checking":
      return "Checking";
    case "up":
      return "Reachable";
    case "via-jump":
      return "Via jump host";
    case "timeout":
      return "Timed out";
    case "refused":
      return "Refused";
    case "dns-error":
      return "DNS failed";
    case "unreachable":
      return "Unreachable";
    case "invalid":
      return "Invalid config";
    case "error":
      return "Check failed";
  }
}

function stateTone(state: HostState): "online" | "checking" | "failed" {
  if (state === "up") return "online";
  if (state === "checking") return "checking";
  if (state === "via-jump") return "online";
  return "failed";
}

function summaryText(state: State | undefined): string {
  if (!state) return "Loading SSH status...";
  if (state.error) return "Status is too large to display";

  const total = state.hosts.length;
  let summary = "No SSH hosts configured";
  if (total > 0) {
    const checking = state.hosts.filter((host) => host.state === "checking").length;
    const online = state.hosts.filter(
      (host) => host.state === "up" || host.state === "via-jump",
    ).length;
    const failed = total - online - checking;
    const parts = [`${online}/${total} reachable`];
    if (checking > 0) parts.push(`${checking} checking`);
    if (failed > 0) parts.push(`${failed} failed`);
    summary = parts.join(" · ");
  }

  const parts = [summary];
  if (state.busy) parts.push("Refreshing");
  if (state.checkedAt) parts.push(`Updated ${state.checkedAt}`);
  else if (!state.busy && total > 0) parts.push("Waiting for first check");
  return parts.join(" · ");
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}

function usageTone(value: number): "normal" | "warning" | "danger" {
  if (value >= 90) return "danger";
  if (value >= 70) return "warning";
  return "normal";
}

function percentLabel(value: number): string {
  return `${Math.round(clampPercent(value))}%`;
}

function connectionLabel(count: number): string {
  const safe = Number.isFinite(count) ? Math.max(0, Math.round(count)) : 0;
  return `${safe} ${safe === 1 ? "connection" : "connections"}`;
}

function countdownLabel(deadlineAt: number, now = Date.now()): string {
  const remaining = Math.max(0, Math.ceil((deadlineAt - now) / 1000));
  if (remaining === 0) return "closing…";
  const minutes = Math.floor(remaining / 60);
  return `idle ${minutes}:${String(remaining % 60).padStart(2, "0")}`;
}

function updateCountdowns(root: HTMLElement, now = Date.now()): void {
  for (const element of root.querySelectorAll<HTMLElement>("[data-idle-deadline]")) {
    const deadline = Number(element.dataset.idleDeadline);
    if (!Number.isFinite(deadline)) continue;
    element.textContent = countdownLabel(deadline, now);
  }
}

function expiryLabel(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function metaItem(label: string, value: string, mono = false): HTMLLIElement {
  const item = node("li");
  item.append(
    node("span", "meta-label", label),
    node("span", mono ? "meta-value mono" : "meta-value", value),
  );
  return item;
}

function metric(
  label: string,
  value: number,
  note: string,
  accessibleLabel: string,
): HTMLElement {
  const tone = usageTone(value);
  const safeValue = clampPercent(value);
  const box = node("div", "metric");
  const head = node("div", "metric-head");
  const valueText = percentLabel(value);
  const valueNode = node("span", tone === "normal" ? "metric-value" : `metric-value ${tone}`, valueText);
  head.append(node("span", "metric-label", label), valueNode);

  const meter = node("div", "meter");
  meter.setAttribute("role", "progressbar");
  meter.setAttribute("aria-label", accessibleLabel);
  meter.setAttribute("aria-valuemin", "0");
  meter.setAttribute("aria-valuemax", "100");
  meter.setAttribute("aria-valuenow", String(Math.round(safeValue)));
  meter.setAttribute("aria-valuetext", valueText);
  const fill = node("span", tone === "normal" ? "meter-fill" : `meter-fill ${tone}`);
  fill.style.width = `${safeValue}%`;
  meter.append(fill);

  box.append(head, meter, node("span", "metric-note", note));
  return box;
}

function resourceBlock(host: Host): HTMLElement | null {
  if (host.resourceState === "error" || (host.resourceState === "ready" && !host.resources)) {
    const box = node("div", "resources");
    const error = node("div", "resource-error");
    error.append(
      node("strong", undefined, "Resource collection failed"),
      node("span", undefined, textValue(host.resourceError ?? "", "No reason reported.")),
    );
    box.append(error);
    return box;
  }

  if (host.state !== "up" && host.state !== "via-jump") return null;

  const box = node("div", "resources");
  if (host.resourceState === "loading") {
    const loading = node("div", "resource-message resource-loading");
    const dot = node("span", "summary-dot");
    dot.setAttribute("aria-hidden", "true");
    loading.append(dot, node("span", undefined, "Collecting CPU and memory..."));
    box.append(loading);
    return box;
  }

  if (!host.resources) return null;

  const resources = host.resources;
  const threads = Number.isFinite(resources.cpuThreads)
    ? Math.max(0, Math.round(resources.cpuThreads))
    : 0;
  const metrics = node("div", "metrics");
  metrics.append(
    metric("CPU", resources.cpuPercent, `${threads} ${threads === 1 ? "thread" : "threads"}`, "CPU usage"),
    metric("Memory", resources.memoryUsedPercent, `${textValue(resources.memoryTotal, "?")} total`, "Memory usage"),
  );
  box.append(metrics);
  return box;
}

function hostCard(host: Host): HTMLElement {
  const card = node("article", "host-card");
  card.setAttribute("aria-label", `${textValue(host.name, "Unnamed host")} SSH host`);

  const head = node("div", "host-head");
  const identity = node("div", "host-identity");
  identity.append(node("span", "host-name", textValue(host.name, "Unnamed host")));
  if (host.active) identity.append(node("span", "badge active", "Active"));
  if (host.jump) identity.append(node("span", "badge jump", `Jump on ${host.jump}`));
  const tone = stateTone(host.state);
  const state = node("span", `host-state ${tone}`);
  const stateDot = node("span", "state-dot");
  stateDot.setAttribute("aria-hidden", "true");
  state.append(stateDot, node("span", undefined, stateLabel(host.state)));
  head.append(identity, state);

  const address = endpoint(host.user, host.host, host.port);
  const endpointNode = node("p", "host-endpoint", address);
  endpointNode.setAttribute("aria-label", `Address ${address}`);

  const meta = node("ul", "host-meta");
  meta.append(metaItem("Auth", textValue(host.auth, "unknown")));
  if (host.latency) meta.append(metaItem("Latency", host.latency, true));
  if (host.address && host.address !== host.host) {
    meta.append(metaItem("Resolved", host.address, true));
  }

  card.append(head, endpointNode, meta);
  if (host.state === "via-jump" && host.detail && !host.jump) {
    // Compatibility for status cards produced before jump became its own field.
    meta.append(metaItem("Via", host.detail, true));
  } else if (host.detail && host.detail !== host.jump) {
    card.append(node("p", "host-detail", host.detail));
  }
  if (host.hostKeyOff) {
    card.append(node("div", "warning-note", "Host key verification is off."));
  }
  const resources = resourceBlock(host);
  if (resources) card.append(resources);
  return card;
}

function emptyState(title: string, copy?: string): HTMLElement {
  const empty = node("div", "empty");
  empty.append(node("p", "empty-title", title));
  if (copy) empty.append(node("p", "empty-copy", copy));
  return empty;
}

function connectionItem(connection: Connection): HTMLLIElement {
  const item = node("li", "connection");
  const identity = node("div", "connection-identity");
  const head = node("div", "connection-head");
  head.append(node("span", "connection-profile", textValue(connection.profile, "unnamed")));
  if (connection.count > 1) {
    const count = node("span", "connection-count", `×${connection.count}`);
    count.setAttribute("aria-label", connectionLabel(connection.count));
    head.append(count);
  }

  const address = endpoint(connection.user, connection.host, connection.port);
  const endpointNode = node("code", "connection-endpoint", address);
  endpointNode.setAttribute("aria-label", `Connected to ${address}`);
  identity.append(head, endpointNode);

  const status = node("div", "connection-meta");
  for (const client of connection.clients) {
    if (client.activity === "idle" && typeof client.idleDeadlineAt === "number") {
      const countdown = node("span", "connection-state idle", countdownLabel(client.idleDeadlineAt));
      countdown.dataset.idleDeadline = String(client.idleDeadlineAt);
      countdown.title = "Time until this idle connection is closed";
      status.append(countdown);
    } else {
      status.append(node("span", "connection-state", client.activity === "active" ? "in use" : "held"));
    }
  }
  item.append(identity);
  if (status.childElementCount > 0) item.append(status);
  return item;
}

function tunnelItem(tunnel: Tunnel): HTMLLIElement {
  const item = node("li", "tunnel");
  const head = node("div", "tunnel-head");
  const identity = node("div", "tunnel-identity");
  identity.append(
    node("span", "tunnel-name", textValue(tunnel.name, "Unnamed tunnel")),
    node("span", "tunnel-profile", textValue(tunnel.profile, "unknown profile")),
  );
  head.append(identity, node("span", "kind", tunnel.kind === "local" ? "Local" : "Remote"));

  const route = node("div", "tunnel-route");
  const arrow = node("span", "route-arrow", tunnel.kind === "local" ? "→" : "←");
  arrow.setAttribute("aria-hidden", "true");
  route.append(
    node("code", undefined, textValue(tunnel.listenAddress, "?")),
    arrow,
    node("code", undefined, destination(tunnel.destHost, tunnel.destPort)),
  );

  const details = node("div", "tunnel-meta");
  details.append(node("span", undefined, connectionLabel(tunnel.connections)));
  if (tunnel.expiresAt) details.append(node("span", undefined, `Expires ${expiryLabel(tunnel.expiresAt)}`));

  item.append(head, route, details);
  return item;
}

export default function webCard(initial: Card): CardHandle {
  let card = initial;
  let mounted: HTMLElement | null = null;

  const style = node("style");
  style.textContent = CSS;
  document.head.append(style);

  const root = node("div", "ssh-card");
  root.setAttribute("aria-busy", "false");
  const countdownTimer = setInterval(() => updateCountdowns(root), 1000);

  const toolbar = node("div", "toolbar");
  const heading = node("div", "heading");
  const title = node("h1", "title", "SSH console");
  const summary = node("p", "summary");
  summary.setAttribute("role", "status");
  summary.setAttribute("aria-live", "polite");
  summary.setAttribute("aria-atomic", "true");
  const summaryDot = node("span", "summary-dot");
  summaryDot.setAttribute("aria-hidden", "true");
  const summaryLabel = node("span", "summary-text");
  summary.append(summaryDot, summaryLabel);
  heading.append(title, summary);

  const actions = node("div", "actions");
  const refreshButton = node("button", "button primary", "Refresh");
  refreshButton.type = "button";
  const closeButton = node("button", "button", "Close");
  closeButton.type = "button";
  actions.append(refreshButton, closeButton);
  toolbar.append(heading, actions);

  const hostsSection = node("section", "section");
  hostsSection.setAttribute("aria-label", "SSH hosts");
  const hostsHead = node("div", "section-head");
  const hostsTitle = node("h2", "section-title", "Hosts");
  const hostsCount = node("span", "count");
  hostsHead.append(hostsTitle, hostsCount);
  const hostsBody = node("div");
  hostsSection.append(hostsHead, hostsBody);

  const connectionsSection = node("section", "section");
  connectionsSection.setAttribute("aria-label", "SSH session connections");
  const connectionsHead = node("div", "section-head");
  const connectionsTitle = node("h2", "section-title", "Connections");
  const connectionsCount = node("span", "count");
  connectionsHead.append(connectionsTitle, connectionsCount);
  const connectionsBody = node("div");
  connectionsSection.append(connectionsHead, connectionsBody);

  const tunnelsSection = node("section", "section");
  tunnelsSection.setAttribute("aria-label", "SSH tunnels");
  const tunnelsHead = node("div", "section-head");
  const tunnelsTitle = node("h2", "section-title", "Tunnels");
  const tunnelsCount = node("span", "count");
  tunnelsHead.append(tunnelsTitle, tunnelsCount);
  const tunnelsBody = node("div");
  tunnelsSection.append(tunnelsHead, tunnelsBody);

  const sections = node("div", "sections");
  sections.append(hostsSection, connectionsSection, tunnelsSection);
  root.append(toolbar, sections);

  refreshButton.addEventListener("click", () => {
    if (!card.props?.busy) card.send({ type: "refresh" });
  });
  closeButton.addEventListener("click", () => {
    card.cancel();
  });

  function attach() {
    if (mounted === card.el) return;
    card.el.replaceChildren(root);
    mounted = card.el;
  }

  function renderHosts(state: State | undefined) {
    hostsBody.replaceChildren();
    if (!state) {
      hostsBody.className = "";
      hostsCount.textContent = "";
      hostsCount.removeAttribute("aria-label");
      hostsBody.append(emptyState("Loading SSH status...", "Hosts will appear as soon as they are read."));
      return;
    }

    if (state.error) {
      hostsBody.className = "";
      hostsCount.textContent = "";
      hostsCount.removeAttribute("aria-label");
      hostsBody.append(emptyState("Status unavailable", state.error));
      return;
    }
    hostsCount.textContent = String(state.hosts.length);
    hostsCount.setAttribute("aria-label", `${state.hosts.length} ${state.hosts.length === 1 ? "host" : "hosts"}`);
    if (state.hosts.length === 0) {
      hostsBody.className = "";
      hostsBody.append(emptyState("No SSH hosts configured.", "Use the ssh_setup tool to add a host."));
      return;
    }

    hostsBody.className = "host-grid";
    for (const host of state.hosts) hostsBody.append(hostCard(host));
  }

  function renderConnections(state: State | undefined) {
    connectionsBody.replaceChildren();
    if (!state) {
      connectionsBody.className = "";
      connectionsCount.textContent = "";
      connectionsCount.removeAttribute("aria-label");
      connectionsBody.append(emptyState("Loading connections..."));
      return;
    }

    if (state.error) {
      connectionsBody.className = "";
      connectionsCount.textContent = "";
      connectionsCount.removeAttribute("aria-label");
      connectionsBody.append(emptyState("Connection details unavailable."));
      return;
    }

    const connections = state.connections ?? [];
    const total = connections.reduce((sum, connection) => sum + connection.count, 0);
    connectionsCount.textContent = String(total);
    connectionsCount.setAttribute(
      "aria-label",
      `${total} active ${total === 1 ? "connection" : "connections"}`,
    );
    if (connections.length === 0) {
      connectionsBody.className = "";
      connectionsBody.append(emptyState(
        "No SSH connections are open.",
        "Connections created in this session will appear here.",
      ));
      return;
    }

    const list = node("ul", "connection-list");
    for (const connection of connections) list.append(connectionItem(connection));
    connectionsBody.className = "";
    connectionsBody.append(list);
  }

  function renderTunnels(state: State | undefined) {
    tunnelsBody.replaceChildren();
    if (!state) {
      tunnelsBody.className = "";
      tunnelsCount.textContent = "";
      tunnelsCount.removeAttribute("aria-label");
      tunnelsBody.append(emptyState("Loading tunnels..."));
      return;
    }

    if (state.error) {
      tunnelsBody.className = "";
      tunnelsCount.textContent = "";
      tunnelsCount.removeAttribute("aria-label");
      tunnelsBody.append(emptyState("Tunnel details unavailable."));
      return;
    }
    tunnelsCount.textContent = String(state.tunnels.length);
    tunnelsCount.setAttribute("aria-label", `${state.tunnels.length} ${state.tunnels.length === 1 ? "tunnel" : "tunnels"}`);
    if (state.tunnels.length === 0) {
      tunnelsBody.className = "";
      tunnelsBody.append(emptyState("No tunnels are running.", "Open tunnels will stay listed here until they close."));
      return;
    }

    const list = node("ul", "tunnel-list");
    for (const tunnel of state.tunnels) list.append(tunnelItem(tunnel));
    tunnelsBody.className = "";
    tunnelsBody.append(list);
  }

  function render(state: State | undefined) {
    const busy = state?.busy === true;
    root.classList.toggle("busy", busy);
    root.setAttribute("aria-busy", String(busy));
    refreshButton.disabled = busy;
    summaryLabel.textContent = summaryText(state);
    renderHosts(state);
    renderConnections(state);
    renderTunnels(state);
    updateCountdowns(root);
  }

  attach();
  render(card.props);

  return {
    update(next: Card) {
      const refreshFocused = document.activeElement === refreshButton;
      const closeFocused = document.activeElement === closeButton;
      card = next;
      attach();
      render(next.props);
      if (refreshFocused && !refreshButton.disabled) refreshButton.focus();
      else if (closeFocused) closeButton.focus();
    },
    dispose() {
      clearInterval(countdownTimer);
      style.remove();
      root.remove();
      mounted = null;
    },
  };
}