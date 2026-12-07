/**
 * pi SSH Extension
 *
 * Runs commands and moves files on remote hosts over SSH, and can turn a
 * password login into a key login without any external tooling.
 *
 * Tools:
 *   - ssh_setup: Store a host, user and credentials
 *   - ssh_status: List configured hosts, optionally testing a connection
 *   - ssh_profile: List, switch or delete hosts
 *   - ssh_totp: Check local TOTP generation without exposing the code
 *   - ssh_exec: Run a command and return its output and exit code
 *   - ssh_list: List a remote directory over SFTP
 *   - ssh_upload: Copy a file to the remote host
 *   - ssh_download: Copy a file from the remote host
 *   - ssh_keygen: Create an ed25519 key pair in process
 *   - ssh_authorize: Install a key on a host and stop needing the password
 *   - ssh_doctor: Report what the environment can do and what needs fixing
 *   - ssh_tunnel: Open, close and list port forwards, and store named ones
 *
 * Nothing here shells out: ssh2 is a pure JavaScript SSH implementation and
 * keys are generated with Node's own crypto, so Windows, macOS and Linux all
 * work without ssh, ssh-keygen or ssh-copy-id being installed.
 *
 * Data-oriented design:
 *   - All domain data is represented as plain immutable interfaces (types.ts)
 *   - I/O is isolated in the client module (clients/)
 *   - Pure helpers have no sockets in them (keys.ts, known-hosts.ts, formatting/)
 *   - Each tool is a single-responsibility module (tools/)
 */

import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { getConfig, loadConfig } from "./src/config.ts";
import { SshSetupTool } from "./src/tools/ssh-setup.ts";
import { SshStatusTool } from "./src/tools/ssh-status.ts";
import { SshProfileTool } from "./src/tools/ssh-profile.ts";
import { SshTotpTool } from "./src/tools/ssh-totp.ts";
import { SshExecTool } from "./src/tools/ssh-exec.ts";
import { SshListTool } from "./src/tools/ssh-list.ts";
import { SshUploadTool } from "./src/tools/ssh-upload.ts";
import { SshDownloadTool } from "./src/tools/ssh-download.ts";
import { SshKeygenTool } from "./src/tools/ssh-keygen.ts";
import { SshAuthorizeTool } from "./src/tools/ssh-authorize.ts";
import { SshDoctorTool } from "./src/tools/ssh-doctor.ts";
import { SshTunnelTool } from "./src/tools/ssh-tunnel.ts";
import { SessionConnections } from "./src/session-connections.ts";
import { listTunnels, onTunnelsChanged, stopAllTunnels } from "./src/tunnels.ts";
import { renderSshLines, renderTunnelStatus, toCardState } from "./src/ui.ts";
import { getHostMonitor, type HostMonitorSnapshot } from "./src/host-monitor.ts";

interface SessionState {
  readonly connections: SessionConnections;
  statusUi: { setStatus?: (id: string, text: string) => void } | null;
  redraw: (() => void) | null;
  closeStatus: (() => void) | null;
  unsubscribeHosts: (() => void) | null;
  unsubscribeTunnels: () => void;
  unsubscribeConnections: () => void;
  statusClosed: Promise<void> | null;
}

export default function (pi: ExtensionAPI) {
  // Load saved hosts on startup
  loadConfig();
  const sessions = new WeakMap<object, SessionState>();
  const stateFor = (ctx: ExtensionContext): SessionState => {
    const owner = ctx.sessionManager;
    let state = sessions.get(owner);
    if (!state) {
      state = {
        connections: new SessionConnections(),
        statusUi: null,
        redraw: null,
        closeStatus: null,
        unsubscribeHosts: null,
        unsubscribeTunnels: () => {},
        unsubscribeConnections: () => {},
        statusClosed: null,
      };
      const current = state;
      current.unsubscribeTunnels = onTunnelsChanged((tunnels) => {
        current.statusUi?.setStatus?.("pi-ssh", renderTunnelStatus(tunnels));
        current.redraw?.();
      });
      current.unsubscribeConnections = current.connections.onChange(() => {
        current.redraw?.();
      });
      sessions.set(owner, state);
    }
    return state;
  };
  const connectionsFor = (ctx: ExtensionContext): SessionConnections => stateFor(ctx).connections;

  // Register all tools
  pi.registerTool({
    ...SshSetupTool,
    execute: (id, params, signal, _onUpdate, ctx) =>
      SshSetupTool.execute(id, params, signal!, ctx),
  });
  pi.registerTool<typeof SshStatusTool.parameters, unknown>({
    ...SshStatusTool,
    execute: (id, params, signal, _onUpdate, ctx) => SshStatusTool.execute(id, params, signal!, connectionsFor(ctx)),
  });
  pi.registerTool({
    ...SshProfileTool,
    execute: (id, params, signal, _onUpdate, ctx) =>
      SshProfileTool.execute(id, params, signal!, ctx),
  });
  pi.registerTool({
    ...SshTotpTool,
    execute: async (id, params, signal) => SshTotpTool.execute(id, params, signal!),
  });
  pi.registerTool({
    ...SshExecTool,
    execute: (id, params, signal, _onUpdate, ctx) => SshExecTool.execute(id, params, signal!, connectionsFor(ctx)),
  });
  pi.registerTool({
    ...SshListTool,
    execute: (id, params, signal, _onUpdate, ctx) => SshListTool.execute(id, params, signal!, connectionsFor(ctx)),
  });
  pi.registerTool({
    ...SshUploadTool,
    execute: (id, params, signal, _onUpdate, ctx) => SshUploadTool.execute(id, params, signal!, connectionsFor(ctx)),
  });
  pi.registerTool({
    ...SshDownloadTool,
    execute: (id, params, signal, _onUpdate, ctx) => SshDownloadTool.execute(id, params, signal!, connectionsFor(ctx)),
  });
  pi.registerTool(SshKeygenTool);
  pi.registerTool(SshAuthorizeTool);
  pi.registerTool(SshDoctorTool);
  pi.registerTool({
    ...SshTunnelTool,
    execute: (id, params, signal, _onUpdate, ctx) =>
      SshTunnelTool.execute(id, params, signal!, connectionsFor(ctx)),
  });

  pi.on("session_start", async (_event, ctx) => {
    const state = stateFor(ctx);
    if (!ctx.hasUI) return;
    state.statusUi = ctx.ui;
    ctx.ui.setWidget?.("pi-ssh", undefined);
    ctx.ui.setStatus?.("pi-ssh", renderTunnelStatus(listTunnels()));
  });

  pi.on("session_shutdown", async (_event, ctx) => {
    const state = sessions.get(ctx.sessionManager);
    try {
      state?.unsubscribeHosts?.();
      if (state) state.unsubscribeHosts = null;
      state?.closeStatus?.();
      state?.unsubscribeTunnels();
      state?.unsubscribeConnections();
      state?.statusUi?.setStatus?.("pi-ssh", "");
    } finally {
      if (state) {
        state.statusUi = null;
        state.connections.close();
        sessions.delete(ctx.sessionManager);
      }
      await stopAllTunnels();
    }
  });

  pi.registerCommand("ssh-status", {
    description: "Show SSH host, session connection and tunnel status",
    handler: async (_args, ctx) => {
      if (!ctx.hasUI || ctx.mode !== "tui") {
        ctx.ui.notify("SSH status needs an interactive session. Use the ssh_status tool instead.", "warning");
        return;
      }
      const state = stateFor(ctx);
      const { Key, matchesKey, wrapTextWithAnsi } = await import("@earendil-works/pi-tui");
      while (state.statusClosed) {
        if (!state.closeStatus) {
          ctx.ui.notify("SSH status is opening; try again shortly.", "info");
          return;
        }
        const previous = state.statusClosed;
        state.closeStatus();
        await previous;
      }

      const monitor = getHostMonitor(ctx.sessionManager);
      const connections = state.connections;
      let hosts: HostMonitorSnapshot = { hosts: [], activeProfile: null, busy: false };
      let resolveClosed: () => void = () => {};
      let countdownTimer: ReturnType<typeof setInterval> | null = null;
      state.statusClosed = new Promise<void>((resolve) => { resolveClosed = resolve; });
      try {
        countdownTimer = setInterval(() => state.redraw?.(), 1000);
        countdownTimer.unref?.();
        state.unsubscribeHosts = monitor.subscribe((next) => {
          hosts = next;
          state.redraw?.();
        });
        const snapshot = () => ({
          ...hosts,
          connections: connections.snapshot(),
          tunnels: listTunnels(),
        });
        await ctx.ui.custom<void>((tui, _theme, _keybindings, done) => {
          state.redraw = () => tui.requestRender();
          state.closeStatus = () => done();
          pi.events.emit("pi-web/v1/claim-ui", {
            entry: "./src/web-card.ts",
            placement: "panel",
            props: () => toCardState(snapshot()),
            onMessage: (message: unknown) => {
              if (message && typeof message === "object" && "type" in message && message.type === "refresh") {
                monitor.refreshNow(connections);
              }
            },
          });
          monitor.refreshNow(connections);
          return {
            render: (width: number) => [
              "SSH Status",
              "",
              ...(hosts.hosts.length === 0 && !hosts.busy
                ? ["No SSH hosts configured. Use ssh_setup to add one.", ...renderSshLines(snapshot())]
                : renderSshLines(snapshot())),
              "",
              hosts.busy ? "Checking hosts..." : "Press r to refresh · Esc to close",
            ].flatMap((line) => wrapTextWithAnsi(line, Math.max(1, width))),
            handleInput: (data: string) => {
              if (matchesKey(data, Key.escape)) done();
              else if (data === "r" || data === "R") monitor.refreshNow(connections);
            },
            invalidate: () => {},
          };
        });
      } finally {
        if (countdownTimer) clearInterval(countdownTimer);
        state.unsubscribeHosts?.();
        state.unsubscribeHosts = null;
        state.redraw = null;
        state.closeStatus = null;
        state.statusClosed = null;
        resolveClosed();
      }
    },
  });

  // Run something on the active host without spelling out the tool call
  pi.registerCommand("ssh", {
    description: "Run a command on the active SSH host",
    handler: async (args, ctx) => {
      if (!getConfig()) {
        ctx.ui.notify("No SSH host configured. Use the ssh_setup tool first.", "error");
        return;
      }

      const command = args.trim();
      if (!command) {
        ctx.ui.notify("Usage: /ssh <command to run on the remote host>", "info");
        return;
      }

      pi.sendUserMessage(
        `Run this on the active SSH host with ssh_exec and show me the output: ${command}`,
        { deliverAs: "steer" },
      );
      ctx.ui.notify("Running on the remote host...", "info");
    },
  });

  // The one-time setup people forget until they are typing a password again
  pi.registerCommand("ssh-key", {
    description: "Set up passwordless login for the active SSH host",
    handler: async (_args, ctx) => {
      if (!getConfig()) {
        ctx.ui.notify("No SSH host configured. Use the ssh_setup tool first.", "error");
        return;
      }

      pi.sendUserMessage(
        "Use ssh_authorize on the active SSH profile to generate a key, install it on the host and verify that a key-only login works. Tell me the fingerprint and whether the verification succeeded.",
        { deliverAs: "steer" },
      );
      ctx.ui.notify("Setting up key-based login...", "info");
    },
  });
}
