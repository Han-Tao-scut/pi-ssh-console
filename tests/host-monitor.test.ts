import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

import { getProfiles, loadConfig, saveProfile } from "../src/config.ts";
import { getHostMonitor, type HostMonitorSnapshot } from "../src/host-monitor.ts";
import { initialHostStatuses } from "../src/host-status.ts";
import { toCardState } from "../src/ui.ts";
import { startTestServer } from "./sshd.ts";

async function waitFor(predicate: () => boolean): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error("Timed out waiting for the SSH status query.");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

test("keeps host monitors separate by session owner", () => {
  const first = {};
  const second = {};
  assert.strictEqual(getHostMonitor(first), getHostMonitor(first));
  assert.notStrictEqual(getHostMonitor(first), getHostMonitor(second));
});

test("queries a real SSH host only on request, shares the query and redacts credentials", async (t) => {
  if (process.platform !== "linux") return t.skip("Linux-only /proc metrics");
  const server = await startTestServer();
  if (!server) return t.skip("no sshd on this machine");

  const home = fs.mkdtempSync(path.join(os.tmpdir(), "pi-ssh-monitor-"));
  const originalHome = process.env.HOME;
  const password = randomBytes(24).toString("hex");
  const passphrase = randomBytes(24).toString("hex");
  let connections = 0;
  const sockets = new Set<net.Socket>();
  const proxy = net.createServer((socket) => {
    connections += 1;
    const remote = net.connect(server.port, "127.0.0.1");
    sockets.add(socket);
    sockets.add(remote);
    socket.on("close", () => sockets.delete(socket));
    remote.on("close", () => sockets.delete(remote));
    socket.on("error", () => remote.destroy());
    remote.on("error", () => socket.destroy());
    socket.pipe(remote).pipe(socket);
  });

  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const port = (proxy.address() as net.AddressInfo).port;
  const monitor = getHostMonitor();
  let unsubscribeFirst: (() => void) | undefined;
  let unsubscribeSecond: (() => void) | undefined;
  try {
    process.env.HOME = home;
    loadConfig();
    saveProfile("local", {
      host: "127.0.0.1",
      port,
      user: server.user,
      privateKeyPath: server.clientKeyPath,
      password,
      passphrase,
      knownHostsFile: path.join(home, "known_hosts"),
      strictHostKey: false,
    });

    let latest: HostMonitorSnapshot | undefined;
    unsubscribeFirst = monitor.subscribe((snapshot) => { latest = snapshot; });
    unsubscribeSecond = monitor.subscribe(() => {});
    assert.strictEqual(monitor, getHostMonitor());
    await new Promise((resolve) => setTimeout(resolve, 1_600));
    assert.strictEqual(connections, 0, "subscribing must not open any connection");

    monitor.refreshNow();
    monitor.refreshNow();
    await waitFor(() => Boolean(latest && !latest.busy && latest.checkedAt));
    assert.strictEqual(connections, 2, "concurrent requests share one probe and one SSH connection");
    assert.strictEqual(latest!.hosts[0].state, "up");
    assert.strictEqual(latest!.hosts[0].resourceState, "ready");
    assert.ok(latest!.hosts[0].resources!.memoryTotalBytes > 0);

    const state = toCardState({ ...latest!, tunnels: [] });
    const serialized = JSON.stringify(state);
    for (const secret of [password, passphrase, server.clientKeyPath, path.join(home, "known_hosts")]) {
      assert.ok(!serialized.includes(secret), "card props must not contain credentials or private paths");
    }
    assert.strictEqual(state.hosts[0].active, true);
    assert.strictEqual(state.hosts[0].auth, "key+password");
    assert.strictEqual(state.hosts[0].resources?.cpuThreads, latest!.hosts[0].resources!.cpuThreads);

    monitor.refreshNow();
    unsubscribeFirst();
    unsubscribeSecond();
    unsubscribeFirst = monitor.subscribe((snapshot) => { latest = snapshot; });
    unsubscribeSecond = undefined;
    monitor.refreshNow();
    await waitFor(() => Boolean(latest && !latest.busy && latest.checkedAt));
    assert.strictEqual(latest!.hosts[0].state, "up", "reopening after cancellation starts a new query");
    assert.strictEqual(latest!.hosts[0].resourceState, "ready");

    saveProfile("host-".repeat(14_000), latest!.hosts[0].profile);
    const oversized = toCardState({ ...latest!, hosts: initialHostStatuses(getProfiles()), tunnels: [] });
    assert.match(oversized.error ?? "", /64 KiB/);
    assert.ok(JSON.stringify(oversized).length <= 64 * 1024);
  } finally {
    unsubscribeFirst?.();
    unsubscribeSecond?.();
    monitor.stop();
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => proxy.close(() => resolve()));
    server.stop();
    if (originalHome === undefined) delete process.env.HOME;
    else process.env.HOME = originalHome;
    fs.rmSync(home, { recursive: true, force: true });
    loadConfig();
  }
});
