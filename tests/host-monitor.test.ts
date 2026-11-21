import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { getHostMonitor, shouldProbeHost } from "../src/host-monitor.ts";
import type { HostStatus } from "../src/host-status.ts";
import type { SshProfile } from "../src/types.ts";

const profile: SshProfile = {
  host: "127.0.0.1",
  port: 22,
  user: "tester",
  privateKeyPath: "/secret/key",
};

function host(overrides: Partial<HostStatus>): HostStatus {
  return {
    name: "host",
    profile,
    state: "checking",
    ...overrides,
  };
}

describe("host probe scheduling", () => {
  it("uses one monitor for every session in the process", () => {
    assert.strictEqual(getHostMonitor(), getHostMonitor());
  });

  it("probes until a host is known to be up", () => {
    assert.strictEqual(shouldProbeHost(host({ state: "checking" }), { now: 100 }), true);
    assert.strictEqual(shouldProbeHost(host({ state: "timeout" }), { now: 100 }), true);
  });

  it("uses a ready metrics sample as the reachability signal", () => {
    assert.strictEqual(
      shouldProbeHost(host({ state: "up", resourceState: "ready" }), { now: 100 }),
      false,
    );
  });

  it("does not precede a transient metrics retry with a TCP probe", () => {
    assert.strictEqual(
      shouldProbeHost(
        host({ state: "up", resourceState: "error", resourceError: "handshake" }),
        { now: 100, lastProbeAt: 0 },
      ),
      false,
    );
  });

  it("rechecks permanent metrics failures only at the probe interval", () => {
    const permanent = host({
      state: "up",
      resourceState: "error",
      resourceError: "auth",
    });
    assert.strictEqual(shouldProbeHost(permanent, { now: 100_000, lastProbeAt: 90_000 }), false);
    assert.strictEqual(shouldProbeHost(permanent, { now: 100_000, lastProbeAt: 30_000 }), true);
  });
});