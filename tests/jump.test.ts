import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import {
  connect,
  execCommand,
  listDirectory,
  resolveJumpChain,
  withConnection,
} from "../src/clients/ssh-client.ts";
import { SessionConnections } from "../src/session-connections.ts";
import { saveProfile } from "../src/config.ts";
import type { SshProfile } from "../src/types.ts";
import { startTestServer, sshdAvailable, type TestServer } from "./sshd.ts";

const TEST_PARENT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "dist",
  "jump-tests",
);
fs.mkdirSync(TEST_PARENT, { recursive: true });
const RUN_ROOT = fs.mkdtempSync(path.join(TEST_PARENT, `run-${process.pid}-`));
const TEST_HOME = path.join(RUN_ROOT, "home");
const TEST_TMP = path.join(RUN_ROOT, "tmp");
fs.mkdirSync(TEST_HOME, { recursive: true, mode: 0o700 });
fs.mkdirSync(TEST_TMP, { recursive: true, mode: 0o700 });

const ORIGINAL_ENV = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  TMPDIR: process.env.TMPDIR,
};
process.env.HOME = TEST_HOME;
process.env.USERPROFILE = TEST_HOME;
process.env.TMPDIR = TEST_TMP;

let knownHostsCounter = 0;

function knownHostsFile(): string {
  knownHostsCounter += 1;
  return path.join(RUN_ROOT, `known_hosts-${process.pid}-${knownHostsCounter}`);
}

function profileFor(
  server: TestServer,
  name: string,
  overrides: Partial<SshProfile> = {},
): SshProfile {
  const profile: SshProfile = {
    host: "127.0.0.1",
    port: server.port,
    user: server.user,
    privateKeyPath: server.clientKeyPath,
    knownHostsFile: knownHostsFile(),
    strictHostKey: true,
    ...overrides,
  };
  saveProfile(name, profile);
  return profile;
}

/** Stop both servers however the test ends: a leaked sshd keeps the run alive. */
async function withTwoServers(
  body: (jump: TestServer, target: TestServer) => Promise<void>,
): Promise<void> {
  if (!sshdAvailable()) return;
  const jump = await startTestServer();
  const target = await startTestServer();
  if (!jump || !target) return;
  try {
    await body(jump, target);
  } finally {
    jump.stop();
    target.stop();
  }
}

after(() => {
  if (ORIGINAL_ENV.HOME === undefined) delete process.env.HOME;
  else process.env.HOME = ORIGINAL_ENV.HOME;
  if (ORIGINAL_ENV.USERPROFILE === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = ORIGINAL_ENV.USERPROFILE;
  if (ORIGINAL_ENV.TMPDIR === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = ORIGINAL_ENV.TMPDIR;
  fs.rmSync(RUN_ROOT, { recursive: true, force: true });
});

describe("jump hosts", () => {
  it("runs a real command and an SFTP listing on a host behind a jump host", async () => {
    await withTwoServers(async (jump, target) => {
      profileFor(jump, "jump-leg");
      const targetProfile = profileFor(target, "behind-jump", { jump: "jump-leg" });
      const connection = await connect(targetProfile, { acceptNewHostKey: true });

      try {
        const result = await execCommand(connection, "printf reached-through-jump");
        assert.strictEqual(result.code, 0);
        assert.strictEqual(result.stdout, "reached-through-jump");
        // The verified host key belongs to the target, not to the jump host.
        assert.strictEqual(connection.identity.host, targetProfile.host);
        assert.strictEqual(connection.identity.port, targetProfile.port);
        assert.strictEqual(connection.identity.hostKeyVerdict, "unknown");

        const entries = await listDirectory(connection, target.home);
        assert.ok(entries.some((entry) => entry.name === ".ssh"));
      } finally {
        connection.client.end();
      }

      // The second connection reuses the recorded host key and still works,
      // which also proves the first chain was closed cleanly.
      const again = await connect(targetProfile, {});
      try {
        const result = await execCommand(again, "printf second-time");
        assert.strictEqual(result.stdout, "second-time");
        assert.strictEqual(again.identity.hostKeyVerdict, "match");
      } finally {
        again.client.end();
      }
    });
  });

  it("resolves the chain outermost first and refuses cycles and missing hops", async () => {
    await withTwoServers(async (jump, target) => {
      profileFor(jump, "chain-leg");
      profileFor(target, "chain-mid", { jump: "chain-leg" });
      const leaf = profileFor(target, "chain-leaf", { jump: "chain-mid" });

      const chain = resolveJumpChain(leaf, "chain-leaf");
      assert.deepStrictEqual(
        chain.map((hop) => hop.jump ?? null),
        [null, "chain-leg", "chain-mid"],
      );
      assert.strictEqual(chain[0].port, jump.port);
      assert.strictEqual(chain[1].port, target.port);
      assert.strictEqual(chain[2].port, target.port);

      const leg = profileFor(jump, "cycle-leg");
      saveProfile("cycle-a", { ...leg, jump: "cycle-b" });
      saveProfile("cycle-b", { ...leg, jump: "cycle-a" });
      assert.throws(
        () => resolveJumpChain({ ...leg, jump: "cycle-a" }, "cycle-self"),
        /cycle/,
      );
      assert.throws(
        () => resolveJumpChain({ ...leg, jump: "no-such-profile" }, "missing"),
        /not found/,
      );
    });
  });

  it("shares one key-authenticated jump connection with direct work and a target", async () => {
    await withTwoServers(async (jump, target) => {
      const jumpProfile = profileFor(jump, "key-shared-leg");
      const targetProfile = profileFor(target, "key-shared-target", { jump: "key-shared-leg" });
      const pool = new SessionConnections();
      const options = { acceptNewHostKey: true };

      try {
        const [direct, behind] = await Promise.all([
          withConnection(
            jumpProfile,
            { ...options, profileName: "key-shared-leg" },
            async (connection, reused) => {
              assert.strictEqual(reused, false);
              const result = await execCommand(connection, "printf direct-key-leg");
              return { connection, result };
            },
            pool,
          ),
          withConnection(
            targetProfile,
            { ...options, profileName: "key-shared-target" },
            async (connection, reused) => {
              assert.strictEqual(reused, false);
              await new Promise((resolve) => setTimeout(resolve, 100));
              const result = await execCommand(connection, "printf behind-key-leg");
              return { connection, result };
            },
            pool,
          ),
        ]);

        assert.strictEqual(direct.result.stdout, "direct-key-leg");
        assert.strictEqual(behind.result.stdout, "behind-key-leg");
        assert.strictEqual(behind.connection.parent?.client, direct.connection.client);

        const again = await withConnection(
          targetProfile,
          { ...options, profileName: "key-shared-target" },
          async (connection, reused) => {
            assert.strictEqual(reused, true);
            return connection;
          },
          pool,
        );
        assert.strictEqual(again.client, behind.connection.client);
      } finally {
        pool.close();
      }
    });
  });

  it("reuses one pooled chain for sequential work through the jump host", async () => {
    await withTwoServers(async (jump, target) => {
      profileFor(jump, "pool-leg");
      const targetProfile = profileFor(target, "pool-target", { jump: "pool-leg" });
      const pool = new SessionConnections();
      const options = { acceptNewHostKey: true, profileName: "pool-target" };

      try {
        const first = await withConnection(
          targetProfile,
          options,
          async (connection, reused) => {
            assert.strictEqual(reused, false);
            const result = await execCommand(connection, "printf first");
            assert.strictEqual(result.stdout, "first");
            return connection;
          },
          pool,
        );
        const second = await withConnection(
          targetProfile,
          options,
          async (connection, reused) => {
            assert.strictEqual(reused, true);
            const result = await execCommand(connection, "printf second");
            assert.strictEqual(result.stdout, "second");
            return connection;
          },
          pool,
        );
        assert.strictEqual(first.client, second.client);
      } finally {
        pool.close();
      }
    });
  });
});