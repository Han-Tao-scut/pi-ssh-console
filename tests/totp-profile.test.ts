import { after, afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as OTPAuth from "otpauth";

import type { SshProfile } from "../src/types.ts";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const testRoot = path.join(projectRoot, "dist", "totp-profile-tests");
fs.mkdirSync(testRoot, { recursive: true });
const testHome = fs.mkdtempSync(path.join(testRoot, "run-"));
assert.ok(testHome.startsWith(`${path.join(projectRoot, "dist")}${path.sep}`));

const configDir = path.join(testHome, ".pi");
const configFile = path.join(configDir, "ssh-config.json");
const originalHome = process.env.HOME;
const originalUserProfile = process.env.USERPROFILE;
process.env.HOME = testHome;
process.env.USERPROFILE = testHome;
fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });

const { SshSetupTool } = await import("../src/tools/ssh-setup.ts");
const { SshAuthorizeTool } = await import("../src/tools/ssh-authorize.ts");
const { SshProfileTool } = await import("../src/tools/ssh-profile.ts");
const { SshTotpTool } = await import("../src/tools/ssh-totp.ts");
const config = await import("../src/config.ts");
const { needsKeyUpgrade } = await import("../src/auto-key.ts");
const { initialHostStatuses } = await import("../src/host-status.ts");
const { toCardState } = await import("../src/ui.ts");

const signal = new AbortController().signal;
let workspace = "";

beforeEach(() => {
  fs.rmSync(configFile, { force: true });
  config._resetForTesting();
  workspace = fs.mkdtempSync(path.join(testHome, "case-"));
});

afterEach(() => {
  if (workspace) fs.rmSync(workspace, { recursive: true, force: true });
  workspace = "";
});

after(() => {
  if (originalHome === undefined) delete process.env.HOME;
  else process.env.HOME = originalHome;
  if (originalUserProfile === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = originalUserProfile;
  fs.rmSync(testHome, { recursive: true, force: true });
});

function randomPassword(): string {
  return `pw-${randomBytes(24).toString("base64url")}`;
}

function writePrivateFile(name: string, contents: string, mode = 0o600): string {
  const file = path.join(workspace, name);
  fs.writeFileSync(file, contents, { encoding: "utf8", mode });
  if (process.platform !== "win32") fs.chmodSync(file, mode);
  return file;
}

function createSeedFile(name = "seed.txt", mode = 0o600) {
  const secret = new OTPAuth.Secret({ size: 20 });
  return {
    secret,
    file: writePrivateFile(name, `${secret.base32}\n`, mode),
  };
}

function createUriFile(name = "uri.txt") {
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: "Pi SSH Profile Test",
    label: "penguin@example.test",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret,
  });
  const uri = OTPAuth.URI.stringify(totp);
  return {
    secret,
    uri,
    file: writePrivateFile(name, `${uri}\n`),
  };
}

function captureError(run: () => unknown): Error {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof Error, "the operation must throw an Error");
    return error;
  }
  assert.fail("the operation was expected to fail");
}

function assertRedacted(value: unknown, sensitive: readonly string[]): void {
  const rendered = typeof value === "string" ? value : JSON.stringify(value) ?? "";
  for (const item of sensitive) {
    assert.ok(
      !rendered.includes(item),
      "output exposed a password, seed, or private file path",
    );
  }
}

function createExistingProfile(name: string) {
  const password = randomPassword();
  const passphrase = randomPassword();
  const knownHostsFile = path.join(workspace, "known_hosts");
  const profile: SshProfile = {
    host: "totp.example.test",
    port: 2222,
    user: "penguin",
    password,
    passphrase,
    knownHostsFile,
    strictHostKey: false,
    connectTimeoutMs: 4321,
    tunnels: {
      metrics: {
        kind: "local",
        listenPort: 0,
        bind: "127.0.0.1",
        destHost: "127.0.0.1",
        destPort: 9100,
        description: "test metrics endpoint",
      },
    },
  };
  config.saveProfile(name, profile);
  return { profile, password, passphrase, knownHostsFile };
}

function currentCard() {
  return toCardState({
    hosts: initialHostStatuses(config.getProfiles()),
    activeProfile: config.getActiveProfile(),
    tunnels: [],
    checkedAt: "12:34:56",
  });
}

function readConfigFile() {
  return JSON.parse(fs.readFileSync(configFile, "utf8")) as {
    profiles: Record<string, SshProfile>;
    activeProfile: string | null;
  };
}

function assertMode(file: string, mode: number): void {
  if (process.platform !== "win32") {
    assert.strictEqual(fs.statSync(file).mode & 0o777, mode);
  }
}

describe("TOTP profile management", () => {
  it("enables TOTP on an existing profile without losing the password or other settings", () => {
    const name = "existing";
    const fixture = createExistingProfile(name);
    const { secret, file } = createSeedFile();
    const before = config.getProfile(name)!;
    assert.strictEqual(needsKeyUpgrade(before), true);

    const result = SshProfileTool.execute(
      "1",
      { action: "totp", name, totpSecretFile: file },
      signal,
    );
    const updated = config.getProfile(name)!;

    assert.deepStrictEqual(updated, { ...before, totpSecretFile: file, autoKey: false });
    assert.strictEqual(updated.password, fixture.password);
    assert.strictEqual(updated.autoKey, false);
    assert.strictEqual(needsKeyUpgrade(updated), false);
    assert.deepStrictEqual(result.details, { profile: name, hasTotp: true });
    assert.match(result.content[0].text, /TOTP enabled/);

    const stored = readConfigFile().profiles[name];
    assert.deepStrictEqual(stored, updated);
    assert.strictEqual(fs.readFileSync(file, "utf8"), `${secret.base32}\n`);
    assertMode(configFile, 0o600);
    assertMode(file, 0o600);

    const list = SshProfileTool.execute("1", {}, signal);
    const card = currentCard();
    const sensitive = [
      fixture.password,
      fixture.passphrase,
      fixture.knownHostsFile,
      secret.base32,
      file,
    ];
    assertRedacted(result, sensitive);
    assertRedacted(list, sensitive);
    assertRedacted(card, sensitive);
    assert.strictEqual(card.hosts[0].auth, "password+TOTP");
  });

  it("does not change a TOTP profile during key-only authorization", async () => {
    const name = "authorize-totp";
    createExistingProfile(name);
    const { file } = createSeedFile();
    SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal);
    const before = fs.readFileSync(configFile, "utf8");
    const keyPath = path.join(workspace, "not-created");

    await assert.rejects(
      SshAuthorizeTool.execute("1", { profile: name, keyPath, removePassword: true }, signal),
      /cannot safely switch a TOTP profile/,
    );
    assert.strictEqual(fs.readFileSync(configFile, "utf8"), before);
    assert.strictEqual(fs.existsSync(keyPath), false);
  });

  it("checks local TOTP generation without exposing the code or secret", () => {
    const name = "generate";
    createExistingProfile(name);
    const { secret, file } = createSeedFile();
    SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal);
    const totp = new OTPAuth.TOTP({ secret });
    const before = Date.now();
    const result = SshTotpTool.execute("1", { profile: name }, signal);
    const after = Date.now();

    assert.deepStrictEqual(Object.keys(result.details).sort(), ["profile", "validForSeconds"]);
    assert.strictEqual(result.details.profile, name);
    assert.ok(result.details.validForSeconds >= 0 && result.details.validForSeconds <= 30);
    assert.match(result.content[0].text, /generated locally/);
    assertRedacted(result, [secret.base32, file, totp.generate({ timestamp: before }), totp.generate({ timestamp: after })]);
    assert.strictEqual(SshTotpTool.execute("1", {}, signal).details.profile, name);
  });

  it("rejects TOTP generation for profiles without TOTP or a valid secret file", () => {
    const name = "missing-totp";
    createExistingProfile(name);
    assert.match(captureError(() => SshTotpTool.execute("1", { profile: name }, signal)).message, /TOTP is not configured/);
    const { file } = createSeedFile();
    SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal);
    fs.unlinkSync(file);
    assert.match(captureError(() => SshTotpTool.execute("1", { profile: name }, signal)).message, /TOTP secret/);
    assert.match(captureError(() => SshTotpTool.execute("1", { profile: "missing" }, signal)).message, /not found/);
  });

  it("rejects replacing an existing TOTP profile without explicitly clearing TOTP", () => {
    const name = "preserve-totp";
    const fixture = createExistingProfile(name);
    const { secret, file } = createSeedFile();
    SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal);
    const before = fs.readFileSync(configFile, "utf8");

    const error = captureError(() => SshSetupTool.execute("1", {
      name,
      host: fixture.profile.host,
      user: fixture.profile.user,
      password: fixture.password,
    }, signal));
    assert.match(error.message, /clear-totp explicitly/);
    assert.strictEqual(fs.readFileSync(configFile, "utf8"), before);
    assert.strictEqual(config.getProfile(name)!.autoKey, false);
    assert.strictEqual(needsKeyUpgrade(config.getProfile(name)!), false);
    assertRedacted(error.message, [fixture.password, secret.base32, file]);
  });

  it("leaves the profile unchanged when the TOTP file is invalid", () => {
    const name = "invalid";
    const fixture = createExistingProfile(name);
    const { secret, file } = createSeedFile("invalid-seed.txt");
    const invalidSeed = `${secret.base32}!`;
    fs.writeFileSync(file, invalidSeed, { encoding: "utf8", mode: 0o600 });
    if (process.platform !== "win32") fs.chmodSync(file, 0o600);
    const beforeProfile = structuredClone(config.getProfile(name)!);
    const beforeConfig = fs.readFileSync(configFile, "utf8");

    const error = captureError(() =>
      SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal)
    );

    assert.match(error.message, /TOTP secret/);
    assert.deepStrictEqual(config.getProfile(name), beforeProfile);
    assert.strictEqual(fs.readFileSync(configFile, "utf8"), beforeConfig);
    assert.strictEqual(needsKeyUpgrade(config.getProfile(name)!), true);
    assertRedacted(
      [error.name, error.message, error.stack ?? ""].join("\n"),
      [fixture.password, secret.base32, invalidSeed, file],
    );
  });

  it(
    "leaves the profile unchanged when the TOTP file is readable by other users",
    { skip: process.platform === "win32" },
    () => {
      const name = "unsafe-mode";
      const fixture = createExistingProfile(name);
      const { secret, file } = createSeedFile("group-readable.txt", 0o640);
      const beforeProfile = structuredClone(config.getProfile(name)!);
      const beforeConfig = fs.readFileSync(configFile, "utf8");

      const error = captureError(() =>
        SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal)
      );

      assert.match(error.message, /TOTP secret/);
      assert.deepStrictEqual(config.getProfile(name), beforeProfile);
      assert.strictEqual(fs.readFileSync(configFile, "utf8"), beforeConfig);
      assert.strictEqual(needsKeyUpgrade(config.getProfile(name)!), true);
      assertRedacted(
        [error.name, error.message, error.stack ?? ""].join("\n"),
        [fixture.password, secret.base32, file],
      );
    },
  );

  it("keeps the password and disables automatic key installation after clear-totp", () => {
    const name = "clear";
    const fixture = createExistingProfile(name);
    const { secret, file } = createSeedFile();
    SshProfileTool.execute("1", { action: "totp", name, totpSecretFile: file }, signal);
    const enabled = config.getProfile(name)!;

    const result = SshProfileTool.execute("1", { action: "clear-totp", name }, signal);
    const cleared = config.getProfile(name)!;

    assert.deepStrictEqual(cleared, { ...enabled, totpSecretFile: undefined });
    assert.strictEqual(cleared.totpSecretFile, undefined);
    assert.strictEqual(cleared.password, fixture.password);
    assert.strictEqual(cleared.autoKey, false);
    assert.strictEqual(needsKeyUpgrade(cleared), false);
    assert.deepStrictEqual(result.details, { profile: name, hasTotp: false });
    assert.match(result.content[0].text, /Automatic key installation remains disabled/);

    const stored = readConfigFile().profiles[name];
    assert.ok(!Object.hasOwn(stored, "totpSecretFile"));
    assert.strictEqual(stored.password, fixture.password);
    assert.strictEqual(stored.autoKey, false);

    const list = SshProfileTool.execute("1", {}, signal);
    const card = currentCard();
    const sensitive = [fixture.password, fixture.passphrase, secret.base32, file];
    assertRedacted(result, sensitive);
    assertRedacted(list, sensitive);
    assertRedacted(card, sensitive);
    assert.strictEqual(card.hosts[0].auth, "password");
  });

  it("creates a TOTP profile through ssh_setup with automatic key installation disabled", () => {
    const name = "new-totp";
    const password = randomPassword();
    const { secret, uri, file } = createUriFile();

    const result = SshSetupTool.execute(
      "1",
      {
        name,
        host: "setup.example.test",
        user: "penguin",
        port: 2200,
        password,
        totpSecretFile: file,
        strictHostKey: false,
      },
      signal,
    );
    const saved = config.getProfile(name)!;

    assert.deepStrictEqual(saved, {
      host: "setup.example.test",
      port: 2200,
      user: "penguin",
      password,
      totpSecretFile: file,
      autoKey: false,
      strictHostKey: false,
    });
    assert.strictEqual(saved.autoKey, false);
    assert.strictEqual(needsKeyUpgrade(saved), false);
    assert.deepStrictEqual(result.details, {
      profile: name,
      host: "setup.example.test",
      port: 2200,
      user: "penguin",
      hasPassword: true,
      hasKey: false,
      hasTotp: true,
      jump: null,
    });
    assert.match(result.content[0].text, /TOTP is enabled/);
    assert.match(result.content[0].text, /Automatic key installation is disabled/);
    assert.deepStrictEqual(readConfigFile().profiles[name], saved);
    assertMode(file, 0o600);

    const list = SshProfileTool.execute("1", {}, signal);
    const card = currentCard();
    const sensitive = [password, secret.base32, uri, file];
    assertRedacted(result, sensitive);
    assertRedacted(list, sensitive);
    assertRedacted(card, sensitive);
    assert.strictEqual(card.hosts[0].auth, "password+TOTP");
  });

  it("rejects ssh_setup with TOTP and autoKey true without saving a profile", () => {
    const name = "rejected";
    const password = randomPassword();
    const { secret, file } = createSeedFile("rejected.txt");

    const error = captureError(() =>
      SshSetupTool.execute(
        "1",
        {
          name,
          host: "rejected.example.test",
          user: "penguin",
          password,
          totpSecretFile: file,
          autoKey: true,
        },
        signal,
      )
    );

    assert.match(error.message, /Automatic key installation must be disabled/);
    assert.strictEqual(config.getProfile(name), null);
    assert.strictEqual(fs.existsSync(configFile), false);
    assertRedacted(
      [error.name, error.message, error.stack ?? ""].join("\n"),
      [password, secret.base32, file],
    );
  });

  it("keeps the default automatic key upgrade for ssh_setup without TOTP", () => {
    const name = "password-only";
    const password = randomPassword();

    const result = SshSetupTool.execute(
      "1",
      { name, host: "password.example.test", user: "penguin", password },
      signal,
    );
    const saved = config.getProfile(name)!;

    assert.strictEqual(saved.autoKey, undefined);
    assert.strictEqual(saved.totpSecretFile, undefined);
    assert.strictEqual(needsKeyUpgrade(saved), true);
    assert.strictEqual(result.details.hasTotp, false);
    assert.match(result.content[0].text, /a key will be installed/);
    assertRedacted(result, [password]);
  });
});