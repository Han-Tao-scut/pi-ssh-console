import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as OTPAuth from "otpauth";

import { generateTotp, loadTotp } from "../src/totp.ts";
import { SshAuthError } from "../src/types.ts";

const testRoot = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "totp-tests");
let workspace = "";

beforeEach(() => {
  fs.mkdirSync(testRoot, { recursive: true });
  workspace = fs.mkdtempSync(path.join(testRoot, "run-"));
});

afterEach(() => {
  if (workspace) fs.rmSync(workspace, { recursive: true, force: true });
});

function writeSecretFile(name: string, contents: string, mode = 0o600): string {
  const file = path.join(workspace, name);
  fs.writeFileSync(file, contents, { encoding: "utf8", mode });
  if (process.platform !== "win32") fs.chmodSync(file, mode);
  return file;
}

function loadError(file: string): SshAuthError {
  try {
    loadTotp(file);
  } catch (error) {
    assert.ok(error instanceof SshAuthError, "loadTotp must throw SshAuthError");
    return error;
  }
  assert.fail("loadTotp should reject the secret file");
}

function assertNotInError(error: SshAuthError, sensitiveValues: string[]): void {
  const rendered = [error.name, error.message, error.stack ?? "", JSON.stringify(error)].join("\n");
  for (const value of sensitiveValues) {
    assert.ok(!rendered.includes(value), "an error exposed a sensitive value");
  }
}

describe("loadTotp", () => {
  it("loads a generated otpauth URI and keeps its parameters", () => {
    const secret = new OTPAuth.Secret({ size: 20 });
    const expected = new OTPAuth.TOTP({
      issuer: "Example Co",
      label: "penguin@example.com",
      algorithm: "SHA256",
      digits: 8,
      period: 45,
      secret,
    });
    const file = writeSecretFile("uri.txt", `${OTPAuth.URI.stringify(expected)}\n`);

    const actual = loadTotp(file);
    const timestamp = 1_700_000_000_000;

    assert.ok(actual instanceof OTPAuth.TOTP);
    assert.strictEqual(actual.issuer, expected.issuer);
    assert.strictEqual(actual.label, expected.label);
    assert.strictEqual(actual.algorithm, expected.algorithm);
    assert.strictEqual(actual.digits, expected.digits);
    assert.strictEqual(actual.period, expected.period);
    assert.ok(actual.secret.base32 === secret.base32, "the secret did not round-trip");
    assert.ok(
      actual.generate({ timestamp }) === expected.generate({ timestamp }),
      "the loaded URI generated a different token",
    );
  });

  it("loads a bare Base32 seed with the library's standard defaults", () => {
    const secret = new OTPAuth.Secret({ size: 20 });
    const file = writeSecretFile("seed.txt", `${secret.base32.toLowerCase()}\n`);
    const timestamp = 1_700_000_000_000;

    const actual = loadTotp(file);

    assert.strictEqual(actual.algorithm, "SHA1");
    assert.strictEqual(actual.digits, 6);
    assert.strictEqual(actual.period, 30);
    assert.ok(actual.secret.base32 === secret.base32, "the seed did not round-trip");
    assert.ok(
      actual.generate({ timestamp }) === OTPAuth.TOTP.generate({ secret, timestamp }),
      "the bare seed generated a different token",
    );
  });

  it("generates a code and validity boundary using the configured period", () => {
    const secret = OTPAuth.Secret.fromUTF8("12345678901234567890");
    const totp = new OTPAuth.TOTP({ secret, digits: 8, period: 45 });
    const file = writeSecretFile("period.txt", totp.toString());
    const timestamp = 1_700_000_000_000;
    const generated = generateTotp(file, timestamp);

    assert.strictEqual(generated.code, totp.generate({ timestamp }));
    assert.strictEqual(generated.validUntil, (Math.floor(timestamp / 45_000) + 1) * 45_000);
    assert.ok(generated.validUntil > timestamp && generated.validUntil <= timestamp + 45_000);
    const next = generateTotp(file, generated.validUntil);
    assert.strictEqual(next.validUntil, generated.validUntil + 45_000);
    assert.strictEqual(next.code, totp.generate({ timestamp: generated.validUntil }));
  });

  it("matches the public RFC 6238 SHA1 test vectors", () => {
    const secret = OTPAuth.Secret.fromUTF8("12345678901234567890");
    const expected = new OTPAuth.TOTP({
      issuer: "RFC 6238",
      label: "SHA1",
      algorithm: "SHA1",
      digits: 8,
      period: 30,
      secret,
    });
    const file = writeSecretFile("rfc6238.txt", `${OTPAuth.URI.stringify(expected)}\n`);
    const actual = loadTotp(file);
    const vectors = [
      [59, "94287082"],
      [1_111_111_109, "07081804"],
      [1_111_111_111, "14050471"],
      [1_234_567_890, "89005924"],
      [2_000_000_000, "69279037"],
      [20_000_000_000, "65353130"],
    ] as const;

    for (const [seconds, token] of vectors) {
      assert.ok(
        actual.generate({ timestamp: seconds * 1000 }) === token,
        `RFC 6238 vector at ${seconds} seconds did not match`,
      );
    }
  });

  it("rejects an empty file instead of generating a random secret", () => {
    const error = loadError(writeSecretFile("empty.txt", ""));

    assert.match(error.message, /TOTP secret/);
  });

  it("rejects an empty URI secret", () => {
    const error = loadError(writeSecretFile("empty-uri.txt", "otpauth://totp/Example?secret="));

    assert.match(error.message, /TOTP secret/);
  });

  it("rejects Base32 values that decode to an empty secret", () => {
    for (const value of ["A", "====", "otpauth://totp/Example?secret=A"]) {
      assert.match(loadError(writeSecretFile("empty-base32.txt", value)).message, /TOTP secret/);
    }
  });

  it("rejects HOTP URIs without exposing their secret", () => {
    const secret = new OTPAuth.Secret({ size: 20 });
    const hotp = new OTPAuth.HOTP({ issuer: "Example", label: "penguin", secret });
    const uri = hotp.toString();
    const error = loadError(writeSecretFile("hotp.txt", uri));

    assert.match(error.message, /TOTP secret/);
    assertNotInError(error, [secret.base32, uri]);
  });

  it("rejects malformed URI values without exposing the secret or token", () => {
    const secret = new OTPAuth.Secret({ size: 20 });
    const token = OTPAuth.TOTP.generate({ secret, digits: 8, timestamp: 1_700_000_000_000 });
    const uri = `otpauth://totp/Example?secret=${secret.base32}&digits=8&period=zero&token=${token}`;
    const error = loadError(writeSecretFile("malformed-uri.txt", uri));

    assert.match(error.message, /TOTP secret/);
    assertNotInError(error, [secret.base32, token, uri]);
  });

  it("rejects invalid Base32 without exposing the seed", () => {
    const secret = new OTPAuth.Secret({ size: 20 });
    const invalidSeed = `${secret.base32}!`;
    const error = loadError(writeSecretFile("invalid-seed.txt", invalidSeed));

    assert.match(error.message, /TOTP secret/);
    assertNotInError(error, [secret.base32, invalidSeed]);
  });

  it("rejects missing files with the same generic error", () => {
    const error = loadError(path.join(workspace, "missing.txt"));

    assert.match(error.message, /TOTP secret/);
  });

  it(
    "rejects group or other permissions on POSIX",
    { skip: process.platform === "win32" },
    () => {
      const secret = new OTPAuth.Secret({ size: 20 });
      for (const mode of [0o640, 0o604]) {
        const file = writeSecretFile(`mode-${mode.toString(8)}.txt`, secret.base32, mode);
        const error = loadError(file);
        assert.match(error.message, /TOTP secret/);
      }
    },
  );

  it(
    "rejects non-regular files on POSIX",
    { skip: process.platform === "win32" },
    () => {
      const directory = path.join(workspace, "secret-directory");
      fs.mkdirSync(directory, { mode: 0o700 });
      const error = loadError(directory);

      assert.match(error.message, /TOTP secret/);
    },
  );
});