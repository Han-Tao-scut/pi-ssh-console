import * as OTPAuth from "otpauth";

import { expandPath } from "./config.ts";
import { readPrivateFile } from "./private-file.ts";
import { SshAuthError } from "./types.ts";

const LOAD_ERROR = "Unable to load the TOTP secret. Use a valid private regular file (mode 0600 on POSIX).";

function parseTotp(contents: string): OTPAuth.TOTP {
  const value = contents.trim();
  if (!value) throw new Error("empty TOTP secret");

  let totp: OTPAuth.TOTP;
  if (/^otpauth:\/\//i.test(value)) {
    const parsed = OTPAuth.URI.parse(value);
    if (!(parsed instanceof OTPAuth.TOTP)) throw new Error("HOTP is not supported");
    totp = parsed;
  } else {
    totp = new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromBase32(value) });
  }
  if (totp.secret.buffer.byteLength === 0) throw new Error("empty TOTP secret");
  return totp;
}

export function generateTotp(secretFile: string, timestamp = Date.now()): { code: string; validUntil: number } {
  const totp = loadTotp(secretFile);
  const periodMs = totp.period * 1000;
  return {
    code: totp.generate({ timestamp }),
    validUntil: (Math.floor(timestamp / periodMs) + 1) * periodMs,
  };
}

export function loadTotp(secretFile: string): OTPAuth.TOTP {
  const filePath = expandPath(secretFile);

  try {
    return parseTotp(readPrivateFile(filePath, "TOTP secret"));
  } catch {
    // Parsing errors may contain the secret; do not expose them to tool results.
    throw new SshAuthError(LOAD_ERROR);
  }
}