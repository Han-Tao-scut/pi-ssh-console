/**
 * Password files: one password per host, kept out of ssh-config.json.
 *
 * A profile may point at a private local file instead of carrying its
 * password in the config, the way a TOTP profile points at a seed file. The
 * config then holds only the path, so reading the config -- which tools do
 * for many unrelated reasons -- never shows the password.
 *
 * The whole file is the password, except for one trailing newline, so
 * `printf '%s\n'` and editors that add a final newline both work while a
 * password with trailing spaces or a newline inside survives byte for byte.
 */

import { expandPath } from "./config.ts";
import { readPrivateFile, writePrivateFile } from "./private-file.ts";
import { SshAuthError, type SshProfile } from "./types.ts";

const LOAD_ERROR =
  "Unable to load the password file. Use a small private regular file owned by the current user (mode 0600 on POSIX).";

/** Read the password a profile authenticates with, whichever way it is stored. */
export function resolvePassword(profile: SshProfile): string | undefined {
  if (profile.password) return profile.password;
  if (!profile.passwordFile) return undefined;
  return readPasswordFile(profile.passwordFile);
}

export function readPasswordFile(passwordFile: string): string {
  try {
    const password = readPrivateFile(expandPath(passwordFile), "password").replace(/\r?\n$/, "");
    if (!password) throw new Error("empty");
    return password;
  } catch {
    // The error from readPrivateFile is already generic; keep it that way.
    throw new SshAuthError(LOAD_ERROR);
  }
}

/**
 * Store a password for one profile in a private file.
 * Returns the absolute path to record in the profile.
 */
export function writePasswordFile(passwordFile: string, password: string): string {
  const filePath = expandPath(passwordFile);
  writePrivateFile(filePath, `${password}\n`);
  return filePath;
}
