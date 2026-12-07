/**
 * Small private files that hold a secret: TOTP seeds and password files.
 *
 * The same two rules apply to both. A secret file must be a small regular
 * file owned by the current user with no group or world bits, which is what
 * `ssh` itself insists on for private keys; a file that is readable by others
 * is refused rather than quietly used. And it must be written through a
 * private temp file renamed into place, because writeFileSync's `mode` only
 * applies to a file it creates -- an existing file would keep looser modes.
 *
 * Nothing here ever puts file contents into an error message.
 */

import * as fs from "node:fs";
import * as path from "node:path";

/** Refuse anything larger; a seed or a password is a few dozen bytes. */
export const MAX_SECRET_FILE_BYTES = 16_384;

/**
 * Read a secret file and return its exact contents.
 *
 * Errors carry only `label`, so a parse failure cannot leak the secret.
 */
export function readPrivateFile(filePath: string, label: string): string {
  let fd: number | undefined;
  try {
    try {
      fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
      const stat = fs.fstatSync(fd);
      if (!stat.isFile() || stat.size > MAX_SECRET_FILE_BYTES) {
        throw new Error("not a small regular file");
      }
      if (
        process.platform !== "win32"
        && ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid?.())
      ) {
        throw new Error("not private");
      }
      return fs.readFileSync(fd, "utf8");
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
  } catch {
    throw new Error(
      `Unable to read the ${label} file. It must be a small regular file owned by the current user with mode 0600 on POSIX.`,
    );
  }
}

/** Whether a path exists, without distinguishing why it is unreadable. */
export function fileExists(filePath: string): boolean {
  try {
    fs.accessSync(filePath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Write a secret file with owner-only permissions, atomically.
 *
 * The parent directory is created 0700 when missing. An existing file is
 * replaced by the rename, so a loose mode on the old file does not survive.
 */
export function writePrivateFile(filePath: string, contents: string): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(tmpPath, contents, { encoding: "utf8", mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      /* ignore */
    }
    throw err;
  }
}
