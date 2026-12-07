/**
 * ssh_setup tool -- Store the details of a host.
 *
 * A profile is set active automatically if it is the first one. Credentials
 * go to ~/.pi/ssh-config.json, readable only by the owner -- or, with
 * passwordFile, to a private file of the user's choosing, so the config
 * holds nothing but the path.
 */

import { Type } from "typebox";
import * as fs from "node:fs";
import ssh2 from "ssh2";
import { expandPath, getProfile, getProfiles, saveProfile } from "../config.ts";
import { loadTotp } from "../totp.ts";
import { readPasswordFile, writePasswordFile } from "../password-file.ts";
import { fileExists } from "../private-file.ts";
import type { SetupParams, SshProfile } from "../types.ts";
import { promptSecret, type SecretPromptContext } from "./secret-input.ts";

/** An encrypted key can be opened only after its passphrase is supplied. */
function keyNeedsPassphrase(filePath: string): boolean {
  let contents: Buffer;
  try {
    contents = fs.readFileSync(filePath);
  } catch {
    // A missing or unreadable key is reported by the connection path. Setup
    // still records the requested path, as it always has.
    return false;
  }

  const parsed = ssh2.utils.parseKey(contents);
  return parsed instanceof Error && /encrypted.*no passphrase given/i.test(parsed.message);
}

export const SshSetupTool = {
  name: "ssh_setup",
  label: "SSH Setup",
  description:
    "Store an SSH host and its login method. Passwords and key passphrases are requested through an interactive dialog and are never accepted as tool arguments or returned in tool results. With passwordFile the password goes to a private local file and the config holds only its path. TOTP profiles use a private local secret file too. Profiles with a TOTP secret or a password file disable automatic key installation.",
  parameters: Type.Object({
    name: Type.String({
      description: "Profile name, e.g. 'staging', 'nas'. Short and memorable.",
    }),
    host: Type.String({ description: "Hostname or IP address." }),
    user: Type.String({ description: "Login user on the remote host." }),
    port: Type.Optional(Type.Number({ description: "SSH port. Default 22.", default: 22 })),
    privateKeyPath: Type.Optional(
      Type.String({
        description: "Path to a private key on this machine, e.g. ~/.ssh/id_ed25519. Omit for password authentication; an encrypted key prompts for its passphrase.",
      }),
    ),
    totpSecretFile: Type.Optional(
      Type.String({
        description:
          "Path to a private local file containing the TOTP secret or otpauth URI. Never provide the secret itself as a tool argument.",
      }),
    ),
    passwordFile: Type.Optional(
      Type.String({
        description:
          "Path to a private local file (mode 0600) that holds this host's password, e.g. ~/.ssh/nas.passwd. The password is requested interactively and written there; the config stores only the path. An existing valid file is used as is. Never provide the password itself as a tool argument.",
      }),
    ),
    autoKey: Type.Optional(
      Type.Boolean({
        description:
          "On the first connection, install an SSH key and replace the stored password. Defaults to true without TOTP. For TOTP profiles, omit this or set it to false.",
      }),
    ),
    jumpProfile: Type.Optional(
      Type.String({
        description:
          "Name of an existing profile to reach this host through (ssh -J). The host name is resolved on the jump host, so private network names work. Jump legs authenticate with their own profile settings.",
      }),
    ),
    strictHostKey: Type.Optional(
      Type.Boolean({
        description:
          "Refuse hosts whose key is not in known_hosts. Default true. Turning it off removes the only protection against a machine-in-the-middle.",
        default: true,
      }),
    ),
  }, { additionalProperties: false }),

  execute(
    _toolCallId: string,
    params: SetupParams,
    _signal: AbortSignal,
    secretContext?: SecretPromptContext,
  ) {
    if (
      secretContext
      && (Object.prototype.hasOwnProperty.call(params, "password")
        || Object.prototype.hasOwnProperty.call(params, "passphrase"))
    ) {
      throw new Error(
        "Passwords and key passphrases are not accepted as ssh_setup arguments. Omit them and use the interactive secret dialog.",
      );
    }
    if (!params.host?.trim()) throw new Error("host must not be empty.");
    if (!params.user?.trim()) throw new Error("user must not be empty.");

    const port = params.port ?? 22;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("port must be an integer between 1 and 65535.");
    }
    if (params.totpSecretFile !== undefined && !params.totpSecretFile.trim()) {
      throw new Error("totpSecretFile must be a path to a private local file.");
    }
    const totpSecretFile = params.totpSecretFile ? expandPath(params.totpSecretFile) : undefined;
    if (totpSecretFile) {
      if (params.autoKey === true) throw new Error("Automatic key installation must be disabled for TOTP profiles.");
      loadTotp(totpSecretFile);
    }

    if (params.passwordFile !== undefined && !params.passwordFile.trim()) {
      throw new Error("passwordFile must be a path to a private local file.");
    }
    const passwordFile = params.passwordFile ? expandPath(params.passwordFile) : undefined;
    // A file already in place is used as is; validate it now so a loose mode
    // or an empty file fails at setup rather than at the first connection.
    const passwordFileReady = passwordFile ? fileExists(passwordFile) : false;
    if (passwordFileReady) readPasswordFile(passwordFile!);
    if (passwordFile && params.autoKey === true) {
      throw new Error("Automatic key installation must be disabled for profiles with a password file.");
    }

    // With a password file that is already in place there is nothing to ask.
    const passwordNeeded = !params.password
      && (passwordFile ? !passwordFileReady : !params.privateKeyPath);
    if (passwordNeeded && !secretContext?.hasUI) {
      throw new Error(
        "Give either a password or a privateKeyPath, or a passwordFile with the password already in it -- otherwise there is no way to log in.",
      );
    }

    const jump = params.jumpProfile?.trim() || undefined;
    if (jump) {
      const profiles = getProfiles();
      if (jump === params.name) throw new Error("A profile cannot jump through itself.");
      if (!profiles[jump]) {
        throw new Error(
          `Jump profile "${jump}" does not exist. Create it with ssh_setup first. Available: ${Object.keys(profiles).join(", ") || "none"}`,
        );
      }
      // Walk the chain now: a cycle or a missing hop must fail at setup time,
      // not on the first command that needs the connection.
      for (let hop: SshProfile | undefined = profiles[jump]; hop?.jump; hop = profiles[hop.jump]) {
        if (hop.jump === params.name || hop.jump === jump) {
          throw new Error(`Adding this jump would create a cycle through "${hop.jump}".`);
        }
      }
    }

    const profile: SshProfile = {
      host: params.host.trim(),
      user: params.user.trim(),
      port,
      ...(params.password && !passwordFile ? { password: params.password } : {}),
      ...(passwordFile ? { passwordFile } : {}),
      ...(params.privateKeyPath
        ? { privateKeyPath: expandPath(params.privateKeyPath) }
        : {}),
      ...(params.passphrase ? { passphrase: params.passphrase } : {}),
      ...(totpSecretFile ? { totpSecretFile } : {}),
      ...(jump ? { jump } : {}),
      ...(params.autoKey === false || totpSecretFile || passwordFile ? { autoKey: false } : {}),
      ...(params.strictHostKey === false ? { strictHostKey: false } : {}),
    };

    const finish = (password: string | undefined, passphrase: string | undefined) => {
      if (password && passwordFile) writePasswordFile(passwordFile, password);
      const saved: SshProfile = {
        ...profile,
        ...(password && !passwordFile ? { password } : {}),
        ...(passphrase ? { passphrase } : {}),
      };
      saveProfile(params.name, saved);

      const notes: string[] = [];
      if (totpSecretFile) {
        notes.push("TOTP is enabled. Automatic key installation is disabled for this profile.");
      } else if (passwordFile) {
        notes.push(
          `The password is kept in ${passwordFile}, not in the config, which stores only the path. Automatic key installation is disabled for this profile; run ssh_authorize explicitly to switch to a key.`,
        );
      } else if (saved.password && !saved.privateKeyPath) {
        notes.push(
          params.autoKey === false
            ? "This profile logs in with a password and will keep doing so. Run ssh_authorize to switch to a key."
            : "This profile logs in with a password. On the first connection a key will be installed on the host and the password removed from the config; pass autoKey: false to prevent that.",
        );
      }
      if (jump) {
        notes.push(`Connections go through "${jump}" and reuse it as one pooled authenticated connection.`);
      }
      const advice = notes.length > 0 ? `\n\n${notes.join("\n\n")}` : "";

      return {
        content: [
          {
            type: "text" as const,
            text: `SSH profile "${params.name}" saved: ${saved.user}@${saved.host}:${saved.port}.${advice}`,
          },
        ],
        details: {
          profile: params.name,
          host: saved.host,
          port: saved.port,
          user: saved.user,
          hasPassword: Boolean(saved.password || saved.passwordFile),
          ...(saved.passwordFile ? { passwordFile: saved.passwordFile } : {}),
          hasKey: Boolean(saved.privateKeyPath),
          hasTotp: Boolean(saved.totpSecretFile),
          jump: saved.jump ?? null,
        },
      };
    };

    const passphraseNeeded = Boolean(
      profile.privateKeyPath
      && !params.passphrase
      && keyNeedsPassphrase(profile.privateKeyPath),
    );

    if (!passwordNeeded && !passphraseNeeded) {
      return finish(params.password, params.passphrase);
    }
    if (passphraseNeeded && !secretContext?.hasUI) {
      throw new Error(
        "The private key is encrypted and its passphrase must be entered interactively. Run setup in Pi TUI or Pi Web with UI support.",
      );
    }

    return (async () => {
      const password = passwordNeeded
        ? await promptSecret(secretContext, `SSH password for ${profile.user}@${profile.host}`)
        : params.password;
      const passphrase = passphraseNeeded
        ? await promptSecret(secretContext, `Passphrase for the private key for ${profile.user}@${profile.host}`)
        : params.passphrase;
      return finish(password, passphrase);
    })();
  },
};
