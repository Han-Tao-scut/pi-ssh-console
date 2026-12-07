/**
 * ssh_profile tool -- List, switch, update or delete stored hosts.
 */

import { Type } from "typebox";
import {
  deleteProfile,
  expandPath,
  getActiveProfile,
  getProfile,
  getProfiles,
  setActiveProfile,
  updateProfile,
} from "../config.ts";
import { loadTotp } from "../totp.ts";
import { readPasswordFile, writePasswordFile } from "../password-file.ts";
import { fileExists } from "../private-file.ts";
import { formatProfileStatus } from "../formatting/formatters.ts";
import { promptSecret, type SecretPromptContext } from "./secret-input.ts";

export const SshProfileTool = {
  name: "ssh_profile",
  label: "Manage SSH Profiles",
  description:
    "List configured SSH hosts, switch or delete one, configure its local TOTP secret file, or update passwords and key passphrases through interactive secret entry. A password can be kept in a private file instead of the config (password-file). Without arguments it lists them.",
  parameters: Type.Object({
    action: Type.Optional(
      Type.String({ description: "One of: list, use, delete, totp, clear-totp, password, password-file, clear-password, passphrase, clear-passphrase. Defaults to list." }),
    ),
    name: Type.Optional(
      Type.String({ description: "Profile name for profile and credential actions." }),
    ),
    totpSecretFile: Type.Optional(
      Type.String({
        description: "For totp: path to a private local TOTP secret file. Do not pass the secret itself.",
      }),
    ),
    passwordFile: Type.Optional(
      Type.String({
        description:
          "For password-file: path to a private local file (mode 0600) that will hold the password. Do not pass the password itself.",
      }),
    ),
  }, { additionalProperties: false }),

  execute(
    _toolCallId: string,
    params: { action?: string; name?: string; totpSecretFile?: string; passwordFile?: string },
    _signal: AbortSignal,
    secretContext?: SecretPromptContext,
  ) {
    if (
      secretContext
      && (Object.prototype.hasOwnProperty.call(params, "password")
        || Object.prototype.hasOwnProperty.call(params, "passphrase"))
    ) {
      throw new Error(
        "Passwords and key passphrases are not accepted as ssh_profile arguments. Use the credential actions and the interactive secret dialog.",
      );
    }
    const action = (params.action || "list").toLowerCase();

    if (action === "list") {
      return {
        content: [
          {
            type: "text" as const,
            text: formatProfileStatus(getProfiles(), getActiveProfile()),
          },
        ],
        details: {
          profiles: Object.keys(getProfiles()),
          activeProfile: getActiveProfile(),
        },
      };
    }

    if (!params.name) {
      throw new Error(`The "${action}" action requires a profile name.`);
    }

    if (action === "use") {
      setActiveProfile(params.name);
      return {
        content: [
          { type: "text" as const, text: `Active SSH profile is now "${params.name}".` },
        ],
        details: { activeProfile: params.name },
      };
    }

    if (action === "totp") {
      if (!params.totpSecretFile?.trim()) throw new Error("The totp action requires totpSecretFile.");
      if (!getProfile(params.name)) throw new Error(`Profile "${params.name}" does not exist.`);
      const totpSecretFile = expandPath(params.totpSecretFile);
      loadTotp(totpSecretFile);
      updateProfile(params.name, { totpSecretFile, autoKey: false });
      return {
        content: [{ type: "text" as const, text: `TOTP enabled for "${params.name}". Automatic key installation is disabled.` }],
        details: { profile: params.name, hasTotp: true },
      };
    }

    if (action === "clear-totp") {
      updateProfile(params.name, { totpSecretFile: undefined, autoKey: false });
      return {
        content: [{ type: "text" as const, text: `TOTP removed from "${params.name}". Automatic key installation remains disabled.` }],
        details: { profile: params.name, hasTotp: false },
      };
    }

    if (action === "password") {
      const profile = getProfile(params.name);
      if (!profile) throw new Error(`Profile "${params.name}" does not exist.`);
      return (async () => {
        const password = await promptSecret(
          secretContext,
          `SSH password for ${profile.user}@${profile.host}`,
        );
        // A profile with a password file keeps it there; the config stays as it is.
        if (profile.passwordFile) writePasswordFile(profile.passwordFile, password);
        else updateProfile(params.name!, { password });
        return {
          content: [{ type: "text" as const, text: `Password updated for "${params.name}"${profile.passwordFile ? ` in ${profile.passwordFile}` : ""}. The value was saved without being added to the conversation.` }],
          details: { profile: params.name, hasPassword: true, passwordFile: profile.passwordFile ?? null },
        };
      })();
    }

    if (action === "password-file") {
      if (!params.passwordFile?.trim()) throw new Error("The password-file action requires passwordFile.");
      const profile = getProfile(params.name);
      if (!profile) throw new Error(`Profile "${params.name}" does not exist.`);
      const passwordFile = expandPath(params.passwordFile);
      // Like ssh_setup: a valid file already in place is used as is.
      const ready = fileExists(passwordFile);
      if (ready) readPasswordFile(passwordFile);
      return (async () => {
        if (!ready) {
          const password = await promptSecret(
            secretContext,
            `SSH password for ${profile.user}@${profile.host}`,
          );
          writePasswordFile(passwordFile, password);
        }
        updateProfile(params.name!, { passwordFile, password: undefined, autoKey: false });
        return {
          content: [{ type: "text" as const, text: `Password for "${params.name}" is kept in ${passwordFile}${ready ? " (existing file)" : ""}; the config stores only the path. Automatic key installation is disabled.` }],
          details: { profile: params.name, hasPassword: true, passwordFile },
        };
      })();
    }

    if (action === "clear-password") {
      const profile = getProfile(params.name);
      if (!profile) throw new Error(`Profile "${params.name}" does not exist.`);
      if (!profile.privateKeyPath) {
        throw new Error("Cannot remove the password from a profile with no private key; it would have no way to authenticate.");
      }
      updateProfile(params.name, { password: undefined, passwordFile: undefined });
      return {
        content: [{
          type: "text" as const,
          text: profile.passwordFile
            ? `Password removed from "${params.name}". The file ${profile.passwordFile} itself was left in place; delete it yourself if it is no longer needed.`
            : `Password removed from "${params.name}".`,
        }],
        details: { profile: params.name, hasPassword: false },
      };
    }

    if (action === "passphrase") {
      const profile = getProfile(params.name);
      if (!profile) throw new Error(`Profile "${params.name}" does not exist.`);
      if (!profile.privateKeyPath) throw new Error(`Profile "${params.name}" has no private key.`);
      return (async () => {
        const passphrase = await promptSecret(
          secretContext,
          `Passphrase for the private key for ${profile.user}@${profile.host}`,
        );
        updateProfile(params.name!, { passphrase });
        return {
          content: [{ type: "text" as const, text: `Private-key passphrase updated for "${params.name}". The value was saved without being added to the conversation.` }],
          details: { profile: params.name, hasPassphrase: true },
        };
      })();
    }

    if (action === "clear-passphrase") {
      const profile = getProfile(params.name);
      if (!profile) throw new Error(`Profile "${params.name}" does not exist.`);
      updateProfile(params.name, { passphrase: undefined });
      return {
        content: [{ type: "text" as const, text: `Private-key passphrase removed for "${params.name}".` }],
        details: { profile: params.name, hasPassphrase: false },
      };
    }

    if (action === "delete") {
      const removed = deleteProfile(params.name);
      const text = removed
        ? `Profile "${params.name}" deleted. Active profile is now ${getActiveProfile() ? `"${getActiveProfile()}"` : "unset"}.`
        : `No profile named "${params.name}".`;
      return {
        content: [{ type: "text" as const, text }],
        details: { deleted: removed, activeProfile: getActiveProfile() },
      };
    }

    throw new Error(`Unknown action "${params.action}". Use one of: list, use, delete, totp, clear-totp, password, password-file, clear-password, passphrase, clear-passphrase.`);
  },
};
