import { Type } from "typebox";
import { resolveProfile } from "../config.ts";
import { generateTotp } from "../totp.ts";

export const SshTotpTool = {
  name: "ssh_totp",
  label: "Check SSH TOTP",
  description:
    "Generate a configured profile's TOTP locally and report its remaining validity without returning the code or connecting to the host.",
  parameters: Type.Object({
    profile: Type.Optional(
      Type.String({ description: "Profile to check. Defaults to the active profile." }),
    ),
  }),

  execute(_toolCallId: string, params: { profile?: string }, _signal: AbortSignal) {
    const { name, profile } = resolveProfile(params.profile);
    if (!profile.totpSecretFile) throw new Error(`TOTP is not configured for profile "${name}".`);

    const { validUntil } = generateTotp(profile.totpSecretFile);
    const validForSeconds = Math.max(0, Math.ceil((validUntil - Date.now()) / 1000));
    return {
      content: [{
        type: "text" as const,
        text: `TOTP generated locally for "${name}"; valid for up to ${validForSeconds} seconds. The code was not returned or sent to the server.`,
      }],
      details: { profile: name, validForSeconds },
    };
  },
};
