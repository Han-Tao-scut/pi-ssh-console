/**
 * ssh_status tool -- Show configured hosts and optionally test one.
 */

import { Type } from "typebox";
import { getActiveProfile, getProfiles } from "../config.ts";
import { resolveForConnection, withNote } from "./shared.ts";
import { withConnection, type ConnectionPool } from "../clients/ssh-client.ts";
import { formatIdentity, formatProfileStatus, formatTunnelList } from "../formatting/formatters.ts";
import { listTunnels } from "../tunnels.ts";

export const SshStatusTool = {
  name: "ssh_status",
  label: "SSH Status",
  description:
    "List the configured SSH hosts and authentication methods. With connect: true it checks the connection, which may reuse an authenticated session.",
  parameters: Type.Object({
    profile: Type.Optional(
      Type.String({ description: "Profile to check. Defaults to the active one." }),
    ),
    connect: Type.Optional(
      Type.Boolean({
        description: "Check the SSH connection, reusing an authenticated session when available. Default false.",
        default: false,
      }),
    ),
  }),

  async execute(
    _toolCallId: string,
    params: { profile?: string; connect?: boolean },
    signal: AbortSignal,
    pool?: ConnectionPool,
  ) {
    const profiles = getProfiles();
    const running = listTunnels();
    // A tunnel outlives the call that opened it, so status is where it has to
    // become visible again.
    const overview = [
      formatProfileStatus(profiles, getActiveProfile()),
      ...(running.length > 0 ? ["", formatTunnelList(running, [])] : []),
    ].join("\n");

    if (Object.keys(profiles).length === 0 || !params.connect) {
      return {
        content: [{ type: "text" as const, text: overview }],
        details: {
          count: Object.keys(profiles).length,
          profiles: Object.keys(profiles),
          activeProfile: getActiveProfile(),
        },
      };
    }

    const { name, profile, note } = await resolveForConnection(params.profile, { signal, pool });
    let connection: string;
    let reachable = false;
    let reused = false;
    try {
      const identity = await withConnection(profile, { signal, profileName: name }, async (conn, wasReused) => {
        reused = wasReused;
        return conn.identity;
      }, pool);
      connection = formatIdentity(identity);
      if (reused) connection += "\nUsing an existing authenticated connection; credentials were not rechecked.";
      reachable = true;
    } catch (err) {
      connection = `Connection to "${name}" failed:\n${(err as Error).message}`;
    }

    return {
      content: [
        { type: "text" as const, text: withNote(`${overview}\n\n${connection}`, note) },
      ],
      details: {
        count: Object.keys(profiles).length,
        profiles: Object.keys(profiles),
        activeProfile: getActiveProfile(),
        checked: name,
        reachable,
        reused,
      },
    };
  },
};
