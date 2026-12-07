/**
 * ssh_exec tool -- Run a command on the remote host.
 */

import { Type } from "typebox";
import { resolveForConnection, withNote } from "./shared.ts";
import { execCommand, withConnection, type ConnectionPool } from "../clients/ssh-client.ts";
import { formatExecResult } from "../formatting/formatters.ts";

export const SshExecTool = {
  name: "ssh_exec",
  label: "SSH Run Command",
  description:
    "Run a shell command on the configured remote host and return its output and exit code. Authenticated connections may be reused within the current session; each command runs separately without a TTY, so interactive commands may hang until timeout.",
  parameters: Type.Object({
    command: Type.String({ description: "The command line to run on the remote host." }),
    cwd: Type.Optional(
      Type.String({ description: "Directory to run it in. Default: the login directory." }),
    ),
    timeoutSeconds: Type.Optional(
      Type.Number({ description: "Give up after this long. Default 120.", default: 120 }),
    ),
    profile: Type.Optional(
      Type.String({ description: "SSH profile to use. Defaults to the active one." }),
    ),
    acceptNewHostKey: Type.Optional(
      Type.Boolean({
        description:
          "Record the host key if this host is not yet known. Only pass this once the fingerprint has been checked.",
        default: false,
      }),
    ),
  }),

  async execute(
    _toolCallId: string,
    params: {
      command: string;
      cwd?: string;
      timeoutSeconds?: number;
      profile?: string;
      acceptNewHostKey?: boolean;
    },
    signal: AbortSignal,
    pool?: ConnectionPool,
  ) {
    if (!params.command?.trim()) throw new Error("command must not be empty.");

    const { name, profile, note } = await resolveForConnection(params.profile, {
      acceptNewHostKey: params.acceptNewHostKey,
      signal,
      pool,
    });
    const timeoutMs = Math.min(Math.max(params.timeoutSeconds ?? 120, 1), 3600) * 1000;

    const result = await withConnection(
      profile,
      { signal, acceptNewHostKey: params.acceptNewHostKey, profileName: name },
      (connection) =>
        execCommand(connection, params.command, {
          cwd: params.cwd,
          timeoutMs,
          signal,
        }),
      pool,
    );

    return {
      content: [{ type: "text" as const, text: withNote(formatExecResult(result), note) }],
      details: {
        profile: name,
        host: profile.host,
        exitCode: result.code,
        signal: result.signal,
        durationMs: result.durationMs,
        truncated: result.truncated,
        stdoutBytes: result.stdout.length,
        stderrBytes: result.stderr.length,
      },
    };
  },
};
