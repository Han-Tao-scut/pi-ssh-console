---
name: ssh-remote-work
description: Work on a remote machine over SSH - run commands, inspect logs and configuration, and move files with SFTP. Use whenever the task belongs on another host, for example deploying or restarting a service, reading logs on a server, checking disk or process state, copying a build artefact to or from a machine, or anything the user describes as "on the server", "on the NAS", "on staging", or by a hostname. Also covers what to do when a connection fails and how to read a host key warning.
allowed-tools: ssh_status, ssh_profile, ssh_totp, ssh_exec, ssh_list, ssh_upload, ssh_download, ssh_doctor
---

# Working on a remote host

Commands run through `ssh_exec` land on someone's actual machine. That is the
whole value and also the whole risk: there is no undo, and the blast radius is
whatever the account can reach.

## Before the first command

`ssh_status` shows which hosts are configured and which one is active. **When
more than one exists, pass `profile` explicitly** rather than relying on
whichever was active from an earlier session - "restart nginx" on the wrong
host is not recoverable by apologising.

If the user names a host you have no profile for, say so and ask for the
details rather than guessing at a hostname.

For a host requiring TOTP, the user stores the seed in a private local file;
use `ssh_profile` with `action: totp` and `totpSecretFile` set to that file's
path. Never ask the user to put the seed or one-time code in chat or tool
arguments. Automatic key installation is disabled for TOTP profiles. Use
`ssh_totp` to check local generation without revealing the code; SSH tools
generate and submit it automatically during authentication. After an
authentication failure, do not retry blindly: check the cause, account-lock
policy and whether the server permits reuse of a code in the same time window.
Opening or refreshing `/ssh-status` authenticates to collect host metrics when
no reusable TOTP connection exists and may consume a code.

## Running commands

Each `ssh_exec` call runs a separate command. Authenticated sessions may reuse
an existing connection for every authentication method, but there is no
persistent shell, which has two consequences worth remembering:

- **State does not carry over.** `cd /var/log` in one call does not affect the
  next. Use the `cwd` parameter, or chain with `&&` in a single command.
- **There is no TTY.** Anything interactive hangs until the timeout: `sudo`
  that prompts for a password, `top`, `vim`, `apt` without `-y`. Use
  non-interactive forms (`sudo -n`, `apt-get -y`, `systemctl --no-pager`), and
  if a password prompt is genuinely needed, tell the user rather than trying to
  feed it in.

Read the exit code, not just the output. A command that printed nothing and
exited 1 failed; reporting "done" because stdout was empty is wrong.

## Reading before writing

Prefer commands that observe over commands that change, and look before you
act: `systemctl status` before `systemctl restart`, `ls` before `rm`, a diff
before an overwrite.

For anything destructive or disruptive - deleting files, restarting services,
changing configuration, `chmod`/`chown` on system paths, package installs,
anything with `sudo` - **say what you are about to run and why, and let the
user confirm**, unless they already asked for exactly that. Piping a remote
script into a shell (`curl ... | sh`) is not something to do on someone's
server on your own initiative.

## Files

`ssh_list` gives a structured listing with sizes, modes and dates - use it
rather than parsing `ls` output. `ssh_download` and `ssh_upload` move files
over SFTP; prefer them over `cat`-ing a file through `ssh_exec`, which mangles
binaries and pushes the whole content through the model for nothing.

## When it does not connect

The error usually says which layer failed. Work from it rather than retrying:

- **"not in known_hosts"** - the host has never been seen. Show the user the
  fingerprint and ask them to confirm it against the server before re-running
  with `acceptNewHostKey: true`. Do not pass that flag reflexively; it is the
  moment the trust decision is made.
- **"HOST KEY CHANGED"** - stop. This is either a reinstalled server or
  someone between you and it. Never work around it by disabling host key
  checking. Relay the message; the user has to resolve it deliberately.
- **"rejected the credentials"** - user name, password or key is wrong, or the
  key is not in the remote authorized_keys. For profiles without TOTP,
  `ssh_authorize` can fix the last one.
- **"refused the connection"** - nothing is listening: wrong port, or sshd is
  down.
- Something about the local environment - run `ssh_doctor`, which reports what
  is missing and what to do about it.

## Tunnels

`ssh_tunnel` is the one tool here whose effect outlives the call: a forward
keeps running until stopped, its time limit expires, or the session ends.

- Start one only when something actually needs it, and tell the user it is
  running and how to reach it.
- Open tunnels are listed in `/ssh-status` and summarised in the footer for
  as long as they last. `ssh_tunnel action list` and `ssh_status` also list
  them; check one before starting another tunnel for the same purpose.
- Stop tunnels when the work that needed them is done rather than leaving them
  open for the rest of the session.
- `bind` defaults to loopback. Do not set it to `0.0.0.0` unless the user asked
  for the service to be reachable from other machines, and say plainly what
  that exposes when you do.

## What to report back

Give the user the command's actual output and its exit code. When a command
failed, quote stderr rather than summarising it - the exact message is what
they need. Say which host you ran it on.
