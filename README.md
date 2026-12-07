# pi-ssh-console

[![npm version](https://img.shields.io/npm/v/pi-ssh-console.svg)](https://www.npmjs.com/package/pi-ssh-console)
[![license](https://img.shields.io/npm/l/pi-ssh-console.svg)](LICENSE)
[![node](https://img.shields.io/node/v/pi-ssh-console.svg)](package.json)

SSH client for the [pi coding agent](https://github.com/earendil-works/pi): run commands, move files, keep tunnels, and inspect hosts from the terminal or from a live card in Pi Web.

Version 2.0 adds the Pi Web SSH console, password and TOTP login, jump hosts, and automatic reclamation of idle connections. Existing profiles and tool names from 1.x continue to work.

![SSH console card in Pi Web](https://raw.githubusercontent.com/Han-Tao-scut/pi-ssh-console/refs/heads/main/docs/pi-web-ssh-card.png)

_Screenshot uses demo hosts only; no real infrastructure, public IP, keys or TOTP seed is shown._

## What is new in 2.0

| Area | What changed |
|------|--------------|
| Pi Web | `/ssh-status` opens a responsive right-panel card with host health, CPU/memory meters, pooled connections and running tunnels. |
| Authentication | Public key, password, password file, TOTP, and password + TOTP through SSH `keyboard-interactive`. |
| Jump hosts | A profile can connect through another profile. The jump connection is pooled and shared by commands, SFTP, status checks and tunnels. |
| Connection lifecycle | Authenticated connections are reused within a pi session and closed after **3 minutes idle**. The card shows a live countdown for each idle connection. |

Nothing external is required: SSH comes from [ssh2](https://github.com/mscdex/ssh2), keys are generated with Node's crypto, and no `ssh`, `ssh-keygen`, `ssh-copy-id` or `nc` binary is spawned. Windows, macOS and Linux use the same code path.

## Install

```bash
pi install npm:pi-ssh-console
```

Restart the pi session or run the package reload command if your pi version does not reload extensions automatically.

`pi-ssh-console` is a fork of [`pi-ssh`](https://github.com/patimweb-agents/pi-ssh). It registers the same tool and command names, so do not keep both loaded in one session. To switch:

```bash
pi remove npm:@patimweb/pi-ssh
pi install npm:pi-ssh-console
```

Pi Web 0.21.0 or newer is needed for the card. Older Pi Web versions and the terminal use the text view.

## Quick start

```yaml
ssh_setup:
  name: lab
  host: lab.example.com
  user: littlepenguin
```

```yaml
ssh_authorize:
  profile: lab
```

`ssh_authorize` generates a key if needed, installs its public key, then opens a second key-only connection to prove that passwordless login works. Running it twice is safe: an existing key is reused and appended only once.

Now run a command or open the console:

```yaml
ssh_exec:
  profile: lab
  command: uname -a
```

```text
/ssh-status
```

In the pi terminal, `/ssh-status` opens a text view: `r` refreshes and `Esc` closes. In Pi Web it opens the card shown above.

## Pi Web card

![Pi Web with the SSH console in the right panel](https://raw.githubusercontent.com/Han-Tao-scut/pi-ssh-console/refs/heads/main/docs/pi-web-overview.png)

Run `/ssh-status` in an interactive Pi Web session. The card opens in a right-panel tab, so the conversation and the SSH console remain usable side by side.

The card has three sections:

- **Hosts** — endpoint, authentication method, reachability, latency, jump-host badge, and Linux CPU/memory readings. Resource meters turn amber at 70% and red at 90%.
- **Connections** — authenticated clients currently owned by this pi session, grouped by profile and endpoint. A profile with several clients is marked `×N`. Idle clients show a live `idle m:ss` countdown; clients doing work show `in use`; tunnel-owned clients show `held`.
- **Tunnels** — running local and remote forwards, their actual listening address, destination, direction and lifetime.

Select **Refresh** to query again. There is no periodic background polling: opening the card or refreshing starts a query. Host probes and resource samples are shared within the session, with at most two concurrent probes.

Resource sampling reads `/proc/stat`, `/proc/meminfo` and `nproc` on the remote host, so it is Linux-only. Other systems still show reachability and report CPU/memory as unavailable. The card never receives passwords, passphrases, private-key paths or TOTP seeds. Pi Web limits card data to 64 KiB; if an unusually large overview exceeds that, the card reports the limit and the terminal view remains available.

## Authentication

A profile can use any of these methods, or a combination where the server supports it:

```yaml
# Private key
ssh_setup:
  name: lab
  host: lab.example.com
  user: littlepenguin
  privateKeyPath: ~/.ssh/id_ed25519

# Password: pi asks interactively on first use
ssh_setup:
  name: nas
  host: nas.example.com
  user: littlepenguin

# Password kept in a separate private file
ssh_setup:
  name: nas
  host: nas.example.com
  user: littlepenguin
  passwordFile: ~/.ssh/nas.passwd

# Password + TOTP
ssh_setup:
  name: secure
  host: secure.example.com
  user: littlepenguin
  passwordFile: ~/.ssh/secure.passwd
  totpSecretFile: ~/.ssh/secure.totp
```

### Password

Passwords are never accepted as tool arguments. When a profile needs one, Pi opens an interactive dialog; the value goes directly to the extension and `ssh2`, not into the model conversation or tool result.

By default the password is stored in `~/.pi/ssh-config.json`, which is written with mode `0600`. Pass `passwordFile` to keep it out of the config entirely: the file is written privately and the config stores only its path. The whole file is the password except for one trailing newline.

For a password-only profile whose password is stored in the config (not `passwordFile`) and that has no TOTP, the first connection can replace the password with a generated key:

1. Generate an ed25519 key.
2. Install its public key in the remote `~/.ssh/authorized_keys`.
3. Verify a second connection using only the key.
4. Write the key path into the profile and delete the stored password.
5. Continue with the operation you asked for.

The upgrade is attempted, not enforced. If the server refuses keys or the home directory is not writable, the password stays and the connection continues with a note in the result. Set `autoKey: false` to keep using a password. Profiles that use `passwordFile` or TOTP do not auto-upgrade; `ssh_authorize` can still perform the switch by hand for a non-TOTP profile.

### TOTP

TOTP is for servers that request a time-based code through SSH `keyboard-interactive`. Put the authenticator's `otpauth://totp/...` URI, or its Base32 seed, in a private file:

```text
~/.ssh/secure.totp
```

On POSIX the file must be owned by the current user and must not be group- or world-readable, for example `chmod 600 ~/.ssh/secure.totp`. On Windows, restrict the ACL to the current user; the extension does not verify Windows ACLs.

Attach it to a profile:

```yaml
ssh_profile:
  action: totp
  name: secure
  totpSecretFile: ~/.ssh/secure.totp
```

`ssh2` submits the password and the current code through `keyboard-interactive`. The code is generated in-process by [`otpauth`](https://www.npmjs.com/package/otpauth) and is not placed in a command, environment variable or tool result. A server that requests the password and code in one round is supported; a server that requests only the code after accepting a key is supported too.

`ssh_totp` checks local generation and remaining validity without returning the code:

```yaml
ssh_totp:
  profile: secure
```

It does not connect, validate clock synchronization or prove that the server accepts the code. The next real SSH connection generates a fresh code. Keep the local clock synchronized.

Configuring TOTP disables automatic key installation for that profile: a key-only test cannot establish that TOTP will keep working. `ssh_authorize` also refuses TOTP profiles. To remove TOTP configuration, use `ssh_profile` with `action: clear-totp`; the secret file itself is not deleted.

### Changing credentials

Passwords, key passphrases and password-file locations can be changed without putting the secret into the model conversation:

```yaml
ssh_profile:
  action: password       # password, clear-password, passphrase, clear-passphrase
  name: secure
```

Use `action: password-file` to move a profile to a private password file, or `action: password` to set a password interactively. The full action list is `list`, `use`, `delete`, `totp`, `clear-totp`, `password`, `password-file`, `clear-password`, `passphrase`, and `clear-passphrase`.

The TUI masks password entry. Some RPC clients, including clients using the extension UI protocol, receive a generic `input` request because that protocol has no secret-input flag. The value still does not enter the model conversation, but client-side masking depends on that client.

## Jump hosts

Point a profile at another configured profile:

```yaml
ssh_setup:
  name: bastion
  host: bastion.example.com
  user: littlepenguin
  privateKeyPath: ~/.ssh/id_ed25519

ssh_setup:
  name: gpu
  host: gpu.cluster.internal
  user: littlepenguin
  jumpProfile: bastion
```

The target hostname is resolved **on the bastion**, so private DNS names and addresses that only exist inside the network work. Each hop checks its own host key against `known_hosts`.

A jump chain can be more than one hop: the bastion profile may itself have a `jump` setting. Cycles are detected and rejected with an error instead of retrying forever.

The jump connection is authenticated once and pooled. Commands on the bastion, commands through it, SFTP through it and tunnels through it share the same authenticated hop, so a password or TOTP code is spent only once. The target connection still owns its own channel over that hop. The card marks such hosts with `Jump on <profile>`.

In the JSON config the field is `jump`, while the `ssh_setup` parameter is `jumpProfile`:

```json
{
  "profiles": {
    "gpu": {
      "host": "gpu.cluster.internal",
      "port": 22,
      "user": "littlepenguin",
      "privateKeyPath": "/home/littlepenguin/.ssh/id_ed25519",
      "jump": "bastion"
    }
  }
}
```

## Connections and idle reclamation

Authenticated connections are pooled per pi session and reused for `ssh_exec`, `ssh_list`, `ssh_upload`, `ssh_download`, `ssh_status` and resource sampling. This works for key, password and TOTP authentication, and for jump hosts.

A pooled connection becomes idle when no operation or dependent channel needs it. After **180 seconds (3 minutes)** without activity it is closed automatically. The next tool call simply authenticates again and reuses the new connection. A password or TOTP prompt may therefore appear again after a long pause.

The card shows the exact deadline as a live `idle m:ss` countdown. `in use` means a call is active; `held` means a tunnel or a dependent target owns the connection. Active, held and tunnel-owned connections are not reaped. The shared jump hop stays open while a target or tunnel still depends on it.

Ending the pi session closes its connection pool and all running tunnels. Tunnels that outlive their tool call keep their target connection open until stopped, expired or disconnected.

## Tools

| Tool | Description |
|------|-------------|
| `ssh_setup` | Store a host and non-secret routing data. Passwords and key passphrases are requested interactively; TOTP and password files are referenced by path. |
| `ssh_status` | List hosts and authentication methods; optionally test a connection. |
| `ssh_profile` | List, switch, delete, configure TOTP or a password file, and change passwords or passphrases interactively. |
| `ssh_totp` | Check local TOTP generation and remaining validity without returning the code. |
| `ssh_exec` | Run a command and return stdout, stderr and exit code. |
| `ssh_list` | List a remote directory with sizes, permissions and dates over SFTP. |
| `ssh_upload` | Copy a file to the remote host. |
| `ssh_download` | Copy a file from the remote host. |
| `ssh_keygen` | Create an ed25519 key pair in process. |
| `ssh_authorize` | Install a key and verify passwordless login. |
| `ssh_doctor` | Report local capabilities, permissions and anything that needs fixing. |
| `ssh_tunnel` | Open, close and list port forwards, and store named forwards in a profile. |

## Tunnels

A tunnel keeps running after its tool call returns. It ends when stopped, when `durationSeconds` expires, when the SSH connection drops, or when the pi session ends.

| Kind | Who listens | Who reaches the destination | OpenSSH equivalent |
|------|-------------|-----------------------------|--------------------|
| `local` | this machine, on `bind:listenPort` | the server, to `destHost:destPort` | `ssh -L` |
| `remote` | the server, on `bind:listenPort` | this machine, to `destHost:destPort` | `ssh -R` |

```yaml
ssh_tunnel:
  action: start
  name: db
  profile: lab
  kind: local
  listenPort: 5432          # 0 picks a free port
  destHost: db.internal     # resolved from the server
  destPort: 5432
  # durationSeconds: 3600
```

Named forwards can be stored in a profile:

```yaml
ssh_tunnel:
  action: define
  name: db
  kind: local
  listenPort: 5432
  destHost: db.internal
  destPort: 5432
  description: read replica
```

```yaml
ssh_tunnel: { action: start, name: db }
ssh_tunnel: { action: stop, name: db }
ssh_tunnel: { action: forget, name: db }
```

`bind` defaults to `127.0.0.1`. Setting it to `0.0.0.0` publishes the forwarded service to the whole network. A remote tunnel binding to anything other than loopback also needs `GatewayPorts yes` in the server's `sshd_config`.

SSH keepalives run every 15 seconds with four unanswered probes before the connection is considered dead. There is no automatic reconnect: a tunnel that dies stays dead and must be started again. Each tunnel owns its target connection; with a jump host, that target rides on the pooled jump connection.

## Commands

| Command | Description |
|---------|-------------|
| `/ssh <command>` | Ask pi to run a command on the active host. |
| `/ssh-key` | Set up passwordless login for the active host. |
| `/ssh-status` | Open the Pi Web card or the terminal status view. |

## Host key verification

Host keys are checked against `~/.ssh/known_hosts`, the same file OpenSSH uses. Hashed entries and `[host]:port` forms are understood. Each jump hop is verified separately.

- **Unknown host** → the connection is refused and the fingerprint is shown. Confirm it, then retry with `acceptNewHostKey: true`.
- **Changed key** → a hard failure with both fingerprints. Resolve it deliberately with `ssh-keygen -R <host>` after checking why the key changed.
- **Revoked key** → always refused.

`strictHostKey: false` disables the check. It removes the only protection against a machine-in-the-middle and should be reserved for disposable lab machines.

## Configuration

Profiles live in `~/.pi/ssh-config.json`, written atomically with mode `0600` because it can contain a password, a password-file path, a key passphrase or a TOTP-file path.

```json
{
  "profiles": {
    "bastion": {
      "host": "bastion.example.com",
      "port": 22,
      "user": "littlepenguin",
      "privateKeyPath": "/home/littlepenguin/.ssh/id_ed25519"
    },
    "secure": {
      "host": "secure.internal",
      "port": 22,
      "user": "littlepenguin",
      "passwordFile": "/home/littlepenguin/.ssh/secure.passwd",
      "totpSecretFile": "/home/littlepenguin/.ssh/secure.totp",
      "jump": "bastion",
      "autoKey": false
    }
  },
  "activeProfile": "bastion"
}
```

Every host-specific tool also accepts a one-off `profile` parameter, so several hosts can be used in one session without switching the active profile.

The file can be edited while pi is running. Writes merge with the current file, preserve unknown fields, and skip rewriting unchanged content. A save goes to a private temporary file and is renamed into place, so an interrupted write cannot truncate the config.

## Skills

| Skill | Purpose |
|-------|---------|
| `ssh-remote-work` | Choosing the right host, working without a TTY, reading before writing, and interpreting connection errors. |
| `ssh-key-setup` | The password-to-key switch, why keys are never overwritten, and why verification comes before removing a password. |

## Platform support

The SSH tools, Pi Web card, SFTP and tunnels work on Windows, macOS and Linux. No code path shells out to an SSH binary.

The CPU/memory overview currently depends on Linux `/proc` and `nproc`; other remote systems show reachability only. Windows uses ACLs rather than POSIX mode bits, so `ssh_doctor` reports file-mode limitations there instead of pretending `chmod` is sufficient.

The end-to-end tests start a real OpenSSH server on loopback when one is available and skip those tests on machines without `sshd`.

## Security boundaries

The extension keeps secrets out of tool arguments, tool results and card data. It does **not** create an operating-system sandbox. A model that can also run `bash` or read arbitrary files as the same user can read `~/.pi/ssh-config.json`, a private key, a password file or a TOTP seed. Real isolation requires restricting those tools or running pi under a separate OS account or container.

Passwords are stored in plaintext in the config or password file; they are not encrypted. TOTP seeds are likewise plaintext, protected by file permissions. Prefer key authentication, keep the TOTP file private, and rotate credentials if a file may have been exposed.

## Development

```bash
npm install
npm test
npm run test:coverage
npm pack --dry-run
```

The suite covers profile loading, password files, TOTP parsing, keyboard-interactive prompt handling, jump chains, idle reclamation, the Pi Web card state, and end-to-end SSH against a real `sshd` when available.

## License

MIT