<div align="center">

<img src="docs/icon/teapot.png" width="112" alt="Teapot icon">

# Teapot

### Let AI agents work on your servers and APIs — without ever giving them your passwords.

[![Release](https://img.shields.io/github/v/release/Devalanx/teapot)](https://github.com/Devalanx/teapot/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

Teapot is a credential broker for AI coding agents. The agent asks; Teapot logs in,
does the work, and hands back the result with every secret masked.
**You keep the keys. The agent keeps working.**

[Install](#install) · [How it works](#how-it-works) · [Features](#features) · [Security](#security-model) · [Reference](#reference)

<img src="docs/screenshot-popup.png" width="340" alt="Teapot's corner popup asking for an API's login">

<sub>When an agent reaches something new, Teapot asks you in a small corner popup — only the fields that request needs.</sub>

</div>

---

## Install

**1. Install**

| | |
|---|---|
| macOS, Linux (Homebrew) | `brew install devalanx/tap/teapot` |
| Windows | `winget install Devalanx.Teapot` |
| Debian, Ubuntu | download the `.deb` from the [releases page](https://github.com/Devalanx/teapot/releases), then `sudo apt install ./teapot_*.deb` |
| Fedora, RHEL | download the `.rpm` from the [releases page](https://github.com/Devalanx/teapot/releases), then `sudo dnf install ./teapot-*.rpm` |

**2. Connect it to Claude Code**

```sh
teapot setup
```

This installs the `teapot` skill, the guard hook that sends SSH and credentialed API
calls through Teapot, deny rules that keep agents away from the vault and `~/.ssh`,
and registers the MCP server. Needs python3 for the guard hook. Safe to re-run.
Restart open Claude Code sessions afterwards.

On Linux every package includes the desktop app: Teapot appears in your app menu
(`teapot app` opens it), and requests pop up in the corner of the screen. On macOS
and Windows the packages are command-line only for now, and Teapot opens its window
in Chrome/Chromium (or your browser).

**3. Try it**

Ask your agent: *"Check disk space on 203.0.113.10 as root."*
Teapot's window opens, you enter the login once, and the agent carries on.

**Unlock without typing the passphrase** (optional)

Teapot can keep the passphrase in your OS keychain so you don't type it each time —
your OS keychain (Secret Service on Linux, Keychain on macOS, Credential Manager on
Windows), not a file:

```sh
teapot unlock --remember     # asks for the passphrase once; `teapot unlock --forget` undoes it
```

After 12 hours with no agent call and nothing done in the window, Teapot forgets the
key; the window then asks you to unlock (`TEAPOT_IDLE_LOCK=8h` changes the time,
`0` turns it off). An older setup that keeps the passphrase in a plain file still
works, but the window shows a warning with a one-click "Move to keychain".

Secrets are not synced between machines: on a new laptop, agents ask for each
login or token the first time they need it.

---

## How it works

Teapot sits between the agent and your infrastructure.

```
   AI agent                     Teapot                        Your servers & APIs
  ─────────                    ────────                      ─────────────────────
  "restart nginx on   ───▶   checks your rules      ───▶    ssh deploy@web-prod
   web-prod"                 asks you if needed               sudo systemctl restart …
                             adds the password/key
  "done, exit 0"      ◀───   masks every secret     ◀───    output
                             logs what happened
```

- The agent refers to secrets **by name** — `{{secret.DB_PASSWORD}}` — and never
  sees the value.
- You enter credentials **in Teapot's own window**, never in the chat.
- You decide, per server and environment, **how much the agent may do on its own**.

---

## Why Teapot

AI agents are now good enough to deploy code, restart services, read logs and call
production APIs. To do that, they need access — and today that usually means
pasting a password into the chat, putting a token in a config file, or letting the
agent run `ssh` with your keys.

Every one of those choices leaks:

- Secrets end up in **chat transcripts, logs and model context** — forever.
- The agent can send a credential **anywhere**, including somewhere it was tricked
  into by a malicious web page or log line (prompt injection).
- There is **no record** of what was run, and **no moment to say "wait"** before a
  destructive command on production.

### What you get

| | |
|---|---|
| 🔐 **Secrets never reach the AI** | Passwords, keys and tokens stay in an encrypted vault on your machine. The agent can use them, but can't read, print or leak them — not even if it's prompted to. |
| 🧑‍✈️ **You stay in control** | Risky actions pause for your approval. Production can be "ask me first", your dev box can be "go ahead". |
| ⚡ **Zero friction for the agent** | No copy-pasting credentials, no setup scripts. When the agent needs a new server, Teapot opens a form for you, and the agent's request continues the moment you save. |
| 🧾 **A clear record** | Every command and call is logged per server, with output — secrets masked. |
| 🛡 **Built for the age of prompt injection** | Server output is treated as untrusted data, secrets can only go to the hosts you allowed, and changed SSH host keys are blocked as a possible attack. |
| 🏠 **Local-first** | One small program on your machine. No cloud account, no third party holding your keys. |

---

## Features

Teapot ships SSH, HTTP, SQL and WinRM. Other protocols come as add-ons.

### SSH, done safely
- **Run commands** on any server — the agent never handles the login.
- **`sudo` without exposing the password** — Teapot types it for the agent.
- **Read, write and copy files**, including config files that need a password
  (`{{secret.NAME}}` is filled in on the server, never in the chat).
- **Large files and archives** move between your machine and the server without
  passing through the AI. Your keys, credentials and settings (dotfiles in your
  home folder) can never be copied out or overwritten this way.
- **Several users per server** — e.g. `deploy` can work freely while `root`
  always asks you first.
- **Your existing SSH keys** — pick one from `~/.ssh` by name; it's used in place
  and never displayed. Works with your `~/.ssh/config` aliases.
- **Host-key pinning** — you confirm a server's fingerprint once; any change
  afterwards is blocked.

### APIs, with the auth handled
- Authenticated HTTP calls with your token, key or login applied automatically.
- A new API is added the same way as a server: the agent calls it, Teapot's window
  asks you for the host, auth type and token, and the agent's call carries on.
- Secrets are only ever sent to the hosts you allow — redirects are never followed
  with a secret attached, and SSH logins can never be sent over HTTP.
- Login flows that mint short-lived tokens run on their own — the agent just calls
  the API.
- **One record per API, across agent sessions.** Teapot knows an API by its host and
  path, so two agents calling the same endpoint under different names land on the
  same service and record, and are told the name Teapot uses.

#### More ways to log in to an API

Set these up in Teapot's window (the API form, or **settings** on an API environment). The agent can't pass them per call.

- **OAuth2 client credentials.** Enter the token URL, the client id, the client secret and an optional scope. Teapot fetches the token, keeps it in the vault and renews it when it expires or the API answers 401. The token URL's host is added to the allowed hosts: a client secret is only ever sent to a host you allowed.
- **AWS Signature V4.** Enter the region, the service (`execute-api`, `s3`, `es`…), the access key id and the secret access key, plus a session token for temporary credentials. Teapot signs each request as it is sent.
- **Client certificate (mTLS).** Paste the certificate and its key. They combine with any login above, or choose "Client certificate only". The key is used, never shown.

#### Trust

- **Check certificate** pins the API host's certificate, like an SSH host key. If the certificate changes, calls stop before anything is sent: check it again if the change was expected.
- A **private CA** (PEM) makes Teapot trust certificates your organization issues, instead of the system's CAs.
- A pin covers the API host only. A token URL on another host is checked with the CA you set, or the system's.
- **Through** sends calls through an SSH server you set up (a jump host). Teapot then reaches only the allowed hosts, on any port. The agent never gets a tunnel.

#### Rules

- **Read POST paths** (`/search`, `/v1/query/*`): POSTs to these only read, so `guarded` runs them without asking.
- **GraphQL.** On a path ending in `/graphql`, or one you list, a query is a read and a mutation a write. Subscriptions are refused. A batch, a persisted query, or a document Teapot can't read is treated as a write.
- Rules match only plain paths. A path with an escaped slash, `..` or `//` counts by its method, since the server could read it differently.

### Databases
- **Postgres, MySQL / MariaDB and SQL Server** — the agent sends a query, Teapot
  logs in for it and returns the rows as JSON.
- **Reads are checked as reads.** A query classified as a read runs in a read-only
  transaction on Postgres and MySQL; writes and deletes follow the access level.
- **Passwords, client certificates or Windows (domain) logins**, kept in the vault.
  Paste a connection URL and the setup form fills itself in; the URL is never
  stored.
- **Certificate pinning** — you confirm the server's TLS certificate once; a change
  is blocked. Databases can also be reached through an SSH jump host.
- **Secrets only as parameters** — `{{secret.NAME}}` is bound as a query parameter,
  never pasted into the SQL text.

```json
{"service":"shop","user":"app_ro","query":"SELECT id, total FROM orders WHERE id = $1","params":[42]}
```

> **Give the agent a login with only the permissions it needs** — e.g.
> `db_datareader` on SQL Server, a read-only role on Postgres or MySQL. Teapot's
> read/write check is a convenience on top of those permissions, not a guarantee:
> T-SQL can run several statements without a `;`, and on SQL Server reads rely on
> the check alone. Problems that exist the same way when you query the database
> directly (permissions, transaction behaviour, side effects the server allows)
> are the database's to solve; Teapot answers for its own checks and for reporting
> truthfully — for example, a timed-out write is reported as *outcome unknown*.

### Windows servers
- **PowerShell over WinRM** — the agent sends a script, Teapot logs in for it
  (NTLM for local or domain accounts, or Basic for local accounts) and returns the
  output and exit code. Set it up with **+ New → Windows server**.
- **HTTPS with a pinned certificate** — you confirm the server's certificate once;
  a change is blocked. Plain HTTP (port 5985) is only allowed through an SSH jump
  host, so the password never crosses the network unencrypted.
- **Reads are checked as reads.** A pipeline of `Get-`/`Test-`/`Measure-` cmdlets,
  `Select-Object`, `Where-Object`, `Format-Table` and the like runs at once on a
  guarded login; anything else follows the access level, and `Remove-*` always
  counts as a delete.
- **Secrets only as data** — `{{secret.NAME}}` goes in `stdin`, which the script
  reads as the string `$TeapotStdin`; it is never run as code.

```json
{"service":"dc1","script":"Get-Service -Name Spooler | Select-Object Status"}
{"service":"dc1","script":"Set-LocalUser -Name svc -Password (ConvertTo-SecureString $TeapotStdin -AsPlainText -Force)","stdin":"{{secret.SVC_PW}}"}
```

> **Give the agent an account with only the rights it needs** — not an
> administrator, or a JEA-restricted account. Teapot's read/write check is a
> convenience on top of those rights, not a replacement: PowerShell can do a lot
> from a command that looks like a read.
> **Elevation:** an administrator's WinRM session is already elevated, except for
> local admin accounts other than the built-in Administrator — Windows filters
> their token over the network (UAC remote restrictions) unless
> `LocalAccountTokenFilterPolicy` is set. *Test connection* shows
> `elevated: True/False`.

### Secrets that stay secret
- Encrypted, write-only vault — there is no way for the agent to read a value back.
- Give the agent a password once and it's stored safely; from then on it only uses
  the name.
- Need a new password (a database user, a service account)? The agent can have
  Teapot **generate one it never sees**.
- If a server prints a secret back — even base64- or hex-encoded, even wrapped
  across lines — Teapot masks it.
  Private keys that appear in output are captured and hidden automatically.

### Human approval, exactly where it matters
Five access levels, from most to least trusting:

| | Level | The agent may… |
|---|---|---|
| ⚡ | **Full** | do everything without asking — except putting a secret into a command or overwriting a local file, which always asks |
| 🔓 | **Open** | do anything except use secrets, sudo or delete |
| 🛡 | **Guarded** | read freely, ask before changing anything |
| ❓ | **Ask** | ask before every command |
| 🔒 | **Locked** | nothing |

Approve once, for the session, for a few minutes, or always — or deny.

### Environments that match how you work
- One shared list — `local`, `dev`, `stg`, `prod`, or your own — that you can
  rename and reorder.
- Set a **default trust level per environment**, with stricter rules per type if you
  like (e.g. *prod: Ask for APIs, Locked for SSH*).
- See at a glance how many servers and APIs live in each environment.

### A desktop app that stays out of the way
- **Requests pop up in the corner** — when the agent reaches a server Teapot doesn't
  know yet, or needs your approval, a small window slides up from the bottom-right
  corner with only the fields that request needs. Save or approve and it closes;
  "Open Teapot" opens the full window.
- Search, one **+ New** button for servers, databases, Windows servers and APIs, services grouped
  by type.
- Per-server **Users** tab: login method, environment and trust level at a glance;
  edit or remove in one click.
- Per-server **Activity** and **Approvals**, light and dark themes.

### Agents use it by default
Teapot tells connected agents how to use it, ships with an agent skill, and can
optionally block raw `ssh`/`scp`, credentialed `curl`, and any shell access to
Teapot's own files and your private keys — so the safe path is also the only path.

---

## How it compares

| | Paste secrets into chat | Secret manager (Doppler, 1Password, Vault) | Access gateway (Teleport, Boundary) | **Teapot** |
|---|:---:|:---:|:---:|:---:|
| Agent never sees the secret | ❌ | ❌ (hands it to the process) | ✅ | ✅ |
| Masks secrets in what comes back | ❌ | ❌ | ❌ | ✅ |
| Human approval per action | ❌ | ❌ | ✅ (per session) | ✅ (per command) |
| Built for AI agents & prompt injection | ❌ | ❌ | ❌ | ✅ |
| Runs locally, no infrastructure | ✅ | ➖ | ❌ | ✅ |

---

## Who it's for

- **Developers** who want an AI assistant to deploy, debug and maintain servers
  without handing over root passwords.
- **DevOps and platform teams** who need AI help on infrastructure *with* guardrails
  and an audit trail.
- **Security-minded organisations** that want to adopt AI agents without accepting
  credential sprawl.

---

## Security model

> **Know the limit.** The agent runs as your OS user. The guard hook and the
> agent's file-permission rules keep it away from Teapot's vault and your keys,
> but a determined process running as you can always read your own files. For
> hard isolation on Linux, use [hardened mode](#hardened-mode-linux).

### Hardened mode (Linux)

Normally Teapot runs as you, so an agent running as you could read the encrypted
vault file and wherever its passphrase is kept. Hardened mode moves Teapot to its
own system user, so nothing running as you can read the vault or open the console
without typing the passphrase. Optional; needs Linux with systemd.

```sh
sudo ~/.local/bin/teapot hardened install --user "$USER"   # asks before copying your data (or for a new passphrase)
teapot hardened status
```

It creates the system user `teapot`, copies the binary to `/usr/local/lib/teapot`
(root-owned), keeps the data in `/var/lib/teapot` (readable only by `teapot`), and
starts `teapot.service`. `teapot mcp` in your Claude Code sessions becomes a plain
pipe to the service's socket (`/run/teapot/teapot.sock`), which only your user and
root may connect to (checked by the kernel's peer credentials). The service starts
locked, with no keychain, environment or file to unlock from: open
`http://127.0.0.1:418/` (the window opens itself when an agent needs you) and log in
with the vault passphrase — that unlocks it. Wrong passphrases are rate-limited.

Limits: Linux only; root can still read everything; you log in again after every
restart of the service (and after the idle lock); SSH keys must be pasted into the
console — the service can't read `~/.ssh` or anything else in your home, so
`ssh_copy` can't reach your files either; and an agent can make the login wait by
spamming wrong passphrases. `sudo teapot hardened uninstall` switches back (your
data stays in `/var/lib/teapot` and it prints how to move it home; `--purge` deletes it).

---

## Reference

### Build from source

With the desktop app (Linux), from a checkout:

```sh
git clone https://github.com/Devalanx/teapot.git && cd teapot
./install.sh
```

`install.sh` builds Teapot into `~/.local/bin`, installs the desktop app, and sets up
Claude Code: the MCP server, the `teapot` skill, the guard hook that sends SSH and
credentialed API calls through Teapot, and deny rules that keep agents away from the
vault and `~/.ssh`. It's safe to re-run after `git pull`. Needs Go, python3, and
Node/npm for the desktop app (`./install.sh --no-app` skips it).

<details>
<summary><b>Technical reference</b> — agent tools, CLI, data, tests</summary>

**Agent tools (MCP):** `list_services`, `ssh_setup`, `ssh_exec`, `ssh_upload`,
`ssh_download`, `ssh_copy`, `sql_query`, `winrm_exec`, `call`, `secret_set`,
Answers: `allow`, `ask` (user is approving — retry), `setup` (user is filling in the
setup form — retry), `deny`.

**CLI:** `teapot setup`, `teapot app`, `teapot version`, `teapot mcp`, `teapot ui`, `teapot unlock --remember|--forget`, `teapot ssh add|key|password|run`,
`teapot secret set`, `teapot allow`, `teapot auth`, `teapot services`, `teapot log`,
`teapot export curl|postman`, `teapot hardened install|uninstall|status`, `teapot daemon`.

**Data:** `~/.config/teapot` — `store.json`, encrypted `vault.bin` (override with
`TEAPOT_DIR`). The passphrase lives in the OS keychain under service `teapot`,
account = that folder's path.

**Build & test:** `go build ./...` · `go test -race ./...` (includes an in-process SSH
server and fuzz tests for masking and command classification).

**Design doc:** [`docs/REDESIGN.md`](docs/REDESIGN.md) (design and threat model).

</details>

---

## License

AGPL-3.0 — see [`LICENSE`](LICENSE). Copyright © 2026 Elitesoft. For a commercial license without the AGPL terms, contact Elitesoft.
