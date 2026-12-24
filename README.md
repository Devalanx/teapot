<div align="center">

<img src="docs/icon/teapot.png" width="112" alt="Teapot icon">

# Teapot

### Let AI agents work on your servers and APIs — without ever giving them your passwords.

Teapot is a credential broker for AI coding agents. The agent asks; Teapot logs in,
does the work, and hands back the result with every secret masked.
**You keep the keys. The agent keeps working.**

</div>

---

## The problem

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

## The Teapot way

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

## Why teams use Teapot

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
- **Setup forms appear only when needed** — when the agent reaches a server Teapot
  doesn't know yet.
- Search, one **+ New** button for servers and APIs, services grouped by type.
- Per-server **Users** tab: login method, environment and trust level at a glance;
  edit or remove in one click.
- Per-server **Activity** and **Approvals**, light and dark themes.

### Agents use it by default
Teapot tells connected agents how to use it, ships with an agent skill, and can
optionally block raw `ssh`/`scp`, credentialed `curl`, and any shell access to
Teapot's own files and your private keys — so the safe path is also the only path.

> **Know the limit.** The agent runs as your OS user. The guard hook and the
> agent's file-permission rules keep it away from Teapot's vault and your keys,
> but a determined process running as you can always read your own files. For
> hard isolation, run Teapot under a separate OS user (on the roadmap).

---

## Who it's for

- **Developers** who want an AI assistant to deploy, debug and maintain servers
  without handing over root passwords.
- **DevOps and platform teams** who need AI help on infrastructure *with* guardrails
  and an audit trail.
- **Security-minded organisations** that want to adopt AI agents without accepting
  credential sprawl.

## How it compares

| | Paste secrets into chat | Secret manager (Doppler, 1Password, Vault) | Access gateway (Teleport, Boundary) | **Teapot** |
|---|:---:|:---:|:---:|:---:|
| Agent never sees the secret | ❌ | ❌ (hands it to the process) | ✅ | ✅ |
| Masks secrets in what comes back | ❌ | ❌ | ❌ | ✅ |
| Human approval per action | ❌ | ❌ | ✅ (per session) | ✅ (per command) |
| Built for AI agents & prompt injection | ❌ | ❌ | ❌ | ✅ |
| Runs locally, no infrastructure | ✅ | ➖ | ❌ | ✅ |

---

## Get started

```sh
git clone git@github.com:Devalanx/teapot.git && cd teapot
./install.sh
```

`install.sh` builds Teapot into `~/.local/bin`, installs the desktop app, and sets up
Claude Code: the MCP server, the `teapot` skill, the guard hook that sends SSH and
credentialed API calls through Teapot, and deny rules that keep agents away from the
vault and `~/.ssh`. It's safe to re-run after `git pull`. Needs Go, python3, and
Node/npm for the desktop app (`./install.sh --no-app` skips it).

Optionally keep the vault unlocked without typing the passphrase each time:

```sh
mkdir -p ~/.config/teapot && chmod 700 ~/.config/teapot
printf 'TEAPOT_PASSPHRASE=%s\n' 'your-long-passphrase' > ~/.config/teapot/daemon.env
chmod 600 ~/.config/teapot/daemon.env
```

Secrets are not synced between machines: on a new laptop, agents ask for each
login or token the first time they need it.

Then just ask your agent: *"Check disk space on 203.0.113.10 as root."*
Teapot's window opens, you enter the login once, and the agent carries on.

<details>
<summary><b>Technical reference</b> — agent tools, CLI, data, tests</summary>

**Agent tools (MCP):** `list_services`, `ssh_setup`, `ssh_exec`, `ssh_upload`,
`ssh_download`, `ssh_copy`, `call`, `secret_set`, `result_read`.
Answers: `allow`, `ask` (user is approving — retry), `setup` (user is filling in the
setup form — retry), `deny`.

**CLI:** `teapot mcp`, `teapot ui`, `teapot ssh add|key|password|run`,
`teapot secret set`, `teapot allow`, `teapot auth`, `teapot services`, `teapot log`,
`teapot export curl|postman`.

**Data:** `~/.config/teapot` — `store.json`, encrypted `vault.bin`, `daemon.env`
(override with `TEAPOT_DIR`).

**Build & test:** `go build ./...` · `go test -race ./...` (includes an in-process SSH
server and fuzz tests for masking and command classification).

**Design docs:** [`docs/REDESIGN.md`](docs/REDESIGN.md) (design and threat model),
[`docs/ROADMAP.md`](docs/ROADMAP.md).

</details>

---

## Roadmap

**Coming next**
- [ ] One shared Teapot process — approvals and setup prompts reach you in any window
- [x] APIs with the same guided setup as SSH
- [ ] Per-user access for APIs
- [ ] Permissions per agent and project — who may use which server, user or command
- [ ] Environment tags (e.g. `customer-x`, `eu`)
- [ ] Database access — safe queries on Postgres and MySQL

**Security**
- [ ] Run Teapot as a separate OS user, so the agent can't read its files at all
- [ ] Change the vault passphrase from the app
- [ ] Unlock with the OS keychain instead of a passphrase file
- [ ] Re-confirm a changed server key from the app
- [ ] Tamper-evident audit log and rate limits

**SSH**
- [ ] Jump hosts / bastions and port forwarding
- [ ] ssh-agent and SSH certificates
- [ ] Run a command across many servers at once
- [ ] Live, streaming sessions for long-running commands

**More services**
- [ ] OAuth2, AWS, GCP, mTLS authentication
- [ ] Kubernetes, Git, SMTP and cloud CLIs (`aws`, `gcloud`, `az`)
- [ ] Import existing Postman collections

**App**
- [ ] Packaged installers for Linux, macOS and Windows
- [ ] Desktop notifications when something is waiting for you
- [ ] Usage dashboard

---

## License

MIT — see [`LICENSE`](LICENSE).
