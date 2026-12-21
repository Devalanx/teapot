# Teapot security review (red team), 2026-12-21

The attacker is the AI agent itself: either it has been tricked by a prompt injection in a web page, log line or server output, or it is simply misbehaving. Its goal is to obtain a secret value, or to act without the user's approval.

Everything marked **Proven** was exploited on scratch data. The user's real vault was never touched.

## Status (same day): fixed

| Finding | Fix |
|---|---|
| C1 disk access | Mitigated: guard hook blocks shell commands naming Teapot's files, console credentials or private keys; Claude Code deny rules block Read/Edit of `~/.config/teapot`, `~/.ssh`, Teapot MCP logs. Full fix (separate OS user) is on the roadmap. |
| C2 token leak | Fixed: URLs carry a one-time 2-minute launch code, never the token; MCP no longer logs the URL; `/api/reveal` removed (no endpoint returns a secret). |
| C3 XSS | Fixed: every inline-handler argument goes through `js()` (\uXXXX-escaped), `esc()` escapes `'`, unescaped headers fixed; service/env/host names validated server-side; Electron refuses navigation away from the console and new windows; CSP tightened (`default-src 'none'`, `base-uri`/`form-action`/`frame-ancestors 'none'`). |
| H1 redirects | Fixed: redirects are never followed; the 3xx goes back to the agent. |
| H2 ssh_copy paths | Fixed: symlinks resolved; dotfiles/dot-folders in home, the Teapot data dir, `/proc` `/sys` `/dev` and key system files refused; downloads only under home or /tmp; overwriting always asks, even at Full. |
| H3 SSH creds over HTTP | Fixed: SSH login secrets can't be injected into HTTP; the allow-host prompt lists the secrets that would be sent. |
| H4 Full + secrets | Fixed: a secret the agent puts in stdin always asks, even at Full. Sudo stays automatic at Full (residual: on a NOPASSWD host the unused password line reaches the command). |
| M1 guessing | Mitigated: console warns on secrets under 12 characters. |
| M2 wrapped base64 | Fixed: encoded forms matched across line breaks. |
| M3 per-secret hosts | Not done (feature): the allow-host prompt now shows which secrets become reachable. |
| M4 hook advisory | Hook widened; still advisory by nature, documented in README. |
| L2 weak passphrase | Open: change it once passphrase rotation exists. |

## Round 2 (external findings), fixed

| Finding | Fix |
|---|---|
| Approval reuse by agent-chosen code (HIGH) | HTTP approvals are keyed on a fingerprint of method, full URL, body, headers and injections; any change asks again. SSH approvals were already keyed on the exact command. Old saved "always" HTTP approvals no longer match and will ask once. |
| Encoded reads of remote key files (MEDIUM) | Commands naming credential files (`.ssh`, `id_*`, `/etc/shadow`, `.env`, `.pem`/`.key`, cloud/kube/docker creds, globs in dot-folders, recursive grep) ask first at every level except Full. PEM capture is documented as best-effort only. |
| Non-constant-time token compare (LOW) | `crypto/subtle` for the session token and one-time codes. |
| Passphrase to a PATH-resolved binary (LOW) | Desktop app only runs an absolute, owner-only-writable binary (`TEAPOT_BIN` or `~/.local/bin/teapot`) and passes the passphrase over stdin, not the environment. |
| Window navigable to any loopback page (LOW) | The window only loads its own daemon's origin or a port where the trusted Teapot binary is listening (checked through `/proc`). |
| Token refresh skips allowlist (LOW) | The replayed auth call is re-checked against the current allowlist; a removed host gets no credentials. |

## Bottom line

Today a determined agent can get every secret. The core idea — the agent never sees values, and output is masked — is sound. The holes sit around that core: the desktop console, files left lying on disk, and HTTP redirects. All of them can be fixed.

---

## Critical

### C1. The agent can read the vault key and the vault from disk
The agent runs as the same OS user as Teapot. With its normal Read or Bash tools, it can read:
- `~/.config/teapot/daemon.env`, which holds the passphrase in plain text;
- `vault.bin`;
- every key in `~/.ssh`.

That is enough to decrypt everything offline. The guard hook does not stop this.

**Fix**
- Run the broker under a separate OS user, or behind a sandbox the agent cannot see into. This is the real fix.
- Until then:
  - Unlock with the OS keychain (Secret Service or libsecret) instead of `daemon.env`.
  - Add Claude Code `permissions.deny` Read rules for `~/.config/teapot/**` and `~/.ssh/**`.
  - Have the guard hook block `cat`, `cp`, `python` and similar commands on those paths.
- Document plainly that, without a separate user, protection is best-effort.

### C2. The console token leaks, and the token alone unlocks every secret — Proven
The token is written in several places the agent can reach:
- `teapot mcp` prints `teapot ui: http://127.0.0.1:PORT/#TOKEN` to stderr. Claude Code saves that to `~/.cache/claude-cli-nodejs/*/mcp-logs-teapot/*.jsonl` with mode 0644. 14 such files exist on this machine right now.
- It is also passed on the process command line (`--url`, `--app=`), which `ps` shows to every process.

With the token, a plain `curl` to loopback can:
- `GET /api/reveal`, which returns any secret in plain text;
- `POST /api/approve`, so the agent approves its own requests;
- `POST /api/access`, which sets Full;
- `POST /api/ssh/setup`, which re-points a server to a host the attacker controls.

The guard hook explicitly allows credentialed curl to localhost.

**Fix**
- Never write the token to stderr, argv or logs. Hand it to Electron through an inherited pipe or file descriptor, or a 0600 file that is deleted right after reading.
- Remove `/api/reveal`, or require a fresh OS-level user check (keychain prompt or PIN) for every reveal.
- Approve, access changes and setup must require proof that a human did it. Put the token only in Electron's memory and do not serve the console API to plain HTTP clients: use a Unix socket with peer-credential checks, or a per-launch secret that never touches disk.
- Rotate the token on each start. This is already done, but the old log files still hold live tokens while the process runs.

### C3. Stored XSS in the console: agent text runs as code — Proven
The `esc()` helper does not escape `'`. Names chosen by the agent are placed inside inline handlers such as `onclick="pick('${esc(s.name)}')"`. The same is true of `allow('${esc(n.service)}','${esc(n.env)}','${esc(n.host)}')`, `delService(...)`, and `toggleEnv('${e.name}')` / `addHost('${e.name}')`, which have no escaping at all.

Proof: `teapot call -service "x');document.title='PWNED-'+location.hash.length;//"` stored the name, because `EnsureService` accepts any non-empty name and keeps it even when the call fails. Clicking the service in the console ran the payload, and the title became `PWNED-33` (the script could read the token).

The injected script runs with the token. It can reveal secrets, approve, or set Full. There is no `will-navigate` lock in Electron, so it can also send data out by navigating to an external URL, which CSP does not block.

Escaping `'` as `&#39;` would not be enough: the browser decodes entities inside attributes before running the JavaScript.

**Fix**
- Remove every inline `on*=` handler with interpolated data. Use `data-*` attributes and one delegated `addEventListener`.
- Change the CSP to `script-src 'self'` with no `unsafe-inline`, and move the JavaScript to a file.
- Validate names on the server: services, envs and hosts must match `^[A-Za-z0-9._-]{1,64}$` (hosts by hostname or IP rules).
- Do not create a service when a call fails.
- Electron: deny `will-navigate` and use `setWindowOpenHandler(() => ({action:'deny'}))`.

---

## High

### H1. HTTP redirects send secrets to hosts that are not allowed — Proven
The allowlist is checked only on the first URL. Go's client follows redirects and copies custom headers to the new host.

Proof: allowed host `127.0.0.1` answered with 302 to `localhost:PORT`. That host is not allowed, and it received `X-Api-Key: top-secret-value`.

Any allowed API that has an open redirect, or that is compromised, leaks the key.

**Fix:** set `CheckRedirect` on the client. Refuse redirects whenever a secret was injected, or allow them only to hosts on the allowlist and re-inject the secret there.

### H2. ssh_copy can move any local file, including Teapot's own
The upload direction reads any absolute local path. An agent can upload `daemon.env`, `vault.bin` or `~/.ssh/id_*` to a server and then `cat` them there. Masking will not catch the passphrase file or the raw vault.

Under Full access, the download direction overwrites any local file without asking. Examples: `~/.local/bin/teapot`, `~/.claude/settings.json` (to remove the guard hook), `~/.bashrc`.

**Fix**
- Always deny paths under the Teapot directory, `~/.ssh`, `~/.config`, `~/.claude`, `~/.local/bin`, and shell rc files.
- Better still, limit local paths to the project working directory plus an allowlist the user configures.
- Downloads that replace an existing file should always ask, even under Full.

### H3. SSH passwords can be sent to an HTTP host
The `call` tool can inject any secret in the env, including `SSH_PASSWORD` and `SUDO_PASSWORD`, into an HTTP request. The "allow this host?" prompt does not say which secret will be sent. A user who approves a harmless-looking host gives away the server password.

**Fix:** mark SSH credentials as SSH-only so they cannot be injected into HTTP. Every approval prompt must show which secret goes to which host.

### H4. Under Full, the masking promise does not hold
At Full, commands that carry secrets run without asking. The agent can write `{{secret.X}}` into a command and transform it on the server: `rev`, `od -c`, `tr`, splitting into characters, or xor. The output does not match any masked encoding, so the agent reads the secret. The README says the agent "can't read, print or leak them". That claim is false at Full.

**Fix:** secret-bearing commands always ask, at every level. Alternatively, add a per-secret "can be used without asking" option that defaults to off. Correct the README.

---

## Medium

### M1. Masking can be used to guess weak secrets
The agent can print candidate values and see which one comes back as `[REDACTED]`. That lets it confirm a guess, which is practical for short or dictionary passwords.

**Fix:** generate secrets with `secret_set generate`, warn about weak secrets in the UI, and rate-limit or flag output that contains many guesses.

### M2. Wrapped base64 defeats masking
`base64` (GNU) wraps at 76 characters. A secret of more than about 57 bytes, such as a private key or a long token, spans a line break and is not matched.

**Fix:** match ignoring whitespace in base64 and hex runs, or mask line-wrapped variants as well.

### M3. A secret is not bound to one host
Inside an env, any allowed host can receive any of the env's secrets.

**Fix:** allow an optional host list per secret.

### M4. The guard hook is advisory only
It can be bypassed with `python -c`, `nc`, `bash -c "$(echo … | base64 -d)"` and similar. That is fine as a nudge, but it must not be sold as a control. C1 and C2 are what actually matter.

---

## Low

- **L1. Short secrets over-mask.** A short secret such as `123` can mask unrelated output. Approval codes can collide with masked values. Require a minimum secret length, or warn.
- **L2. The current vault passphrase is weak and was typed into a chat transcript.** Rotate it once a "change passphrase" option exists, or re-create the vault.
- **L3. Logs are world-readable.** The MCP log files are 0644. That belongs to Claude Code, but Teapot should never put secrets there (see C2).

---

## What held up

- SSH host keys are always pinned, and a key mismatch is refused.
- The vault uses AES-GCM with a 600k-iteration KDF, and writes are atomic and locked.
- Masking covers raw, base64, hex, URL and JSON forms, and is fuzz-tested.
- The console binds to loopback only, and the token is checked on every API route.
- Electron runs with context isolation on and node integration off.

## Fix order

1. C3: XSS, inline handlers and CSP. This is small and stops one-click takeover.
2. C2: keep the token out of logs and argv, and remove or gate `/api/reveal` and approve.
3. H1: redirect guard. Two lines.
4. H2: path rules for ssh_copy.
5. H3 and H4: SSH-only secrets, and secret-bearing commands always ask.
6. C1: run as a separate user or use the keychain, and add deny rules. This is the larger change.
7. M items.
