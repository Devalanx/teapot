# Teapot Redesign — A Credential Broker for LLM Agents

Status: SSH MVP built 2026-12-20 (see §8.5) · rest is proposal

## 1. Goal in one sentence

An LLM asks Teapot to *do* something that needs a credential (call an API, run a
command over SSH, …). A human supplies credentials in a separate window. Teapot
adds the credential, performs the action, stores any credential that comes back,
and returns a masked result. The LLM never holds a secret value.

## 2. What the requirements really are

| # | Requirement | Consequence for the design |
|---|---|---|
| R1 | LLM never sees a secret value | Teapot performs the action itself (broker), not hand-out (secret manager). Single egress redactor. |
| R2 | Human enters secrets in a separate window | Out-of-band input channel. The secret must never pass through the LLM client, its transcript, or tool arguments. |
| R3 | Tool receives request, adds secret, sends | Secret *references* in the request (`{{secret.NAME}}`), resolved server-side per connector. |
| R4 | A secret in the response is stored and masked | Capture step: extract → store write-only → register with redactor → return a *named* mask the LLM can reuse. |
| R5 | Safe | Scope each secret to a target, gate by policy, human approval for risky actions, audit everything. |
| R6 | More than HTTP (SSH first) | A small connector seam behind one shared pipeline. |
| R7 | Built for LLMs | Few, task-shaped tools; self-describing results; actionable errors; token-efficient output. |

## 3. Reference designs we borrow from

| Project | What it does | What we take |
|---|---|---|
| **CyberArk Secretless Broker** | Sidecar proxy that injects creds for HTTP, SSH, Postgres, MySQL; the app never sees them | The exact model: *connector per protocol, credential injected at the broker*. Validates the multi-protocol direction. |
| **HashiCorp Boundary** (+ Vault) | Credential *injection* into SSH sessions; user never sees the key; session recording | Target = address + credential source + policy. Injection over brokering. Audit per session. |
| **Teleport** | Access to SSH/DB/K8s via short-lived certs, per-session approval (Access Requests), recording | Human approval queue with exact command shown; host-key/CA pinning; "role decides what you can run". |
| **ssh-agent / 1Password SSH agent** | Private key never leaves the agent; agent signs on request, can prompt per use | Keys stay in Teapot's memory; only signatures leave via `ssh.Signer`. Later: delegate to the user's existing agent. |
| **1Password `op run` / secret references** | `op://vault/item/field` placeholders resolved at exec time | Reference syntax in requests; resolution only at the edge. |
| **Doppler / Infisical** | Project × environment grid of secret values | Human UX (already adopted in `EXPERIENCE.md`). |
| **GitHub Actions `::add-mask::`** | Values become masked the moment they are known, including at runtime | Runtime capture registers new values with the redactor *before* emit. |
| **gitleaks / trufflehog** | Pattern + entropy detectors for secrets | Best-effort auto-detection of unknown secrets in output (private keys, `AKIA…`, JWTs, `password=`). |
| **MCP spec — URL-mode elicitation** (2025-11-25) | Server asks the client to open a URL for sensitive input; data never passes through the client. Spec forbids form-mode elicitation for secrets. | The standard way to do R2. Fallback when the client lacks support: open Teapot's own window. |
| **Anthropic "Writing tools for agents"** | Consolidated tools, clear names, meaningful context, truncation with pagination, actionable errors | Tool surface in §6. |
| **OWASP LLM Top 10 / "lethal trifecta"** | Prompt injection + private data + exfil channel = leak | Remote output is untrusted data; exfil channels are bounded by target scoping + approval, not by trusting the LLM. |

## 4. Gaps in the current build

Teapot already has the right core (vault, single redactor, allowlist, policy,
approvals, need-driven UI). The gaps:

1. **HTTP is hard-wired.** `engine.Call`, `CallRequest`, `Injection` modes, and the
   MCP `call` tool are all HTTP-shaped. SSH can't be added without a seam.
2. **`open` env skips the host allowlist** (`engine.go` Call). In an open env the LLM
   can send an injected secret to any host — that breaks R1. The allowlist must apply
   whenever a secret is injected, regardless of access level. Access level should
   only decide *approval*, never *where secrets may go*.
3. **Secret placement is mode-based** (`bearer|basic|header|query|form`). Works, but
   every new placement is code. Templates (`{{secret.NAME}}` in allowed slots) are
   more general and match what the LLM already writes.
4. **Capture is auth-only.** `is_auth` captures one token field. R4 needs general
   capture: any JSON path / header / regex → named secret.
5. **Masks are anonymous.** `[REDACTED]` tells the LLM nothing. A named mask
   `{{secret.NAME}}` lets the LLM pass the value forward without seeing it.
6. **Redactor misses encodings.** Only raw substrings (plus the basic-auth blob). An
   echo of a URL-encoded, base64, or hex form leaks. Matters a lot for SSH (`echo $X | base64`).
7. **Approval is retry-based.** The call returns `ask` and the LLM must retry later.
   LLMs handle "wait then retry" poorly. Better: block up to a timeout, then return
   a pending id with an explicit `await` tool.
8. **Secret entry is reactive only.** The LLM can't ask for a secret up front; it
   learns it is missing only by failing a call.

## 5. Target architecture

```
 LLM client ──MCP stdio──▶ teapot mcp (stateless front end)
                                │ unix socket JSON-RPC
                                ▼
                     ┌──────── daemon ────────┐
 Human ─ window ───▶ │  Web UI (loopback)      │
 (secrets, approve)  │                         │
                     │  Pipeline (shared):     │
                     │   resolve target/env    │
                     │   validate refs/scope   │
                     │   policy → approval     │
                     │   need secret? → elicit │
                     │   connector.Do  ────────┼──▶ HTTP / SSH / (DB, …)
                     │   capture               │
                     │   redact (single egress)│
                     │   audit                 │
                     │  Vault · Store · Redact │
                     └─────────────────────────┘
```

### 5.1 Nouns

- **Target** (rename of *service*): a named thing to act on, with a `kind`
  (`http`, `ssh`). Example: `jira` (http), `web-prod` (ssh).
- **Environment**: `dev|stg|prod…` per target. Holds the endpoint (base URL / SSH
  address + user + pinned host key), allowlist, access level.
- **Secret**: name × env value, write-only, scoped to *one target*. A secret
  for `jira` can never be injected into `web-prod`.

### 5.2 The connector seam

Two implementations exist from day one (HTTP, SSH), so the interface is earned:

```go
// A connector performs one action for a target. The pipeline has already
// gated it; secrets are resolved through Resolve so the connector never sees
// the vault and every resolved value is registered with the redactor first.
type Connector interface {
    Kind() string
    // Classify returns the effect (read/write/delete/exec) for policy and the
    // text shown to the human in an approval ("POST /issues", "ssh: systemctl restart nginx").
    Classify(req json.RawMessage) (policy.Effect, string, error)
    // Refs lists the {{secret.NAME}} references the request uses.
    Refs(req json.RawMessage) ([]string, error)
    Do(ctx context.Context, env store.Env, req json.RawMessage, resolve func(name string) string) (Output, error)
}

type Output struct {
    Fields map[string]string // e.g. status, exit_code
    Body   []byte            // stdout / response body (raw; redacted later)
    Extra  map[string][]byte // e.g. stderr, headers
}
```

Everything else — scoping, policy, approval, elicitation, capture, redaction,
audit, truncation — lives once in the pipeline.

### 5.3 Out-of-band secret entry (R2)

1. LLM call references `{{secret.DB_PASS}}` that isn't set, or LLM calls
   `secret_request` up front.
2. Teapot records a *need* and opens the human window:
   - **Preferred:** MCP URL-mode elicitation pointing at
     `http://127.0.0.1:<port>/need/<id>#token` (needs SDK support; current pinned
     go-sdk v0.2.0 likely lacks it — check when the toolchain allows a bump).
   - **Fallback (works today):** existing `OnNeed` → open the Electron/browser
     window on the need.
3. The call **waits** (default 120 s) for the human to save the secret, then
   continues. On timeout it returns `needs_secret` with the need id.
4. Never: form-mode elicitation, a `value` argument on any MCP tool, or a secret in
   a tool result.

### 5.4 Capture of returned secrets (R4)

Two layers:

- **Declared capture** (precise): the request carries
  `capture: [{name: "API_TOKEN", from: "json:access_token"}]`. Sources:
  `json:<path>`, `header:<Name>`, `regex:<re with one group>` (regex is the one
  SSH uses on stdout). Captured value → vault (same target/env) → redactor →
  output shows `{{secret.API_TOKEN}}`. Generalizes today's `is_auth`.
- **Auto-detect** (safety net): gitleaks-style patterns (PEM private keys, AWS
  keys, JWTs, `password=…`, high-entropy tokens after `token|secret|key`). Match →
  stored as `captured_<n>` → masked as `{{secret.captured_<n>}}`. Human can rename
  or delete it in the UI. Best effort; documented as such.

Ordering invariant: **capture and register before anything is written to the
result, the activity log, or the result cache.**

### 5.5 Redaction upgrade

For each registered value also register its common encodings: base64 (std, URL,
no-padding), hex, URL-encoding, JSON-escaped. Replace `[REDACTED]` with the named
mask `{{secret.NAME}}`. For streamed output (SSH), redact the fully buffered output,
not per chunk, so a value split across chunks is still caught.

This cannot be complete (`rev`, `cut -c`, char-by-char tricks). That is why the
real control for command-running connectors is §5.6, not the redactor.

### 5.6 Policy and approvals

- **Where secrets may go** (allowlist / pinned host) — always enforced when a
  secret is used. Not tied to access level. (Fixes gap 2.)
- **Whether to ask a human** — access level × effect, as today:
  `open | guarded | ask | locked`.
- **SSH effect classification** — a command is `read` only if it has no shell
  metacharacters (`; | & $ \` > < ( ) newline`) and its first word is on the env's
  read-only list (default: `ls cat head tail grep df du free uptime whoami id ps
  systemctl status journalctl uname hostname`). Anything else is `exec` (treated like
  write). Pattern matching on full shell is not trusted to be safe; the
  metacharacter rule keeps it sound.
- **Secret-bearing commands always ask** unless the env is `open` *and* the human
  ticked "allow use in commands" on that secret. Reason: once a secret is on a remote
  shell, the remote can transform and print it in ways redaction can't catch.
- **Blocking approval**: the call waits (default 120 s) while the human sees the
  exact command / request (with placeholders, never values) and approves with PIN
  where required. Timeout → `pending` + `approval_wait(id)`.

### 5.7 Untrusted output

Response bodies and stdout are attacker-controllable (prompt injection). Results
put them in a clearly named field (`output`), add `"untrusted": true`, and never
mix them into the instruction-like `message` field. The approval gate means a
prompt-injected follow-up action against a sensitive env still reaches a human.

## 6. LLM tool surface

Few tools, verb-shaped, consistent result envelope.

| Tool | Purpose |
|---|---|
| `targets_list` | Targets, kinds, envs, access level, allowed hosts, secret names and which are missing. Includes one-line usage hints per kind. |
| `http_request` | `{target, env, method, url, headers?, body?, capture?}`. Secret refs allowed in headers, query, body (body only for allowlisted hosts). Auth default from target config still applies. |
| `ssh_exec` | `{target, env, command, stdin?, timeout_s?, capture?}`. Non-interactive. |
| `secret_request` | `{target, env, name, reason}` — asks the human to enter a secret in the Teapot window; waits; returns `stored` or `pending`. Never accepts a value. |
| `approval_wait` | `{id}` — waits on a pending approval or need. |
| `result_read` | `{handle, offset, limit}` — page large output. |

Common result envelope:

```json
{
  "status": "ok | needs_secret | pending_approval | denied | error",
  "message": "short, actionable: what happened and what to do next",
  "data":   { "exit_code": 0, "http_status": 200 },
  "output": "redacted, truncated to 8 KB",
  "untrusted": true,
  "truncated": true, "handle": "r_123",
  "captured": ["API_TOKEN"],
  "pending_id": "p_7"
}
```

Errors tell the LLM the next step: *"secret DB_PASS is not set for web-prod/prod.
I opened the Teapot window for the user; call approval_wait with id n_4 or ask the
user to add it."*

`code` stays optional on `http_request` for recall/export; not required for SSH.

## 7. Connector roadmap (after SSH)

Ordered by value ÷ risk:

1. **SSH** (MVP) — `ssh_exec`.
2. **SFTP/SCP** — `ssh_upload` / `ssh_download` on the same SSH target (files
   pass through Teapot; downloaded content goes through the redactor + capture).
3. **SQL (Postgres, MySQL)** — `sql_query {target, env, query, params}`; read vs
   write by statement type; read-only transaction for `guarded`. Secretless Broker
   proves the model.
4. **Request signing** — AWS SigV4, GCP service-account JWT, OAuth2
   client-credentials as HTTP auth types (no new connector).
5. **Kubernetes** — HTTP connector + bearer/cert from a vaulted kubeconfig;
   classify by verb.
6. **SMTP** — send mail with vaulted creds; always `ask` (outward-facing).
7. **Git over HTTPS/SSH** — push/pull with vaulted token/key.
8. **Local command with env injection** (`op run` style) — most powerful, least
   containable; only behind `ask` on every call.

Not planned: interactive PTY sessions for the LLM (hard to gate, hard to redact
reliably). Revisit after SSH exec proves out.

## 8. SSH MVP — exact scope

### 8.1 Human side

- Add target: `teapot ssh add web prod deploy@10.0.0.5:22` (or UI). Teapot connects
  once, shows the host key fingerprint (SHA256), human confirms → pinned. Never
  `InsecureIgnoreHostKey`; a changed key blocks all calls and opens the window.
- Credentials per env, entered in the window: private key (PEM, optional
  passphrase) **or** password. Stored in the vault; key parsed into an
  `ssh.Signer` only in memory.
- Per-env: access level, read-only command list, "allow secret use in commands"
  per secret.

### 8.2 LLM side

```
ssh_exec {target:"web", env:"prod", command:"systemctl status nginx"}
→ {status:"ok", data:{exit_code:0}, output:"● nginx.service - …", untrusted:true}

ssh_exec {target:"web", env:"prod", command:"sudo -S systemctl restart nginx",
          stdin:"{{secret.SUDO_PASS}}\n"}
→ waits for approval (exec + secret-bearing) → runs → masked output
```

- Secret refs allowed **only in `stdin`** for the MVP. In `command` they would land
  in the remote process list and shell history. Use stdin for `sudo -S`,
  `mysql -p`, etc. Env-var injection (`PGPASSWORD=…`) is out: most servers reject
  `SendEnv` (`AcceptEnv` default), and inlining it in `command` hits the same
  process-list problem.
- `capture: [{name:"NEW_TOKEN", from:"regex:token=(\\S+)"}]` on stdout.
- Limits: timeout 60 s default / 300 s max, output cap 1 MiB read, 8 KB preview,
  rest behind `result_read`.
- No PTY, no agent forwarding, no port forwarding, no X11.

### 8.3 Code changes

| Area | Change |
|---|---|
| `go.mod` | Add `golang.org/x/crypto` (for `x/crypto/ssh`; no stdlib SSH). Pin `v0.42.0` for the go1.25 toolchain. |
| `internal/sshexec/` (new) | `Exec(ctx, addr, user, hostKey, auth, cmd, stdin, timeout) (exit, stdout, stderr, err)` with `ssh.FixedHostKey`, bounded readers. ~120 lines. |
| `internal/store` | `Kind` on service/target; on env: `Addr`, `User`, `HostKey`, `ReadOnlyCmds`. |
| `internal/engine` | Extract shared pipeline from `Call`; `Exec(kind, req)` dispatch; capture step; named masks; enforce allowlist/pinned host whenever a secret is used (fix gap 2); blocking approval/need wait. |
| `internal/redact` | Register encodings; named masks. |
| `internal/policy` | `ClassifyCommand(cmd, readOnly []string) Effect`. |
| `internal/mcp` | New tool names + envelope (§6). Keep `call` as an alias of `http_request` for one release. |
| `internal/web` | SSH env editor (addr, user, host-key confirm), key/password entry, need page per need id. |
| Tests | In-process SSH server from `x/crypto/ssh` in `sshexec` tests; engine integration: secret via stdin is used, echoed value (raw + base64) is masked, changed host key blocks, guarded `rm` asks, guarded `ls` runs, `ls; rm` asks. |

### 8.4 Done when

- An LLM in Claude Code runs `ssh_exec` against a real host with a key it never saw.
- A missing key opens the Teapot window; after the human saves it, the waiting call
  completes without the LLM retrying.
- `echo {{secret}}` and `echo {{secret}} | base64` via stdin both come back masked.
- A host-key change blocks calls until the human re-confirms.
- `go test -race ./...` green.

### 8.5 What was built vs deferred

Built: `internal/sshexec` (+ `sshtest` server), `engine.SSHExec` (policy +
approval wait + need wait + stdin secrets + capture + PEM auto-capture + audit),
`policy.ClassifyCommand`, encoded-form redaction, `ssh_exec` MCP tool,
`teapot ssh add|key|password|run`, `sudo` mode (Teapot feeds the sudo password via
`sudo -k -S`), `secret_set` (agent deposits a given value or a generated one it never
sees; no overwrite), secret-bearing and sudo commands always ask (even in `open`,
because remote transforms like `rev`/`od`/`sed` defeat redaction — verified against
real OpenSSH), masked command text in log/approvals, `cwd`, `ssh_upload`/`ssh_download`
(over the exec channel: `cat > path` / `cat -- path`, so the same gate applies;
binary via base64), output paging with `result_read` (30-min in-memory handles),
console textarea for `SSH_KEY` and SSH command
in approvals, allowlist enforced whenever a secret is injected (gap 2 fixed).

Deferred: tool renames / common envelope (§6), named masks (`{{secret.NAME}}`
instead of `[REDACTED]`), `secret_request` / `approval_wait`, interactive/PTY sessions, jump hosts, port forwarding, ssh-agent/certificates, multi-host runs, files over 1 MiB,
SSH editing in the console (CLI only), wait for HTTP calls, MCP
URL-mode elicitation (needs a newer go-sdk).

## 9. Threat model summary

| Threat | Control | Residual |
|---|---|---|
| LLM reads a secret value | No read API; single redactor; named masks | Encodings beyond the registered set |
| LLM sends secret to attacker host (HTTP) | Allowlist enforced whenever a secret is injected | Allowlisted host that echoes/stores input |
| LLM makes remote host leak secret (SSH) | Secret refs only via stdin; secret-bearing commands need approval; encoded redaction | Human approves a malicious command |
| Prompt injection from output | Output marked untrusted; approvals on sensitive envs | LLM acting within `open` envs |
| MITM on SSH | Pinned host key, no TOFU without human confirm | — |
| Secrets on disk | Encrypted vault; captured values same path | Passphrase strength |
| Rogue local process calls the daemon | 0600 socket, UI token, Host/Origin checks | Same-user malware |
