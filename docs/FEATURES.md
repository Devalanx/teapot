# Teapot — Implemented Features

What Teapot does today, grouped by function. Everything here is built and covered
by unit + integration tests (`go test ./...`).

---

## 1. Secret vault (write-only, encrypted)

The store for credentials. The agent never reads a value from it.

- **Write-only contract** — secrets go in; there is no tool or endpoint that returns
  a value. The only read path is internal injection and a human-only export reveal.
- **Encrypted at rest** — PBKDF2-SHA256 key derivation + AES-256-GCM, standard
  library only. The persisted blob never contains a plaintext secret (test-verified).
- **Per service + environment** — a secret is one NAME holding a different VALUE per
  environment (e.g. `JIRA_TOKEN` differs in dev vs prod).
- **Passphrase unlock** — wrong passphrase returns a locked error; an empty store
  initializes on first use.
- **Redactor registration** — every value set or loaded is registered with the
  egress redactor so it is masked on the way back.

## 2. Secure call (the agent door)

The single gated operation that runs an agent's request safely.

- **Agent brings the request** — method, URL, headers, body. No stored request
  catalog; the agent supplies the shape each time.
- **Credential injection** — Teapot places the secret into the request. Modes:
  - **bearer** — `Authorization: Bearer <token>`
  - **basic** — `Authorization: Basic base64(user:pass)` (built by Teapot)
  - **header** — any header name
  - **query** — any query parameter
  - **form** — an `x-www-form-urlencoded` body field (for OAuth2 password/client-
    credentials grants and form logins, whose secrets live in the body)
- **Full gate order** — ensure service → domain allowlist → access policy → inject →
  send → redact → log.
- **Redacted result** — status, headers, and body returned with secrets masked and
  the body capped.

## 3. Service-level auto-auth

The human configures auth once; the agent calls without ever handling a secret.

- **Configure once per service** — a default credential shape (mode + slot + secret
  NAME), set by the human.
- **Automatic application** — a call with no injections auto-applies the service's
  auth, resolving the right value for the target environment.
- **Per-env values** — the same auth shape uses a different secret value per env.
- **Explicit override** — an agent may still pass injections to override the default.

## 4. Access policy (what the agent may do)

Per-environment control over the agent, derived from the HTTP method's effect.

- **Access levels** — `open` (read + write), `guarded` (reads free, writes ask),
  `ask` (everything asks), `locked` (no agent calls).
- **Effect classification** — GET/HEAD/OPTIONS = read, DELETE = delete, others =
  write (safe default).
- **Fail-safe** — an unknown/corrupt level defaults to "ask", never to open.
- **Human is never gated** — policy applies to the agent only (human admin paths
  bypass it).
- **Decision outcomes** — allow (runs), ask (held, not sent), deny (refused).

## 5. Domain allowlist (exfil guard)

Stops a secret being sent anywhere the human didn't permit.

- **Per-env host allowlist** — only listed hosts may be targeted.
- **Scaled by access level** — an `open` env trusts the agent to any host (handy for
  local/dev); `guarded`, `ask`, and `locked` envs enforce the allowlist. The stricter
  the level, the tighter the leash on where a secret may go.
- **Strict matching** — exact host, port stripped, case-insensitive, no suffix
  tricks (`api.acme.com.evil.com` is rejected).
- **Unconfigured = blocked** — a non-open env with no allowlist blocks the agent until
  the human allows a host (the guard is real, not opt-in).
- **Append, don't clobber** — allowing a host adds to the env's list; existing hosts
  are kept.

## 6. Egress redaction

The single chokepoint that masks secrets leaving Teapot.

- **Register-before-emit** — values are registered the moment they enter, before any
  response can echo them.
- **Append-only** — a value is never un-registered, so a live secret can't be
  accidentally unmasked.
- **Longest-first masking** — overlapping secrets mask correctly with no fragment
  leak.
- **Derived-credential coverage** — the base64 blob of basic auth is registered too,
  so an echoed `Authorization` header is masked (not just the raw password).

## 7. Activity log & recall

Every call is remembered, keyed by a stable code.

- **Logged on every attempt** — allow, ask, and deny are all recorded (method, env,
  host, status, decision, redacted body).
- **Stable code** — each call carries a caller-supplied code (e.g. `jira.myself`);
  the log is keyed by it.
- **Canonical definition** — the latest successful activity for a code is that API's
  current shape (newer successes supersede older ones; failures don't count).
- **Recall** — fetch any past activity by id; list recent activity, filterable by
  service/env/code.
- **Re-run** — re-execute any past call by id through the full gate (allowlist, policy,
  injection, redaction); the fresh result is returned redacted.
- **Inspect** — view a past call's full request (method/url, headers, body) and its
  redacted response.
- **Delete** — remove a single entry from history.
- **No secrets in the log** — request headers hold no values (auth is recorded
  symbolically) and the response body is already redacted.

## 8. Export

Shareable artifacts rebuilt from the activity log.

- **curl (placeholder)** — a curl with secrets as `{{NAME}}` placeholders; safe to
  copy and commit.
- **curl (resolved)** — human-only export that inlines real values (base64 for
  basic); warns it contains live secrets.
- **Postman collection** — a v2.1 collection from the canonical call per code,
  grouped into a folder per service, with secrets as empty `{{NAME}}` collection
  variables (never real values).

## 9. Front ends

Two thin surfaces over the same engine.

- **CLI (`teapot`)** — the human surface:
  - `secret set` — store a secret (hidden prompt)
  - `auth` — configure a service's default auth (or clear it)
  - `allow` — allow a host for an env + set its access level
  - `services` — list services, envs, access, allowed hosts, secret names
  - `call` — run a call (for testing / scripting)
  - `log`, `recall` — view activity
  - `export curl|postman` — produce artifacts
  - `mcp` — serve the agent surface on stdio
- **MCP (agent)** — minimal, over the official MCP Go SDK:
  - `list_services` — discover services, envs, access, allowed hosts, secret NAMES,
    and auth mode (never values)
  - `call` — the gated verb; auth is automatic, so the agent passes no secrets.
    Supports `is_auth` (mint + capture a token, nothing returned) and the `form`
    injection mode for body-credential grants.
  - secret-setting and host-allowing are deliberately NOT on the agent surface

## 10. Persistence

Durable, dependency-light storage.

- **JSON file store** — services, envs, auth config, and activity persisted behind a
  `Store` interface (swappable).
- **Encrypted vault file** — the secret blob, 0600, AES-GCM.
- **Interface-backed** — an in-memory store powers fast tests; the file store powers
  the CLI; both implement the same `Store` contract.

## 11. Web console (local, auto-opening)

A loopback UI for the human to manage everything — and it opens itself when needed.

- **Auto-open on need** — when an agent call is blocked by a missing secret or an
  un-allowed host, Teapot records a "need" and opens the console (throttled). The
  human adds the secret into the same live engine, and the agent's retry succeeds.
- **Services** — add or remove a service from the rail.
- **Secrets** — an editable grid per service: set/rotate a value per env, reveal,
  clear one env's value, enable/disable, rename, delete the whole secret, add a new
  one, and set the service's default auth. Values are never shown back unless the human
  reveals them.
- **Access & domains** — enable/disable an env, add/remove allowed hosts, set the
  access level.
- **Needs banner** — pending setup actions surfaced at the top with one-click
  resolution (add this secret / allow this host / approve a call).
- **Activity** — what the agent did, redacted; with per-row **run** (re-fire),
  **view** (request + response inspector), **copy curl**, and **delete**, plus Postman
  export.
- **Approvals** — approve a gated call with a scope (once / this session / always /
  for N minutes) or deny it.
- **Loopback-only + token** — bound to 127.0.0.1, every API call requires a
  per-session token (URL fragment), strict CSP. Served by `teapot ui`, and
  alongside the agent by `teapot mcp` from one shared engine.

## 12. Auth flow (self-authenticating services)

A service can mint its own token so the agent never calls the login or sees a token.

- **Mark the login `is_auth`** — one call (e.g. an OAuth2 token endpoint) is flagged
  `is_auth`. Teapot runs it, captures the token (`access_token` / `expires_in` by
  default, overridable), stores it write-only, and remembers the call as the service's
  auth flow. **No token is returned to the agent.**
- **Auto-apply on later calls** — a plain call to the service with no token triggers an
  internal token mint/refresh (replaying the stored login), injects `Authorization:
  Bearer <token>`, and redacts it. The agent passes and sees nothing.
- **Single-flight** — concurrent calls that need a token trigger one login, not many.
- **Expiry + retry** — tokens cache until `expires_in` (minus skew); a `401` drops the
  cached token, re-mints once, and retries.
- **Body credentials stay in the vault** — the login's own `password`/`client_secret`
  are form-injected from the vault (see `form` mode), never handled by the agent.

## 13. Approvals & scopes

How a gated ("ask") call gets the human's go-ahead.

- **Pending queue** — an "ask" call is held, not sent, and surfaced to the human.
- **Scopes** — approve **once** (one call), **this session** (until the daemon stops),
  **always** (persisted across restarts), or **for N minutes**. Or **deny**.
- **One-shot vs standing** — a once-grant is consumed on use; session/duration/always
  grants persist (duration until it expires).

## 14. Desktop app (Electron shell)

A standalone window around the loopback console — no browser tab.

- **Wraps the web console** — spawns `teapot ui`, reads the loopback URL, loads it;
  reuses the same UI, no separate renderer.
- **Unlock screen** — passphrase entry hands the vault passphrase to the daemon.
- **Opens on need** — when a call needs the human, the daemon raises/focuses the window
  on the blocked item (single-instance; a repeat open focuses rather than duplicates).

---

## Cross-cutting qualities

- **Zero external dependencies except the MCP SDK** — all crypto, storage, and HTTP
  use the Go standard library.
- **Test-first** — unit tests per package plus integration tests proving a full call
  injects, guards, redacts, and logs with no secret leak.
- **Clean architecture** — pure core (`redact`, `policy`, `guard`) depends on
  nothing; `engine` orchestrates; front ends depend only on `engine`.
