# Teapot — Project Overview

> A local-first API registry and executor that lets AI agents call real HTTP/REST
> APIs **without ever seeing a secret value**, while a human stays the trust root.

This document describes what Teapot is, the problem it solves, its architecture,
and a full inventory of its current features. It reflects the system as built
today and is intended as the reference for a cleaner rewrite.

---

## 1. What Teapot is

Teapot is a single-user, local-first tool that sits between an AI coding agent (or
a human) and the real APIs it needs to call. It stores API requests, environments,
and credentials; injects secrets into outgoing requests at the exact right place;
executes the request; and redacts every secret on the way back — so the agent gets
useful results but never the raw credential.

Think "Postman for agents, with a vault." It is both:

- a **registry** — named, searchable, reusable API requests organized into
  collections and environments, the way a careful person organizes a Postman
  workspace; and
- an **executor** — it actually sends the requests, applying inherited auth,
  variables, and host rules, through a policy gate.

The defining promise: **the agent never handles a raw secret.** Secrets live only
in the unlocked daemon's memory, encrypted at rest, and are masked in every
response by a single egress redactor.

---

## 2. The problem it solves

Giving an AI agent the ability to call authenticated APIs normally means pasting
API keys and tokens into prompts, config files, or tool arguments — where they
leak into transcripts, logs, model context, and backups. It also means trusting
the agent to target the right host and not exfiltrate the credential.

Teapot removes the credential from the agent's reach entirely:

- The agent references a secret only by name (`{{secret.NAME}}`); it can store a
  secret it already holds, but there is **no API to read one back**.
- Teapot injects the secret into the precise slot (header/query/auth) of the
  precise request on an **allowlisted host**, then strips it from the response.
- A per-environment **AI-access policy** decides whether the agent may run a call,
  must ask the human to approve, or is denied — while the human is never gated.

The result: an agent can be genuinely useful against production APIs, and the blast
radius of a compromised or careless agent is bounded.

---

## 3. Core concepts

- **Collection** — a self-contained project for one service/API (e.g. `jira`,
  `TRS`). Holds shared variables, shared headers, and a default auth that every
  request in it inherits. (Internally a collection is a "service" row.)
- **Environment** — a named target within a collection: `local`, `dev`, `stg`,
  `prod`. Each carries its own variables (notably a base URL), a host allowlist, an
  AI-access level, and an optional proxy/route. New collections are seeded with all
  four by default, with sensible access levels.
- **Folder** — optional nesting inside a collection, with its own
  headers/variables/auth for finer inheritance.
- **Request** — a stored, templated HTTP definition (method, URL, headers, query,
  body, effect, optional request-level auth) belonging to a collection.
- **Variable** — a named value referenced as `{{var.NAME}}` (collection-level) or
  `{{env.NAME}}` (environment-level). Used to keep requests DRY and environment-
  agnostic (e.g. `{{env.base}}`).
- **Secret** — a write-only credential stored in the vault, referenced anywhere as
  `{{secret.NAME}}`, namespaced per collection+environment.
- **Parameter** — a per-call business input referenced as `{{param.NAME}}`,
  supplied at call time.
- **Inheritance** — resolution merges collection → folders (root→leaf) → request
  for headers/variables/auth. Later levels win. Auth uses the nearest non-inherit
  setting.

Template grammar across URL/headers/query/body: `{{param.x}}`, `{{env.x}}`,
`{{var.x}}`, `{{secret.NAME}}`.

---

## 4. Architecture

Teapot runs as one **daemon** plus thin **front ends**.

- **Daemon** (`teapot daemon`) — the long-lived per-user process. It owns the
  engine, the SQLite registry, the vault, the policy engine, the approval queue,
  and the HTTP executor. It listens on a `0600` Unix domain socket (JSON-RPC) and,
  optionally, serves the GUI on loopback. All secrets and all state live here.
- **MCP front end** (`teapot mcp`) — a stdio JSON-RPC server (built on the official
  MCP Go SDK) that an agent host (e.g. Claude Code) spawns. It holds no state; it
  dials the daemon over the socket and exposes the engine as MCP tools. The
  connection auto-reconnects if the daemon restarts.
- **CLI** (`teapot <cmd>`) — `init`, `daemon`, `mcp`, `ui`, `status`, plus dev
  helpers (`seed`, `demo`).
- **GUI** — an Electron desktop app wrapping a React (Vite) single-page app. The
  SPA is served by the daemon from embedded assets on `127.0.0.1`, behind a
  per-session bearer token and a strict CSP. The Electron shell starts/attaches the
  daemon and opens the window at the loopback URL.

Supporting subsystems inside the engine:

- **Vault** — write-only secret store. XChaCha20-Poly1305 encryption with an
  Argon2id-derived key; strict mode; secrets held in daemon memory, encrypted on
  disk. Supports bound secrets and binding-free "masked variable" secrets, plus
  memory-only **derived secrets** (runtime tokens).
- **Redactor** — a single egress chokepoint (Aho-Corasick). Every stored/derived
  secret value is registered; every outgoing response is scanned and secret
  substrings are replaced with a mask. Append-only (never un-registers a live
  value).
- **Executor** — the REST sender: builds the request, applies redirect-stripping,
  per-environment transport (direct, HTTP/SOCKS proxy, SSH tunnel), and optional
  response extraction.
- **Policy engine** — maps the environment's AI-access level and the request's
  effect (read/write/delete) to a decision (allow / ask / deny), plus rate limits.
- **Approval queue** — durable, PIN-gated human approvals for calls that require
  them.

### Resolution pipeline (the heart)

For a collection request:

1. Load the request, its collection, and its folder chain.
2. Merge variables: collection → folders → environment.
3. Merge headers: collection → folders → request.
4. Resolve effective auth (nearest non-inherit) and apply it as a header/query
   template.
5. Resolve all templates (`vars.Resolve`) — params, env/collection vars, and
   secrets — producing a validated `PreparedRequest`.
6. Gate: AI-access decision + host allowlist + rate limit (agent only; the human
   bypasses).
7. Acquire preload auth token if configured.
8. Execute via the per-environment transport.
9. Redact the response, cap it (8 KB preview; a `result_handle` for the rest),
   and return.

---

## 5. Security model

- **Human is the trust root.** The human (holder of the vault passphrase) is never
  gated: GUI/human calls bypass the policy and host checks. The agent is semi-
  trusted and always gated.
- **Write-only vault.** There is no tool or endpoint that returns a secret value by
  design. The GUI has a human-only "reveal" for masked variables (token-gated, not
  on MCP).
- **Single-egress redaction.** Register-before-emit; every response passes the
  redactor; secret echoes come back as `[REDACTED]`.
- **Per-environment AI-access** (`policy.DecideAccess`):
  - `open` — agent may read and write freely (delete still asks).
  - `guarded` — reads allowed; writes/dangerous calls need approval.
  - `ask` — every agent call needs human approval.
  - `locked` — no agent calls at all.
  - Unknown/corrupt value fails safe to **ask**.
- **Host allowlist.** Per environment. Empty = unrestricted; non-empty = only those
  hosts may be reached. Bound-secret egress stays host-pinned regardless.
- **Static checks.** On agent `api_upsert`, secrets are rejected in the URL and
  body (only header/query/auth slots allowed). Request body size is capped.
- **PIN approvals.** Production writes and overwrites require the user's PIN via the
  GUI/CLI; refused on the agent surface.
- **Agent kill switch.** A live flag tracks in-flight agent calls; the human can
  pause the agent and kill its in-flight requests at any time.
- **Transport hardening.** Loopback-only GUI with per-session token, strict
  Origin/Host checks, nonce-free strict CSP, request-body limit; Electron shell
  locks navigation to loopback and sandboxes the renderer.
- **Encryption at rest with flexible unlock.** The vault passphrase can come from
  an env file (`0600`), a desktop prompt (kdialog/zenity) when headless, or a
  terminal; a keyring-backed auto-unlock (KWallet, Postman-Vault style) is the
  recommended future default.

---

## 6. Feature inventory

### 6.1 MCP tools (the agent surface)

Nine tools, all returning already-redacted data:

| Tool | Purpose |
|------|---------|
| `service_list` | List collections and environments (names/hosts only). |
| `api_search` | Find registered requests by keywords or described feature (FTS). |
| `api_get` | Read a request's definition **plus per-env `agent_can`** (allow/ask/deny). |
| `api_upsert` | Register/update a request under a collection (summary required). |
| `api_call` | Execute a request against one of its environments (inheritance + preload + gating applied). |
| `collection_configure` | Set a collection's shared variables, headers, and default auth. |
| `env_set` | Create/update an environment (hosts, AI-access, variables); merges, never wipes. |
| `secret_set` | Store a write-only secret on a collection environment. |
| `result_read` | Page through a large/truncated response by handle. |

Agent workflow: discover (`api_search`/`service_list`/`api_get`) → register/
configure if missing (`collection_configure`, `env_set`, `api_upsert`,
`secret_set`) → execute (`api_call`). A call that needs approval returns a
`pending_approval` id instead of running.

### 6.2 Authentication

- **Types:** `none`, `inherit`, `bearer`, `apikey` (header or query), `basic`.
- **Bearer:** `{type:"bearer", secret:"NAME"}` → `Authorization: Bearer <token>`.
- **API key:** `{type:"apikey", in:"header|query", key:"X-API-Key", secret:"NAME"}`.
- **Basic (intuitive):** `{type:"basic", key:"<username>", secret:"NAME"}` where
  `NAME` holds the raw password — Teapot base64-encodes `username:password` itself.
- **Preload auto-auth:** a request's auth can declare a preload that (1) runs a
  saved "auth/login" request, (2) extracts the token with a sandboxed JS script
  (goja; `response = {status, headers, body, json}` → token), (3) caches it as a
  memory-only derived secret for a TTL, and (4) injects it. On a `401` the token is
  dropped and re-acquired once. So an agent calls the business request directly and
  never manages login.

### 6.3 GUI (the human surface)

- **Collection switcher** and create/rename/delete.
- **Folder tree** — nested folders and requests; create/nest/delete; drag-and-drop
  move (cycle/dup guarded); collapsible; filled folder/request icons.
- **Request builder** — method + URL with `{{` autocomplete over known tokens;
  tabs for Params, Headers, Auth, Body, cURL, Docs.
- **Durable drafts + history** — edits persist as drafts (survive relaunch) with
  explicit Save/Revert; per-request execution history with recall.
- **Response viewer** — status, headers, redacted body, raw/pretty toggle.
- **Body Beautify** — pretty-print the JSON body (templates preserved).
- **cURL** — paste a curl to populate a request (method/url/headers/query/body/
  auth; `-u` becomes basic auth, not a baked-in credential); copy a request as curl
  (resolved view keeps secrets symbolic).
- **Environments editor** — per-collection envs; AI-access radio tiles with a
  live policy table (agent row vs "you" always-allow); host allowlist; proxy.
- **Variables grid** — one name, a value per environment; tick 🔒 to make a row a
  masked secret (stored write-only, masked, 👁 reveal for the human); untick to
  revert to a plain variable.
- **Secrets** — write-only; no value field is ever populated from the server.
- **Approvals** — pending-approval screen with PIN approve/reject; live polling.
- **Agent activity chip + kill switch** — shows when the agent is calling (with
  count) or paused; Stop kills in-flight + pauses, Resume unpauses.
- **Postman import** — import a Postman v2.x collection (folders, requests,
  variables, bearer/basic/apikey auth; never imports literal secret values).
- **Refresh** — reload collections/tree (also on window focus).
- **Resilience** — error boundary, modal focus traps, polling pauses when hidden.

### 6.4 CLI

- `teapot init` — initialize the data dir (tightened to `0700`), set the PIN.
- `teapot daemon` — run the daemon.
- `teapot mcp` — run the MCP stdio front end (daemon-backed, or `--in-process`).
- `teapot ui` — print the tokenized GUI URL.
- `teapot status` — is the daemon up? how many services/envs?
- `teapot seed` / `teapot demo` — dev fixtures and a self-running demo.

### 6.5 Data model and storage

- **SQLite** (pure-Go `modernc`), with **FTS5** full-text search over requests for
  recall. Schema is versioned via migrations (currently up to v7). Tables:
  services (collections), folders, requests, environments, revisions, executions,
  request_drafts, plus the FTS virtual tables.
- **Secret namespacing:** `c{collectionID}/{env}` so two collections never share a
  secret.
- **Execution history** is a bounded ring buffer per request.
- **Result cache** for large responses: TTL + capped size, handle-addressed.

### 6.6 Packaging and deployment

- **Daemon lifecycle:** on-demand (spawned by the GUI or the first MCP call) or
  always-on via a systemd user service with linger. The MCP front end
  auto-reconnects across daemon restarts.
- **Desktop app:** Electron + electron-builder → AppImage; bundles the `teapot`
  binary as an extra resource; integrates with the OS (desktop entry, KWallet for
  the passphrase, kdialog/zenity prompts).
- **Audit logging:** structured slog events (never a secret value) for secret
  set/delete, approvals, sends, and agent calls; correlation IDs on the web layer.

---

## 7. Technology stack

- **Language:** Go (no CGO). Module `github.com/elitesoft/teapot`.
- **Storage:** `modernc.org/sqlite` + FTS5.
- **MCP:** official `modelcontextprotocol/go-sdk` over a stdio transport.
- **Crypto:** `golang.org/x/crypto` (XChaCha20-Poly1305, Argon2id).
- **Scripting (preload extraction):** `dop251/goja` (sandboxed JS).
- **GUI:** Electron + React + Vite + TypeScript; vanilla-governed CSP; no heavy UI
  framework on the daemon side (assets embedded via `go:embed`).
- **Transport:** net/http with per-environment routes (direct / proxy / SSH
  tunnel).
- **Tests:** unit (per package), integration (httptest + in-memory MCP), cross-
  process e2e (real binary + real daemon), Playwright (GUI), vitest (FE helpers).

---

## 8. Known limitations and deferred work

- **Two coexisting secret models:** collection-scoped masked/inline secrets (the
  primary model) and host/slot-bound secrets (legacy flat path). A rewrite should
  pick one.
- **Executor auth coverage:** OAuth2 client-credentials, mTLS, AWS SigV4, and
  digest auth are modeled in config but not fully executed.
- **Plain (non-secret) variables** have grid UI but limited dedicated endpoints.
- **Encryption of request definitions at rest** is not done (they contain no secret
  values, only `{{secret.NAME}}` placeholders).
- **Keyring auto-unlock for the daemon** (KWallet/libsecret) is designed but the
  default remains a passphrase file / prompt.
- **cURL import parses the resolved URL** (literal host), not the `{{env.base}}`
  template; re-applying a resolved curl can overwrite a templated URL.
- **Windows named-pipe IPC** is a follow-up (Unix socket only today).
- **Workspaces/multi-tenant grouping** of collections is explicitly out of scope
  for the current single-user design.

---

## 9. Design principles to carry into the rewrite

1. **The agent never sees a secret.** Everything else is negotiable; this is not.
2. **The human is the trust root** and is never gated.
3. **One egress chokepoint** for redaction; register before emit.
4. **Collection-centric, DRY structure** — shared config inherited, not repeated;
   environments carry what differs.
5. **Policy is visible, not surprising** — the agent can see what it may do before
   it tries.
6. **Local-first and resilient** — survive daemon restarts, lock failures, and
   bad input without dropping the human's work or the agent's connection.
