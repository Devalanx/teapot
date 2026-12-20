# Teapot — Planned Features

## Next up (agreed 2026-12-20)

- **HTTP APIs on the new model** — bring API calls to parity with SSH: unknown
  service → setup form in the desktop app (base URL, host allowlist, auth type,
  secret) → the waiting call resumes. Import of the old `registry.db` requests.
- **Environments and tags** — beyond local/dev/stg/prod: free-form envs plus tags
  (e.g. `prod`, `customer-x`) that policy can match on.
- **Permissions / authorization** — which agent (or session/project) may call
  which service/env/command; per-target allow/deny command patterns; per-secret
  "usable by" rules.
- **DB CLI calls** — `db_query` for Postgres/MySQL (credentials injected, read vs
  write by statement type, read-only transactions for guarded envs) and running
  `psql`/`mysql` on a server with the password fed by Teapot.
- ~~scp~~ — done: `ssh_copy` (streamed local ⇄ server file copy).

What is not built yet, roughly ordered by value. Grouped by function; each item
notes why it matters and where it would live.

---

## 1. Shared daemon (live state across processes)

Partly addressed: `teapot mcp` now serves the console + the agent from ONE engine,
so a secret added in the console during a session is live for the next call. Still
open:

- **Cross-process** — a secret added via the standalone CLI (`teapot secret set`) or
  a separate `teapot ui` isn't seen by a running `teapot mcp` (separate engine).
- **Planned** — a single long-lived daemon owns the engine; CLI, console, and MCP
  front end talk to it over a local socket, so changes are live everywhere, one
  unlock per session, and a daemon restart doesn't drop the agent's MCP bridge.

## 2. Human approval flow (the "ask" decision)

Right now `ask` blocks the call but there is no way to approve it.

- **Approval queue** — a gated call is held, surfaced to the human, and resumed on
  approval.
- **PIN** — approving a sensitive (prod/write) call requires the human's PIN.
- **Notification** — terminal prompt / desktop notification when something is waiting.
- **Resolved-curl gating** — the human-only "export curl with secrets" should also
  sit behind the PIN, not just a warning.

## 3. Web console — polish

The console exists (manage secrets/hosts/access, activity, auto-open on need). Still
to do:

- **Approvals tray** — pending gated calls with approve/deny + PIN (needs the
  approval flow, item 2).
- **Doppler-style grid** — a true name×env matrix view (today it's per-service).
- **Secret rotation / delete**, reveal-for-export behind PIN, and general polish.

## 4. Easier, safer unlock

Reduce passphrase friction without weakening at-rest encryption.

- **OS keychain auto-unlock** — hold the vault key in the OS keyring (libsecret /
  KWallet / Keychain), unlocked once at login — the Postman-Vault model.
- **No passphrase prompt each run** once the keyring holds it.

## 5. Durable store upgrade

Swap the file store for something that scales, behind the existing interface.

- **SQLite store** — implement `Store` over SQLite (pure-Go driver) for larger
  activity logs and indexed queries.
- **Activity retention** — cap / prune the log; keep the canonical latest-per-code.

## 6. Smarter host trust

Soften the strict "allow a host first" step where appropriate.

- **Trust-on-first-use (optional)** — pin the first host a service calls as its
  allowlist, with the human able to review/revoke. Opt-in per service.
- **Wildcard / subdomain rules** — allow `*.acme.com` style entries when the human
  wants them.

## 7. More auth modes

Cover credential types the MVP skips.

- **OAuth2 client-credentials** — fetch + cache a token, refresh on 401.
- **Token preload** — run a login request, extract a token via a sandboxed script,
  cache it (the old project's auto-auth), for APIs that mint short-lived tokens.
- **AWS SigV4 / mTLS / digest** — request signing for the APIs that need it.

## 8. Code discipline & dedup robustness

Make the stable-code backbone resilient.

- **Required code enforcement** — reject or warn when an agent omits the code.
- **Derived-key fallback** — when a code is missing, key activity by
  method + host + path-template so dedup degrades to "an extra entry", never merges
  two different APIs.
- **Rename / merge codes** — let the human fix a mis-coded API after the fact.

## 9. Operational limits & observability

- **Rate limiting** — per service/env call caps to bound a runaway agent.
- **Structured audit log** — a tamper-evident event stream (secret set, approval,
  call) separate from the activity log.
- **Metrics** — calls, denials, approvals over time.

## 10. Packaging & distribution

- **Installers** — a single binary plus a desktop app wrapper for the web UI.
- **Service/daemon install** — run the daemon at login (systemd user service, etc.).

---

## Explicitly out of scope (for now)

- **Request builder / Postman replacement** — the human composes in Postman and
  imports; Teapot is the door, not the client.
- **Multi-user / teams / sharing** — single-user, local-first by design.
- **Folder/collection nesting** — flat service → env is enough for the MVP.
