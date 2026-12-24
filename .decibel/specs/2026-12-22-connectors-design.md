# Connectors: core protocols (phase 1) and add-ons (phase 2)

Date: 2026-12-22 · Status: approved design, not yet implemented

## Goal

Teapot cannot broker every protocol an agent might want, and it says so. It ships
the most-used, most-needed protocols in the core, and lets everything else plug in
as an add-on through the same contract and the same gate.

- **Phase 1 — core:** SSH (+ jump hosts/tunnels), HTTP APIs (+ new auth modes and
  GraphQL classification), SQL (Postgres, MySQL/MariaDB, SQL Server), WinRM.
- **Phase 2 — add-ons:** declarative manifests first (2a), plugin binaries for
  genuinely new protocols (2b).

README line: *"Teapot ships SSH, HTTP, SQL and WinRM. Other protocols come as add-ons."*

## Responsibility boundary

Teapot does not fix problems that belong to the protocol or the target system
itself. If a problem exists the same way when the agent calls the target directly,
Teapot is not responsible for it, **as long as Teapot neither creates a new
problem nor changes a problem's outcome in a way the agent could misread** (for
example, a message that implies a failed write did nothing).

So Teapot is responsible for: its own gate (classification, approvals, egress,
masking), the credentials it holds, and the truthfulness of what it reports. It is
not responsible for: database or OS permission models, transaction semantics,
side effects of statements that the target allows, or retries the agent chooses.

> **Note for users:** protect databases and servers with a login that has only the
> permissions the agent needs (e.g. a read-only database user for guarded
> environments). Teapot's read/write classification is a convenience layer on top
> of those permissions, not a replacement for them.

## What every protocol must provide

Teapot's guarantees come from four properties. A protocol that can't supply one of
them is either refused or capped at "ask every call".

| Property | Meaning |
|---|---|
| **Inject** | Teapot adds the credential; the agent only names it. |
| **Classify** | Each call maps to Read / Write / Delete so `policy.Decide` can rule. |
| **Pin egress** | Credentials go only to an allowlisted host, pinned host key, or pinned TLS cert. |
| **Redact** | Output passes through `redact` before reaching the agent. |

## Phase 1

### 1. The shared gate

`Engine.SSHExec` (`internal/engine/ssh.go`) currently holds the whole gate inline.
It is extracted into one pipeline in `internal/engine` that every connector uses:

1. Resolve the target; unknown or half-configured → record a `Need` of the
   connector's kind, open the setup form, wait (declines and timeouts as today).
2. Refuse a disabled environment.
3. Classify → `policy.Decide`, then the existing overrides: secret references in
   the request, credential-touching calls and `alwaysAsk` raise Allow to Ask below
   Full; agent-placed secrets and `forceAsk` ask even at Full.
4. Approval wait (`consumeApproval` / `recordPending` / `waitApproval`), keyed by
   the exact request.
5. Missing-secret wait.
6. Execute against the pinned endpoint.
7. Capture (`capture` rules, auto-captured PEM private keys) **before** masking.
8. Mask, page (`result_read`), log activity.

The connector contract is **plain data**, with no Go-only types, so phase 2 plugins
implement the same thing over a wire:

```go
type Connector interface {
    Kind() string                                          // "ssh" | "winrm" | "sql" | add-on name
    Classify(env Endpoint, req Request) Classification     // effect, touchesCreds, alwaysAsk
    Secrets(env Endpoint, req Request) []string            // vault names needed
    Execute(ctx context.Context, env Endpoint, creds map[string]string,
            req Request, dial Dialer) (Output, error)      // stdout/rows, stderr, exit, truncated
}
```

`Dialer` is supplied by the engine: it resolves `Via` tunnels and refuses any
address other than the endpoint's own. Connectors never open raw sockets
themselves.

**Allowlist for non-HTTP kinds.** For SSH, WinRM and SQL the only address the
Dialer will connect to is the endpoint's pinned `host:port`. Each `Via` hop is
checked against its own endpoint. `Env.Hosts` (where empty means unrestricted)
applies to HTTP only and is never consulted by the Dialer.

`SSHExec` is rebuilt on the pipeline first; the existing `ssh_test.go` suite must
pass unchanged.

**Store.** Typed endpoints on `store.Env`: existing `SSH`, new
`WinRM *WinRMEndpoint`, `DB *DBEndpoint`. **An env holds at most one endpoint
kind**, so access level, disabled flag and vault namespace are never shared
across protocols. A new kind for a user name that already has an env gets its own
env named `<kind>:<user>` (e.g. `winrm:Administrator`, `sql:postgres`); SSH keeps
the bare user name. Each kind has its own reserved secret names (`SSH_*`,
`SUDO_PASSWORD`; `WINRM_PASSWORD`; `DB_PASSWORD`, `DB_CLIENT_CERT`,
`DB_CLIENT_KEY`), and `capture` may not use any of them. `ServiceKind`
(`engine/kind.go`) and `GlobalEnv.ByKind` learn the new kinds (`winrm`, `sql`).

**Scope of the pipeline in phase 1.** SSH, SQL and WinRM use it. HTTP `call`
keeps its existing gate unchanged in phase 1.

### 2. SSH jump hosts and tunnels

- `SSHEndpoint.Via`, `WinRMEndpoint.Via`, `DBEndpoint.Via` name another SSH
  service/env to go through. Chains allowed; loops rejected at setup.
- Host keys are pinned on every hop. At most 3 hops.
- Each hop must itself be available: a `locked` or `disabled` hop env refuses the
  call, and a hop's missing credential opens a `secret` need for **that hop's**
  env. Only the target env's access level decides whether to ask for approval;
  the hop's access level is not consulted.
- **Internal only.** The agent never gets a forwarded port or socket; tunnels exist
  only inside the `Dialer` handed to connectors.

### 3. HTTP extensions (existing `call`)

- **GraphQL classification:** applies only when the URL path ends in `/graphql`
  or the env lists the path as GraphQL (`Env.GraphQLPaths`). Then a JSON body's
  `query` field decides: `query`/shorthand `{` = Read, `mutation` = Write,
  `subscription` = Deny, whatever the HTTP method (GraphQL reads are usually POST).
  Any other POST keeps today's method-based classification.
- **New `Injection` modes:**
  - `oauth2_cc` — token URL, client id, client secret; token cached write-only and
    refreshed on 401, like `AuthFlow`.
  - `sigv4` — region + service; secrets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
    optional `AWS_SESSION_TOKEN`. Covers AWS APIs and S3-compatible storage.
  - `mtls` — client cert + key from the vault.
  - The token-URL host must itself be on the allowlist.

### 4. SQL — `sql_query`

Tool: `sql_query {service|host, env, user, query, params, max_rows}`.

- Drivers (pure Go): `jackc/pgx`, `go-sql-driver/mysql`, `microsoft/go-mssqldb`.
- **Classification:** strip comments; treat any multi-statement query as a Write
  (a Delete if it contains one); Postgres and MySQL are sent so that the server
  refuses a second statement; `SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN` (not
  `EXPLAIN ANALYZE`) = Read; `WITH` containing `INSERT|UPDATE|MERGE` = Write; a
  `DELETE`, `DROP` or `TRUNCATE` anywhere = Delete; everything else = Write.
- **Read enforcement:** Reads run in a read-only transaction that is rolled back
  (Postgres `SET TRANSACTION READ ONLY`, MySQL `START TRANSACTION READ ONLY`).
  SQL Server has no equivalent: it relies on the classifier.
- **Database permissions come first.** The setup form and docs carry the note from
  *Responsibility boundary*: give the agent a database user with only the
  permissions it needs (e.g. `db_datareader` on SQL Server, a read-only role on
  Postgres/MySQL). Teapot's classifier is a convenience on top of that, not a
  guarantee — in particular T-SQL can run several statements without a `;`
  (see Accepted risks).
- **Timeouts:** 30 s default, 5 min maximum. A timed-out **Write** is reported as
  `timed out after <n>s — outcome unknown, check before retrying`, because the
  server may already have applied it. Teapot does not add transactions around
  Writes.
- **Secrets** only in bound `params`, never in `query`.
- **Credential-touching** (always ask): `pg_authid`, `pg_shadow`, `mysql.user`,
  `sys.sql_logins`, `sys.credentials`.
- **Output:** rows as JSON, capped by `max_rows` (100 default, 1,000 maximum) and
  the 1 MiB read cap, masked, paged.
- **Egress:** TLS with certificate verification, or via an SSH tunnel; host must be
  allowlisted.
- **Known limit:** Postgres DDL takes no bound parameters, so `CREATE ROLE …
  PASSWORD` cannot take a secret via `params`. Out of scope for phase 1.

### 5. WinRM — `winrm_exec`

Tool: `winrm_exec {service|host, env, user, script, stdin, timeout}`.

- Library: `masterzen/winrm`. Auth NTLM or Basic; Kerberos later.
- **Egress:** HTTPS (5986) with the server's TLS certificate fingerprint pinned at
  setup, like an SSH host key. Plain HTTP (5985) only through an SSH tunnel.
- **Secrets** only in `stdin`. The script itself goes to
  `powershell -NoProfile -Command -` over the WinRM input stream, so neither lands
  in the remote process list. **`stdin` is data, never code:** Teapot wraps the
  script so the agent's `stdin` arrives as the string variable `$TeapotStdin`
  (sent base64-encoded inside the wrapper and decoded remotely), and it is never
  parsed as PowerShell. Classification and the credential check look at `script`
  only, which is safe because `stdin` cannot run.
- **Classification:** Read only when every pipeline segment starts with a read verb
  (`Get-`, `Test-`, `Measure-`, `Select-Object`, `Where-Object`, `Sort-Object`,
  `Format-Table`, `Format-List`, `Format-Wide`, `Format-Custom` (not `Format-*`:
  `Format-Volume` formats a disk), `Out-String`) and there is no `;`, `&`,
  redirection, `$(`, backtick, `{` (any script block), and no newline anywhere.
  Everything else = Write. Delete = `Remove-*`, `Uninstall-*`, `Clear-Disk`,
  `Format-Volume`, `Initialize-Disk`, `Clear-RecycleBin`, the aliases `rm`/`del`/`rd`/`ri`/
  `erase`/`rmdir`, or `.Delete(` — found anywhere in the script, quoted text included
  (so `iex 'Remove-Item x'` is a Delete).
- **Timeouts:** 60 s default, 5 min maximum (same as SSH). A timed-out Write says
  `outcome unknown, check before retrying`.
- **Credential-touching** (always ask): SAM / SECURITY / NTDS.dit, `.ssh`,
  `ConvertFrom-SecureString`, `Get-Credential`, `cmdkey`, `unattend.xml`,
  `vaultcmd`, `mimikatz`-style names.

### 6. Setup forms and coverage

Each kind gets a first-use form in the desktop app, opened by its `Need`, with the
same layout: **Connection → Login → Trust → Environment & access → Rules**, and a
**Test connection** step before saving (as SSH shows the host key before saving).
Every form has **Access** and **Environment**: with an environment chosen, access
defaults to `GlobalEnv.AccessFor(kind)`; without one, to `ask`.

| | **SQL** | **WinRM** | **HTTP** |
|---|---|---|---|
| **Connection** | engine, host, port, database; **paste a connection URL** (password goes to the vault, the rest fills the fields); optional `Via` | host; HTTPS 5986 or HTTP 5985 (HTTP only with `Via`); optional `Via` | base URL, host allowlist; optional `Via` |
| **Login** | password; client certificate (Postgres/MySQL); SQL Server: SQL login or Windows/domain login (NTLM) | local account or domain account `DOMAIN\user` (NTLM); Basic | none, bearer, basic, API key, login flow (existing), `oauth2_cc`, `sigv4`, `mtls` |
| **Several users** | each DB user is its own env (role), e.g. `app_ro` open, `postgres` ask | each Windows account is its own env | several credentials per API (one env each) |
| **Elevation** | pick the admin user's role; no extra mechanism | none: an admin's WinRM session is elevated; the form warns about UAC remote restrictions for non-built-in local admins | — |
| **Trust** | TLS mode: `disable` (only via `Via` or localhost), `require` (pinned certificate), `verify-ca` (needs a CA certificate or a pin), `verify-full`; pin a self-signed server certificate | pin the TLS certificate fingerprint | allowlist; custom CA or pinned certificate |
| **Rules** | allowed databases/schemas; extra read statements | read-only cmdlet list | POST paths that are reads; `GraphQLPaths` |
| **Test connection** | connect, show server version and certificate to confirm | connect, show certificate to confirm | one authenticated `GET` |
| **Imports** | connection URL, `.pgpass` | — | Postman (roadmap) |

Access levels and `policy.Decide` are unchanged.

### 7. Testing

- Classifiers (SQL, PowerShell, GraphQL): table-driven + fuzz, "unknown → Write".
- Gate refactor: existing SSH suite green, plus a fake connector exercising every
  pipeline branch.
- Tunnels: extend `sshexec/sshtest` to accept `direct-tcpip` channels.
- WinRM: fake WS-Man endpoint on `httptest` with TLS.
- SQL: real databases behind an `integration` build tag (containers).
- `go test -race ./...` stays green.

## Phase 2 — add-ons

### 2a. Declarative add-ons (first)

A manifest describes a tool in terms of transports the core already has. **No
add-on code runs inside Teapot.**

```yaml
name: kubernetes
transport: http                    # http | cli-over-ssh | cli-over-winrm
auth: { mode: bearer, secret: KUBE_TOKEN }
pin: { tls_ca: KUBE_CA }
classify:                          # first match wins; no match = write
  - { match: "GET *",    effect: read }
  - { match: "DELETE *", effect: delete }
credential_paths: ["/api/v1/namespaces/*/secrets*"]   # always ask
```

CLI transports run a tool on a server (`redis-cli`, `mongosh`, `kubectl`, `psql`,
`git`) with secrets fed on stdin and classification by subcommand. Expected
coverage: Kubernetes, Elasticsearch/OpenSearch, Docker Engine API, S3, Redis,
MongoDB, Git.

Manifests are added by the human in Teapot's window; agents cannot install them.

### 2b. Plugin binaries (genuinely new protocols)

- Separate process speaking the phase 1 `Connector` contract over stdio.
- **Teapot keeps:** the policy decision, approvals, redaction, activity log, and
  egress — the plugin may only connect through a Teapot-provided dialer that
  enforces the allowlist.
- **The plugin gets:** only the secrets `Secrets()` declared for the current call,
  only at `Execute`.
- **Install:** by the human, binary pinned by hash, window shows the plugin's
  declared kinds, secret names and host patterns.
- **Known limit:** the plugin supplies its own classification. Installing a plugin
  is trusting it; the docs say so.
- WASM plugins (`wazero`) are the alternative if untrusted plugins become a need.

## Acceptance criteria (phase 1)

Existing values come from the code: mask text `[REDACTED]` (`redact.Mask`), SSH timeout 60 s
default / 5 min max, remote output read cap 1 MiB, preview 8192 bytes, decline
lasts 30 min, a pending approval lives `Config.Wait` + 2 s (2 min when Wait = 0).

"Teapot-placed secret" = one Teapot adds itself (sudo password, connector login).
"Agent-placed secret" = a `{{secret.NAME}}` the agent wrote into stdin or params.

### Build

- **AC-1** Given a Windows/amd64 machine with Go ≥ 1.25, when `go build ./...` and
  `go test ./...` run, then both exit 0.
- **AC-2** Given two processes, when both call `flock.Lock` on the same path, then
  the second blocks until the first releases (Windows and Unix).

### Shared gate (SSH, SQL, WinRM; HTTP `call` keeps its own gate in phase 1)

- **AC-3** Given an env with access `locked`, when the agent makes any call, then the
  result has `decision: "deny"`, a message containing `forbids this`, nothing is
  executed, and one activity row with decision `deny` is written.
- **AC-4** Given an env with access `disabled: true`, when the agent makes any call,
  then `decision: "deny"` with a message containing `is disabled`, and nothing runs.
- **AC-5** Given access `guarded`, when the agent makes a call classified Read with no
  secret references, then it runs with no pending approval created.
- **AC-6** Given access `guarded` and `Config.Wait = 0`, when the agent makes a Write
  call, then the result has `decision: "ask"` and `pending_id > 0`, and
  `Pendings()` holds exactly one entry whose `Method` is the upper-case kind
  (`SSH`, `SQL`, `WINRM`).
- **AC-7** Given access `open`, `guarded` or `ask`, when a call carries any secret
  reference, then it asks.
- **AC-8** Given access `full`, when a call carries only Teapot-placed secrets, then it
  runs; when it carries an agent-placed secret, then it asks.
- **AC-9** Given access `full`, when a call is marked force-ask (overwriting a local
  file), then it asks.
- **AC-10** Given a pending call the human approved with scope `once`, when the
  identical request is repeated, then it runs once and the next repeat asks again.
- **AC-11** Given an approved request, when the agent changes any byte of the
  command, query, script, params, stdin, user or target, then it asks again.
- **AC-12** Given a call whose secret is not set and `Config.Wait = 0`, then the result
  is `decision: "deny"` naming the secret and containing `retry after`, and
  `Needs()` holds one `secret` need for it.
- **AC-13** Given the human declined a need, when the agent repeats the call within
  30 min, then it gets `decision: "deny"` containing `declined` at once and the
  window is not opened again; after 30 min it is asked again.
- **AC-14** Given any vault secret value appears in a connector's output (stdout,
  stderr, rows, error text), then the agent receives `[REDACTED]` in its place,
  and the activity log stores the masked text.
- **AC-15** Given output containing a PEM private-key block, then it is stored as
  `CAPTURED_<n>` (the same value reuses its existing name), and the agent sees
  `[REDACTED]` and the name in `captured`.
- **AC-16** (SSH only — the only tool with `capture`) Given a `capture` rule naming
  an existing secret or a reserved credential name, then the value is not
  stored and the message contains `already exists`.
- **AC-17** Given output longer than 8192 bytes, then the result carries the first
  page and a `*_handle` that `result_read` pages through.
- **AC-18** Given the shared-gate refactor, when the SSH test suite runs, then every
  test that passed before passes with identical result messages.

### SSH jump hosts and tunnels

- **AC-19** Given a target with `Via` naming a set-up SSH env, when a connector dials
  the target, then the TCP connection is carried through that SSH connection and
  the target's own host key / certificate is still checked.
- **AC-20** Given a chain A → B → target, when any hop's host key differs from its pin,
  then the call fails with a message containing `host key` and `CHANGED`, and no
  credential of a later hop or of the target is sent.
- **AC-21** Given a setup where the `Via` chain returns to an env already in it, then
  setup is rejected with `tunnel loop`. A chain longer than 3 hops is rejected
  with `too many hops`.
- **AC-22** Given the MCP tool list, then no tool takes a local or remote port to
  forward, and no listening socket is opened on behalf of a tunnel.
- **AC-23** Given a `Via` env with access `locked` or `disabled`, then calls through it
  are refused: a tunnel hop obeys its own env's availability.
- **AC-23a** Given a `Via` hop whose credential is missing and `Config.Wait = 0`, then
  a `secret` need is recorded for the **hop's** service/env and the call is
  refused naming that secret; the target's secrets are not sent.
- **AC-23b** Given a target env `open` reached through a hop env `ask`, then the call
  runs without approval (only the target's access level decides).
- **AC-23c** Given an SSH, SQL or WinRM endpoint and an empty `Env.Hosts`, when the
  Dialer is asked for any address other than the endpoint's (or a hop's own)
  pinned `host:port`, then it refuses with `address not allowed`.

### HTTP extensions

- **AC-24** Given an env with access `guarded` and a `POST` whose JSON body has a
  string `query` starting (after whitespace and comments) with `query` or `{`,
  and the URL path ends in `/graphql` or is listed in `Env.GraphQLPaths`, then it
  runs as a Read.
- **AC-24a** Given a `POST` to any other path with a JSON body containing a string
  `query`, then it is classified as today (Write).
- **AC-24b** Given an env whose read paths list `/search` (or `/v1/query/*`), when the
  agent POSTs to that path at access `guarded`, then it runs as a Read. A path with a
  percent-escaped slash, dot segments or doubled slashes never matches a rule.
- **AC-24c** Given a GraphQL path, a `GET` whose `query` parameter holds a mutation is a
  Write; a `GET` with no `query` parameter is a plain GET.
- **AC-25** Given the same with `mutation`, then it is a Write; with `subscription`,
  then `decision: "deny"`.
- **AC-25a** Given a GraphQL path, a POST whose body is a JSON array (batch), has no
  `query` string (a persisted-query hash), or holds a document Teapot can't parse, is
  a Write.
- **AC-26** Given a GraphQL body with several operations and an `operationName`, then
  the effect is that of the named operation; with several operations and no
  `operationName`, then Write.
- **AC-27** Given a service with `oauth2_cc` auth, when the first call runs, then
  Teapot posts `grant_type=client_credentials` with the client id and secret to
  the token URL, caches the token write-only, and sends it as a bearer.
- **AC-27a** Given an agent `call` passing an injection of mode `oauth2_cc` or `sigv4`,
  then it is refused before anything is sent, with a message containing
  `set up by the user`.
- **AC-28** Given a cached `oauth2_cc` token, when the API returns 401, then Teapot
  fetches a new token once and retries once; a second 401 is returned to the agent.
- **AC-28a** Given a token request that fails (connection error, non-2xx, or no
  `access_token`), then the call gets `decision: "deny"` with a message containing
  `token request failed`, exactly one token request was made, and the client secret
  appears nowhere in the result or the activity log.
- **AC-29** Given `oauth2_cc` whose token-URL host is not on the env's allowlist, then
  no request is sent to it and a `host` need is recorded listing the client
  secret's name.
- **AC-30** Given N concurrent calls needing a new `oauth2_cc` token, then exactly one
  token request is made.
- **AC-31** Given `sigv4` auth, then the `Authorization` header equals the AWS
  Signature V4 test-suite expected value for the `get-vanilla` vector, and the
  secret access key never appears in the activity log or result.
- **AC-31a** Given `sigv4` for service `s3`, then `X-Amz-Content-Sha256` is the hex
  SHA-256 of the body and is a signed header; a session token is sent as
  `X-Amz-Security-Token` and signed.
- **AC-32** Given `mtls` auth, when the server requires a client certificate, then the
  vault's certificate is presented and the call succeeds; without it set, a
  `secret` need is recorded.
- **AC-32a** Given an API env with a pinned certificate for its host, when the server
  presents another certificate, then the result's message contains `certificate`
  and `CHANGED`, and the server received no HTTP request.
- **AC-32b** Given an API env with a private CA, when the server's certificate is signed
  by that CA, then the call succeeds; without the CA it fails in the TLS handshake.
- **AC-32c** Given an API env with `Via` naming a set-up SSH env, then the call is carried
  through that SSH connection to the allowed host; the dialer refuses any host not on
  the env's allowlist with `address not allowed`; `Via` without allowed hosts is
  refused.
- **AC-32d** Given **Test connection** on the API form, then exactly one GET is sent to the
  base URL with the entered credentials, the result is `HTTP <status> <text>` without
  the body, and nothing is saved.
- **AC-32e** Given an injection naming `HTTP_CLIENT_CERT`, `HTTP_CLIENT_KEY` or
  `AWS_SECRET_ACCESS_KEY` as a bearer, basic, header, query or form secret, then it is
  refused as a login credential.

### SQL — `sql_query`

- **AC-33** Classification (comments `--`, `#` (MySQL), `/* */` stripped first; case
  ignored):

  | Query | Effect |
  |---|---|
  | `SELECT 1`, `SHOW TABLES`, `DESCRIBE t`, `EXPLAIN SELECT 1` | Read |
  | `EXPLAIN ANALYZE SELECT 1` | Write |
  | `WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x` | Delete |
  | `WITH x AS (UPDATE t SET a=1 RETURNING *) SELECT * FROM x` | Write |
  | `INSERT …`, `UPDATE …`, `CREATE …`, `GRANT …`, `SELECT … INTO t …` | Write |
  | `DELETE FROM t`, `DROP TABLE t`, `TRUNCATE t` | Delete |
  | `SELECT 1; SELECT 2` (any 2+ statements) | Write |
  | `SELECT 1; DROP TABLE t` (2+ statements, one a Delete) | Delete |
  | `/* x */ DROP TABLE t` | Delete |
  | empty, or only comments | error `query is required` |
  | anything else | Write |

  Text inside quotes never counts. A `DELETE`, `DROP` or `TRUNCATE` word anywhere
  outside quotes → Delete. MySQL only: `#` comments; `--` is a comment only before
  whitespace; `/*! … */` and `/*+ … */` are code. Postgres and SQL Server block
  comments nest. Anything the classifier can't read with certainty (unterminated
  quote or comment, a backslash in a Postgres string) → Delete.

- **AC-34** Given a Read on Postgres or MySQL, then it runs inside a read-only
  transaction that is always rolled back, so a data-changing function called
  from a `SELECT` fails with the database's read-only error, returned masked.
- **AC-35** Given a Read on SQL Server, then it runs without a read-only transaction
  (classifier only), and the setup form shows the least-privilege note from
  *Responsibility boundary*.
- **AC-36** Given `{{secret.X}}` in `query`, then the call is refused before any
  connection with `secret references are only allowed in params`.
- **AC-37** Given `{{secret.X}}` in `params`, then the value is bound as a parameter,
  the activity log stores `{{secret.X}}` not the value, and the call is
  agent-placed (asks per AC-8).
- **AC-38** Given a query naming `pg_authid`, `pg_shadow`, `mysql.user`,
  `sys.sql_logins` or `sys.credentials`, then it asks below `full`.
- **AC-39** Given a result, then rows come back as a JSON array of objects with column
  names as keys, at most `max_rows` rows (default 100; a larger value is capped at
  1,000), with `truncated: true` when more existed.
- **AC-40** Given TLS mode `verify-full` and a server certificate that does not match
  the host or the pinned fingerprint, then the connection fails before the
  password is sent.
- **AC-41** Given TLS mode `disable`, then setup is accepted only when the target is
  `localhost`, `127.0.0.1`, `::1` or reached via `Via`; otherwise rejected with
  `TLS can only be off through a tunnel or on localhost`.
- **AC-42** Given a query running longer than its timeout (default 30 s; a larger
  value is capped at 5 min), then it is cancelled and the result says
  `timed out after <n>s`; for a Write it also says
  `outcome unknown, check before retrying`.

### WinRM — `winrm_exec`

- **AC-43** Classification (PowerShell is case-insensitive):

  | Script | Effect |
  |---|---|
  | `Get-Service`, `Test-Path C:\x`, `Get-Process \| Sort-Object CPU \| Select-Object -First 5` | Read |
  | `Get-Process; Stop-Process -Id 1` | Write |
  | `Remove-Item C:\x`, `rm C:\x`, `del C:\x` | Delete |
  | any `&`, `;`, `>`, `>>`, `$(`, `` ` ``, `{`, `Invoke-Expression`, `iex` | Write |
  | `Get-Process \| Where-Object { Stop-Computer -Force }` | Write |
  | `Get-Service` ⏎ `Stop-Service Spooler` (newline outside a string) | Write |
  | aliases other than `rm`/`del`/`rd`/`ri`/`erase` (e.g. `ls`, `gps`) | Write |
  | `Format-Volume D`, `Uninstall-WindowsFeature X`, `iex 'rm C:\x'`, `[IO.File]::Delete('C:\x')` | Delete |
  | an unterminated quote | Delete |
  | `(`, `)`, `}`, `#`, `<`, a `Get-` cmdlet with `-Install`/`-Repair` (or a 3+ letter prefix) | Write |
  | `Get-Item 'a` ⏎ `b'` (newline inside quotes) | Write |
  | anything else | Write |

- **AC-44** Given a WinRM endpoint, when the server's TLS certificate fingerprint
  differs from the pin, then the call fails before authenticating, with a
  message containing `certificate` and `CHANGED`.
- **AC-45** Given port 5985 / plain HTTP without `Via`, then setup is rejected with
  `WinRM over HTTP is only allowed through a tunnel`.
- **AC-46** Given `{{secret.X}}` in `script`, then the call is refused with
  `secret references are only allowed in stdin`; in `stdin` it is resolved and
  the script runs via `powershell -NoProfile -Command -`.
- **AC-46a** Given `script: "Get-Date"` and `stdin: "Remove-Item C:\x"`, then the call
  is a Read, `C:\x` is not removed, and `$TeapotStdin` in the script equals the
  stdin text exactly.
- **AC-47** Given a script naming SAM, SECURITY, `NTDS.dit`, `.ssh`,
  `ConvertFrom-SecureString`, `Get-Credential`, `cmdkey`, `unattend.xml` or
  `vaultcmd`, then it asks below `full`.
- **AC-48** Given a script running longer than its timeout (default 60 s; a larger
  value is capped at 5 min), then the remote shell is closed and the result says
  `timed out`; for a Write it also says `outcome unknown, check before retrying`.

### Compatibility

- **AC-49** Given a `store.json` and `vault.bin` written by the current release, when
  the new release starts, then every service, env, secret and approval loads
  unchanged.

### Envs, roles and setup

- **AC-50** Given a server with SSH env `Administrator`, when WinRM is set up for user
  `Administrator`, then it gets its own env `winrm:Administrator`; changing one
  env's access level or disabled flag leaves the other unchanged.
- **AC-51** Given any `store.Env`, then at most one of `SSH`, `WinRM`, `DB` is set;
  saving a second kind into the same env is rejected.
- **AC-52** Given a `capture` named `WINRM_PASSWORD`, `DB_PASSWORD`, `DB_CLIENT_CERT`
  or `DB_CLIENT_KEY`, then it is rejected as reserved (like `SSH_KEY` today).
- **AC-53** Given a SQL or WinRM setup with Environment `prod` and no Access chosen,
  then the env's access is `GlobalEnv("prod").AccessFor(kind)`; with no
  Environment and no Access, then `ask`.
- **AC-54** Given a SQL connection URL `postgres://app:pw@db:5432/shop?sslmode=verify-full`
  pasted in setup, then host `db`, port `5432`, database `shop`, user `app` and
  TLS mode `verify-full` are filled, `pw` is stored as `DB_PASSWORD`, and the URL
  is not stored anywhere.
- **AC-55** Given SQL Server setup with login type Windows and user `CORP\svc`, then the
  connection authenticates with NTLM as `CORP\svc`.
- **AC-56** Given a WinRM setup with user `CORP\admin`, then NTLM is used with that
  domain and user.
- **AC-57** Given **Test connection** on any setup form, then Teapot connects with the
  entered values, shows the server certificate / host key (and DB server
  version), and nothing is saved until the human confirms.
- **AC-58** Given an agent call naming `user: "app_ro"` for a SQL target with no such
  env, then a setup need opens pre-filled with the target's host, port and
  database.

## Failure cases

| Case | Behaviour |
|---|---|
| **Invalid input** | Empty command/query/script → error before any connection (`… is required`). Unknown engine → setup error listing `postgres`, `mysql`, `sqlserver`. Malformed GraphQL JSON → treated as a plain POST (Write). |
| **No permission** | `locked`/`disabled` env → AC-3/AC-4. Agent never reaches setup, approvals or secret values; human-only actions stay in the console. |
| **Another user's record** | Not applicable: Teapot is single-user and local. Between roles on one target: a call for user `app_ro` never uses `postgres`'s credentials; an unknown user opens setup (same as SSH). |
| **Duplicate request** | An identical request already waiting returns the same `pending_id`; the window opens once (existing `recordPending`/`recordNeed` dedupe). |
| **Timeout** | Approval/secret/setup wait → `ask` / `deny` / `setup` as today. Execution → AC-42 / AC-48. Token fetch → call fails with `token request failed`, no retry loop. |
| **Dependency down** | Target or tunnel hop unreachable → `decision: "allow"`, message `connection failed: <masked error>`, no automatic retry, activity written. HTTP transport errors are masked like output (a URL can carry a query-string secret). |
| **Partial failure** | Output past the read cap → `truncated: true`, rest discarded. Tunnel up but target down → as dependency down. Multi-row result interrupted → rows read so far plus the error message. A Write that errors mid-way on SQL Server is not rolled back by Teapot (the statement's own transaction semantics apply). |
| **Two requests at once** | Two identical asks → one pending (AC-6 dedupe). Concurrent token minting → one request (AC-30). Two writers to `store.json`/`vault.bin` → serialized by `flock` (AC-2). |

## Sensitive data

| Data | Stored | Shown to agent / logged |
|---|---|---|
| Passwords, keys, tokens, client secrets, certs' private keys | `vault.bin`, encrypted (XChaCha20 + Argon2id) | Never; names only. Masked as `[REDACTED]` wherever they reappear. |
| Minted tokens (`oauth2_cc`, login flows) | Vault, write-only | Never. |
| mTLS client key, AWS secret access key | Vault | Never; used only to sign or to present in the TLS handshake (reserved names). |
| Pinned host keys / certificate fingerprints | `store.json` | Shown (public data). |
| SQL `params` | Not stored | Activity stores the template (`{{secret.X}}`), literal non-secret params as given. |
| Query results / command output | Activity log keeps the masked preview | Masked. **Not masked:** personal data that isn't a vault secret (see Accepted risks). |

**Audited** (activity log or approval history): every agent call with its decision,
every approval/denial with scope, every capture (by name). Setup changes made by
the human are not audited in phase 1 (see Out of scope).

## Accepted risks

Per *Responsibility boundary*, these behave the same with or without Teapot:

- **T-SQL batches without `;`.** SQL Server runs `SELECT 1 DELETE FROM t` as two
  statements, and OPENQUERY/EXEC can hide work inside a SELECT. Teapot's classifier
  is not a T-SQL parser. The defence is the least-privilege database login the
  setup form recommends.
- **A timed-out Write may have been applied.** Teapot reports `outcome unknown`
  rather than implying it failed; it does not wrap Writes in transactions.
- Query results and command output can contain personal or business data that is
  not a vault secret; Teapot masks only secrets.
- SQL Server reads rely on the classifier alone (no read-only transaction).
- Classifiers fail safe (unknown → Write) but a Read can still have side effects
  the classifier can't see (e.g. a Postgres `SELECT` calling a function that
  sends network traffic, `pg_terminate_backend`). Use read-only DB roles for
  guarded environments.
- PowerShell: a third-party cmdlet with a read verb that changes state (beyond the
  `-Install`/`-Repair` parameters Teapot checks), or work hidden in `-EncodedCommand`
  inside an already-Write script. The defence is a Windows account with only the
  rights the agent needs (not an administrator, or a JEA endpoint), as the setup
  form recommends.

## Out of scope

- Phase 2 add-ons: designed above, but criteria are written when phase 2 starts.
- Interactive PTY, RDP/VNC, telnet, serial console — can't gate or redact a screen.
- Message-queue consumers, IMAP — untrusted text plus destructive reads; later.
- Local CLIs with credentials in the environment (`aws`, `gcloud`, `terraform`).
- Kerberos, SSH certificates/ssh-agent, cloud IAM database logins, OAuth2
  browser sign-in — tracked in the roadmap.
- Postgres DDL taking a secret (`CREATE ROLE … PASSWORD`).
- Auditing the human's setup changes; tamper-evident log.
- Per-env "allowed databases/schemas" for SQL: each env pins one database and
  `sql_query` has no database argument; `USE`/`\c` classify as Write.
- WinRM message encryption (NTLM sealing over HTTP), CredSSP, certificate auth, JEA
  ConfigurationName: plain HTTP is only through an SSH tunnel and needs
  AllowUnencrypted on the server.

## Release notes for the plans

- **Migration:** none. New fields (`WinRM`, `DB`, `Via`, new `Injection` modes) are
  optional; AC-49 proves old data loads.
- **Rollback:** going back to an older binary is safe to *start*, but its next save of
  `store.json` drops fields it doesn't know (WinRM/DB endpoints, `Via`). Rollback
  therefore means: restore the `store.json` backup the new release writes on first
  start (`store.json.bak-<version>`), or re-enter those endpoints. The backup is a
  snapshot from that first start: services, approvals and activity added since
  are lost. `vault.bin` is not rolled back, so secrets saved for SQL/WinRM envs
  remain; delete them in the console after rolling back.
- **Feature flag:** none. The new tools are additive and appear in the MCP tool
  list; nothing existing changes behaviour.
- **Metric that shows it works:** Teapot has no telemetry. Working = (1) the test
  suite incl. AC-tagged tests passes on Windows and Linux, (2) the activity log
  shows successful `sql_query` / `winrm_exec` calls with decision `allow`, and
  (3) zero unmasked vault values in a fuzzed-output test.

## Decisions (2026-12-22)

- Responsibility boundary adopted (see top); T-SQL batch classification is an
  accepted risk covered by the least-privilege note, not by a T-SQL parser.
- Tunnel chains: at most 3 hops. Non-HTTP egress = the endpoint's pinned address.
- GraphQL only on `/graphql` paths or `Env.GraphQLPaths`.
- SQL: `max_rows` 100 / 1,000; timeout 30 s / 5 min. WinRM: 60 s / 5 min.
- One endpoint kind per env; `<kind>:<user>` naming; per-kind reserved secrets.
- Setup forms carry Access and Environment; setup coverage table is phase 1.
- Timed-out Writes say `outcome unknown`; no added transactions.
- HTTP `call` keeps its own gate in phase 1; `capture` stays SSH-only.
- No feature flag.
- HTTP (plan 5): mTLS is a trust setting that combines with any auth mode; `oauth2_cc`
  and `sigv4` are set up by the human only; per-host pins and an optional private CA;
  rules match plain paths only.

## Open questions

None.
