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

`Dialer` is supplied by the engine: it resolves `Via` tunnels and refuses hosts not
on the env's allowlist. Connectors never open raw sockets themselves.

`SSHExec` is rebuilt on the pipeline first; the existing `ssh_test.go` suite must
pass unchanged.

**Store.** Keep one typed endpoint per kind on `store.Env`: existing `SSH`, new
`WinRM *WinRMEndpoint`, `DB *DBEndpoint`. `ServiceKind` (`engine/kind.go`) and
`GlobalEnv.ByKind` learn the new kinds (`winrm`, `sql`).

### 2. SSH jump hosts and tunnels

- `SSHEndpoint.Via`, `WinRMEndpoint.Via`, `DBEndpoint.Via` name another SSH
  service/env to go through. Chains allowed; loops rejected at setup.
- Host keys are pinned on every hop.
- **Internal only.** The agent never gets a forwarded port or socket; tunnels exist
  only inside the `Dialer` handed to connectors.

### 3. HTTP extensions (existing `call`)

- **GraphQL classification:** JSON body with a `query` field → `query`/shorthand
  `{` = Read, `mutation` = Write, `subscription` = Deny. Applies whatever the
  HTTP method (GraphQL reads are usually POST).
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
- **Classification:** strip comments; reject or treat as Write any multi-statement
  query; `SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN` (not `EXPLAIN ANALYZE`) = Read;
  `WITH` containing `INSERT|UPDATE|DELETE|MERGE` = Write; `DELETE`, `DROP`,
  `TRUNCATE` = Delete; everything else = Write.
- **Read enforcement:** Reads run in a read-only transaction that is rolled back
  (Postgres `SET TRANSACTION READ ONLY`, MySQL `START TRANSACTION READ ONLY`).
  SQL Server has no equivalent: it relies on the classifier, and setup recommends
  a `db_datareader` login.
- **Secrets** only in bound `params`, never in `query`.
- **Credential-touching** (always ask): `pg_authid`, `pg_shadow`, `mysql.user`,
  `sys.sql_logins`, `sys.credentials`.
- **Output:** rows as JSON, capped by `max_rows` and bytes, masked, paged.
- **Egress:** TLS with certificate verification, or via an SSH tunnel; host must be
  allowlisted.
- **Known limit:** Postgres DDL takes no bound parameters, so `CREATE ROLE …
  PASSWORD` cannot take a secret via `params`. Out of scope for phase 1.

### 5. WinRM — `winrm_exec`

Tool: `winrm_exec {service|host, env, user, script, stdin, timeout}`.

- Library: `masterzen/winrm`. Auth NTLM or Basic; Kerberos later.
- **Egress:** HTTPS (5986) with the server's TLS certificate fingerprint pinned at
  setup, like an SSH host key. Plain HTTP (5985) only through an SSH tunnel.
- **Secrets** only in stdin; the script runs via `powershell -NoProfile -Command -`
  so nothing lands in the remote process list.
- **Classification:** Read only when every pipeline segment starts with a read verb
  (`Get-`, `Test-`, `Measure-`, `Select-Object`, `Where-Object`, `Sort-Object`,
  `Format-*`, `Out-String`) and there is no `;`, `&`, redirection, `$(`, script
  block invocation or backtick. Everything else = Write; `Remove-*` = Delete.
- **Credential-touching** (always ask): SAM / SECURITY / NTDS.dit, `.ssh`,
  `ConvertFrom-SecureString`, `Get-Credential`, `cmdkey`, `unattend.xml`,
  `vaultcmd`, `mimikatz`-style names.

### 6. Setup forms

Each new kind gets a first-use form in the desktop app, opened by its `Need`:

- **WinRM:** host, port, user, password, auth type, confirm TLS fingerprint.
- **SQL:** engine, host, port, database, user, password, TLS mode, optional `Via`.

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

## Out of scope

- Interactive PTY, RDP/VNC, telnet, serial console — can't gate or redact a screen.
- Message-queue consumers, IMAP — untrusted text plus destructive reads; later.
- Local CLIs with credentials in the environment (`aws`, `gcloud`, `terraform`).
- Kerberos, SSH certificates/ssh-agent — tracked separately in the roadmap.
