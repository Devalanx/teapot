# Teapot MVP — Architecture

A secure door that lets an AI agent call authenticated APIs **without ever seeing a
secret value**. The human manages secrets per environment; the agent brings the
request; Teapot injects the credential, enforces the domain allowlist, executes,
and redacts the response.

See [`../docs/EXPERIENCE.md`](../docs/EXPERIENCE.md) for the product experience.

## What this MVP stores (and what it does not)

- **Stores:** secrets (write-only, encrypted, per service/env), a per-env **domain
  allowlist** (the exfil guard), per-env access level, and an **activity log keyed
  by a stable per-API `code`**.
- **Does NOT store:** a request catalog / Postman-style registry. The agent brings
  method/url/headers/body each call. The catalog is *derived* from the activity log
  (latest successful call per `code`), which powers recall + curl/Postman export.

## Design rules (non-negotiable)

1. The agent never receives a secret value. Secrets live only in the unlocked
   process memory, encrypted at rest.
2. The human is the trust root and is never gated. The agent is always gated.
3. One egress chokepoint (`redact`) masks secrets before anything leaves.
4. The domain allowlist is server-side; the agent cannot reach a host not on it.
5. Every public behavior has unit tests; every wiring across packages has an
   integration test.

## Package layout

```
internal/
  redact/    egress masking — register-before-emit, append-only          [pure]
  policy/    access level × effect → allow | ask | deny                   [pure]
  vault/     write-only encrypted secret store (XChaCha20 + Argon2id)
  store/     persistence: services, envs, domains, secrets-meta, activity
  httpexec/  the executor: inject credential, enforce allowlist, send, redact
  engine/    orchestration — Call(), recall, exports
  export/    curl (placeholder + resolved) and Postman-from-activity
cmd/teapot/  CLI front end (init, secret set, call, log, export)
```

Dependencies point inward: `engine` depends on `vault`/`store`/`policy`/`httpexec`/
`redact`; the pure packages depend on nothing. Front ends (CLI, later MCP/web)
depend only on `engine`.

## The core operation: `Call`

The agent calls one verb with: a stable `code`, method, URL, headers, body, the
target `env`, and which secret(s) to inject where. Teapot:

1. resolves the service/env from `code` (or the URL host),
2. checks the request host against the env's **domain allowlist** (reject if off-list),
3. applies the env **access level** → allow / ask (queue approval) / deny,
4. injects the referenced secret(s) into the declared slot(s),
5. sends via the executor,
6. registers secret values with the redactor and **masks the response**,
7. appends an **activity** row keyed by `code` (latest success = canonical).

## The `code` primitive

Every call carries a stable, caller-supplied `code` (e.g. `jira.myself`). The
activity log is keyed by it: distinct codes = distinct APIs; repeated codes =
updates (latest wins). Recall, curl export, and Postman export all operate on
"latest successful activity for `code`". If a code is missing, a derived key
(method + host + path-template) is used so dedup degrades gracefully, never merges
two different APIs.

## Testing

- **Unit:** each package in isolation (`*_test.go`), table-driven where it fits.
- **Integration:** `engine` wired to a real `httptest` server through the real
  executor/vault/store/redact — proving a call injects, gates, sends, redacts, and
  logs end to end, and that no secret leaks into the returned result.
- `go test ./...` must stay green; `-race` clean.
