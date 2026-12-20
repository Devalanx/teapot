# Teapot — The Experience We Should Build

The target experience for the MVP, based on what the mature tools got right and the
one thing only Teapot does.

**Two borrowed ideas, one kept idea:**
- From Doppler / Infisical / 1Password: the way humans manage secrets — a project,
  environments, one secret name with a value per environment, inheritance and
  per-env override, reference-not-value. This is the proven "not hard to manage"
  UX. Copy it.
- From Teapot (keep, nobody else does it): the agent never receives the secret.
  Teapot makes the call and redacts the response. The agent holds a reference, not
  a value.

The guiding rule: **the human manages secrets; the agent makes calls; the two never
exchange a raw credential.**

---

## 1. The model the user holds in their head

Three nouns, nothing more:

- **Service** — an API (e.g. `jira`, `stripe`). The unit you organize around.
- **Environment** — `dev`, `stg`, `prod` (seeded automatically). A service has
  several; they differ only in *values*, not in *shape*.
- **Secret** — one **name** per service (e.g. `API_TOKEN`), holding a **different
  value per environment**. Referenced everywhere as `{{secret.API_TOKEN}}`.

That's the entire mental model, and it's identical to Doppler's. A request is just
"call this endpoint" — the environment decides *where* and *with which secret*.

---

## 2. The human experience

The human is the **keyholder**, not an API author. Their whole job is: deposit
secrets, occasionally approve, occasionally look. The surface is one screen.

### 2.1 Setup (once)

1. Install, launch.
2. Set a passphrase → the vault unlocks. (Later: auto-unlock via the OS keychain so
   even this disappears.)

Nothing else. No projects to create — the agent, or an import, creates services.

### 2.2 The one screen: the Secrets grid

This is the center of gravity and it looks exactly like Doppler's:

```
  jira                         dev        stg        prod
  ───────────────────────────────────────────────────────
  API_TOKEN                    ••••••     ••••••     (set)
  WEBHOOK_SIGNING_KEY          ••••••     ——         ——
  + add secret
```

- **Rows = secret names. Columns = environments. Cells = a value per env.**
- A cell shows `••••••` when set, `(set)` / empty when not. Values are never
  displayed back (write-only); a human-only 👁 can reveal if they truly need to.
- **To add or rotate a secret:** click the cell, paste the value, Save. Done. The
  request, the auth config, every other env — all untouched. This is the "change in
  one place, nothing breaks" win users came for.
- **Shared values:** a `base` column (or a "same for all envs" toggle) sets one
  value inherited by every env; override a single cell when one env differs. (Doppler
  root + override.) Change `base` → every inheriting env updates at once.

That grid is the product's human face. Rotating a token = find row, click prod
cell, paste, Save.

### 2.3 Two more tabs, read-mostly

- **Activity** — a reverse-chronological list: *what the agent called, when, which
  service/env/host, status.* Secrets appear as `[REDACTED]`. This is how the human
  trusts the door — they can always see what happened.
- **Approvals** — a tray that's empty most of the time. When the agent attempts a
  gated call (e.g. a write in prod), a row appears: *"agent wants to POST
  /issues in jira/prod — Approve / Deny"* with a PIN. Approve once, it runs.

No request builder. No folder tree. No body editor. If a human wants to *compose* a
request, they use Postman and paste the curl — Teapot imports it and strips the
credential into the grid.

### 2.4 Environments, when the human cares

A small per-service panel (not front-and-center):
- base URL per env (`{{env.base}}`), host allowlist, and the **access level** for
  the agent: open / guarded / ask / locked. The human sees a plain table: "in prod,
  the agent may *read* but must *ask* to *write*; you may do anything."

Most users never open it — the seeded defaults (prod = ask, dev = open) are right.

---

## 3. The agent experience (MCP)

The agent works entirely through MCP and never sees a value.

- **Discover:** search the registry for an existing request; read its definition and
  the per-env `agent_can` (so it knows prod needs approval before trying).
- **Register (if new):** declare the service, its auth-by-reference
  (`{type:"basic", key:"<user>", secret:"API_TOKEN"}`), and the request.
- **Need a secret it doesn't have?** Two paths:
  - it holds the value → it stores it (write-only); or
  - it doesn't → it tells the human, in plain words: *"Set `API_TOKEN` for
    `jira/prod` in Teapot, then say go."* The human fills the grid cell. The agent
    never asks the human to paste the token into the chat.
- **Call:** pick the env by name (`env: "prod"`). Teapot resolves the base URL,
  injects the secret into the request, enforces the host allowlist and access level,
  sends it, and returns a **redacted** result. A gated call comes back as "awaiting
  approval" instead of running.

The agent's whole world is: names, references, and redacted results.

---

## 4. The flows that must feel effortless

**A. First call to a new API**
Agent registers `jira` + the `myself` request (auth references `API_TOKEN`). It
can't call yet — no secret. It says: *"Set `API_TOKEN` for jira/prod."* Human opens
the grid, pastes the token into the prod cell, Save. Agent calls → 200. The token
never appeared in the conversation.

**B. Rotating a secret (the one the user flagged)**
Token expires. Human opens the grid, clicks `API_TOKEN` → prod, pastes the new
value, Save. Nothing else changes. The next agent call uses the new token. No
re-registering, no touching the request. One cell, one paste.

**C. Same request, many environments (the other thing flagged)**
One `myself` request. `api_call env:"dev"` hits the dev host with the dev token;
`env:"prod"` hits prod with the prod token. The request definition is identical —
only the env column differs. Promoting from dev to prod is changing one word.

**D. A sensitive call**
Agent tries to POST in prod. prod's access level is "ask." The call doesn't run; an
Approvals row appears. Human clicks Approve + PIN. It runs. Deny → it doesn't, and
the agent is told so.

---

## 5. What we deliberately do NOT build (for the MVP)

- No request builder, body editor, drafts, or history-of-edits.
- No folder tree / nesting.
- No two secret models — one (collection+env named secret), period.
- No OAuth2/mTLS/SigV4/digest executor — bearer, API key, basic.
- No workspaces / multi-tenant / sharing.

Humans compose in Postman if they must; Teapot imports. Everything cut is a feature
of the *Postman replacement* we are not building.

---

## 6. Why this is the right experience

- **It's the UX users already understand.** The secret-per-env grid is what Doppler,
  Infisical, and Vault's consumers use daily. Zero learning curve.
- **It's thin.** Three tabs (Secrets, Activity, Approvals) + a small env panel. The
  human surface can't rot into a second Postman because there's nothing to compose.
- **It keeps the one differentiator.** The agent never holds the secret — the thing
  no secret manager does. Everything the human does (fill a cell) and everything the
  agent does (reference a name) reinforces that boundary.
- **It scales down to a CLI.** Every human action is also one command
  (`teapot secret set jira/prod API_TOKEN`), so the MVP can ship CLI-first and add
  the grid as a single web page later.

**One line:** *A secrets grid for the human, a reference for the agent, and a door
in between that makes the call so the credential never crosses.*
