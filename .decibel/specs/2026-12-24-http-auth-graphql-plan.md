# HTTP Auth Modes and GraphQL Implementation Plan (Phase 1, plan 5 of 5)

> **For agentic workers:** Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan.

**Goal:** Finish the HTTP column of the connectors spec (`.decibel/specs/2026-12-22-connectors-design.md` §3 and §6):
- GraphQL classification.
- POST paths that only read.
- New auth modes: `oauth2_cc` and `sigv4`, plus mTLS.
- Per-host trust: a pinned certificate or a private CA.
- Reaching an API through an SSH jump host.
- A setup form with **Test connection** and **Check certificate**.

**Architecture:** HTTP `call` keeps its own gate (`engine.callOnce`); this plan adds steps to it, it does not move it onto `runConnector` (spec §1, "Scope of the pipeline").
- **Pure pieces live in their own places:** the GraphQL and path rules in `policy`, the AWS signer in the new package `sigv4`.
- **HTTP settings of an API env** live in one new pointer, `store.Env.API`.
- **`httpexec`** gains a per-request TLS config and dialer.
- **The engine** builds both from the env: pins and the CA come from `dbexec`, jump hosts from plan 2's dialer.

**Tech Stack:** Go standard library only (`crypto/tls`, `crypto/hmac`, `net/http`). No new modules.

**Branch:** `feat/http` cut from `feat/winrm`. Commit after each task, ending each message with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Do not push.

---

## Decisions

1. **GraphQL** (AC-24…AC-26, AC-24c, AC-25a):
   - **Which requests:** only `GET` and `POST` to a GraphQL path count: a path ending in `/graphql`, or one listed in `Env.API.GraphQLPaths`.
   - **How it's classified:** the document is parsed into operations.
     - `query` (or the `{` shorthand) → Read.
     - `mutation` → Write.
     - `subscription` → `deny` at every access level.
   - **Picking the operation:** `operationName` picks among several operations. Several operations with no name, or a name that matches none, → Write.
   - **POST bodies Teapot can't read → Write:** malformed JSON, a JSON array (batch), no `query` string (a persisted-query hash), or a document Teapot can't parse.
   - **GET:** the operation comes from the URL's `query` parameter.
     - A GET with no `query` parameter, such as the GraphiQL page, stays a plain GET (Read).
     - A GET with only `extensions` (a persisted query) → Write.
   - **Other methods** on a GraphQL path keep today's classification.
2. **Read POST paths** (AC-24b): `Env.API.ReadPaths` lists POST paths that only read, such as `/search` or `/_search`. An entry is an exact path, or a prefix when it ends in `*`.
   - Rules match only a **plain** path: no non-default percent-escapes (such as `%2F`), no dot segments, no doubled slashes.
   - Any other path falls back to the method. A path the server may route differently from how Teapot reads it is never treated as a read.
   - The same rule applies to GraphQL paths.
3. **Where the settings live:** `store.Env.API *APIOptions` holds:
   - `CA`, `Pins` (host → SHA-256 hex), `ClientCert`, `Via`, `ReadPaths`, `GraphQLPaths`.

   These are API settings, not an endpoint, so `Env.HasEndpoint` is unchanged and the one-kind rule (AC-51) doesn't apply to them.
4. **New `Injection` fields:**
   - `TokenURL`, `Scope` and `ClientAuth` for `oauth2_cc`.
   - `Region` and `AWSService` for `sigv4`.

   What the existing fields hold:
   - `oauth2_cc`: `Key` is the client id (public, like a basic-auth username). `Secret` is the client secret's name (default `OAUTH_CLIENT_SECRET`).
   - `sigv4`: `Secret` is `AWS_SECRET_ACCESS_KEY` (for display and the approval fingerprint).
5. **`oauth2_cc` and `sigv4` are set up by the human only** (AC-27a).
   - An agent's `call` that passes an injection with either mode is refused with `… is set up by the user in Teapot's window`.
   - `RunActivity` drops these injections before replaying. A replay then uses the service's current auth rather than tripping the refusal.
6. **mTLS is a trust setting** (`APIOptions.ClientCert`), not an auth mode, so it combines with any auth: a token plus a client certificate is common.
   - The form's auth list offers "Client certificate only (mTLS)". That means mode `none` with `ClientCert` set.
   - The certificate and key live in the vault as `HTTP_CLIENT_CERT` and `HTTP_CLIENT_KEY`.
7. **New reserved names:** `HTTP_CLIENT_CERT`, `HTTP_CLIENT_KEY` and `AWS_SECRET_ACCESS_KEY` join `reservedSecretNames` (AC-32e).
   - They are never placed into a header, query or body, and capture can't write them.
   - The console's Reveal refuses `HTTP_CLIENT_KEY`, as it does `SSH_KEY`.
   - `AWS_ACCESS_KEY_ID` and `AWS_SESSION_TOKEN` are not reserved: the signer sends both in headers anyway.
8. **`oauth2_cc` tokens** (AC-27…AC-30, AC-28a):
   - **Storage:** the token goes in the vault as `__oauth2_token`. Its expiry is in `authExp` under `oauth2\x00service\x00env`.
   - **One request at a time:** `authMu` serializes token requests, as the existing login flow does (AC-30).
   - **Allowlist:** the token URL's host must be on the env's allowlist, checked before every token request. If it isn't, a `host` need opens that names the client secret (AC-29).
   - **Request:** the client id and secret go in the form body by default. `ClientAuth: "basic"` sends them as HTTP Basic instead, each form-encoded first (RFC 6749 §2.3.1).
   - **Failure:** decision `deny` with `token request failed: …`. No need opens and nothing is retried (failure table).
   - **401 from the API:** Teapot drops the token, fetches one new one, and retries once (AC-28).
9. **`sigv4`:** the new package `internal/sigv4` is pure.
   - It was checked against the AWS test suite's `get-vanilla` vector while this plan was written (PASS).
   - It signs `host` and every `x-amz-*` header.
   - For `s3` it adds `X-Amz-Content-Sha256` and signs the path as sent; other services get AWS's double encoding.
   - Signing is the very last step before sending, after every other injection, so the final headers and body are what get signed.
10. **Trust per host** (AC-32a, AC-32b). Every connection, both the API call and the token request, gets the trust setting for its own host:
    - **A pin for the host** → `dbexec.PinnedTLS`. A mismatch fails in the TLS handshake, before any HTTP byte (and so any credential) is sent.
    - **Otherwise, a CA set** → `dbexec.CheckTLS` in `verify-full` mode with that CA.
    - **Otherwise** → the system roots, as today.

    The form pins only the API's host. A token URL on a different host uses the CA or the system roots (noted in the README).
11. **Through a jump host** (AC-32c):
    - **Chain checks:** `APIOptions.Via` goes through plan 2's `walkVia` and `hopsUnavailable`. Each hop's login is checked with `gateSecrets` and `sshMissing`, which opens a need for that hop (AC-23a).
    - **The dialer:** `pinnedDialer` gains a `check` function. For HTTP it dials only hosts on the env's allowlist (any port) and refuses anything else with `address not allowed`.
    - **Allowlist required:** `Via` needs a non-empty allowlist, and with `Via` the allowlist applies at every access level.
    - **Proxy:** through a jump host there is no proxy. Direct calls keep `ProxyFromEnvironment`, as today.
    - **Who logs in:** `call` waits for a hop's missing login with `gateSecrets`, like the SSH connector does.
12. **`httpexec`** builds a one-off transport when a request carries `TLS` or `Dial`, and closes it after the call, so there is no keep-alive across calls. Redirects are still never followed.
13. **Test connection** (AC-57, AC-32d) is human-only:
    - **What it sends:** one GET to `BaseURL` (default `https://<host>/`) with the form's values. An empty secret field means "use the saved one".
    - **`oauth2_cc`** fetches a token first.
    - **What it shows:** `HTTP <status> <text>`, never the body or headers. The entered secret isn't in the vault yet, so masking couldn't catch an echo.
    - **Nothing is saved.**
    - **Saving:** blank secret fields keep the saved ones. The token URL's host is added to the allowlist, since the human typed it. Mode `none` clears the service's auth. (The api need opens only for a service with no auth, so this matters only when editing.)

    **Check certificate** is a TLS handshake only and returns `CertInfo`.
14. **Transport errors are masked** (AC-14): `"transport error: " + err.Error()` used to be returned unmasked.
    - A `*url.Error` quotes the URL, and with `query` auth the URL holds the secret, so a failed call could show it.
    - This plan masks the message. That is a Teapot-created leak, so it is in scope.
15. **Export:**
    - **curl:**
      - `sigv4` → `--aws-sigv4 'aws:amz:<region>:<service>' --user '{{AWS_ACCESS_KEY_ID}}:{{AWS_SECRET_ACCESS_KEY}}'`.
      - `oauth2_cc` → `Authorization: Bearer {{OAUTH2_TOKEN}}`, with a comment line describing the token request. A resolved export doesn't mint the token or reveal it.
      - `form` → appended to the body. Until now this case failed with `unknown injection mode "form"`.
    - **Postman:** `auth` objects of type `awsv4` and `oauth2` (`client_credentials`).
16. **Follow-ups from plans 2–4:**
    - `viaUsers` counts an API env's `Via`, so deleting its jump host warns.
    - The store deep-copies `Env.API` at its three copy sites.

## Files

| File | Change |
|---|---|
| `.decibel/specs/2026-12-22-connectors-design.md` | New criteria (Task 0) |
| `internal/policy/graphql.go`, `graphql_test.go` | Create: GraphQL classifier + fuzz |
| `internal/policy/path.go`, `path_test.go` | Create: `PathListed`, `IsGraphQLPath` |
| `internal/sigv4/sigv4.go`, `sigv4_test.go` | Create: AWS Signature V4 |
| `internal/store/model.go`, `store.go`, `store_test.go` | `Env.API`, `APIOptions`, `Injection` fields, `copyAPI` |
| `internal/httpexec/httpexec.go`, `httpexec_test.go` | `Request.TLS`/`Dial`, `DialFunc`, `FetchCert` |
| `internal/engine/apihttp.go`, `apihttp_test.go` | Create: names, `httpEffect`, routes, dialer, OAuth2, signing |
| `internal/engine/apisetup.go`, `apisetup_test.go` | Create `APISetup`, `SetupAPIWith`, `TestAPI`, `APICert`; old `SetupAPI` wraps it |
| `internal/engine/engine.go`, `approval.go` | `callOnce` steps, `injectWith`, masked transport errors, `RunActivity`; the approval fingerprint |
| `internal/engine/dialer.go`, `via.go`, `ssh.go` | Dialer `check`; `viaUsers`; reserved names |
| `internal/mcp/server.go`, `server_test.go` | `call` description; agent-mode refusal test |
| `internal/export/curl.go`, `postman.go`, `export_test.go` | New modes |
| `internal/web/apiform.go`, `api.go`, `server.go`, `apiform_test.go` | Form endpoints, DTOs |
| `internal/web/assets/index.html` | API form rewrite, Settings button |
| `README.md` | HTTP section |

---

### Task 0: Spec — criteria for what the HTTP column promises

**Files:** Modify `.decibel/specs/2026-12-22-connectors-design.md`

- [ ] **Step 1:** Under *HTTP extensions*, after AC-24a, add:

```markdown
- **AC-24b** Given an env whose read paths list `/search` (or `/v1/query/*`), when the
  agent POSTs to that path at access `guarded`, then it runs as a Read. A path with a
  percent-escaped slash, dot segments or doubled slashes never matches a rule.
- **AC-24c** Given a GraphQL path, a `GET` whose `query` parameter holds a mutation is a
  Write; a `GET` with no `query` parameter is a plain GET.
```

  After AC-25, add:

```markdown
- **AC-25a** Given a GraphQL path, a POST whose body is a JSON array (batch), has no
  `query` string (a persisted-query hash), or holds a document Teapot can't parse, is
  a Write.
```

  After AC-27, add:

```markdown
- **AC-27a** Given an agent `call` passing an injection of mode `oauth2_cc` or `sigv4`,
  then it is refused before anything is sent, with a message containing
  `set up by the user`.
```

  After AC-28, add:

```markdown
- **AC-28a** Given a token request that fails (connection error, non-2xx, or no
  `access_token`), then the call gets `decision: "deny"` with a message containing
  `token request failed`, exactly one token request was made, and the client secret
  appears nowhere in the result or the activity log.
```

  After AC-31, add:

```markdown
- **AC-31a** Given `sigv4` for service `s3`, then `X-Amz-Content-Sha256` is the hex
  SHA-256 of the body and is a signed header; a session token is sent as
  `X-Amz-Security-Token` and signed.
```

  After AC-32, add:

```markdown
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
```

- [ ] **Step 2:** In *Failure cases*, extend the **Dependency down** row:

```markdown
… no automatic retry, activity written. HTTP transport errors are masked like output (a URL can carry a query-string secret).
```

  In *Sensitive data*, add a row after "Minted tokens":

```markdown
| mTLS client key, AWS secret access key | Vault | Never; used only to sign or to present in the TLS handshake (reserved names). |
```

  Under *Decisions (2026-12-22)*, add:

```markdown
- HTTP (plan 5): mTLS is a trust setting that combines with any auth mode; `oauth2_cc`
  and `sigv4` are set up by the human only; per-host pins and an optional private CA;
  rules match plain paths only.
```

- [ ] **Step 3:** Commit:

```powershell
git add .decibel/specs/2026-12-22-connectors-design.md
git commit -m "spec: HTTP criteria for read paths, GraphQL GET, token failures, S3 signing, trust, jump hosts, test connection" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 1: Policy — GraphQL classifier and path rules

**Files:** Create `internal/policy/graphql.go`, `graphql_test.go`, `path.go`, `path_test.go`

- [ ] **Step 1: The tests.** `internal/policy/graphql_test.go`:

```go
package policy

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func gqlBody(doc, op string) string {
	m := map[string]any{"query": doc}
	if op != "" {
		m["operationName"] = op
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// AC-24, AC-25, AC-26: the operation decides, whatever the method; unknown → Write.
func TestClassifyGraphQL(t *testing.T) {
	cases := []struct {
		doc, op string
		want    GraphQL
	}{
		{"{ me { id } }", "", GQLRead},
		{"  # list users\n query Users { users { id } }", "", GQLRead},
		{"query($id: ID = \"x{\") { user(id: $id) { name } }", "", GQLRead},
		{"query Q @cached(ttl: {a: 1}) { a }", "", GQLRead},
		{"query { a(s: \"\"\"has } and \\\"\"\" inside\"\"\") }", "", GQLRead},
		{"fragment F on User { id } query { me { ...F } }", "", GQLRead},
		{"mutation { deleteUser(id: 1) }", "", GQLWrite},
		{"mutation M { x }", "", GQLWrite},
		{"subscription { events { id } }", "", GQLSubscription},
		{"query A { a } mutation B { b }", "A", GQLRead},
		{"query A { a } mutation B { b }", "B", GQLWrite},
		{"query A { a } mutation B { b }", "", GQLWrite},  // several and no name
		{"query A { a } query B { b }", "", GQLWrite},     // several and no name
		{"query A { a } mutation B { b }", "C", GQLWrite}, // no such operation
		{"Mutation { x }", "", GQLWrite},                  // not a keyword: unreadable
		{"query { a ", "", GQLWrite},                      // unbalanced
		{"query { a(s: \"open) }", "", GQLWrite},          // unterminated string
		{"", "", GQLWrite},
		{"# only a comment", "", GQLWrite},
		{"{ a } }", "", GQLWrite},
	}
	for _, c := range cases {
		if got := ClassifyGraphQL("POST", "https://x/graphql", gqlBody(c.doc, c.op)); got != c.want {
			t.Errorf("%q op=%q: got %v want %v", c.doc, c.op, got, c.want)
		}
	}
	// AC-24c: GET carries the document in the URL; a mutation there is a Write.
	get := func(doc string) GraphQL {
		return ClassifyGraphQL("GET", "https://x/graphql?query="+url.QueryEscape(doc), "")
	}
	if get("{ me { id } }") != GQLRead || get("mutation { x }") != GQLWrite {
		t.Fatal("GET classification")
	}
	if ClassifyGraphQL("GET", "https://x/graphql", "") != GQLNone {
		t.Fatal("a GET with no operation is plain HTTP")
	}
	if ClassifyGraphQL("GET", `https://x/graphql?extensions=%7B%22persistedQuery%22%3A%7B%7D%7D`, "") != GQLWrite {
		t.Fatal("a persisted query over GET is a Write")
	}
	// Malformed JSON, a batch, a persisted query, a non-string query: Write.
	for _, b := range []string{`{`, `[{"query":"{ a }"}]`, `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, `{"query":1}`, `{"query":"{ a }","operationName":5}`} {
		if got := ClassifyGraphQL("POST", "https://x/graphql", b); got != GQLWrite {
			t.Errorf("%s: got %v", b, got)
		}
	}
	if ClassifyGraphQL("POST", "https://x/graphql", `{"query":"{ a }","operationName":null}`) != GQLRead {
		t.Error("operationName null is no name")
	}
}

// A Read never contains a mutation or subscription keyword outside strings and comments.
func FuzzClassifyGraphQL(f *testing.F) {
	for _, s := range []string{"{ a }", "query A { a } mutation B { b }", "subscription { x }", "query($a: [Int] = [1]) { a }"} {
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, doc, op string) {
		if ClassifyGraphQL("POST", "https://x/graphql", gqlBody(doc, op)) != GQLRead {
			return
		}
		toks, ok := gqlTokens(doc)
		if !ok {
			t.Fatalf("read from an unreadable document: %q", doc)
		}
		depth := 0
		for _, tk := range toks {
			switch tk {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			case "mutation", "subscription":
				if depth == 0 && (op == "" || !strings.Contains(doc, op)) {
					t.Fatalf("read with a top-level %s: %q op=%q", tk, doc, op)
				}
			}
		}
	})
}
```

  `internal/policy/path_test.go`:

```go
package policy

import (
	"net/url"
	"testing"
)

// AC-24b: listed POST paths, exact or with a trailing *; only plain paths match.
func TestPathListed(t *testing.T) {
	list := []string{"/search", "/v1/query/*"}
	for raw, want := range map[string]bool{
		"https://x/search":                true,
		"https://x/search/":               true,
		"https://x/search?q=1":            true,
		"https://x/searchx":               false,
		"https://x/v1/query/run":          true,
		"https://x/v1/other":              false,
		"https://x/admin/../search":       false, // dot segments
		"https://x/search%2F..%2Fadmin":   false, // escaped slash
		"https://x//search":               false, // doubled slash
		"https://x/v1/query/../../delete": false,
	} {
		u, _ := url.Parse(raw)
		if got := PathListed(u, list); got != want {
			t.Errorf("%s: got %v", raw, got)
		}
	}
}

func TestIsGraphQLPath(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://x/graphql":        true,
		"https://x/api/GraphQL/":   true,
		"https://x/gql":            true, // listed
		"https://x/graphql2":       false,
		"https://x/a/..%2Fgraphql": false,
	} {
		u, _ := url.Parse(raw)
		if got := IsGraphQLPath(u, []string{"/gql"}); got != want {
			t.Errorf("%s: got %v", raw, got)
		}
	}
}
```

- [ ] **Step 2:** `go test ./internal/policy/ -run 'GraphQL|PathListed' -count=1`. Expected: FAIL to build (`ClassifyGraphQL` undefined).
- [ ] **Step 3: The code.** `internal/policy/graphql.go`:

```go
package policy

import (
	"encoding/json"
	"net/url"
	"strings"
)

// GraphQL is what a GraphQL request does.
type GraphQL int

const (
	GQLNone         GraphQL = iota // not a GraphQL request Teapot can read: classify as plain HTTP
	GQLRead                        // a query
	GQLWrite                       // a mutation, or anything Teapot can't tell apart (fail safe)
	GQLSubscription                // refused: it holds a connection open
)

// ClassifyGraphQL classifies a request to a GraphQL path (AC-24…AC-26). POST
// carries {"query": …, "operationName": …} as JSON; GET carries them as URL query
// parameters. A document Teapot can't parse, several operations with no
// operationName, or a name that matches none, is a Write. A request with no query
// text (e.g. a persisted-query hash) is a Write too: Teapot can't see what it runs.
func ClassifyGraphQL(method, rawURL, body string) GraphQL {
	var doc, op string
	if strings.EqualFold(strings.TrimSpace(method), "GET") {
		u, err := url.Parse(rawURL)
		if err != nil {
			return GQLWrite
		}
		q := u.Query()
		switch {
		case q.Has("query"):
			doc, op = q.Get("query"), q.Get("operationName")
		case q.Has("extensions"):
			return GQLWrite // a persisted query: Teapot can't see what it runs
		default:
			return GQLNone // not an operation (e.g. the GraphiQL page): plain GET
		}
	} else {
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &m) != nil {
			return GQLWrite // malformed or a batch (JSON array): plain POST, a Write
		}
		if raw, ok := m["query"]; !ok || json.Unmarshal(raw, &doc) != nil {
			return GQLWrite
		}
		if raw, ok := m["operationName"]; ok && string(raw) != "null" && json.Unmarshal(raw, &op) != nil {
			return GQLWrite
		}
	}
	ops, ok := gqlOperations(doc)
	if !ok || len(ops) == 0 {
		return GQLWrite
	}
	pick := ""
	switch {
	case op != "":
		for _, o := range ops {
			if o.name == op {
				pick = o.kind
			}
		}
	case len(ops) == 1:
		pick = ops[0].kind
	}
	switch pick {
	case "query":
		return GQLRead
	case "subscription":
		return GQLSubscription
	}
	return GQLWrite
}

type gqlOp struct{ kind, name string }

// gqlOperations lists a document's operations (fragments are skipped). ok is false
// when the document isn't one Teapot can read: unbalanced brackets, an unterminated
// string, or a top-level token that doesn't start a definition.
func gqlOperations(doc string) ([]gqlOp, bool) {
	toks, ok := gqlTokens(doc)
	if !ok {
		return nil, false
	}
	var ops []gqlOp
	i := 0
	// skip moves past one bracketed group starting at toks[i] (an opening bracket).
	skip := func() bool {
		depth := 0
		for ; i < len(toks); i++ {
			switch toks[i] {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
				if depth < 0 {
					return false
				}
				if depth == 0 {
					i++
					return true
				}
			}
		}
		return false
	}
	for i < len(toks) {
		switch t := toks[i]; t {
		case "{": // shorthand: an anonymous query
			ops = append(ops, gqlOp{kind: "query"})
			if !skip() {
				return nil, false
			}
		case "query", "mutation", "subscription", "fragment":
			i++
			name := ""
			if i < len(toks) && isGQLName(toks[i]) {
				name = toks[i]
				i++
			}
			// variables, "on Type", directives: anything up to the selection set
			for i < len(toks) && toks[i] != "{" {
				if toks[i] == "(" || toks[i] == "[" {
					if !skip() {
						return nil, false
					}
					continue
				}
				if toks[i] == "}" || toks[i] == ")" || toks[i] == "]" {
					return nil, false
				}
				i++
			}
			if i == len(toks) || !skip() {
				return nil, false
			}
			if t != "fragment" {
				ops = append(ops, gqlOp{kind: t, name: name})
			}
		default:
			return nil, false
		}
	}
	return ops, true
}

func isGQLName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// gqlTokens splits a document into names, punctuation and string/number
// placeholders, dropping whitespace, commas and # comments. Strings ("…" and
// """…""") become the token `"`.
func gqlTokens(s string) ([]string, bool) {
	var out []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
		case strings.HasPrefix(s[i:], `"""`):
			j := i + 3
			for {
				k := strings.Index(s[j:], `"""`)
				if k < 0 {
					return nil, false
				}
				if k > 0 && s[j+k-1] == '\\' { // \""" is an escaped quote run inside the block
					j += k + 3
					continue
				}
				i = j + k + 3
				break
			}
			out = append(out, `"`)
		case c == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' {
					j++
				} else if s[j] == '\n' || s[j] == '\r' {
					return nil, false
				}
			}
			if j >= len(s) {
				return nil, false
			}
			i = j + 1
			out = append(out, `"`)
		case strings.ContainsRune("{}()[]:=!$@&|", rune(c)):
			out = append(out, string(c))
			i++
		case c == '.' && strings.HasPrefix(s[i:], "..."):
			out = append(out, "...")
			i += 3
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.':
			j := i
			for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9' || s[j] == '-' || s[j] == '.' || s[j] == '+') {
				j++
			}
			out = append(out, s[i:j])
			i = j
		default:
			return nil, false // anything else: not a document Teapot reads
		}
	}
	return out, true
}
```

  `internal/policy/path.go`:

```go
package policy

import (
	"net/url"
	"path"
	"strings"
)

// plainPath is u's path when the server reads it the way Teapot does: no
// non-default percent-escapes (such as an escaped slash), no dot segments, no
// doubled slashes; one trailing slash is dropped. ok is false otherwise, and such a
// path never matches a rule — it falls back to the method (fail safe).
func plainPath(u *url.URL) (string, bool) {
	if u == nil || u.RawPath != "" || u.Path == "" {
		return "", false
	}
	p := u.Path
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if path.Clean(p) != p {
		return "", false
	}
	return p, true
}

// PathListed reports whether u's path matches one of list: an exact path, or a
// prefix for an entry ending in "*" (AC-24b).
func PathListed(u *url.URL, list []string) bool {
	p, ok := plainPath(u)
	if !ok {
		return false
	}
	for _, l := range list {
		if pre, star := strings.CutSuffix(l, "*"); star {
			if strings.HasPrefix(p, pre) {
				return true
			}
		} else if p == l {
			return true
		}
	}
	return false
}

// IsGraphQLPath reports whether u is a GraphQL endpoint: its path ends in
// /graphql, or is listed in list (spec §3).
func IsGraphQLPath(u *url.URL, list []string) bool {
	p, ok := plainPath(u)
	if !ok {
		return false
	}
	return strings.HasSuffix(strings.ToLower(p), "/graphql") || PathListed(u, list)
}
```

- [ ] **Step 4:** `go test ./internal/policy/ -count=1`, then `go test ./internal/policy/ -run '^$' -fuzz FuzzClassifyGraphQL -fuzztime 30s`. Expected: PASS. (Both were checked in a scratch module while this plan was written. The fuzz ran 30 s: PASS.)
- [ ] **Step 5:** Commit:

```powershell
git add internal/policy/graphql.go internal/policy/graphql_test.go internal/policy/path.go internal/policy/path_test.go
git commit -m "policy: GraphQL operation classifier and plain-path rules for read paths" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 2: AWS Signature V4

**Files:** Create `internal/sigv4/sigv4.go`, `sigv4_test.go`

- [ ] **Step 1: The tests.** `internal/sigv4/sigv4_test.go`: the `get-vanilla` vector, plus S3 and session-token cases:

```go
package sigv4

import (
	"strings"
	"testing"
	"time"
)

// AC-31: the AWS SigV4 test suite's get-vanilla vector.
func TestGetVanilla(t *testing.T) {
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	h, err := Sign(Request{Method: "GET", URL: "https://example.amazonaws.com/"},
		Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "service", now)
	if err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if h["Authorization"] != want || h["X-Amz-Date"] != "20150830T123600Z" {
		t.Fatalf("got %q", h["Authorization"])
	}
	if strings.Contains(h["Authorization"], "wJalr") {
		t.Fatal("secret key in the header")
	}
}

// AC-31a: S3 signs the payload hash; a session token is sent and signed.
func TestS3AndSessionToken(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	c := Credentials{AccessKeyID: "AKID", SecretAccessKey: "SECRET", SessionToken: "TOKEN"}
	h, err := Sign(Request{Method: "PUT", URL: "https://bucket.s3.amazonaws.com/a%20b.txt", Body: "hi"}, c, "eu-west-1", "s3", now)
	if err != nil {
		t.Fatal(err)
	}
	if h["X-Amz-Content-Sha256"] != "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4" {
		t.Fatalf("payload hash %q", h["X-Amz-Content-Sha256"])
	}
	if h["X-Amz-Security-Token"] != "TOKEN" ||
		!strings.Contains(h["Authorization"], "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,") {
		t.Fatalf("%v", h)
	}
	h2, _ := Sign(Request{Method: "PUT", URL: "https://bucket.s3.amazonaws.com/a%20b.txt", Body: "ho"}, c, "eu-west-1", "s3", now)
	if h2["Authorization"] == h["Authorization"] {
		t.Fatal("the signature must cover the body")
	}
	if _, err := Sign(Request{Method: "GET", URL: "https://x/"}, Credentials{AccessKeyID: "A"}, "r", "s", now); err == nil {
		t.Fatal("a missing secret key must be refused")
	}
}
```

  The expected hash is `sha256("hi")`. Before relying on it, check it with:

```powershell
[BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('hi'))).Replace('-','').ToLower()
```

- [ ] **Step 2:** `go test ./internal/sigv4/ -count=1`. Expected: FAIL to build.
- [ ] **Step 3: The code.** `internal/sigv4/sigv4.go`:

```go
// Package sigv4 signs an HTTP request with AWS Signature Version 4 (header form).
// It is pure: the caller passes the time and the credentials and gets the
// headers to add. Covers AWS APIs and S3-compatible storage.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Credentials are the AWS keys (from the vault). SessionToken is optional.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// Request is what gets signed. Headers are the request's own headers (any case);
// Host comes from URL.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

// Sign returns the headers to add: Authorization, X-Amz-Date, and when they apply
// X-Amz-Security-Token and X-Amz-Content-Sha256 (always for s3). Signed headers are
// host and every x-amz-* header (the request's own and the added ones).
func Sign(r Request, c Credentials, region, service string, now time.Time) (map[string]string, error) {
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("sigv4: access key id and secret access key are required")
	}
	if region == "" || service == "" {
		return nil, errors.New("sigv4: region and service are required")
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, err
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	payload := hexSHA(r.Body)
	add := map[string]string{"X-Amz-Date": amzDate}
	if c.SessionToken != "" {
		add["X-Amz-Security-Token"] = c.SessionToken
	}
	if service == "s3" {
		add["X-Amz-Content-Sha256"] = payload
	}

	hdr := map[string]string{"host": u.Host}
	for k, v := range r.Headers {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-amz-") {
			hdr[lk] = v
		}
	}
	for k, v := range add {
		hdr[strings.ToLower(k)] = v
	}
	names := make([]string, 0, len(hdr))
	for k := range hdr {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, k := range names {
		ch.WriteString(k + ":" + strings.Join(strings.Fields(hdr[k]), " ") + "\n")
	}
	signed := strings.Join(names, ";")

	canon := strings.Join([]string{strings.ToUpper(r.Method), canonicalURI(u, service), canonicalQuery(u), ch.String(), signed, payload}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hexSHA(canon)
	k := hmacSHA([]byte("AWS4"+c.SecretAccessKey), day)
	k = hmacSHA(k, region)
	k = hmacSHA(k, service)
	k = hmacSHA(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA(k, toSign))
	add["Authorization"] = "AWS4-HMAC-SHA256 Credential=" + c.AccessKeyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig
	return add, nil
}

// canonicalURI: S3 signs the path as sent; every other service encodes each
// segment once more (AWS "double encoding").
func canonicalURI(u *url.URL, service string) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	if service == "s3" {
		return p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = awsEscape(s)
	}
	return strings.Join(segs, "/")
}

func canonicalQuery(u *url.URL) string {
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

// awsEscape is RFC 3986 encoding: only A-Z a-z 0-9 - _ . ~ stay as they are.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}

func hexSHA(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func hmacSHA(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}
```

- [ ] **Step 4:** `go test ./internal/sigv4/ -count=1 -v`. Expected: PASS (`get-vanilla` passed in the scratch module).
- [ ] **Step 5:** Commit:

```powershell
git add internal/sigv4
git commit -m "sigv4: AWS Signature V4 signer, checked against the get-vanilla test vector" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 3: Store — API settings on an env, new injection fields

**Files:** Modify `internal/store/model.go`, `internal/store/store.go`, `internal/store/store_test.go`

- [ ] **Step 1: The tests.** Append to `internal/store/store_test.go`:

```go
// AC-49: an env without API settings round-trips unchanged; API settings and the
// new injection fields persist.
func TestEnvAPIJSON(t *testing.T) {
	old := []byte(`{"name":"prod","hosts":["api.x"],"access":1}`)
	var e Env
	if err := json.Unmarshal(old, &e); err != nil || e.API != nil {
		t.Fatalf("%+v %v", e, err)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), `"api"`) {
		t.Fatalf("an env without API settings must not write them: %s", b)
	}
	e.API = &APIOptions{Pins: map[string]string{"api.x": strings.Repeat("ab", 32)}, ClientCert: true,
		Via: &ViaRef{Service: "bastion", Env: "ops"}, ReadPaths: []string{"/search"}, GraphQLPaths: []string{"/gql"}}
	b, _ := json.Marshal(e)
	var back Env
	if err := json.Unmarshal(b, &back); err != nil || back.API == nil || back.API.Pins["api.x"] == "" || !back.API.ClientCert ||
		back.API.Via.Env != "ops" || back.API.ReadPaths[0] != "/search" || back.API.GraphQLPaths[0] != "/gql" {
		t.Fatalf("%s → %+v", b, back.API)
	}
	in := Injection{Mode: "oauth2_cc", Key: "cid", Secret: "OAUTH_CLIENT_SECRET", TokenURL: "https://login.x/token", Scope: "read", ClientAuth: "basic"}
	b, _ = json.Marshal(in)
	var inBack Injection
	if json.Unmarshal(b, &inBack) != nil || inBack != in {
		t.Fatalf("%s", b)
	}
}

// GetEnv hands out a copy: changing the returned API settings doesn't touch the store.
func TestGetEnvCopiesAPI(t *testing.T) {
	m := NewMemory()
	_, _ = m.UpsertService("api")
	if err := m.UpsertEnv("api", Env{Name: "prod", Hosts: []string{"api.x"},
		API: &APIOptions{Pins: map[string]string{"api.x": "p"}, ReadPaths: []string{"/a"}, Via: &ViaRef{Service: "b", Env: "o"}}}); err != nil {
		t.Fatal(err)
	}
	got, _ := m.GetEnv("api", "prod")
	got.API.Pins["api.x"] = "changed"
	got.API.ReadPaths[0] = "/changed"
	got.API.Via.Env = "changed"
	again, _ := m.GetEnv("api", "prod")
	if again.API.Pins["api.x"] != "p" || again.API.ReadPaths[0] != "/a" || again.API.Via.Env != "o" {
		t.Fatalf("store changed through a copy: %+v", again.API)
	}
}
```

  If `store_test.go` doesn't import `encoding/json` and `strings`, add them.
- [ ] **Step 2:** `go test ./internal/store/ -run 'EnvAPIJSON|GetEnvCopiesAPI' -count=1`. Expected: FAIL to build.
- [ ] **Step 3: The model.** In `internal/store/model.go`, add a field to `Env` after `WinRM`:

```go
	API      *APIOptions    `json:"api,omitempty"`      // HTTP settings of an API env (trust, jump host, read rules)
```

  After `WinRMEndpoint`, add:

```go
// APIOptions are an API env's HTTP settings (spec §6, HTTP column). Pins maps a
// host (lower case) to the SHA-256 (hex) of its pinned TLS leaf certificate; CA is
// a PEM for a private CA. Both are public. ClientCert presents HTTP_CLIENT_CERT and
// HTTP_CLIENT_KEY from the vault (mTLS). Via is the SSH server to go through (it
// needs a non-empty Hosts). ReadPaths are POST paths that only read; GraphQLPaths
// are GraphQL endpoints besides any path ending in /graphql.
type APIOptions struct {
	CA           string            `json:"ca,omitempty"`
	Pins         map[string]string `json:"pins,omitempty"`
	ClientCert   bool              `json:"client_cert,omitempty"`
	Via          *ViaRef           `json:"via,omitempty"`
	ReadPaths    []string          `json:"read_paths,omitempty"`
	GraphQLPaths []string          `json:"graphql_paths,omitempty"`
}
```

  Replace the `Injection` comment and struct with:

```go
// Injection describes how a secret is placed into a request, WITHOUT the value.
// Mode ∈ {bearer, basic, header, query, form, oauth2_cc, sigv4}. Key is the header
// name, query key, form field, basic-auth username or OAuth2 client id. Secret is
// the secret NAME (never the value), so an activity can be replayed or exported as
// a {{Secret}} placeholder. oauth2_cc and sigv4 are set up by the human only.
type Injection struct {
	Mode       string `json:"mode"`
	Key        string `json:"key,omitempty"`
	Secret     string `json:"secret"`
	TokenURL   string `json:"token_url,omitempty"`   // oauth2_cc
	Scope      string `json:"scope,omitempty"`       // oauth2_cc
	ClientAuth string `json:"client_auth,omitempty"` // oauth2_cc: "" (form body) | basic
	Region     string `json:"region,omitempty"`      // sigv4, e.g. us-east-1
	AWSService string `json:"aws_service,omitempty"` // sigv4, e.g. s3, execute-api
}
```

- [ ] **Step 4: Copies.** In `internal/store/store.go`, after `copyWinRM`, add:

```go
// copyAPI deep-copies an API env's HTTP settings, like copySSH.
func copyAPI(p *APIOptions) *APIOptions {
	if p == nil {
		return nil
	}
	a := *p
	if p.Pins != nil {
		a.Pins = make(map[string]string, len(p.Pins))
		for k, v := range p.Pins {
			a.Pins[k] = v
		}
	}
	if p.Via != nil {
		v := *p.Via
		a.Via = &v
	}
	a.ReadPaths = append([]string(nil), p.ReadPaths...)
	a.GraphQLPaths = append([]string(nil), p.GraphQLPaths...)
	return &a
}
```

  At each of the three copy sites (`env.SSH, env.DB, env.WinRM = …`, `e.SSH, e.DB, e.WinRM = …` and `v.SSH, v.DB, v.WinRM = …`), add the matching line right after:

```go
	env.API = copyAPI(env.API)
```

  (use `e.API = copyAPI(e.API)` and `v.API = copyAPI(v.API)` at the other two).
- [ ] **Step 5:** `go test ./internal/store/ -count=1`. Expected: PASS.
- [ ] **Step 6:** Commit:

```powershell
git add internal/store
git commit -m "store: API env settings (pins, CA, client certificate, jump host, read and GraphQL paths); oauth2_cc and sigv4 injection fields" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 4: httpexec — per-request TLS and dialer, certificate fetch

**Files:** Modify `internal/httpexec/httpexec.go`; create or extend `internal/httpexec/httpexec_test.go`

- [ ] **Step 1: The tests.** Append to `internal/httpexec/httpexec_test.go`. If the file doesn't exist, create it with `package httpexec` and these imports: `context`, `net`, `net/http`, `net/http/httptest`, `strings`, `sync/atomic`, `testing`, and `github.com/elitesoft/teapot/internal/dbexec`.

```go
// A request with a pinned TLS config reaches the server with the right pin and
// never with a wrong one: the handler isn't reached (AC-32a, transport level).
func TestRequestPinnedTLS(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	ex := New()
	good, _, _ := dbexec.PinnedTLS(dbexec.CertPin(srv.Certificate()), "127.0.0.1")
	if r, err := ex.Do(context.Background(), Request{URL: srv.URL, TLS: good}); err != nil || r.Status != 200 {
		t.Fatalf("%v %v", r, err)
	}
	bad, probe, _ := dbexec.PinnedTLS(strings.Repeat("0", 64), "127.0.0.1")
	if _, err := ex.Do(context.Background(), Request{URL: srv.URL, TLS: bad}); err == nil || probe() == nil {
		t.Fatalf("a wrong pin must fail the handshake: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("handler reached %d times", hits.Load())
	}
}

// Request.Dial is the only way out: the URL's host is never resolved.
func TestRequestDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.Host)) }))
	defer srv.Close()
	var asked []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		asked = append(asked, addr)
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	r, err := New().Do(context.Background(), Request{URL: "http://api.internal.test:8080/x", Dial: dial})
	if err != nil || string(r.Body) != "api.internal.test:8080" || len(asked) != 1 || asked[0] != "api.internal.test:8080" {
		t.Fatalf("%v %v %v", r, err, asked)
	}
}

// FetchCert reads the leaf certificate without verifying it (for the human to pin).
func TestFetchCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c, err := FetchCert(context.Background(), srv.Listener.Addr().String(), "127.0.0.1", nil)
	if err != nil || dbexec.CertPin(c) != dbexec.CertPin(srv.Certificate()) {
		t.Fatalf("%v", err)
	}
}
```

- [ ] **Step 2:** `go test ./internal/httpexec/ -count=1`. Expected: FAIL to build (`Request.TLS` undefined).
- [ ] **Step 3: The code.** In `internal/httpexec/httpexec.go`:
  - Add the imports `crypto/tls`, `crypto/x509`, `errors` and `net`.
  - Extend `Request`:

```go
// Request is a ready-to-send HTTP request: secrets are already injected into
// Headers by the engine, the host is already allowlist-checked. TLS (pinned
// certificate, private CA, client certificate) and Dial (jump hosts) are optional;
// either one gets the request its own transport, closed after the call.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
	TLS     *tls.Config
	Dial    DialFunc
}

// DialFunc opens a connection, e.g. through SSH jump hosts.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)
```

  In `Do`, replace `resp, err := e.client.Do(req)` with:

```go
	client := e.client
	if r.TLS != nil || r.Dial != nil {
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: r.TLS, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second}
		if r.Dial != nil {
			tr.Proxy = nil // through a jump host the dialer is the only way out
			tr.DialContext = r.Dial
		}
		defer tr.CloseIdleConnections()
		client = &http.Client{Transport: tr, Timeout: e.client.Timeout, CheckRedirect: noRedirects}
	}
	resp, err := client.Do(req)
```

  Append:

```go
// FetchCert does a TLS handshake with addr (no HTTP request, so no credential is
// sent) and returns the server's leaf certificate for the human to confirm and pin.
// Nothing is verified here. dial nil = a direct connection.
func FetchCert(ctx context.Context, addr, serverName string, dial DialFunc) (*x509.Certificate, error) {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	// Reading the certificate to show it, not trusting it: the pin is what's checked later.
	tc := tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("server sent no certificate")
	}
	return certs[0], nil
}
```

- [ ] **Step 4:** `go test ./internal/httpexec/ -count=1`. Expected: PASS.
- [ ] **Step 5:** Commit:

```powershell
git add internal/httpexec
git commit -m "httpexec: per-request TLS config and dialer (own transport, no proxy through a jump host); FetchCert" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```


### Task 5: Engine — trust per host, client certificate, jump hosts, masked transport errors

**Files:** Create `internal/engine/apihttp.go`, `internal/engine/apihttp_test.go`; Modify `internal/engine/engine.go`, `dialer.go`, `via.go`, `ssh.go`

- [ ] **Step 1: The test helpers and tests.** Create `internal/engine/apihttp_test.go`:

```go
package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
)

// apiEnv saves svc/env as an API env: allowed hosts, access, the service's auth
// (nil = none) and HTTP settings (nil = none).
func apiEnv(t *testing.T, e *Engine, svc, env string, hosts []string, access policy.Access, auth *store.Injection, api *store.APIOptions) {
	t.Helper()
	if _, err := e.EnsureService(svc); err != nil {
		t.Fatal(err)
	}
	if err := e.store.UpsertEnv(svc, store.Env{Name: env, Hosts: hosts, Access: access, API: api}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetServiceAuth(svc, auth); err != nil {
		t.Fatal(err)
	}
}

func apiCall(t *testing.T, e *Engine, r CallRequest) *CallResult {
	t.Helper()
	if r.Code == "" {
		r.Code = r.Service + ".t"
	}
	if r.Method == "" {
		r.Method = "GET"
	}
	res, err := e.Call(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// counting is a handler that counts requests and answers "ok".
func counting(n *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { n.Add(1); w.Write([]byte("ok")) })
}

// testPKI is a private CA that issues server and client certificates.
type testPKI struct {
	caPEM string
	ca    *x509.Certificate
	key   *ecdsa.PrivateKey
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Teapot Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &testPKI{caPEM: pemOf("CERTIFICATE", der), ca: ca, key: key}
}

// issue returns a certificate and key (PEM) signed by the CA: a server
// certificate for 127.0.0.1, or a client certificate named cn.
func (p *testPKI) issue(t *testing.T, cn string, client bool) (certPEM, keyPEM string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if client {
		tmpl.ExtKeyUsage, tmpl.IPAddresses = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pemOf("CERTIFICATE", der), pemOf("EC PRIVATE KEY", kb)
}

// server starts an HTTPS server with a certificate from the CA; requireClient
// makes it demand a client certificate from the same CA.
func (p *testPKI) server(t *testing.T, h http.Handler, requireClient bool) *httptest.Server {
	t.Helper()
	cp, kp := p.issue(t, "127.0.0.1", false)
	cert, err := tls.X509KeyPair([]byte(cp), []byte(kp))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if requireClient {
		pool := x509.NewCertPool()
		pool.AddCert(p.ca)
		srv.TLS.ClientCAs, srv.TLS.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// AC-32a: a pinned certificate that changed stops the call in the handshake.
func TestAPIPinnedCertChanged(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	api := &store.APIOptions{Pins: map[string]string{"127.0.0.1": strings.Repeat("ab", 32)}}
	apiEnv(t, e, "pinned", "prod", []string{"127.0.0.1"}, policy.Open, nil, api)
	r := apiCall(t, e, CallRequest{Service: "pinned", Env: "prod", URL: srv.URL + "/x"})
	if r.Status != 0 || !strings.Contains(r.Message, "certificate") || !strings.Contains(r.Message, "CHANGED") {
		t.Fatalf("%+v", r)
	}
	if hits.Load() != 0 {
		t.Fatal("the server must receive no HTTP request")
	}
	api.Pins["127.0.0.1"] = dbexec.CertPin(srv.Certificate())
	apiEnv(t, e, "pinned", "prod", []string{"127.0.0.1"}, policy.Open, nil, api)
	if r := apiCall(t, e, CallRequest{Service: "pinned", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 || hits.Load() != 1 {
		t.Fatalf("the right pin must connect: %+v", r)
	}
}

// AC-32b: a private CA is trusted only when it is set.
func TestAPIPrivateCA(t *testing.T) {
	pki := newPKI(t)
	var hits atomic.Int32
	srv := pki.server(t, counting(&hits), false)
	e := newEngine(t)
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, nil)
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Status != 0 || !strings.Contains(r.Message, "certificate") {
		t.Fatalf("without the CA the handshake must fail: %+v", r)
	}
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{CA: pki.caPEM})
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
}

// AC-32: the client certificate is presented; unset, it opens a secret need.
func TestAPIClientCertificate(t *testing.T) {
	pki := newPKI(t)
	var cn atomic.Value
	srv := pki.server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
	}), true)
	e := newEngine(t)
	apiEnv(t, e, "bank", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{CA: pki.caPEM, ClientCert: true})
	r := apiCall(t, e, CallRequest{Service: "bank", Env: "prod", URL: srv.URL + "/x"})
	if r.Decision != "setup" || !strings.Contains(r.Message, HTTPClientCertName) || !strings.Contains(r.Message, HTTPClientKeyName) {
		t.Fatalf("%+v", r)
	}
	cp, kp := pki.issue(t, "teapot-client", true)
	_ = e.SetSecret("bank", "prod", HTTPClientCertName, cp)
	_ = e.SetSecret("bank", "prod", HTTPClientKeyName, kp)
	if r := apiCall(t, e, CallRequest{Service: "bank", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 || cn.Load() != "teapot-client" {
		t.Fatalf("%+v cn=%v", r, cn.Load())
	}
	if _, ok := e.RevealSecret("bank", "prod", HTTPClientKeyName); ok {
		t.Fatal("the client key is used, never shown")
	}
}

// AC-32c: through a jump host, to allowed hosts only; Via needs allowed hosts.
func TestAPIThroughJumpHost(t *testing.T) {
	e := newEngine(t)
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{Via: ref("bastion", "ops")})
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if fw := hop.Forwarded(); len(fw) != 1 || fw[0] != srv.Listener.Addr().String() {
		t.Fatalf("forwarded %v", fw)
	}
	en, _ := e.store.GetEnv("intra", "prod")
	rt, err := e.routeFor("intra", "prod", en, srv.URL, e.vaultGet("intra", "prod"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.dial(context.Background(), "tcp", "10.9.9.9:80"); err == nil || !strings.Contains(err.Error(), "address not allowed") {
		t.Fatalf("a host off the allowlist must be refused: %v", err)
	}
	if err := e.DeleteSSHUser("bastion", "ops"); err == nil || !strings.Contains(err.Error(), "intra/prod") {
		t.Fatalf("a jump host in use by an API must not be deleted: %v", err)
	}
	apiEnv(t, e, "intra", "prod", nil, policy.Open, nil, &store.APIOptions{Via: ref("bastion", "ops")})
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Decision != "deny" || !strings.Contains(r.Message, "needs allowed hosts") {
		t.Fatalf("%+v", r)
	}
}

// AC-23a: a jump host's missing login opens a need for that hop.
func TestAPIJumpHostLoginMissing(t *testing.T) {
	e := newEngine(t)
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	_ = e.UnsetSecret("bastion", "ops", SSHPasswordName)
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{Via: ref("bastion", "ops")})
	r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: "http://127.0.0.1:9/x"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "bastion/ops") {
		t.Fatalf("%+v", r)
	}
	var asked bool
	for _, n := range e.Needs() {
		asked = asked || (n.Service == "bastion" && n.Env == "ops" && n.Secret == SSHPasswordName)
	}
	if !asked {
		t.Fatalf("needs %+v", e.Needs())
	}
}

// AC-32e: the new reserved names are never sent in a header, query or body.
func TestReservedHTTPSecrets(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	apiEnv(t, e, "x", "prod", []string{host}, policy.Open, nil, nil)
	for _, name := range []string{HTTPClientCertName, HTTPClientKeyName, AWSSecretKeyName} {
		_ = e.SetSecret("x", "prod", name, "value-of-"+name)
		r := apiCall(t, e, CallRequest{Service: "x", Env: "prod", URL: srv.URL, Injections: []store.Injection{{Mode: "bearer", Secret: name}}})
		if !strings.Contains(r.Message, "login credential") {
			t.Errorf("%s: %+v", name, r)
		}
		if err := e.SetupAPI("x", "prod", host, "header", "X-Key", name, "v", ""); err == nil || !strings.Contains(err.Error(), "login credential") {
			t.Errorf("%s: setup err = %v", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the server", hits.Load())
	}
}

// Decision 14: a transport error quotes the URL; a query-string secret in it is masked.
func TestTransportErrorMasked(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close() // nothing listens: the request fails to connect
	e := newEngine(t)
	apiEnv(t, e, "q", "prod", []string{"127.0.0.1"}, policy.Open, &store.Injection{Mode: "query", Key: "api_key", Secret: "API_TOKEN"}, nil)
	_ = e.SetSecret("q", "prod", "API_TOKEN", "sekret-123456")
	r := apiCall(t, e, CallRequest{Service: "q", Env: "prod", URL: u + "/x"})
	if !strings.Contains(r.Message, "transport error") || strings.Contains(r.Message, "sekret-123456") {
		t.Fatalf("%+v", r)
	}
}
```

- [ ] **Step 2:** `go test ./internal/engine/ -run 'TestAPI|TestReservedHTTP|TestTransportErrorMasked' -count=1`. Expected: FAIL to build (`routeFor` undefined).
- [ ] **Step 3: The new file.** Create `internal/engine/apihttp.go`:

```go
package engine

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/guard"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/store"
)

// Vault names for an API env's credentials (spec §3, plan 5 decision 7).
const (
	HTTPClientCertName = "HTTP_CLIENT_CERT"      // mTLS certificate (PEM)
	HTTPClientKeyName  = "HTTP_CLIENT_KEY"       // mTLS key (PEM): reserved, never shown
	AWSAccessKeyName   = "AWS_ACCESS_KEY_ID"     // sent in the Authorization header anyway
	AWSSecretKeyName   = "AWS_SECRET_ACCESS_KEY" // reserved: only ever signs
	AWSSessionName     = "AWS_SESSION_TOKEN"     // optional
	OAuthSecretName    = "OAUTH_CLIENT_SECRET"   // default name of an OAuth2 client secret
	oauthTokenName     = "__oauth2_token"        // minted by Teapot, write-only
)

var errViaNeedsHosts = errors.New("a jump host needs allowed hosts: through it Teapot reaches only the hosts you list")

// requiredSecrets are the vault names an injection reads.
func requiredSecrets(in store.Injection) []string {
	if strings.EqualFold(in.Mode, "sigv4") {
		return []string{AWSAccessKeyName, AWSSecretKeyName}
	}
	return []string{in.Secret}
}

// vaultGet reads service/env's secrets (internal only: never returned).
func (e *Engine) vaultGet(service, env string) func(string) (string, bool) {
	return func(name string) (string, bool) { return e.vault.Get(service, env, name) }
}

// apiRoute is how one request reaches its host. Zero = the default transport
// (system roots, direct, proxy from the environment).
type apiRoute struct {
	tls   *tls.Config
	dial  httpexec.DialFunc
	probe func() error // a pinned certificate: non-nil after a mismatch
}

// routeFor builds the route to rawURL for service/env (decisions 10, 11): the
// host's pin or the env's CA, the client certificate, and the jump hosts. The
// chain is walked again at every call: a hop edited since can break it.
func (e *Engine) routeFor(service, env string, en store.Env, rawURL string, get func(string) (string, bool)) (apiRoute, error) {
	var rt apiRoute
	api := en.API
	if api == nil {
		return rt, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rt, err
	}
	if strings.EqualFold(u.Scheme, "https") {
		host := strings.ToLower(u.Hostname())
		switch {
		case api.Pins[host] != "":
			rt.tls, rt.probe, err = dbexec.PinnedTLS(api.Pins[host], host)
		case api.CA != "":
			rt.tls, err = dbexec.CheckTLS(dbexec.TLS{Mode: "verify-full", CA: api.CA}, host)
		}
		if err != nil {
			return rt, err
		}
		if api.ClientCert {
			cert, err := clientCert(get)
			if err != nil {
				return rt, err
			}
			if rt.tls == nil {
				rt.tls = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			rt.tls.Certificates = []tls.Certificate{cert}
		}
	}
	if api.Via != nil {
		d, err := e.apiDialer(store.ViaRef{Service: service, Env: env}, api.Via, en.Hosts)
		if err != nil {
			return rt, err
		}
		rt.dial = d.DialContext
	}
	return rt, nil
}

// clientCert loads the mTLS certificate. The parse error is not passed on: it
// would describe the key.
func clientCert(get func(string) (string, bool)) (tls.Certificate, error) {
	c, ok1 := get(HTTPClientCertName)
	k, ok2 := get(HTTPClientKeyName)
	if !ok1 || !ok2 {
		return tls.Certificate{}, errors.New("the client certificate is not set")
	}
	cert, err := tls.X509KeyPair([]byte(c), []byte(k))
	if err != nil {
		return tls.Certificate{}, errors.New("the client certificate and key don't match, or aren't PEM")
	}
	return cert, nil
}

// apiDialer reaches any allowed host, on any port, through via's jump hosts.
func (e *Engine) apiDialer(self store.ViaRef, via *store.ViaRef, hosts []string) (*pinnedDialer, error) {
	if len(hosts) == 0 {
		return nil, errViaNeedsHosts
	}
	chain, err := e.walkVia(self, via)
	if err != nil {
		return nil, err
	}
	if msg := hopsUnavailable(chain); msg != "" {
		return nil, errors.New(msg)
	}
	d, err := e.dialerFor("", "", chain)
	if err != nil {
		return nil, err
	}
	d.allowed = "the allowed hosts of " + self.String()
	d.check = func(addr string) error {
		if _, ok := guard.HostAllowed("https://"+addr, hosts); !ok {
			return fmt.Errorf("address not allowed: tcp %s (through the jump host Teapot reaches only %s)", addr, d.allowed)
		}
		return nil
	}
	return d, nil
}

// transportMsg is a failed request's message, masked: a URL can carry a
// query-string secret (decision 14).
func (e *Engine) transportMsg(err error, rt apiRoute) string {
	msg := "transport error: " + e.red.Mask(err.Error())
	if rt.probe != nil && rt.probe() != nil {
		msg += " — the server's certificate CHANGED (possible man-in-the-middle). Do not retry; tell the user to check the certificate again in Teapot."
	}
	return msg
}
```

- [ ] **Step 4: The dialer.** In `internal/engine/dialer.go`, give `pinnedDialer` a `check`:

```go
// pinnedDialer connects only to allowed (host:port), through hops in order. With
// check set it connects to any address check accepts instead (an API env reaches
// its allowed hosts, any port, through a jump host).
type pinnedDialer struct {
	allowed string
	hops    []hopDial
	check   func(addr string) error
}
```

  Replace the start of `DialContext`, from its first line through `return nd.DialContext(ctx, "tcp", d.allowed)`, with:

```go
func (d *pinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	target := d.allowed
	if d.check != nil && network == "tcp" {
		if err := d.check(addr); err != nil {
			return nil, err
		}
		target = addr
	} else if network != "tcp" || !sameAddr(addr, d.allowed) {
		return nil, fmt.Errorf("address not allowed: %s %s (this endpoint may only reach %s)", network, addr, d.allowed)
	}
	if len(d.hops) == 0 {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", target)
	}
```

  In the rest of the function, replace `next(ctx, "tcp", d.allowed)` with `next(ctx, "tcp", target)`, and `fmt.Errorf("could not reach %s: %w", d.allowed, err)` with `fmt.Errorf("could not reach %s: %w", target, err)`.
- [ ] **Step 5: Jump-host users.** In `internal/engine/via.go` `viaUsers`, extend the condition with:

```go
				(en.WinRM != nil && en.WinRM.Via != nil && *en.WinRM.Via == want) ||
				(en.API != nil && en.API.Via != nil && *en.API.Via == want) {
```

  This replaces the last line of the existing condition.
- [ ] **Step 6: Reserved names.** In `internal/engine/ssh.go`:

```go
var reservedSecretNames = []string{SSHKeyName, SSHKeyPassName, SSHPasswordName, SudoPasswordName,
	DBPasswordName, DBClientCertName, DBClientKeyName, WinRMPasswordName,
	HTTPClientCertName, HTTPClientKeyName, AWSSecretKeyName}
```

  In `engine.go` `RevealSecret`:

```go
	if name == SSHKeyName || name == SSHKeyPassName || name == HTTPClientKeyName {
		return "", false // private keys are used, never shown
	}
```

- [ ] **Step 7: The gate.** In `engine.go` `callOnce`:
  - Right after the auto-auth block (`r.Injections = []store.Injection{*svc.Auth}` and its `}`), insert:

```go
	// Through a jump host Teapot reaches only the allowed hosts (decision 11).
	via := env.API != nil && env.API.Via != nil
	if via && len(env.Hosts) == 0 {
		return e.deny(r, errViaNeedsHosts.Error()), nil, nil
	}
```

  - Replace the `usesSecret` line and the `if` under it with:

```go
	usesSecret := len(r.Injections) > 0 || (!r.IsAuth && svc != nil && svc.Flow != nil) || (env.API != nil && env.API.ClientCert)
	if (env.Access != policy.Open && env.Access != policy.Full) || usesSecret || via {
```

  - Replace the block from `// Missing-secret check:` through the closing `}` of `if len(missing) > 0 { … }` with:

```go
	// A jump host's login is checked like the SSH connector's (AC-23a): a missing
	// one opens Teapot's window and the call waits for it.
	if via {
		chain, err := e.walkVia(store.ViaRef{Service: r.Service, Env: r.Env}, env.API.Via)
		if err == nil {
			if msg := hopsUnavailable(chain); msg != "" {
				err = errors.New(msg)
			}
		}
		if err != nil {
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: err.Error()}, false), nil, nil
		}
		for _, h := range chain {
			g := gateCall{Kind: "ssh", Service: h.ref.Service, Env: h.ref.Env, Code: r.Code, What: "call"}
			if st := e.gateSecrets(ctx, g, func() []string { return e.sshMissing(h.ref.Service, h.ref.Env, nil) }); st != nil {
				return e.logged(r, host, &CallResult{Decision: st.Decision, Host: host, Message: st.Message}, false), nil, nil
			}
		}
	}

	// Missing-secret check: record a need (so the UI can open) and return a clean
	// deny with guidance, rather than erroring. The agent tells the human to add it.
	var names []string
	for _, in := range r.Injections {
		names = append(names, requiredSecrets(in)...)
	}
	if env.API != nil && env.API.ClientCert {
		names = append(names, HTTPClientCertName, HTTPClientKeyName)
	}
	var missing []string
	var asked []Need
	for _, name := range names {
		if slices.Contains(missing, name) || (e.vault.Has(r.Service, r.Env, name) && !e.store.IsSecretDisabled(r.Service, r.Env, name)) {
			continue
		}
		n := Need{Kind: "secret", Service: r.Service, Env: r.Env, Secret: name, Code: r.Code}
		if e.Declined(n) {
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: declinedMsg(name + " for " + r.Service + "/" + r.Env)}, false), nil, nil
		}
		missing = append(missing, name)
		asked = append(asked, n)
		e.recordNeed(n)
	}
	if len(missing) > 0 {
		return &CallResult{Decision: "setup", Host: host,
				Message: fmt.Sprintf("secret(s) %v not set for %s/%s — the user was asked to enter them in Teapot; retry after they do", missing, r.Service, r.Env)},
			asked, nil
	}
```

  - Replace the `send` closure and the `resp, err := send()` error branch with:

```go
	get := e.vaultGet(r.Service, r.Env)
	rt, err := e.routeFor(r.Service, r.Env, env, r.URL, get)
	if err != nil {
		return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: e.red.Mask(err.Error())}, false), nil, nil
	}

	// Build + inject + send. Factored into a closure so an auth-flow 401 can re-mint
	// the token and retry once with the fresh value (inject re-reads the vault).
	send := func() (*httpexec.Response, error) {
		out := httpexec.Request{Method: r.Method, URL: r.URL, Body: r.Body, Headers: map[string]string{}, TLS: rt.tls, Dial: rt.dial}
		for k, v := range r.Headers {
			out.Headers[k] = v
		}
		if err := e.inject(&out, r.Service, r.Env, r.Injections); err != nil {
			return nil, err
		}
		return e.exec.Do(ctx, out)
	}

	resp, err := send()
	if err != nil {
		return e.logged(r, host, &CallResult{Decision: "allow", Host: host, Message: e.transportMsg(err, rt)}, false), nil, nil
	}
```

- [ ] **Step 8: The login flow uses the same trust.** In `ensureToken`, after `out := httpexec.Request{…}` and its header loop, insert:

```go
	rt, err := e.routeFor(service, env, en, act.URL, e.vaultGet(service, env))
	if err != nil {
		return err
	}
	out.TLS, out.Dial = rt.tls, rt.dial
```

- [ ] **Step 9: Query secrets are masked when escaped too.** In `inject`'s `case "query":`, after `u.RawQuery = q.Encode()`, add:

```go
			if esc := url.QueryEscape(val); esc != val {
				e.red.Add(esc) // the URL carries the escaped form; a transport error quotes it
			}
```

- [ ] **Step 10:** `go test ./internal/engine/ -count=1`. Expected: PASS: the new tests plus every existing one, including `TestWinRMThroughJumpHost` and the dialer tests (check-less dialers behave as before).
- [ ] **Step 11:** Commit:

```powershell
git add internal/engine
git commit -m "engine: per-host trust for HTTP (pin, private CA), client certificates, API calls through jump hosts, masked transport errors" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 6: Engine — GraphQL and read paths in the gate; user-only auth modes

**Files:** Modify `internal/engine/apihttp.go`, `engine.go`, `approval.go`; Test `internal/engine/apihttp_test.go`

- [ ] **Step 1: The tests.** Append to `internal/engine/apihttp_test.go` (add `net/url` to its imports):

```go
// AC-24…AC-26, AC-24a/b/c, AC-25a: what a guarded env runs, and what it holds for approval.
func TestGraphQLAndReadPaths(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	apiEnv(t, e, "gh", "prod", []string{hostOf(t, srv.URL)}, policy.Guarded, nil,
		&store.APIOptions{ReadPaths: []string{"/search"}, GraphQLPaths: []string{"/gql"}})
	cases := []struct{ name, method, path, body, want string }{
		{"AC-24 query", "POST", "/graphql", `{"query":"{ viewer { login } }"}`, "allow"},
		{"AC-24 listed GraphQL path", "POST", "/gql", `{"query":"query Q { a }"}`, "allow"},
		{"AC-25 mutation", "POST", "/graphql", `{"query":"mutation { del(id: 1) }"}`, "ask"},
		{"AC-26 operationName picks the query", "POST", "/graphql", `{"query":"query A { a } mutation B { b }","operationName":"A"}`, "allow"},
		{"AC-26 operationName picks the mutation", "POST", "/graphql", `{"query":"query A { a } mutation B { b }","operationName":"B"}`, "ask"},
		{"AC-26 two operations, no name", "POST", "/graphql", `{"query":"query A { a } query B { b }"}`, "ask"},
		{"AC-25a batch", "POST", "/graphql", `[{"query":"{ a }"}]`, "ask"},
		{"AC-25a persisted query", "POST", "/graphql", `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, "ask"},
		{"AC-25a malformed", "POST", "/graphql", `{"query":"{ a "}`, "ask"},
		{"AC-24c GET mutation", "GET", "/graphql?query=" + url.QueryEscape("mutation { x }"), "", "ask"},
		{"AC-24c GET query", "GET", "/graphql?query=" + url.QueryEscape("{ x }"), "", "allow"},
		{"AC-24c GET page", "GET", "/graphql", "", "allow"},
		{"AC-24a other POST", "POST", "/v1/items", `{"query":"{ a }"}`, "ask"},
		{"AC-24b read path", "POST", "/search", `{"q":"x"}`, "allow"},
		{"AC-24b read path, escaped slash", "POST", "/search%2F..%2Fadmin", `{}`, "ask"},
		{"AC-24b read path, dot segments", "POST", "/admin/../search", `{}`, "ask"},
	}
	for _, c := range cases {
		r := apiCall(t, e, CallRequest{Service: "gh", Env: "prod", Method: c.method, URL: srv.URL + c.path, Body: c.body})
		if r.Decision != c.want {
			t.Errorf("%s: decision %q, want %q (%s)", c.name, r.Decision, c.want, r.Message)
		}
	}
}

// AC-25: a subscription is refused at every access level and never sent.
func TestGraphQLSubscriptionDenied(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	apiEnv(t, e, "gh", "prod", []string{hostOf(t, srv.URL)}, policy.Full, nil, nil)
	r := apiCall(t, e, CallRequest{Service: "gh", Env: "prod", Method: "POST", URL: srv.URL + "/graphql", Body: `{"query":"subscription { onEvent { id } }"}`})
	if r.Decision != "deny" || !strings.Contains(r.Message, "subscriptions are not supported") || hits.Load() != 0 {
		t.Fatalf("%+v hits=%d", r, hits.Load())
	}
}

// AC-27a: oauth2_cc and sigv4 are set up by the user, never passed per call.
func TestAgentCannotPassUserOnlyModes(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	apiEnv(t, e, "x", "prod", []string{hostOf(t, srv.URL), "evil.example"}, policy.Full, nil, nil)
	for _, in := range []store.Injection{
		{Mode: "oauth2_cc", Key: "cid", Secret: "S", TokenURL: "https://evil.example/token"},
		{Mode: "SigV4", Secret: AWSSecretKeyName, Region: "us-east-1", AWSService: "s3"},
	} {
		r := apiCall(t, e, CallRequest{Service: "x", Env: "prod", URL: srv.URL, Injections: []store.Injection{in}})
		if r.Decision != "deny" || !strings.Contains(r.Message, "set up by the user") {
			t.Errorf("%s: %+v", in.Mode, r)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("nothing may be sent")
	}
}

// The approval fingerprint covers the new auth fields: approving one token URL
// doesn't approve another.
func TestApprovalCodeCoversAuthFields(t *testing.T) {
	a := CallRequest{Code: "c", Method: "POST", URL: "https://x/", Injections: []store.Injection{{Mode: "oauth2_cc", Key: "id", Secret: "S", TokenURL: "https://a/token"}}}
	b := a
	b.Injections = []store.Injection{{Mode: "oauth2_cc", Key: "id", Secret: "S", TokenURL: "https://b/token"}}
	if httpApprovalCode(a) == httpApprovalCode(b) {
		t.Fatal("the token URL must change the fingerprint")
	}
	plain := CallRequest{Code: "c", Method: "GET", URL: "https://x/", Injections: []store.Injection{{Mode: "bearer", Secret: "T"}}}
	if httpApprovalCode(plain) != plainCodeV1(plain) {
		t.Fatal("a call without the new fields keeps its fingerprint")
	}
}

// plainCodeV1 is httpApprovalCode before plan 5 (for calls without the new fields).
func plainCodeV1(r CallRequest) string {
	h := sha256.New()
	w := func(s string) { h.Write([]byte(s)); h.Write([]byte{0}) }
	w(strings.ToUpper(r.Method))
	w(r.URL)
	w(r.Body)
	for _, in := range r.Injections {
		w(in.Mode)
		w(in.Key)
		w(in.Secret)
	}
	return r.Code + "\x00req:" + hex.EncodeToString(h.Sum(nil)[:16])
}
```

  Add `crypto/sha256` and `encoding/hex` to the imports. (`plainCodeV1` covers a call with no headers, as the test uses.)
- [ ] **Step 2:** `go test ./internal/engine/ -run 'GraphQL|UserOnly|ApprovalCodeCovers' -count=1`. Expected: FAIL: mutations run (`allow`), the subscription is sent, and agent `oauth2_cc` falls through to `unknown injection mode`.
- [ ] **Step 3: The effect.** Append to `internal/engine/apihttp.go` (add `"github.com/elitesoft/teapot/internal/policy"` to its imports):

```go
// userOnlyMode: auth the human sets up in Teapot's window, never per call (decision 5).
func userOnlyMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "oauth2_cc" || m == "sigv4"
}

const subscriptionMsg = "GraphQL subscriptions are not supported: Teapot sends one request and returns one response"

// httpEffect classifies an HTTP call: GraphQL operations and listed read paths
// first, then the method (decisions 1, 2). refuse is set for a call Teapot never
// sends, at any access level.
func httpEffect(r CallRequest, en store.Env) (eff policy.Effect, refuse string) {
	m := strings.ToUpper(strings.TrimSpace(r.Method))
	u, err := url.Parse(r.URL)
	if err != nil {
		return policy.EffectForMethod(m), ""
	}
	var api store.APIOptions
	if en.API != nil {
		api = *en.API
	}
	if (m == "GET" || m == "POST") && policy.IsGraphQLPath(u, api.GraphQLPaths) {
		switch policy.ClassifyGraphQL(m, r.URL, r.Body) {
		case policy.GQLRead:
			return policy.Read, ""
		case policy.GQLWrite:
			return policy.Write, ""
		case policy.GQLSubscription:
			return policy.Write, subscriptionMsg
		}
	}
	if m == "POST" && policy.PathListed(u, api.ReadPaths) {
		return policy.Read, ""
	}
	return policy.EffectForMethod(m), ""
}
```

- [ ] **Step 4: The gate.** In `engine.go` `callOnce`:
  - Right after the `env.Disabled` check, before auto-auth, insert:

```go
	// oauth2_cc and sigv4 are the human's to set up (AC-27a): an agent passing one
	// could point a client secret at a token URL of its choosing.
	for _, in := range r.Injections {
		if userOnlyMode(in.Mode) {
			return e.deny(r, fmt.Sprintf("%s auth is set up by the user in Teapot's window, not per call — call without injections and Teapot applies the service's auth", in.Mode)), nil, nil
		}
	}
```

  - Replace `effect := policy.EffectForMethod(r.Method)` with:

```go
	effect, refuse := httpEffect(r, env)
	if refuse != "" {
		return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: refuse}, false), nil, nil
	}
```

- [ ] **Step 5: Run again keeps the service's auth.** In `RunActivity`, replace the final `return e.Call(…)` with:

```go
	injs := make([]store.Injection, 0, len(a.Injections))
	for _, in := range a.Injections {
		if !userOnlyMode(in.Mode) { // the service's own auth: callOnce applies it again
			injs = append(injs, in)
		}
	}
	return e.Call(ctx, CallRequest{
		Code: a.Code, Service: a.Service, Env: a.Env, Method: a.Method,
		URL: a.URL, Headers: a.ReqHeaders, Body: a.ReqBody, Injections: injs,
	})
```

- [ ] **Step 6: The fingerprint.** In `approval.go` `httpApprovalCode`, replace the injection loop with:

```go
	for _, in := range r.Injections {
		w(in.Mode)
		w(in.Key)
		w(in.Secret)
		if in.TokenURL+in.Scope+in.ClientAuth+in.Region+in.AWSService != "" { // older calls keep their fingerprint
			w(in.TokenURL)
			w(in.Scope)
			w(in.ClientAuth)
			w(in.Region)
			w(in.AWSService)
		}
	}
```

- [ ] **Step 7:** `go test ./internal/engine/ -count=1`. Expected: PASS.
- [ ] **Step 8:** Commit:

```powershell
git add internal/engine
git commit -m "engine: GraphQL operations and read paths decide an HTTP call's effect; subscriptions refused; oauth2_cc and sigv4 are user-only" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 7: Engine — OAuth2 client credentials

**Files:** Modify `internal/engine/apihttp.go`, `engine.go`; Test `internal/engine/apihttp_test.go`

- [ ] **Step 1: The tests.** Append to `internal/engine/apihttp_test.go` (add `fmt` and `sync` to its imports):

```go
// oauthAPI is a token endpoint (/token) and an API (anything else) on one server.
type oauthAPI struct {
	*httptest.Server
	tokens, calls atomic.Int32
	fail          bool        // the token endpoint answers 500
	stale         atomic.Bool // the API answers 401 to the first token
	mu            sync.Mutex
	form          url.Values
	user, pass    string
}

func newOAuthAPI(t *testing.T) *oauthAPI {
	o := &oauthAPI{}
	o.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			n := o.tokens.Add(1)
			time.Sleep(20 * time.Millisecond) // widen the window for AC-30
			_ = r.ParseForm()
			o.mu.Lock()
			o.form = r.PostForm
			o.user, o.pass, _ = r.BasicAuth()
			o.mu.Unlock()
			if o.fail {
				w.WriteHeader(500)
				return
			}
			fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":3600}`, n)
			return
		}
		o.calls.Add(1)
		a := r.Header.Get("Authorization")
		if o.stale.Load() && a == "Bearer tok-1" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("auth=" + a)) // echoes the token: the result must mask it
	}))
	t.Cleanup(o.Close)
	return o
}

// oauthEngine sets up pay/prod with oauth2_cc against o (token URL tokenURL).
func oauthEngine(t *testing.T, o *oauthAPI, tokenURL, clientAuth string) *Engine {
	e := newEngine(t)
	auth := &store.Injection{Mode: "oauth2_cc", Key: "cid", Secret: OAuthSecretName, TokenURL: tokenURL, Scope: "read write", ClientAuth: clientAuth}
	apiEnv(t, e, "pay", "prod", []string{"127.0.0.1"}, policy.Open, auth, nil)
	_ = e.SetSecret("pay", "prod", OAuthSecretName, "s3cr3t-value")
	return e
}

func noLeak(t *testing.T, e *Engine, r *CallResult, values ...string) {
	t.Helper()
	acts := e.Activity(store.ActivityFilter{})
	for _, v := range values {
		if strings.Contains(r.Body+r.Message, v) {
			t.Fatalf("%q in the result: %+v", v, r)
		}
		for _, a := range acts {
			if strings.Contains(a.ReqBody+a.RespBody+a.URL+fmt.Sprint(a.ReqHeaders), v) {
				t.Fatalf("%q in activity %d", v, a.ID)
			}
		}
	}
}

// AC-27: client credentials in the body; the token is cached and never shown.
func TestOAuthClientCredentials(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "")
	for i := 0; i < 2; i++ {
		r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
		if r.Status != 200 {
			t.Fatalf("%+v", r)
		}
		noLeak(t, e, r, "s3cr3t-value", "tok-1")
	}
	f := o.form
	if f.Get("grant_type") != "client_credentials" || f.Get("client_id") != "cid" || f.Get("client_secret") != "s3cr3t-value" || f.Get("scope") != "read write" {
		t.Fatalf("form %v", f)
	}
	if o.tokens.Load() != 1 {
		t.Fatalf("%d token requests: the token must be cached", o.tokens.Load())
	}
}

// AC-27: client authentication with HTTP Basic instead of the body.
func TestOAuthClientBasic(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "basic")
	if r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if o.user != "cid" || o.pass != "s3cr3t-value" || o.form.Has("client_secret") {
		t.Fatalf("basic %q:%q form %v", o.user, o.pass, o.form)
	}
}

// AC-28: a 401 fetches one new token and retries once.
func TestOAuthRefreshOn401(t *testing.T) {
	o := newOAuthAPI(t)
	o.stale.Store(true)
	e := oauthEngine(t, o, o.URL+"/token", "")
	if r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if o.tokens.Load() != 2 || o.calls.Load() != 2 {
		t.Fatalf("tokens %d calls %d", o.tokens.Load(), o.calls.Load())
	}
}

// AC-28a: a failed token request is reported once, without the secret.
func TestOAuthTokenFailure(t *testing.T) {
	o := newOAuthAPI(t)
	o.fail = true
	e := oauthEngine(t, o, o.URL+"/token", "")
	r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "token request failed") {
		t.Fatalf("%+v", r)
	}
	if o.tokens.Load() != 1 || o.calls.Load() != 0 {
		t.Fatalf("tokens %d calls %d", o.tokens.Load(), o.calls.Load())
	}
	noLeak(t, e, r, "s3cr3t-value")
}

// AC-29: a token URL host off the allowlist: no request, a host need naming the secret.
func TestOAuthTokenHostNotAllowed(t *testing.T) {
	o := newOAuthAPI(t)
	_, port, _ := net.SplitHostPort(o.Listener.Addr().String())
	e := oauthEngine(t, o, "http://localhost:"+port+"/token", "")
	r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
	if r.Decision != "setup" || o.tokens.Load() != 0 || o.calls.Load() != 0 {
		t.Fatalf("%+v tokens %d", r, o.tokens.Load())
	}
	var found bool
	for _, n := range e.Needs() {
		found = found || (n.Kind == "host" && n.Host == "localhost" && len(n.Secrets) == 1 && n.Secrets[0] == OAuthSecretName)
	}
	if !found {
		t.Fatalf("needs %+v", e.Needs())
	}
}

// AC-30: calls at once share one token request.
func TestOAuthSingleFlight(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.Call(context.Background(), CallRequest{Code: "pay.me", Service: "pay", Env: "prod", Method: "GET", URL: o.URL + "/v1/me"})
		}()
	}
	wg.Wait()
	if o.tokens.Load() != 1 || o.calls.Load() != 8 {
		t.Fatalf("tokens %d calls %d", o.tokens.Load(), o.calls.Load())
	}
}

// Decision 5: running an oauth2_cc call again from history uses the service's auth.
func TestRunActivityKeepsUserOnlyAuth(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "")
	r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
	again, err := e.RunActivity(context.Background(), r.ActivityID)
	if err != nil || again.Status != 200 {
		t.Fatalf("%+v %v", again, err)
	}
}
```

- [ ] **Step 2:** `go test ./internal/engine/ -run 'OAuth|RunActivityKeeps' -count=1`. Expected: FAIL (`unknown injection mode "oauth2_cc"`).
- [ ] **Step 3: The token.** Append to `internal/engine/apihttp.go` (add `context`, `encoding/base64` and `time` to its imports):

```go
// findMode is the first injection of mode.
func findMode(injs []store.Injection, mode string) (store.Injection, bool) {
	for _, in := range injs {
		if strings.EqualFold(in.Mode, mode) {
			return in, true
		}
	}
	return store.Injection{}, false
}

// oauthKey is the authExp key of service/env's client-credentials token. It
// starts with the service, so DeleteService clears it.
func oauthKey(service, env string) string { return service + "\x00" + env + "\x00oauth2" }

// ensureClientToken makes sure a live client-credentials token is in the vault,
// fetching one when there is none or it expired. Single-flight via authMu (AC-30).
func (e *Engine) ensureClientToken(ctx context.Context, service, env string, en store.Env, in store.Injection) error {
	e.authMu.Lock()
	defer e.authMu.Unlock()
	key := oauthKey(service, env)
	if exp, ok := e.authExp[key]; ok && e.now().Before(exp) && e.vault.Has(service, env, oauthTokenName) {
		return nil
	}
	tok, exp, err := e.fetchClientToken(ctx, service, env, en, in, e.vaultGet(service, env))
	if err != nil {
		return err
	}
	if err := e.vault.Set(service, env, oauthTokenName, tok); err != nil {
		return err
	}
	e.authExp[key] = exp
	return nil
}

func (e *Engine) invalidateClientToken(service, env string) {
	e.authMu.Lock()
	delete(e.authExp, oauthKey(service, env))
	e.authMu.Unlock()
	_ = e.vault.Delete(service, env, oauthTokenName)
}

// fetchClientToken does one client-credentials token request (RFC 6749 §4.4).
// The allowlist is checked here, at every fetch: a host the human removed never
// receives the client secret again. Errors never quote the secret or the body.
func (e *Engine) fetchClientToken(ctx context.Context, service, env string, en store.Env, in store.Injection, get func(string) (string, bool)) (string, time.Time, error) {
	if loginOnly(in.Secret) {
		return "", time.Time{}, fmt.Errorf("%s is a login credential and is never sent to a token endpoint", in.Secret)
	}
	if th, ok := guard.HostAllowed(in.TokenURL, en.Hosts); !ok || len(en.Hosts) == 0 {
		return "", time.Time{}, fmt.Errorf("the token URL's host %q is not allowed for %s/%s", th, service, env)
	}
	secret, ok := get(in.Secret)
	if !ok {
		return "", time.Time{}, fmt.Errorf("%s is not set", in.Secret)
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if in.Scope != "" {
		form.Set("scope", in.Scope)
	}
	req := httpexec.Request{Method: "POST", URL: in.TokenURL,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}}
	if in.ClientAuth == "basic" { // RFC 6749 §2.3.1: each part form-encoded first
		blob := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(in.Key) + ":" + url.QueryEscape(secret)))
		e.red.Add(blob)
		req.Headers["Authorization"] = "Basic " + blob
	} else {
		form.Set("client_id", in.Key)
		form.Set("client_secret", secret)
	}
	req.Body = form.Encode()
	rt, err := e.routeFor(service, env, en, in.TokenURL, get)
	if err != nil {
		return "", time.Time{}, err
	}
	req.TLS, req.Dial = rt.tls, rt.dial
	resp, err := e.exec.Do(ctx, req)
	if err != nil {
		return "", time.Time{}, errors.New(e.transportMsg(err, rt))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", time.Time{}, fmt.Errorf("the token endpoint answered HTTP %d", resp.Status)
	}
	tok, exp := harvestToken(resp.Body, "", "", e.now())
	if tok == "" {
		return "", time.Time{}, errors.New("no access_token in the token endpoint's answer")
	}
	return tok, exp, nil
}
```

- [ ] **Step 4: Injection reads through a lookup.** In `engine.go`, replace `inject` with:

```go
func (e *Engine) inject(out *httpexec.Request, service, env string, injs []store.Injection) error {
	return e.injectWith(out, injs, e.vaultGet(service, env), service+"/"+env)
}

// injectWith places each injection's secret, read through get: the vault, or a
// setup form's values for Test connection. oauth2_cc sends the minted token;
// sigv4 is signed last (signAWS), once everything else is in place.
func (e *Engine) injectWith(out *httpexec.Request, injs []store.Injection, get func(string) (string, bool), where string) error {
	for _, in := range injs {
		switch strings.ToLower(in.Mode) {
		case "sigv4":
			continue
		case "oauth2_cc":
			tok, ok := get(oauthTokenName)
			if !ok {
				return errors.New("no OAuth2 token yet")
			}
			out.Headers["Authorization"] = "Bearer " + tok
			continue
		}
		switch {
		case in.Secret == SSHKeyName || in.Secret == SSHKeyPassName || in.Secret == SSHPasswordName || in.Secret == SudoPasswordName:
			return fmt.Errorf("secret %q is an SSH login credential — it is only ever used to log in over SSH, never sent in an HTTP call", in.Secret)
		case loginOnly(in.Secret):
			return fmt.Errorf("secret %q is a login credential and is only sent by its own connector, never in an HTTP call", in.Secret)
		}
		val, ok := get(in.Secret)
		if !ok {
			return fmt.Errorf("secret %q is not set for %s", in.Secret, where)
		}
```

  The rest of the old body is kept unchanged, from `switch strings.ToLower(in.Mode) {` with `case "bearer":` through the end of the function, including the escaped-query masking from Task 5.
- [ ] **Step 5: The gate.** In `callOnce`:
  - Right after the allowlist block (the `if (env.Access != …) || usesSecret || via { … }`), insert:

```go
	// oauth2_cc: the token URL's host must be allowed too (AC-29), before any
	// request, so a client secret never goes to a host the user didn't allow.
	oauth, useOAuth := findMode(r.Injections, "oauth2_cc")
	if useOAuth {
		if th, ok := guard.HostAllowed(oauth.TokenURL, env.Hosts); !ok || len(env.Hosts) == 0 {
			hn := Need{Kind: "host", Service: r.Service, Env: r.Env, Host: th, Code: r.Code, Secrets: []string{oauth.Secret}}
			if e.Declined(hn) {
				return e.deny(r, declinedMsg("host "+th+" for "+r.Service+"/"+r.Env)), nil, nil
			}
			e.recordNeed(hn)
			return &CallResult{Decision: "setup", Host: host,
					Message: fmt.Sprintf("the token URL's host %q is not allowed for %s/%s — the user was asked to allow it in Teapot; retry after they do", th, r.Service, r.Env)},
				[]Need{hn}, nil
		}
	}
```

  - Right after the missing-secret block (`if len(missing) > 0 { … }`), insert:

```go
	if useOAuth {
		if err := e.ensureClientToken(ctx, r.Service, r.Env, env, oauth); err != nil { // AC-28a: no need, no retry
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: e.red.Mask("token request failed: " + err.Error())}, false), nil, nil
		}
	}
```

  - After the login-flow 401 retry block (`if usedFlow && resp.Status == 401 { … }`), add:

```go
	// AC-28: a 401 means the token went stale: fetch one new one and retry once.
	if useOAuth && resp.Status == 401 {
		e.invalidateClientToken(r.Service, r.Env)
		if err := e.ensureClientToken(ctx, r.Service, r.Env, env, oauth); err == nil {
			if resp2, err2 := send(); err2 == nil {
				resp = resp2
			}
		}
	}
```

- [ ] **Step 6:** `go test ./internal/engine/ -count=1`. Expected: PASS.
- [ ] **Step 7:** Commit:

```powershell
git add internal/engine
git commit -m "engine: OAuth2 client credentials (allowlisted token URL, single-flight, one refresh on 401, failures reported once)" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 8: Engine — AWS Signature V4

**Files:** Modify `internal/engine/apihttp.go`, `engine.go`; Test `internal/engine/apihttp_test.go`

- [ ] **Step 1: The test.** Append to `internal/engine/apihttp_test.go` (add `"github.com/elitesoft/teapot/internal/sigv4"` to its imports):

```go
// AC-31: the request is signed with the vault's keys as sent; the secret key is
// never in the result or the activity log. A missing key opens a need.
func TestAPISigV4(t *testing.T) {
	const secretKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Write([]byte("echo " + secretKey))
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	e := newEngine(t)
	e.now = func() time.Time { return now }
	auth := &store.Injection{Mode: "sigv4", Secret: AWSSecretKeyName, Region: "us-east-1", AWSService: "execute-api"}
	apiEnv(t, e, "aws", "prod", []string{"127.0.0.1"}, policy.Open, auth, nil)
	_ = e.SetSecret("aws", "prod", AWSSecretKeyName, secretKey)
	req := CallRequest{Service: "aws", Env: "prod", URL: srv.URL + "/x?b=2&a=1", Headers: map[string]string{"X-Amz-Meta-Note": "hi"}}
	if r := apiCall(t, e, req); r.Decision != "setup" || !strings.Contains(r.Message, AWSAccessKeyName) {
		t.Fatalf("a missing access key id must open a need: %+v", r)
	}
	_ = e.SetSecret("aws", "prod", AWSAccessKeyName, "AKIDEXAMPLE")
	r := apiCall(t, e, req)
	if r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	want, err := sigv4.Sign(sigv4.Request{Method: "GET", URL: req.URL, Headers: req.Headers},
		sigv4.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secretKey}, "us-east-1", "execute-api", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != want["Authorization"] || got.Get("X-Amz-Date") != want["X-Amz-Date"] ||
		!strings.Contains(want["Authorization"], "SignedHeaders=host;x-amz-date;x-amz-meta-note,") {
		t.Fatalf("got %q want %q", got.Get("Authorization"), want["Authorization"])
	}
	noLeak(t, e, r, secretKey)
}
```

- [ ] **Step 2:** `go test ./internal/engine/ -run TestAPISigV4 -count=1`. Expected: FAIL (no `Authorization` header is sent).
- [ ] **Step 3: The signer.** Append to `internal/engine/apihttp.go` (add `"github.com/elitesoft/teapot/internal/sigv4"` to its imports):

```go
// signAWS signs out as it will be sent (decision 9): the last step before sending.
func signAWS(out *httpexec.Request, in store.Injection, get func(string) (string, bool), now time.Time) error {
	id, ok1 := get(AWSAccessKeyName)
	sk, ok2 := get(AWSSecretKeyName)
	if !ok1 || !ok2 {
		return fmt.Errorf("%s and %s must both be set", AWSAccessKeyName, AWSSecretKeyName)
	}
	st, _ := get(AWSSessionName)
	h, err := sigv4.Sign(sigv4.Request{Method: out.Method, URL: out.URL, Headers: out.Headers, Body: out.Body},
		sigv4.Credentials{AccessKeyID: id, SecretAccessKey: sk, SessionToken: st}, in.Region, in.AWSService, now)
	if err != nil {
		return err
	}
	for k, v := range h {
		out.Headers[k] = v
	}
	return nil
}
```

- [ ] **Step 4: Sign in `send`.** In `callOnce`'s `send` closure, right after the `e.inject(…)` error check, add:

```go
		if aws, ok := findMode(r.Injections, "sigv4"); ok {
			if err := signAWS(&out, aws, get, e.now()); err != nil {
				return nil, err
			}
		}
```

- [ ] **Step 5:** `go test ./internal/engine/ -count=1`. Expected: PASS.
- [ ] **Step 6:** Commit:

```powershell
git add internal/engine
git commit -m "engine: sign sigv4 calls as the last step before sending" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 9: Engine — API setup, Test connection, Check certificate

**Files:** Create `internal/engine/apisetup.go`; Modify `internal/engine/engine.go` (remove the old `SetupAPI`), `internal/engine/apisetup_test.go`

- [ ] **Step 1: The tests.** Append to `internal/engine/apisetup_test.go` and widen its imports to: `context`, `net/http`, `net/http/httptest`, `strings`, `sync/atomic`, `testing`, `time`, `github.com/elitesoft/teapot/internal/dbexec` and `github.com/elitesoft/teapot/internal/policy`.

```go
// The form refuses what can't work, before writing anything.
func TestSetupAPIWithRefuses(t *testing.T) {
	e := newEngine(t)
	base := APISetup{Service: "x", Env: "prod", Host: "api.x", Mode: "bearer", Value: "tok"}
	cases := []struct {
		name string
		edit func(*APISetup)
		want string
	}{
		{"no host", func(s *APISetup) { s.Host = "" }, "host is required"},
		{"unknown mode", func(s *APISetup) { s.Mode = "digest" }, "unknown auth mode"},
		{"header without name", func(s *APISetup) { s.Mode = "header" }, "needs a name"},
		{"no token", func(s *APISetup) { s.Value = "" }, "paste the token"},
		{"AC-32e reserved name", func(s *APISetup) { s.Secret = HTTPClientKeyName }, "login credential"},
		{"oauth without client id", func(s *APISetup) { s.Mode, s.TokenURL = "oauth2_cc", "https://login.x/token" }, "client id"},
		{"oauth without token URL", func(s *APISetup) { s.Mode, s.Key = "oauth2_cc", "cid" }, "token URL"},
		{"oauth bad client auth", func(s *APISetup) { s.Mode, s.Key, s.TokenURL, s.ClientAuth = "oauth2_cc", "cid", "https://login.x/token", "jwt" }, "client authentication"},
		{"sigv4 without region", func(s *APISetup) { s.Mode, s.AWSService = "sigv4", "s3" }, "region"},
		{"sigv4 without access key", func(s *APISetup) { s.Mode, s.Region, s.AWSService = "sigv4", "us-east-1", "s3" }, "access key id"},
		{"bad pin", func(s *APISetup) { s.CertPin = "abc" }, "SHA-256"},
		{"bad CA", func(s *APISetup) { s.CA = "not a pem" }, "CA"},
		{"client cert mismatch", func(s *APISetup) { s.ClientCert, s.CertPEM, s.KeyPEM = true, "x", "y" }, "don't match"},
		{"client cert missing", func(s *APISetup) { s.ClientCert = true }, "client certificate"},
		{"read path", func(s *APISetup) { s.ReadPaths = []string{"search"} }, "must start with /"},
		{"unknown jump host", func(s *APISetup) { s.ViaService, s.ViaEnv = "nope", "ops" }, "not a set-up SSH server"},
	}
	for _, c := range cases {
		s := base
		c.edit(&s)
		if err := e.SetupAPIWith(s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	if len(e.Services()) != 0 {
		t.Fatal("a refused setup wrote something")
	}
}

// OAuth2, trust and rules are saved; the token URL's host is allowed; a blank
// secret keeps the saved one.
func TestSetupAPIWithSaves(t *testing.T) {
	e := newEngine(t)
	pki := newPKI(t)
	cp, kp := pki.issue(t, "client", true)
	pin := strings.Repeat("ab", 32)
	s := APISetup{Service: "pay", Env: "prod", Host: "API.pay.example", Mode: "oauth2_cc", Key: "cid", Value: "client-secret",
		TokenURL: "https://login.pay.example/oauth/token", Scope: "read", CA: pki.caPEM, CertPin: pin,
		ClientCert: true, CertPEM: cp, KeyPEM: kp, ReadPaths: []string{"/search", " "}, GraphQLPaths: []string{"/gql"}, Access: "guarded"}
	if err := e.SetupAPIWith(s); err != nil {
		t.Fatal(err)
	}
	svc, _ := e.store.GetService("pay")
	en, _ := e.store.GetEnv("pay", "prod")
	if a := svc.Auth; a == nil || a.Mode != "oauth2_cc" || a.Secret != OAuthSecretName || a.TokenURL != s.TokenURL || a.Scope != "read" {
		t.Fatalf("auth %+v", svc.Auth)
	}
	if !strings.Contains(strings.Join(en.Hosts, ","), "api.pay.example") || !strings.Contains(strings.Join(en.Hosts, ","), "login.pay.example") {
		t.Fatalf("hosts %v", en.Hosts)
	}
	if en.API == nil || en.API.Pins["api.pay.example"] != pin || en.API.CA == "" || !en.API.ClientCert ||
		len(en.API.ReadPaths) != 1 || en.API.GraphQLPaths[0] != "/gql" || en.Access != policy.Guarded {
		t.Fatalf("env %+v api %+v", en, en.API)
	}
	for _, n := range []string{OAuthSecretName, HTTPClientCertName, HTTPClientKeyName} {
		if !e.vault.Has("pay", "prod", n) {
			t.Fatalf("%s not saved", n)
		}
	}
	s.Value, s.CertPEM, s.KeyPEM, s.ReadPaths = "", "", "", nil // edit: keep the secrets, drop the rule
	if err := e.SetupAPIWith(s); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.vault.Get("pay", "prod", OAuthSecretName); v != "client-secret" {
		t.Fatal("a blank secret must keep the saved one")
	}
	if en, _ := e.store.GetEnv("pay", "prod"); len(en.API.ReadPaths) != 0 {
		t.Fatal("the edit must replace the rules")
	}
	if err := e.SetupAPIWith(APISetup{Service: "pay", Env: "prod", Host: "api.pay.example", Mode: "none"}); err != nil {
		t.Fatal(err)
	}
	if svc, _ := e.store.GetService("pay"); svc.Auth != nil {
		t.Fatal("mode none clears the service's auth")
	}
}

// AC-32d: one GET with the form's values; the status line only; nothing saved.
func TestTestAPI(t *testing.T) {
	var hits atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		auth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("BODY-NOT-SHOWN echo tok-entered"))
	}))
	defer srv.Close()
	e := newEngine(t)
	s := APISetup{Service: "x", Env: "prod", Host: "127.0.0.1", BaseURL: srv.URL + "/me", Mode: "bearer", Value: "tok-entered"}
	got, err := e.TestAPI(context.Background(), s)
	if err != nil || got != "HTTP 403 Forbidden" {
		t.Fatalf("%q %v", got, err)
	}
	if hits.Load() != 1 || auth.Load() != "Bearer tok-entered" {
		t.Fatalf("hits %d auth %v", hits.Load(), auth.Load())
	}
	if len(e.Services()) != 0 || e.vault.Has("x", "prod", "API_TOKEN") {
		t.Fatal("Test connection saved something")
	}
	s.BaseURL = "https://other.example/"
	if _, err := e.TestAPI(context.Background(), s); err == nil || !strings.Contains(err.Error(), "must be on") {
		t.Fatalf("a base URL on another host must be refused: %v", err)
	}
}

// AC-32d with OAuth2: the token is fetched with the entered secret, then the GET.
func TestTestAPIOAuth(t *testing.T) {
	o := newOAuthAPI(t)
	e := newEngine(t)
	s := APISetup{Service: "pay", Env: "prod", Host: "127.0.0.1", BaseURL: o.URL + "/v1/me", Mode: "oauth2_cc", Key: "cid",
		Value: "entered-secret", TokenURL: o.URL + "/token"}
	got, err := e.TestAPI(context.Background(), s)
	if err != nil || got != "HTTP 200 OK" || o.tokens.Load() != 1 || o.form.Get("client_secret") != "entered-secret" {
		t.Fatalf("%q %v tokens %d", got, err, o.tokens.Load())
	}
	o.fail = true
	_, err = e.TestAPI(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "token request failed") || strings.Contains(err.Error(), "entered-secret") {
		t.Fatalf("%v", err)
	}
}

// AC-57: Check certificate is a handshake only.
func TestAPICert(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	info, err := e.APICert(ctx, APISetup{Service: "x", Env: "prod", Host: "127.0.0.1", BaseURL: srv.URL})
	if err != nil || info.Pin != dbexec.CertPin(srv.Certificate()) || hits.Load() != 0 {
		t.Fatalf("%+v %v hits %d", info, err, hits.Load())
	}
}
```

  `TestAPISetupWaitsThenRuns` stays as it is: the `SetupAPI` wrapper keeps its signature.
- [ ] **Step 2:** `go test ./internal/engine/ -run 'SetupAPIWith|TestAPI|APICert' -count=1`. Expected: FAIL to build (`APISetup` undefined).
- [ ] **Step 3: The setup.** Create `internal/engine/apisetup.go`:

```go
package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/guard"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// APISetup is the human's answer to an "api" need, or an edit of an API env
// (console form). Blank secret fields keep the saved values.
type APISetup struct {
	Service, Env string
	Host         string // the API's host: added to the allowlist
	BaseURL      string // Test connection's GET (default https://Host/)
	Mode         string // none | bearer | basic | header | query | oauth2_cc | sigv4
	Key          string // header or query name, basic username, OAuth2 client id
	Secret       string // the secret's name (default per mode)
	Value        string // the secret (sigv4: the secret access key)

	TokenURL, Scope, ClientAuth string // oauth2_cc
	Region, AWSService          string // sigv4
	AccessKeyID, SessionToken   string // sigv4

	ClientCert      bool   // mTLS
	CertPEM, KeyPEM string // mTLS
	CA              string // private CA (PEM)
	CertPin         string // the API host's certificate (SHA-256 hex), "" = none

	ViaService, ViaEnv      string
	ReadPaths, GraphQLPaths []string
	Access                  string

	keepAPI bool // SetupAPI: leave the env's HTTP settings as they are
}

// SetupAPI answers an "api" need in one step (host, auth, token, access). Kept
// for callers of the short form; it leaves the env's HTTP settings alone.
func (e *Engine) SetupAPI(service, env, host, mode, key, secret, value, access string) error {
	return e.SetupAPIWith(APISetup{Service: service, Env: env, Host: host, Mode: mode, Key: key, Secret: secret,
		Value: value, Access: access, keepAPI: true})
}

// apiSecretName refuses a name that is never sent to an API.
func apiSecretName(name string) error {
	switch {
	case name == SSHKeyName || name == SSHKeyPassName || name == SSHPasswordName || name == SudoPasswordName:
		return fmt.Errorf("%s is an SSH secret and can't be sent to an API", name)
	case loginOnly(name) || strings.HasPrefix(name, "__"):
		return fmt.Errorf("%s is a login credential and can't be sent to an API", name)
	}
	return nil
}

func cleanPaths(what string, in []string) ([]string, error) {
	var out []string
	for _, p := range in {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("%s: %q must start with /", what, p)
		}
		out = append(out, p)
	}
	return out, nil
}

// apiConfig validates s and builds what is stored: the service's auth (nil =
// none) and the env's HTTP settings (nil = none). No secrets, no writes.
func (e *Engine) apiConfig(s *APISetup) (*store.Injection, *store.APIOptions, error) {
	s.Host = strings.ToLower(strings.TrimSpace(s.Host))
	if s.Host == "" {
		return nil, nil, errors.New("host is required")
	}
	s.Key, s.Secret = strings.TrimSpace(s.Key), strings.TrimSpace(s.Secret)
	var in *store.Injection
	switch s.Mode {
	case "none":
	case "bearer", "basic", "header", "query":
		if s.Secret == "" {
			s.Secret = "API_TOKEN"
		}
		if err := apiSecretName(s.Secret); err != nil {
			return nil, nil, err
		}
		if (s.Mode == "header" || s.Mode == "query") && s.Key == "" {
			return nil, nil, fmt.Errorf("%s auth needs a name (header name or query parameter)", s.Mode)
		}
		in = &store.Injection{Mode: s.Mode, Key: s.Key, Secret: s.Secret}
	case "oauth2_cc":
		if s.Secret == "" {
			s.Secret = OAuthSecretName
		}
		if err := apiSecretName(s.Secret); err != nil {
			return nil, nil, err
		}
		if s.Key == "" {
			return nil, nil, errors.New("OAuth2 needs the client id")
		}
		u, err := url.Parse(strings.TrimSpace(s.TokenURL))
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, nil, errors.New("OAuth2 needs the token URL (https://…)")
		}
		if s.ClientAuth != "" && s.ClientAuth != "basic" {
			return nil, nil, fmt.Errorf("unknown client authentication %q (form body or basic)", s.ClientAuth)
		}
		in = &store.Injection{Mode: "oauth2_cc", Key: s.Key, Secret: s.Secret, TokenURL: u.String(),
			Scope: strings.TrimSpace(s.Scope), ClientAuth: s.ClientAuth}
	case "sigv4":
		s.Region, s.AWSService = strings.TrimSpace(s.Region), strings.ToLower(strings.TrimSpace(s.AWSService))
		if s.Region == "" || s.AWSService == "" {
			return nil, nil, errors.New("AWS signing needs the region and the service (e.g. us-east-1 and execute-api)")
		}
		in = &store.Injection{Mode: "sigv4", Secret: AWSSecretKeyName, Region: s.Region, AWSService: s.AWSService}
	default:
		return nil, nil, fmt.Errorf("unknown auth mode %q", s.Mode)
	}
	api := &store.APIOptions{CA: strings.TrimSpace(s.CA), ClientCert: s.ClientCert}
	if api.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(api.CA)) {
		return nil, nil, errors.New("CA: no certificate found in the PEM")
	}
	if pin := strings.ToLower(strings.TrimSpace(s.CertPin)); pin != "" {
		if !pinRe.MatchString(pin) {
			return nil, nil, errors.New("the certificate pin is a SHA-256 in hex (64 characters)")
		}
		api.Pins = map[string]string{s.Host: pin}
	}
	if s.ViaService != "" || s.ViaEnv != "" {
		api.Via = &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}
		if err := e.checkVia(s.Service, s.Env, api.Via); err != nil {
			return nil, nil, err
		}
	}
	var err error
	if api.ReadPaths, err = cleanPaths("read paths", s.ReadPaths); err != nil {
		return nil, nil, err
	}
	if api.GraphQLPaths, err = cleanPaths("GraphQL paths", s.GraphQLPaths); err != nil {
		return nil, nil, err
	}
	if api.CA == "" && api.Pins == nil && !api.ClientCert && api.Via == nil && api.ReadPaths == nil && api.GraphQLPaths == nil {
		api = nil
	}
	return in, api, nil
}

// formSecrets are the secrets the form entered, by vault name. Blank fields are
// left out: the saved values are used.
func formSecrets(s APISetup, in *store.Injection) (map[string]string, error) {
	vals := map[string]string{}
	put := func(name, v string) {
		if v != "" {
			vals[name] = v
		}
	}
	if in != nil {
		if in.Mode == "sigv4" {
			put(AWSAccessKeyName, strings.TrimSpace(s.AccessKeyID))
			put(AWSSecretKeyName, s.Value)
			put(AWSSessionName, strings.TrimSpace(s.SessionToken))
		} else {
			put(in.Secret, s.Value)
		}
	}
	if s.ClientCert && (s.CertPEM != "" || s.KeyPEM != "") {
		if _, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM)); err != nil {
			return nil, errors.New("the client certificate and key don't match, or aren't PEM")
		}
		vals[HTTPClientCertName], vals[HTTPClientKeyName] = s.CertPEM, s.KeyPEM
	}
	return vals, nil
}

// apiMissing says which required secret is neither entered nor saved.
func (e *Engine) apiMissing(s APISetup, in *store.Injection, vals map[string]string) error {
	var names []string
	if in != nil {
		names = requiredSecrets(*in)
	}
	if s.ClientCert {
		names = append(names, HTTPClientCertName, HTTPClientKeyName)
	}
	for _, n := range names {
		if _, ok := vals[n]; ok {
			continue
		}
		if _, ok := e.secret(s.Service, s.Env, n); ok {
			continue
		}
		switch {
		case n == HTTPClientCertName || n == HTTPClientKeyName:
			return errors.New("paste the client certificate and its key")
		case n == AWSAccessKeyName:
			return errors.New("enter the AWS access key id")
		case n == AWSSecretKeyName:
			return errors.New("paste the AWS secret access key")
		case in != nil && in.Mode == "oauth2_cc":
			return errors.New("paste the client secret")
		default:
			return errors.New("paste the token or password")
		}
	}
	return nil
}

// SetupAPIWith saves an API env in one step (human-only, console): the allowlist,
// the service's auth, its secrets, the env's HTTP settings and access. The
// agent's waiting call then goes on.
func (e *Engine) SetupAPIWith(s APISetup) error {
	if strings.TrimSpace(s.Service) == "" || strings.TrimSpace(s.Env) == "" {
		return errors.New("service and environment are required")
	}
	in, api, err := e.apiConfig(&s)
	if err != nil {
		return err
	}
	var acc policy.Access
	if s.Access != "" {
		a, ok := policy.ParseAccess(s.Access)
		if !ok {
			return fmt.Errorf("bad access level %q", s.Access)
		}
		acc = a
	}
	if cur, ok := e.store.GetEnv(s.Service, s.Env); ok && cur.HasEndpoint() {
		return fmt.Errorf("%s/%s is a %s login: an environment holds one kind of endpoint", s.Service, s.Env, envKind(cur))
	}
	vals, err := formSecrets(s, in)
	if err != nil {
		return err
	}
	if err := e.apiMissing(s, in, vals); err != nil {
		return err
	}
	// Valid: write.
	if err := e.AllowHost(s.Service, s.Env, s.Host); err != nil {
		return err
	}
	if in != nil && in.Mode == "oauth2_cc" { // the human typed the token URL: its host is allowed (AC-29)
		if th, _ := guard.HostAllowed(in.TokenURL, nil); th != "" && th != s.Host {
			if err := e.AllowHost(s.Service, s.Env, th); err != nil {
				return err
			}
		}
	}
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := e.SetSecret(s.Service, s.Env, n, vals[n]); err != nil {
			return err
		}
	}
	if err := e.store.SetServiceAuth(s.Service, in); err != nil {
		return err
	}
	en, _ := e.store.GetEnv(s.Service, s.Env)
	en.Name = s.Env
	if !s.keepAPI {
		en.API = api
	}
	if s.Access != "" {
		en.Access = acc
	}
	if err := e.store.UpsertEnv(s.Service, en); err != nil {
		return err
	}
	e.invalidateClientToken(s.Service, s.Env) // the next call fetches a token with the new settings
	e.needMu.Lock()
	out := e.needs[:0]
	for _, x := range e.needs {
		if !(x.Kind == "api" && x.Service == s.Service && x.Env == s.Env) {
			out = append(out, x)
		}
	}
	e.needs = out
	e.needMu.Unlock()
	return nil
}

// TestAPI sends one GET to the form's base URL with its values (AC-32d). Nothing
// is saved; the answer is the status line only, never the body or headers: the
// entered secrets aren't in the vault yet, so masking couldn't catch an echo.
func (e *Engine) TestAPI(ctx context.Context, s APISetup) (string, error) {
	in, api, err := e.apiConfig(&s)
	if err != nil {
		return "", err
	}
	vals, err := formSecrets(s, in)
	if err != nil {
		return "", err
	}
	if err := e.apiMissing(s, in, vals); err != nil {
		return "", err
	}
	base := strings.TrimSpace(s.BaseURL)
	if base == "" {
		base = "https://" + s.Host + "/"
	}
	if _, ok := guard.HostAllowed(base, []string{s.Host}); !ok {
		return "", fmt.Errorf("the base URL must be on %s", s.Host)
	}
	get := func(n string) (string, bool) {
		if v, ok := vals[n]; ok {
			return v, true
		}
		return e.secret(s.Service, s.Env, n)
	}
	mask := func(msg string) string {
		msg = e.red.Mask(msg)
		for _, v := range vals {
			if len(v) >= 4 {
				msg = strings.ReplaceAll(msg, v, "••••")
			}
		}
		return msg
	}
	en := store.Env{Name: s.Env, Hosts: []string{s.Host}, API: api}
	if in != nil && in.Mode == "oauth2_cc" {
		if th, _ := guard.HostAllowed(in.TokenURL, nil); th != "" {
			en.Hosts = append(en.Hosts, th)
		}
		tok, _, err := e.fetchClientToken(ctx, s.Service, s.Env, en, *in, get)
		if err != nil {
			return "", errors.New(mask("token request failed: " + err.Error()))
		}
		vals[oauthTokenName] = tok
	}
	rt, err := e.routeFor(s.Service, s.Env, en, base, get)
	if err != nil {
		return "", errors.New(mask(err.Error()))
	}
	out := httpexec.Request{Method: "GET", URL: base, Headers: map[string]string{}, TLS: rt.tls, Dial: rt.dial}
	if in != nil {
		if err := e.injectWith(&out, []store.Injection{*in}, get, s.Service+"/"+s.Env); err != nil {
			return "", errors.New(mask(err.Error()))
		}
		if in.Mode == "sigv4" {
			if err := signAWS(&out, *in, get, e.now()); err != nil {
				return "", errors.New(mask(err.Error()))
			}
		}
	}
	resp, err := e.exec.Do(ctx, out)
	if err != nil {
		return "", errors.New(mask(e.transportMsg(err, rt)))
	}
	return fmt.Sprintf("HTTP %d %s", resp.Status, http.StatusText(resp.Status)), nil
}

// APICert fetches the API host's certificate with a TLS handshake only, through
// the form's jump host: no request and no credential is sent (AC-57).
func (e *Engine) APICert(ctx context.Context, s APISetup) (CertInfo, error) {
	host := strings.ToLower(strings.TrimSpace(s.Host))
	if host == "" {
		return CertInfo{}, errors.New("host is required")
	}
	base := strings.TrimSpace(s.BaseURL)
	if base == "" {
		base = "https://" + host + "/"
	}
	u, err := url.Parse(base)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), host) {
		return CertInfo{}, fmt.Errorf("the base URL must be https:// on %s", host)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	var dial httpexec.DialFunc
	if s.ViaService != "" || s.ViaEnv != "" {
		d, err := e.apiDialer(store.ViaRef{Service: s.Service, Env: s.Env}, &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}, []string{host})
		if err != nil {
			return CertInfo{}, err
		}
		dial = d.DialContext
	}
	c, err := httpexec.FetchCert(ctx, net.JoinHostPort(u.Hostname(), port), u.Hostname(), dial)
	if err != nil {
		return CertInfo{}, errors.New(e.red.Mask(err.Error()))
	}
	return CertInfo{Pin: dbexec.CertPin(c), Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames, NotAfter: c.NotAfter}, nil
}
```

- [ ] **Step 4:** In `engine.go`, delete the old `SetupAPI` (its comment and body, from `// SetupAPI answers an "api" need in one step` through its closing `}`). The wrapper in `apisetup.go` replaces it.
- [ ] **Step 5:** `go test ./internal/engine/ -count=1`. Expected: PASS. If an existing test expected `SetupAPI` with an empty value to fail even when a token is saved, it now keeps the saved one (decision 13): update that test's expectation, and nothing else.
- [ ] **Step 6:** Commit:

```powershell
git add internal/engine
git commit -m "engine: API setup with OAuth2, AWS signing, client certificate, trust, jump host and rules; Test connection and Check certificate" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```


### Task 10: MCP — what the agent is told

**Files:** Modify `internal/mcp/server.go`, `internal/mcp/server_test.go`

- [ ] **Step 1: The test.** Append to `internal/mcp/server_test.go`:

```go
// The call tool tells the agent the GraphQL rules and that some auth is user-only.
func TestCallDescriptionHTTPRules(t *testing.T) {
	cs, ctx := connect(t, testEngine(t))
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if tl.Name != "call" {
			continue
		}
		for _, want := range []string{"GraphQL", "subscriptions are refused", "oauth2_cc", "sigv4", "set up by the user"} {
			if !strings.Contains(tl.Description, want) {
				t.Errorf("call description lacks %q", want)
			}
		}
		return
	}
	t.Fatal("call not listed")
}
```

- [ ] **Step 2:** `go test ./internal/mcp/ -run TestCallDescriptionHTTPRules -count=1`. Expected: FAIL.
- [ ] **Step 3: The text.** In `internal/mcp/server.go`, in the `call` tool's description, replace the sentence starting `"Only pass \`injections\` to override the service default` with:

```go
			"Only pass `injections` to override the service default (modes: bearer, basic key=username, header key=name, query key=param, form key=field — form puts a vaulted secret into an x-www-form-urlencoded body field). " +
			"OAuth2 client credentials (oauth2_cc), AWS signing (sigv4) and client certificates are set up by the user in Teapot, never per call: passing those modes is refused. " +
			"On a GraphQL endpoint (a path ending in /graphql, or one the user listed) a query is a read and a mutation a write; subscriptions are refused; a batch, a persisted query or a document Teapot can't read counts as a write. " +
```

- [ ] **Step 4:** `go test ./internal/mcp/ -count=1`. Expected: PASS.
- [ ] **Step 5:** Commit:

```powershell
git add internal/mcp
git commit -m "mcp: call explains GraphQL rules and user-only auth modes" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 11: Web — API form endpoints and state

**Files:** Create `internal/web/apiform.go`, `internal/web/apiform_test.go`; Modify `internal/web/api.go`, `internal/web/server.go`

- [ ] **Step 1: The test.** Create `internal/web/apiform_test.go`:

```go
package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/dbexec"
)

// AC-32d, AC-57: check the certificate, test, save; the state shows the settings
// without any secret.
func TestAPIFormEndpoints(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsSrv.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123456" {
			w.WriteHeader(401)
		}
	}))
	defer api.Close()
	s, ts, eng := testServer(t)
	post := func(path string, body any) (int, map[string]any) {
		resp := do(t, ts, s.token, "POST", path, body)
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	for _, p := range []string{"/api/api/cert", "/api/api/test", "/api/api-setup"} {
		if resp := do(t, ts, "", "POST", p, map[string]any{}); resp.StatusCode == http.StatusOK {
			t.Fatalf("%s: no token must be refused", p)
		}
	}
	if code, c := post("/api/api/cert", map[string]any{"service": "x", "env": "prod", "host": "127.0.0.1", "base_url": tlsSrv.URL}); code != 200 || c["pin"] != dbexec.CertPin(tlsSrv.Certificate()) {
		t.Fatalf("%d %v", code, c)
	}
	form := map[string]any{"service": "x", "env": "prod", "host": "127.0.0.1", "base_url": api.URL + "/me", "mode": "bearer",
		"value": "tok-123456", "read_paths": []string{"/search"}, "graphql_paths": []string{"/gql"}, "access": "guarded"}
	if code, v := post("/api/api/test", form); code != 200 || v["info"] != "HTTP 200 OK" {
		t.Fatalf("%d %v", code, v)
	}
	if len(eng.Services()) != 0 {
		t.Fatal("test saved something")
	}
	if code, out := post("/api/api-setup", form); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	resp := do(t, ts, s.token, "GET", "/api/state", nil)
	var v any
	_ = json.NewDecoder(resp.Body).Decode(&v)
	resp.Body.Close()
	raw, _ := json.Marshal(v)
	if !strings.Contains(string(raw), `"read_paths":["/search"]`) || !strings.Contains(string(raw), `"graphql_paths":["/gql"]`) ||
		strings.Contains(string(raw), "tok-123456") {
		t.Fatalf("state: %s", raw)
	}
	// the short form the old console sent still works
	if code, out := post("/api/api-setup", map[string]any{"service": "y", "env": "dev", "host": "api.y", "mode": "none"}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
}
```

- [ ] **Step 2:** `go test ./internal/web/ -run TestAPIFormEndpoints -count=1`. Expected: FAIL (404 on `/api/api/cert`).
- [ ] **Step 3: The form and handlers.** Create `internal/web/apiform.go`:

```go
package web

import (
	"context"
	"net/http"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
)

// apiForm is the console's API setup form. Names are lower case, so the short
// form older consoles post (service, env, host, mode, key, secret, value,
// access) decodes too.
type apiForm struct {
	Service      string   `json:"service"`
	Env          string   `json:"env"`
	Host         string   `json:"host"`
	BaseURL      string   `json:"base_url"`
	Mode         string   `json:"mode"`
	Key          string   `json:"key"`
	Secret       string   `json:"secret"`
	Value        string   `json:"value"`
	TokenURL     string   `json:"token_url"`
	Scope        string   `json:"scope"`
	ClientAuth   string   `json:"client_auth"`
	Region       string   `json:"region"`
	AWSService   string   `json:"aws_service"`
	AccessKeyID  string   `json:"access_key_id"`
	SessionToken string   `json:"session_token"`
	ClientCert   bool     `json:"client_cert"`
	CertPEM      string   `json:"cert_pem"`
	KeyPEM       string   `json:"key_pem"`
	CA           string   `json:"ca"`
	CertPin      string   `json:"cert_pin"`
	ViaService   string   `json:"via_service"`
	ViaEnv       string   `json:"via_env"`
	ReadPaths    []string `json:"read_paths"`
	GraphQLPaths []string `json:"graphql_paths"`
	Access       string   `json:"access"`
}

func (f apiForm) setup() engine.APISetup {
	return engine.APISetup{Service: f.Service, Env: f.Env, Host: f.Host, BaseURL: f.BaseURL, Mode: f.Mode, Key: f.Key,
		Secret: f.Secret, Value: f.Value, TokenURL: f.TokenURL, Scope: f.Scope, ClientAuth: f.ClientAuth, Region: f.Region,
		AWSService: f.AWSService, AccessKeyID: f.AccessKeyID, SessionToken: f.SessionToken, ClientCert: f.ClientCert,
		CertPEM: f.CertPEM, KeyPEM: f.KeyPEM, CA: f.CA, CertPin: f.CertPin, ViaService: f.ViaService, ViaEnv: f.ViaEnv,
		ReadPaths: f.ReadPaths, GraphQLPaths: f.GraphQLPaths, Access: f.Access}
}

func (s *Server) handleAPISetup(w http.ResponseWriter, r *http.Request) {
	var f apiForm
	if !decode(w, r, &f) {
		return
	}
	if err := s.eng.SetupAPIWith(f.setup()); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

// handleAPICert fetches the API host's TLS certificate: a handshake, no request (AC-57).
func (s *Server) handleAPICert(w http.ResponseWriter, r *http.Request) {
	var f apiForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info, err := s.eng.APICert(ctx, f.setup())
	if err != nil {
		http.Error(w, "could not get the certificate: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, info)
}

// handleAPITest sends one GET with the form's values; nothing is saved (AC-32d).
func (s *Server) handleAPITest(w http.ResponseWriter, r *http.Request) {
	var f apiForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	info, err := s.eng.TestAPI(ctx, f.setup())
	if err != nil {
		http.Error(w, "connection failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]string{"info": info})
}
```

  In `internal/web/api.go`, delete the old `handleAPISetup`.
- [ ] **Step 4: Routes.** In `internal/web/server.go`, after the `POST /api/api-setup` line, add:

```go
	s.mux.HandleFunc("POST /api/api/cert", s.guard(s.handleAPICert))
	s.mux.HandleFunc("POST /api/api/test", s.guard(s.handleAPITest))
```

- [ ] **Step 5: State.** In `internal/web/api.go`:
  - Extend `authDTO`:

```go
type authDTO struct {
	Mode       string `json:"mode"`
	Key        string `json:"key,omitempty"`
	Secret     string `json:"secret"`
	TokenURL   string `json:"token_url,omitempty"`
	Scope      string `json:"scope,omitempty"`
	ClientAuth string `json:"client_auth,omitempty"`
	Region     string `json:"region,omitempty"`
	AWSService string `json:"aws_service,omitempty"`
}
```

  - Fill the new fields where `sd.Auth` is set:

```go
		a := svc.Auth
		sd.Auth = &authDTO{Mode: a.Mode, Key: a.Key, Secret: a.Secret, TokenURL: a.TokenURL, Scope: a.Scope,
			ClientAuth: a.ClientAuth, Region: a.Region, AWSService: a.AWSService}
```

  - Add `API *apiDTO \`json:"api,omitempty"\`` to `envDTO` after `WinRM`. Add this type after `winrmDTO`:

```go
// apiDTO is an API env's HTTP settings for the console. Pins and the CA are
// public; the client key and every token stay in the vault.
type apiDTO struct {
	CA           string            `json:"ca,omitempty"`
	Pins         map[string]string `json:"pins,omitempty"`
	ClientCert   bool              `json:"client_cert,omitempty"`
	ReadPaths    []string          `json:"read_paths,omitempty"`
	GraphQLPaths []string          `json:"graphql_paths,omitempty"`
}
```

  - Fill it after the WinRM block in the env loop (the one that sets `ed.WinRM`):

```go
		if a := ev.API; a != nil {
			ed.API = &apiDTO{CA: a.CA, Pins: a.Pins, ClientCert: a.ClientCert, ReadPaths: a.ReadPaths, GraphQLPaths: a.GraphQLPaths}
			if a.Via != nil {
				ed.Via = a.Via.String()
			}
		}
```

- [ ] **Step 6:** `go test ./internal/web/ -count=1`. Expected: PASS.
- [ ] **Step 7:** Commit:

```powershell
git add internal/web/apiform.go internal/web/apiform_test.go internal/web/api.go internal/web/server.go
git commit -m "web: API form endpoints (setup, test connection, check certificate); state shows API settings" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 12: Console — the API form

**Files:** Modify `internal/web/assets/index.html`

- [ ] **Step 1: The form.** Replace `apiForm`, `apiMode` and `saveAPI` (from `// New API: one form for where it lives` through the end of `saveAPI`) with:

```js
// ---- API setup form ------------------------------------------------------------
// Connection → Login → Trust → Access → Rules, like the SQL and Windows forms.
function apiForm(n){
  const mode=n.mode||'need', modal=mode!=='need', id=modal?'m-api':niId(n.service,n.env,'api'), a=n.auth||{}, o=n.api||{}, editing=mode==='edit';
  const acc=n.access||envAccess(n.env,'api'), host=n.host||'', m0=a.mode||(editing?'none':'bearer'), m=(m0==='none'&&o.client_cert)?'mtls':m0;
  const opt=(vals,cur)=>vals.map(([v,l])=>`<option value="${esc(v)}" ${v===cur?'selected':''}>${esc(l)}</option>`).join('');
  const row=(label,html,cls)=>`<span class="mut${cls?' '+cls:''}">${label}</span>${html}`;
  const saved=editing?'•••••••• saved — type to replace':'', pin=(o.pins||{})[host]||'';
  const title = mode==='need' ? `<b>Add the API</b> <span class="mono">${esc(host)}</span> as <b>${esc(n.service)} / ${esc(n.env)}</b> — the agent's call waits. Teapot adds the credential to each request; the agent never sees it.`
    : `<b>API settings</b> for <b>${esc(n.service)} / ${esc(n.env)}</b> — leave secret fields empty to keep them. The login is the service's: it applies to all its environments.`;
  return `<div class="item" data-f="api|${esc(n.service)}|${esc(n.env)}|${esc(host)}" data-mode="${mode}" data-svc="${esc(n.service)}" data-env="${esc(n.env)}" style="display:block">
  <div style="margin-bottom:10px;display:flex;gap:10px;align-items:flex-start"><span style="flex:1">${title}</span>${mode==='need'?`<button class="lt" title="Decline — the agent is told you refused and won't ask again for 30 minutes" onclick="dismissNeed({kind:'api',service:'${js(n.service)}',env:'${js(n.env)}',host:'${js(host)}'})">Decline</button>`:''}</div>
  <div style="display:grid;grid-template-columns:130px minmax(0,1fr);gap:7px 10px;align-items:center;max-width:680px">
    <b style="grid-column:1/-1">Connection</b>
    ${row('Host',`<input id="${id}-host" class="mono" value="${esc(host)}" title="the API's host: the only one a credential may be sent to" oninput="sqlCertReset('${js(id)}')">`)}
    ${row('Base URL',`<input id="${id}-base" class="mono" value="${esc(host?'https://'+host+'/':'')}" placeholder="https://api.example.com/v1/me — Test connection GETs it">`)}
    ${row('Through',`<select id="${id}-via" style="width:100%;min-width:0" onchange="sqlCertReset('${js(id)}')" title="Reach the API through an SSH server (a jump host). The agent never gets a tunnel."><option value="">— direct —</option>${viaOptions(n.via||'', {service:'', env:''})}</select>`)}
    <b style="grid-column:1/-1;margin-top:6px">Login</b>
    ${row('Auth',`<select id="${id}-mode" onchange="apiMode('${js(id)}')">${opt([['bearer','Bearer token'],['basic','Basic auth'],['header','Custom header (e.g. X-API-Key)'],['query','Query parameter (e.g. ?api_key=…)'],['oauth2_cc','OAuth2 client credentials'],['sigv4','AWS Signature V4'],['mtls','Client certificate only (mTLS)'],['none','No auth']],m)}</select>`)}
    ${row(`<span id="${id}-keyl">Name</span>`,`<input id="${id}-key" class="mono" value="${esc(a.key||'')}">`,'api-key')}
    ${row('Token URL',`<input id="${id}-turl" class="mono" value="${esc(a.token_url||'')}" placeholder="https://login.example.com/oauth2/token — its host is allowed too">`,'api-oauth')}
    ${row('Scope',`<input id="${id}-scope" value="${esc(a.scope||'')}" placeholder="optional, e.g. read write">`,'api-oauth')}
    ${row('Client auth',`<select id="${id}-cauth">${opt([['','In the form body'],['basic','HTTP Basic']],a.client_auth||'')}</select>`,'api-oauth')}
    ${row('Region',`<input id="${id}-region" value="${esc(a.region||'')}" placeholder="us-east-1">`,'api-aws')}
    ${row('AWS service',`<input id="${id}-awssvc" value="${esc(a.aws_service||'')}" placeholder="execute-api, s3, es…">`,'api-aws')}
    ${row('Access key id',`<input id="${id}-akid" class="mono" autocomplete="off" placeholder="${saved||'AKIA…'}">`,'api-aws')}
    ${row(`<span id="${id}-vall">Token</span>`,`<input id="${id}-val" type="password" autocomplete="new-password" placeholder="${saved}">`,'api-val')}
    ${row('Session token',`<input id="${id}-stok" type="password" autocomplete="new-password" placeholder="optional (temporary credentials)">`,'api-aws')}
    ${row('Saved as',`<input id="${id}-sec" class="mono" value="${esc(a.mode!=='sigv4'&&a.secret?a.secret:'')}" title="the secret's name — the agent sees only this">`,'api-sec')}
    <b style="grid-column:1/-1;margin-top:6px">Trust</b>
    ${row('Server certificate',`<span><button class="lt" onclick="apiCert('${js(id)}')">Check certificate</button> <span id="${id}-certinfo" class="mut" style="font-size:12.5px">${pin?`pinned <span class="mono">${esc(pin.slice(0,16))}…</span>`:'not pinned — the system\'s trusted CAs decide'}</span><input type="hidden" id="${id}-pin" value="${esc(pin)}"></span>`)}
    ${row('Private CA',`<textarea id="${id}-ca" rows="2" placeholder="optional: your organization's CA (-----BEGIN CERTIFICATE-----)" style="font:12px monospace">${esc(o.ca||'')}</textarea>`)}
    ${row('Client certificate',`<label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="${id}-cc" ${o.client_cert?'checked':''} onchange="apiMode('${js(id)}')"> present a client certificate (mTLS)</label>`)}
    ${row('Certificate',`<textarea id="${id}-cert" rows="2" placeholder="${editing&&o.client_cert?'saved — paste to replace':'-----BEGIN CERTIFICATE-----'}" style="font:12px monospace"></textarea>`,'api-cc')}
    ${row('Private key',`<textarea id="${id}-ckey" rows="2" placeholder="${editing&&o.client_cert?'saved — paste to replace':'-----BEGIN PRIVATE KEY-----'}" style="font:12px monospace"></textarea>`,'api-cc')}
    <b style="grid-column:1/-1;margin-top:6px">Access</b>
    ${row('Agent may',`<select id="${id}-acc">${ACCESS.map(x=>`<option value="${esc(x.v)}" ${x.v===acc?'selected':''}>${esc(x.name+' — '+x.label)}</option>`).join('')}</select>`)}
    <b style="grid-column:1/-1;margin-top:6px">Rules</b>
    ${row('Read POST paths',`<textarea id="${id}-rp" rows="2" placeholder="one per line, e.g. /search or /v1/query/* — POSTs here only read" style="font:12px monospace">${esc((o.read_paths||[]).join('\n'))}</textarea>`)}
    ${row('GraphQL paths',`<textarea id="${id}-gql" rows="2" placeholder="besides any path ending in /graphql — queries read, mutations write" style="font:12px monospace">${esc((o.graphql_paths||[]).join('\n'))}</textarea>`)}
  </div>
  <div style="margin-top:12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap"><button class="lt" onclick="apiTest('${js(id)}')">Test connection</button><button class="go" id="${id}-save" onclick="saveAPI('${js(id)}')">${mode==='need'?'Save &amp; resume':'Save'}</button>${modal?'<button class="lt" onclick="closeModal()">Cancel</button>':''} <span id="${id}-msg" class="mut" style="font-size:12.5px"></span></div></div>`; }
// apiShow shows or hides the rows marked cls (label and field).
function apiShow(id,cls,on){ sqlItem(id).querySelectorAll('.'+cls).forEach(x=>{ x.style.display=on?'':'none'; if(x.nextElementSibling) x.nextElementSibling.style.display=on?'':'none'; }); }
function apiMode(id){ const m=sqlEl(id,'mode').value, cc=sqlEl(id,'cc');
  if(m==='mtls') cc.checked=true;
  apiShow(id,'api-key',['basic','header','query','oauth2_cc'].includes(m)); apiShow(id,'api-oauth',m==='oauth2_cc'); apiShow(id,'api-aws',m==='sigv4');
  apiShow(id,'api-val',!['none','mtls'].includes(m)); apiShow(id,'api-sec',['bearer','basic','header','query','oauth2_cc'].includes(m)); apiShow(id,'api-cc',cc.checked);
  sqlEl(id,'keyl').textContent = m==='basic'?'Username':m==='header'?'Header':m==='oauth2_cc'?'Client id':'Parameter';
  sqlEl(id,'key').placeholder = m==='basic'?'leave empty to send the token as the username':m==='header'?'X-API-Key':m==='oauth2_cc'?'the client id':'api_key';
  sqlEl(id,'vall').textContent = m==='basic'?'Password / token':m==='oauth2_cc'?'Client secret':m==='sigv4'?'Secret access key':'Token';
  sqlEl(id,'sec').placeholder = m==='oauth2_cc'?'OAUTH_CLIENT_SECRET':'API_TOKEN'; }
function apiBody(id){ const v=f=>sqlEl(id,f).value, it=sqlItem(id), via=viaOf(id), m=v('mode'), lines=f=>v(f).split('\n').map(s=>s.trim()).filter(Boolean);
  return {service:it.dataset.svc, env:it.dataset.env, host:v('host').trim(), base_url:v('base').trim(), mode:m==='mtls'?'none':m, key:v('key').trim(),
    secret:v('sec').trim(), value:v('val'), token_url:v('turl').trim(), scope:v('scope').trim(), client_auth:v('cauth'), region:v('region').trim(),
    aws_service:v('awssvc').trim(), access_key_id:v('akid').trim(), session_token:v('stok'), client_cert:sqlEl(id,'cc').checked,
    cert_pem:v('cert'), key_pem:v('ckey'), ca:v('ca').trim(), cert_pin:v('pin'), via_service:via?via.service:'', via_env:via?via.env:'',
    read_paths:lines('rp'), graphql_paths:lines('gql'), access:v('acc')}; }
async function apiCert(id){ const box=sqlEl(id,'certinfo'); box.textContent='connecting…';
  let r; try{ r=await api('POST','/api/api/cert',apiBody(id)); }catch(e){ box.textContent='could not get it'; sqlMsg(id,e.message.trim(),true); return; }
  sqlEl(id,'pin').value=r.pin;
  box.innerHTML=`<b>${esc(r.subject)}</b> · issued by ${esc(r.issuer)} · until ${esc(new Date(r.not_after).toLocaleDateString())}<br>SHA-256 <span class="mono" style="word-break:break-all">${esc(r.pin)}</span><br>Pinned: compare it with the server's certificate, then Test connection. <button class="lt" onclick="apiUnpin('${js(id)}')">Don't pin</button>`; }
function apiUnpin(id){ sqlEl(id,'pin').value=''; sqlEl(id,'certinfo').textContent='not pinned — the system\'s trusted CAs decide'; }
async function apiTest(id){ sqlMsg(id,'Connecting…');
  try{ const r=await api('POST','/api/api/test',apiBody(id)); sqlMsg(id,'✓ '+r.info); }catch(e){ sqlMsg(id,e.message.trim(),true); } }
async function saveAPI(id){ const b=apiBody(id), mode=sqlItem(id).dataset.mode;
  if(!b.host){ sqlMsg(id,'Enter the API\'s host.',true); return; }
  const btn=sqlEl(id,'save'); btn.disabled=true; sqlMsg(id,'Saving…');
  try{ await api('POST','/api/api-setup',b); }catch(e){ btn.disabled=false; sqlMsg(id,'Not saved: '+e.message.trim(),true); return; }
  if(mode!=='need') closeModal();
  toast(mode==='need'?b.service+' added — the agent\'s call continues':b.service+' saved'); load(); }
function editAPI(env){ const s=svc(CUR), e=s&&s.envs.find(x=>x.name===env); if(!e) return;
  openModal(apiForm({mode:'edit', service:CUR, env, host:e.hosts[0]||'', auth:s.auth, api:e.api, via:e.via, access:e.access})); apiMode('m-api'); }
```

- [ ] **Step 2: A Settings button per API env.** In `renderAccess`, replace the last `<td>` of the env row (the "add host" cell) with:

```js
      <td><span style="display:inline-flex;gap:6px"><input id="h-${e.name}" placeholder="add host" style="width:120px"><button class="lt" onclick="addHost('${js(e.name)}')">+</button>${!e.ssh&&!e.db&&!e.winrm?`<button class="lt" title="auth, trust, jump host and rules" onclick="editAPI('${js(e.name)}')">settings</button>`:''}</span></td></tr>`;
```

- [ ] **Step 3:** `go build ./... && go test ./internal/web/ -count=1`. Expected: PASS (the console is embedded).
- [ ] **Step 4: Browser check.** Run a dev Teapot with a scratch data dir (as plan 4's console check did) and open the console in the browser pane. Check:
  1. A call to an unknown API shows the need form; switching Auth shows the right rows:
     - Client id, token URL, scope and client auth for OAuth2.
     - Region, service, key id, secret and session token for AWS.
     - Certificate and key for mTLS.
  2. Saving a bearer need resumes the call.
  3. The env's **settings** button opens the form with the saved values and blank secrets.
  4. **Check certificate** against a local TLS server shows the pin; **Don't pin** clears it.
  5. **Test connection** shows `✓ HTTP 200 OK`.
  6. Read paths and GraphQL paths survive a save and reopen.
  7. No console errors (`read_console_messages`).

  Stop only the processes you started.
- [ ] **Step 5:** Commit:

```powershell
git add internal/web/assets/index.html
git commit -m "console: API form with OAuth2, AWS signing, client certificate, trust, jump host and rules; settings per API env" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 13: Export — the new modes

**Files:** Modify `internal/export/curl.go`, `internal/export/postman.go`, `internal/export/export_test.go`

- [ ] **Step 1: The tests.** Append to `internal/export/export_test.go`:

```go
func TestCurlNewModes(t *testing.T) {
	a := store.Activity{Method: "POST", URL: "https://api.x/v1/items", ReqBody: "a=1",
		Injections: []store.Injection{{Mode: "form", Key: "token", Secret: "FORM_TOKEN"}}}
	c, err := CurlPlaceholder(a)
	if err != nil || !strings.Contains(c, "--data-raw 'a=1&token={{FORM_TOKEN}}'") {
		t.Fatalf("form: %v\n%s", err, c)
	}
	a = store.Activity{Method: "GET", URL: "https://abc.execute-api.us-east-1.amazonaws.com/prod/x",
		Injections: []store.Injection{{Mode: "sigv4", Secret: "AWS_SECRET_ACCESS_KEY", Region: "us-east-1", AWSService: "execute-api"}}}
	c, err = CurlPlaceholder(a)
	if err != nil || !strings.Contains(c, "--aws-sigv4 'aws:amz:us-east-1:execute-api'") || !strings.Contains(c, "--user '{{AWS_ACCESS_KEY_ID}}:{{AWS_SECRET_ACCESS_KEY}}'") {
		t.Fatalf("sigv4: %v\n%s", err, c)
	}
	r, err := CurlResolved(a, func(n string) (string, bool) { return map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": "SK"}[n], true })
	if err != nil || !strings.Contains(r, "--user 'AKID:SK'") {
		t.Fatalf("sigv4 resolved: %v\n%s", err, r)
	}
	a = store.Activity{Method: "GET", URL: "https://api.pay/v1/me",
		Injections: []store.Injection{{Mode: "oauth2_cc", Key: "cid", Secret: "OAUTH_CLIENT_SECRET", TokenURL: "https://login.pay/token"}}}
	c, err = CurlPlaceholder(a)
	if err != nil || !strings.Contains(c, "Bearer {{OAUTH2_TOKEN}}") || !strings.Contains(c, "# OAUTH2_TOKEN: POST https://login.pay/token") {
		t.Fatalf("oauth2: %v\n%s", err, c)
	}
	r, err = CurlResolved(a, func(n string) (string, bool) { return "client-secret-value", true })
	if err != nil || strings.Contains(r, "client-secret-value") {
		t.Fatalf("a resolved export doesn't mint or show the token: %v\n%s", err, r)
	}
}

func TestPostmanAuthObjects(t *testing.T) {
	acts := []store.Activity{
		{Code: "aws.x", Service: "aws", Method: "GET", URL: "https://a/x",
			Injections: []store.Injection{{Mode: "sigv4", Secret: "AWS_SECRET_ACCESS_KEY", Region: "eu-west-1", AWSService: "s3"}}},
		{Code: "pay.me", Service: "pay", Method: "GET", URL: "https://p/me",
			Injections: []store.Injection{{Mode: "oauth2_cc", Key: "cid", Secret: "OAUTH_CLIENT_SECRET", TokenURL: "https://login.p/token", Scope: "read"}}},
	}
	b, err := Postman("t", acts)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"type": "awsv4"`, `"value": "eu-west-1"`, `"value": "{{AWS_ACCESS_KEY_ID}}"`,
		`"type": "oauth2"`, `"value": "client_credentials"`, `"value": "https://login.p/token"`, `"value": "{{OAUTH_CLIENT_SECRET}}"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
}
```

- [ ] **Step 2:** `go test ./internal/export/ -count=1`. Expected: FAIL (`unknown injection mode "form"`).
- [ ] **Step 3: curl.** In `internal/export/curl.go` `curl`:
  - Declare `body := a.ReqBody` and `var extra, comments []string` before the injection loop.
  - Replace the lookup at the top of the loop with one that skips oauth2_cc and resolves both AWS keys:

```go
	for _, in := range a.Injections {
		mode := strings.ToLower(in.Mode)
		ph := "{{" + in.Secret + "}}"
		var val string
		if resolve != nil && mode != "oauth2_cc" && mode != "sigv4" { // oauth2_cc's token is minted, never exported
			v, ok := resolve(in.Secret)
			if !ok {
				return "", fmt.Errorf("secret %q not available for export", in.Secret)
			}
			val = v
		}
		switch mode {
```

  - In the `basic` case, use the same credential the engine sends when the key is empty:

```go
		case "basic":
			if resolve != nil {
				cred := in.Key + ":" + val
				if in.Key == "" {
					cred = val + ":"
				}
				headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred))
			} else {
				headers["Authorization"] = "Basic " + ph
			}
```

  - Add before `default:`:

```go
		case "form":
			if body != "" {
				body += "&"
			}
			body += in.Key + "=" + or(resolve != nil, url.QueryEscape(val), ph)
		case "sigv4":
			id, sk := "{{AWS_ACCESS_KEY_ID}}", "{{AWS_SECRET_ACCESS_KEY}}"
			if resolve != nil {
				var ok1, ok2 bool
				id, ok1 = resolve("AWS_ACCESS_KEY_ID")
				sk, ok2 = resolve("AWS_SECRET_ACCESS_KEY")
				if !ok1 || !ok2 {
					return "", fmt.Errorf("AWS keys not available for export")
				}
			}
			extra = append(extra, "  --aws-sigv4 "+shquote("aws:amz:"+in.Region+":"+in.AWSService), "  --user "+shquote(id+":"+sk))
		case "oauth2_cc":
			headers["Authorization"] = "Bearer {{OAUTH2_TOKEN}}"
			comments = append(comments, "# OAUTH2_TOKEN: POST "+in.TokenURL+" with grant_type=client_credentials, client_id="+in.Key+" and the client secret "+in.Secret)
```

  - Replace everything after the loop with this. It puts the comments first and the extra flags after the headers:

```go
	lines := []string{fmt.Sprintf("curl -X %s %s", method, shquote(rawURL))}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		lines = append(lines, fmt.Sprintf("  -H %s", shquote(k+": "+headers[k])))
	}
	lines = append(lines, extra...)
	if body != "" {
		lines = append(lines, "  --data-raw "+shquote(body))
	}
	out := strings.Join(lines, " \\\n")
	if len(comments) > 0 {
		out = strings.Join(comments, "\n") + "\n" + out
	}
	return out, nil
```

- [ ] **Step 4: Postman.** In `internal/export/postman.go`, add `Auth *pmAuth \`json:"auth,omitempty"\`` to `pmRequest`, and:

```go
// pmAuth is a Postman request auth object (awsv4, oauth2).
type pmAuth struct {
	Type   string  `json:"type"`
	AWSV4  []pmVar `json:"awsv4,omitempty"`
	OAuth2 []pmVar `json:"oauth2,omitempty"`
}
```

  In `toRequest`'s injection loop, add:

```go
		case "sigv4":
			delete(secrets, in.Secret)
			secrets["AWS_ACCESS_KEY_ID"], secrets["AWS_SECRET_ACCESS_KEY"] = true, true
			auth = &pmAuth{Type: "awsv4", AWSV4: []pmVar{{Key: "accessKey", Value: "{{AWS_ACCESS_KEY_ID}}"},
				{Key: "secretKey", Value: "{{AWS_SECRET_ACCESS_KEY}}"}, {Key: "region", Value: in.Region}, {Key: "service", Value: in.AWSService}}}
		case "oauth2_cc":
			auth = &pmAuth{Type: "oauth2", OAuth2: []pmVar{{Key: "grant_type", Value: "client_credentials"},
				{Key: "accessTokenUrl", Value: in.TokenURL}, {Key: "clientId", Value: in.Key}, {Key: "clientSecret", Value: ph},
				{Key: "scope", Value: in.Scope}, {Key: "client_authentication", Value: map[bool]string{true: "header", false: "body"}[in.ClientAuth == "basic"]}}}
		case "form":
			if body != "" {
				body += "&"
			}
			body += in.Key + "=" + ph
```

  Declare `var auth *pmAuth` and `body := a.ReqBody` before the loop. After it, use `body` in place of `a.ReqBody` when building `req.Body`, and set `req.Auth = auth`.
- [ ] **Step 5:** `go test ./internal/export/ -count=1`. Expected: PASS.
- [ ] **Step 6:** Commit:

```powershell
git add internal/export
git commit -m "export: curl and Postman for form, sigv4 and oauth2_cc injections" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 14: README — the HTTP section

**Files:** Modify `README.md`

- [ ] **Step 1:** In the README's API section, after the existing auth-modes text, add:

```markdown
### More ways to log in to an API

Set these up in Teapot's window (the API form, or **settings** on an API environment). The agent can't pass them per call.

- **OAuth2 client credentials.** Enter the token URL, the client id, the client secret and an optional scope. Teapot fetches the token, keeps it in the vault and renews it when it expires or the API answers 401. The token URL's host is added to the allowed hosts: a client secret is only ever sent to a host you allowed.
- **AWS Signature V4.** Enter the region, the service (`execute-api`, `s3`, `es`…), the access key id and the secret access key, plus a session token for temporary credentials. Teapot signs each request as it is sent.
- **Client certificate (mTLS).** Paste the certificate and its key. They combine with any login above, or choose "Client certificate only". The key is used, never shown.

### Trust

- **Check certificate** pins the API host's certificate, like an SSH host key. If the certificate changes, calls stop before anything is sent: check it again if the change was expected.
- A **private CA** (PEM) makes Teapot trust certificates your organization issues, instead of the system's CAs.
- A pin covers the API host only. A token URL on another host is checked with the CA you set, or the system's.
- **Through** sends calls through an SSH server you set up (a jump host). Teapot then reaches only the allowed hosts, on any port. The agent never gets a tunnel.

### Rules

- **Read POST paths** (`/search`, `/v1/query/*`): POSTs to these only read, so `guarded` runs them without asking.
- **GraphQL.** On a path ending in `/graphql`, or one you list, a query is a read and a mutation a write. Subscriptions are refused. A batch, a persisted query, or a document Teapot can't read is treated as a write.
- Rules match only plain paths. A path with an escaped slash, `..` or `//` counts by its method, since the server could read it differently.
```

- [ ] **Step 2:** Commit:

```powershell
git add README.md
git commit -m "docs: OAuth2, AWS signing, client certificates, trust, jump hosts and rules for APIs" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

### Task 15: Verification

- [ ] **Step 1: Baseline first.** Before Task 0, on `feat/http` as cut, record the passing tests:

```powershell
go test ./... -count=1 -json | Select-String '"Action":"pass","Package":"[^"]+","Test":"[^"/]+"' | ForEach-Object { $_.Line } | Set-Content "$env:TEMP\teapot-p5-baseline.txt"
```

  Compare after Task 14: every baseline test still passes. Name any test whose expectation changed (decision 13's blank-keeps-saved) and why.
- [ ] **Step 2: Build and vet.** Run each; expected exit code 0:

```powershell
go build ./...
```

```powershell
go vet ./...
```

```powershell
$env:GOOS='linux'; go vet ./...; $env:GOOS='darwin'; go build ./...; Remove-Item Env:GOOS
```

- [ ] **Step 3: All tests.** `go test ./... -count=1`. Expected: every package ok.
- [ ] **Step 4: Every criterion has a test.** Each AC below has a test naming it in a comment or its name:
  - AC-24, AC-24a, AC-24b, AC-24c, AC-25, AC-25a, AC-26, AC-27, AC-27a, AC-28, AC-28a, AC-29, AC-30, AC-31, AC-31a, AC-32, AC-32a, AC-32b, AC-32c, AC-32d, AC-32e.

  Check with:

```powershell
foreach ($ac in 'AC-24','AC-24a','AC-24b','AC-24c','AC-25','AC-25a','AC-26','AC-27','AC-27a','AC-28','AC-28a','AC-29','AC-30','AC-31','AC-31a','AC-32','AC-32a','AC-32b','AC-32c','AC-32d','AC-32e') { if (-not (Select-String -Path internal\**\*_test.go -Pattern "$ac\b" -Quiet)) { "missing $ac" } }
```

  Expected: no output.
- [ ] **Step 5: gofmt.** The checkout is CRLF, so check LF copies of the changed Go files:

```powershell
$d = Join-Path $env:TEMP 'p5fmt'; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $d | Out-Null
git diff --name-only feat/winrm -- '*.go' | ForEach-Object { $t = Join-Path $d ($_ -replace '[\\/]','_'); [IO.File]::WriteAllText($t, ([IO.File]::ReadAllText($_) -replace "`r`n","`n")) }
gofmt -l $d
```

  Expected: no output.
- [ ] **Step 6: Fuzz.** `go test ./internal/policy/ -run '^$' -fuzz FuzzClassifyGraphQL -fuzztime 60s`, then the existing command fuzzers for 30 s each, as in plan 4. Expected: PASS. Commit any new corpus entry the fuzzer writes, with the fix.
- [ ] **Step 7: What can't run here.** `-race` needs cgo, which isn't installed: say so. Name any browser check from Task 12 that was not done.
- [ ] **Step 8: Self-review the diff** against decisions 1–16. In particular, check that:
  - No secret value reaches a `CallResult`, an activity row, an error string or a log line. Check `grep -n "err.Error()" internal/engine/apihttp.go internal/engine/apisetup.go`: each one is masked, or can't carry a value.
  - Every connection a call makes is checked against the allowlist and its host's trust: the API call, the token request, and every hop.
