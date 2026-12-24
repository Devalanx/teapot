package engine

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

func newEngine(t *testing.T) *Engine {
	t.Helper()
	red := redact.New()
	v, err := vault.Open(&vault.MemPersister{}, "pw", red)
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New()})
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, _ := url.Parse(raw)
	return u.Hostname()
}

func base64Of(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Integration: a full agent call — inject a bearer secret, pass the allowlist +
// policy, send, get a redacted 200, and log an activity that is the code's latest
// success. The echoed token must NOT leak into the result.
func TestCallInjectsGuardsRedactsLogs(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"token_seen":"` + gotAuth + `"}`)) // echo the credential back
	}))
	defer srv.Close()

	e := newEngine(t)
	host := hostOf(t, srv.URL)
	if err := e.SetEnv("jira", "prod", []string{host}, policy.Open); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSecret("jira", "prod", "API_TOKEN", "super-secret-xyz"); err != nil {
		t.Fatal(err)
	}

	res, err := e.Call(context.Background(), CallRequest{
		Code: "jira.myself", Service: "jira", Env: "prod", Method: "GET", URL: srv.URL + "/myself",
		Injections: []store.Injection{{Mode: "bearer", Secret: "API_TOKEN"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "allow" || res.Status != 200 {
		t.Fatalf("result = %+v", res)
	}
	if gotAuth != "Bearer super-secret-xyz" {
		t.Fatalf("server saw wrong auth: %q", gotAuth)
	}
	if strings.Contains(res.Body, "super-secret-xyz") {
		t.Fatalf("SECRET LEAKED in result body: %s", res.Body)
	}
	if !strings.Contains(res.Body, redact.Mask) {
		t.Fatalf("echoed token should be masked: %s", res.Body)
	}
	// activity logged + canonical
	a, ok := e.LatestSuccess("jira.myself")
	if !ok || a.ID != res.ActivityID || a.Status != 200 {
		t.Fatalf("activity not logged as latest success: %+v", a)
	}
	if strings.Contains(a.RespBody, "super-secret-xyz") {
		t.Fatal("secret leaked into the activity log")
	}
}

func TestBasicAndQueryInjection(t *testing.T) {
	var gotAuth, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuery = r.URL.Query().Get("api_key")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	e.SetEnv("svc", "dev", []string{host}, policy.Open)
	e.SetSecret("svc", "dev", "PW", "p@ss")
	e.SetSecret("svc", "dev", "KEY", "k-123")

	e.Call(context.Background(), CallRequest{
		Code: "svc.basic", Service: "svc", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "basic", Key: "user1", Secret: "PW"}},
	})
	if gotAuth != "Basic dXNlcjE6cEBzcw==" { // base64("user1:p@ss")
		t.Fatalf("basic auth wrong: %q", gotAuth)
	}
	e.Call(context.Background(), CallRequest{
		Code: "svc.key", Service: "svc", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "query", Key: "api_key", Secret: "KEY"}},
	})
	if gotQuery != "k-123" {
		t.Fatalf("query injection wrong: %q", gotQuery)
	}
}

// Auth flow: an is_auth call mints a token (form-injecting its own body secret),
// captures it WITHOUT returning it, and later plain calls auto-apply it as a bearer.
// Invalidating the cache forces a re-mint by replaying the auth call.
func TestAuthFlowMintCaptureInjectRemint(t *testing.T) {
	var mints int
	var gotPassword, gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotPassword = r.FormValue("password")
		mints++
		// a fresh token each mint, so re-mint is observable
		w.Write([]byte(`{"access_token":"T0K` + strings.Repeat("x", mints) + `","expires_in":3600}`))
	})
	mux.HandleFunc("/data", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"seen":"` + gotAuth + `"}`)) // echo the credential back
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	e := newEngine(t)
	host := hostOf(t, srv.URL)
	e.SetEnv("svc", "prod", []string{host}, policy.Full) // below Full a login call asks first (see TestLoginCallAsksAndIsEnvBound)
	e.SetSecret("svc", "prod", "PW", "p@ss-secret")

	// is_auth login: token captured, NOT returned.
	res, err := e.Call(context.Background(), CallRequest{
		Code: "svc.auth", Service: "svc", Env: "prod", IsAuth: true,
		Method: "POST", URL: srv.URL + "/token", Body: "grant_type=password",
		Injections: []store.Injection{{Mode: "form", Key: "password", Secret: "PW"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "allow" || res.Status != 200 {
		t.Fatalf("auth call = %+v", res)
	}
	if gotPassword != "p@ss-secret" {
		t.Fatalf("form secret not injected into body: %q", gotPassword)
	}
	if strings.Contains(res.Body, "T0K") {
		t.Fatalf("token leaked from is_auth call: %q", res.Body)
	}
	if svc, _ := e.store.GetService("svc"); svc.Flow == nil || svc.Flow.Code != "svc.auth" {
		t.Fatalf("auth flow not recorded: %+v", svc.Flow)
	}

	// plain call: token auto-applied as a bearer, masked in the echo, cached (no re-mint).
	if _, err := e.Call(context.Background(), CallRequest{
		Code: "svc.data", Service: "svc", Env: "prod", Method: "GET", URL: srv.URL + "/data",
	}); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer T0Kx" {
		t.Fatalf("token not auto-injected: %q", gotAuth)
	}
	if mints != 1 {
		t.Fatalf("cached token should not re-mint: mints=%d", mints)
	}

	// invalidate → next plain call replays the auth call to re-mint.
	e.invalidateToken("svc", "prod")
	if _, err := e.Call(context.Background(), CallRequest{
		Code: "svc.data", Service: "svc", Env: "prod", Method: "GET", URL: srv.URL + "/data",
	}); err != nil {
		t.Fatal(err)
	}
	if mints != 2 || gotAuth != "Bearer T0Kxx" {
		t.Fatalf("expected re-mint to fresh token: mints=%d auth=%q", mints, gotAuth)
	}
}

// The agent calls WITHOUT injections; the service's configured auth is applied
// automatically so it never handles a secret.
func TestServiceAuthAutoApplied(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"echo":"` + gotAuth + `"}`)) // echo the credential back
	}))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	e.SetEnv("jira", "prod", []string{host}, policy.Open)
	e.SetAuth("jira", "basic", "me@x.io", "TOKEN")  // human configures once
	e.SetSecret("jira", "prod", "TOKEN", "prod-pw") // value per env

	res, err := e.Call(context.Background(), CallRequest{
		Code: "jira.myself", Service: "jira", Env: "prod", Method: "GET", URL: srv.URL,
		// NO injections — the agent doesn't know or care about the secret
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "allow" {
		t.Fatalf("decision = %s", res.Decision)
	}
	want := "Basic " + base64Of("me@x.io:prod-pw")
	if gotAuth != want {
		t.Fatalf("auto-auth wrong: got %q want %q", gotAuth, want)
	}
	// the server echoed the base64 credential in its body — it must come back masked,
	// not just the raw password.
	if strings.Contains(res.Body, base64Of("me@x.io:prod-pw")) {
		t.Fatalf("basic-auth base64 credential leaked in body: %s", res.Body)
	}
	// the activity records the auto-applied injection symbolically (for export)
	a, _ := e.LatestSuccess("jira.myself")
	if len(a.Injections) != 1 || a.Injections[0].Secret != "TOKEN" {
		t.Fatalf("injection not logged: %+v", a.Injections)
	}
}

// Once the user has set a service's auth, an agent can't choose another way to send
// its secrets (e.g. a different secret into a header of its choosing).
func TestInjectionMustMatchServiceAuth(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	e.SetEnv("s", "dev", []string{host}, policy.Open)
	e.SetAuth("s", "basic", "u", "BASIC")
	e.SetSecret("s", "dev", "BASIC", "pw")
	e.SetSecret("s", "dev", "BEARER", "tok")

	res, _ := e.Call(context.Background(), CallRequest{
		Code: "s.x", Service: "s", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "bearer", Secret: "BEARER"}},
	})
	if res.Decision != "deny" || gotAuth != "" {
		t.Fatalf("an injection other than the service's auth must be refused: %+v sent=%q", res, gotAuth)
	}
	res, _ = e.Call(context.Background(), CallRequest{
		Code: "s.y", Service: "s", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "header", Key: "X-Leak", Secret: "__token"}},
	})
	if res.Decision != "deny" {
		t.Fatalf("a Teapot-minted token must never be agent-placed: %+v", res)
	}
}

func TestEmptyAllowlistBlocksAgent(t *testing.T) {
	e := newEngine(t)
	e.EnsureService("x") // seeds envs with EMPTY allowlists
	res, err := e.Call(context.Background(), CallRequest{
		Code: "x.y", Service: "x", Env: "prod", Method: "GET", URL: "https://whatever.com/",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "setup" || !strings.Contains(res.Message, "isn't set up") {
		t.Fatalf("empty allowlist must block: %+v", res)
	}
}

func TestWrongHostDenied(t *testing.T) {
	e := newEngine(t)
	// Guarded (not open) enforces the allowlist; a read is otherwise allowed by policy.
	e.SetEnv("x", "prod", []string{"api.good.com"}, policy.Guarded)
	res, _ := e.Call(context.Background(), CallRequest{
		Code: "x.y", Service: "x", Env: "prod", Method: "GET", URL: "https://evil.com/",
	})
	if res.Decision != "deny" || !strings.Contains(res.Message, "not allowed") {
		t.Fatalf("off-allowlist host must be denied: %+v", res)
	}
}

// An "open" env trusts the agent to any host — the allowlist is not enforced.
func TestOpenEnvSkipsAllowlist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	e := newEngine(t)
	e.SetEnv("x", "local", []string{"only.other.com"}, policy.Open) // target not on the list
	res, err := e.Call(context.Background(), CallRequest{
		Code: "x.open", Service: "x", Env: "local", Method: "GET", URL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "allow" || res.Status != 200 {
		t.Fatalf("open env should reach any host: %+v", res)
	}
}

func TestPolicyGating(t *testing.T) {
	e := newEngine(t)
	// locked → deny even a read; no send
	e.SetEnv("x", "prod", []string{"api.good.com"}, policy.Locked)
	if r, _ := e.Call(context.Background(), CallRequest{Code: "x.r", Service: "x", Env: "prod", Method: "GET", URL: "https://api.good.com/"}); r.Decision != "deny" {
		t.Fatalf("locked read should deny: %+v", r)
	}
	// guarded write → ask (not sent)
	e.SetEnv("x", "prod", []string{"api.good.com"}, policy.Guarded)
	if r, _ := e.Call(context.Background(), CallRequest{Code: "x.w", Service: "x", Env: "prod", Method: "POST", URL: "https://api.good.com/"}); r.Decision != "ask" {
		t.Fatalf("guarded write should ask: %+v", r)
	}
}

func TestMissingSecretDeniesAndRecordsNeed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	e := newEngine(t)
	e.SetEnv("x", "dev", []string{hostOf(t, srv.URL)}, policy.Open)
	res, err := e.Call(context.Background(), CallRequest{
		Code: "x.y", Service: "x", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "bearer", Secret: "NOPE"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "setup" || !strings.Contains(res.Message, "not set") {
		t.Fatalf("missing secret should deny with guidance, got %+v", res)
	}
	needs := e.Needs()
	if len(needs) != 1 || needs[0].Kind != "secret" || needs[0].Secret != "NOPE" {
		t.Fatalf("expected a secret need, got %+v", needs)
	}
}

func TestHostNeedAndOnNeedCallback(t *testing.T) {
	red := redact.New()
	v, _ := vault.Open(&vault.MemPersister{}, "pw", red)
	var fired []Need
	e := New(Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New(),
		OnNeed: func(n Need) { fired = append(fired, n) }})
	e.EnsureService("x") // seeded envs, empty allowlists
	e.Call(context.Background(), CallRequest{Code: "x.y", Service: "x", Env: "prod", Method: "GET", URL: "https://api.acme.com/v1",
		Injections: []store.Injection{{Mode: "bearer", Secret: "TOK"}}}) // auth known, host not: a host need
	needs := e.Needs()
	if len(needs) != 1 || needs[0].Kind != "host" || needs[0].Host != "api.acme.com" {
		t.Fatalf("expected a host need, got %+v", needs)
	}
	if len(fired) != 1 || fired[0].Kind != "host" {
		t.Fatalf("OnNeed should fire, got %+v", fired)
	}
}

func TestCodeAndURLRequired(t *testing.T) {
	e := newEngine(t)
	if _, err := e.Call(context.Background(), CallRequest{Service: "x", Env: "dev", URL: "https://a/"}); err == nil {
		t.Fatal("missing code should error")
	}
	if _, err := e.Call(context.Background(), CallRequest{Code: "c", Service: "x", Env: "dev"}); err == nil {
		t.Fatal("missing url should error")
	}
}

func TestApprovalFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	e.SetEnv("x", "prod", []string{host}, policy.Ask) // every call asks

	req := CallRequest{Code: "x.write", Service: "x", Env: "prod", Method: "POST", URL: srv.URL}
	// first call → held as pending
	r1, _ := e.Call(context.Background(), req)
	if r1.Decision != "ask" || r1.PendingID == 0 {
		t.Fatalf("first call should be pending-ask: %+v", r1)
	}
	if len(e.Pendings()) != 1 {
		t.Fatalf("want 1 pending, got %d", len(e.Pendings()))
	}
	// deny path
	e.Deny(r1.PendingID)
	if len(e.Pendings()) != 0 {
		t.Fatal("deny should clear the pending")
	}
	// retry → asks again (deny didn't approve)
	r2, _ := e.Call(context.Background(), req)
	if r2.Decision != "ask" {
		t.Fatalf("after deny, retry should ask again: %+v", r2)
	}
	// approve once, then retry → runs once
	e.Approve(r2.PendingID, "once", 0)
	r3, _ := e.Call(context.Background(), req)
	if r3.Decision != "allow" || r3.Status != 200 {
		t.Fatalf("after approve, retry should run: %+v", r3)
	}
	// approval is one-shot: next retry asks again
	r4, _ := e.Call(context.Background(), req)
	if r4.Decision != "ask" {
		t.Fatalf("approval should be one-shot: %+v", r4)
	}
}

func TestDisabledEnvAndSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	e.SetEnv("x", "dev", []string{host}, policy.Open)
	e.SetSecret("x", "dev", "TOK", "v")

	// disable the env → deny
	e.SetEnvEnabled("x", "dev", false)
	r, _ := e.Call(context.Background(), CallRequest{Code: "x.y", Service: "x", Env: "dev", Method: "GET", URL: srv.URL})
	if r.Decision != "deny" || !strings.Contains(r.Message, "disabled") {
		t.Fatalf("disabled env must deny: %+v", r)
	}
	// re-enable → runs
	e.SetEnvEnabled("x", "dev", true)
	r, _ = e.Call(context.Background(), CallRequest{Code: "x.y", Service: "x", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "bearer", Secret: "TOK"}}})
	if r.Decision != "allow" {
		t.Fatalf("enabled env should run: %+v", r)
	}
	// disable the secret → blocked as missing
	e.SetSecretEnabled("x", "dev", "TOK", false)
	r, _ = e.Call(context.Background(), CallRequest{Code: "x.y", Service: "x", Env: "dev", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "bearer", Secret: "TOK"}}})
	if r.Decision != "setup" || !strings.Contains(r.Message, "not set") {
		t.Fatalf("disabled secret must block: %+v", r)
	}
	// reveal returns the value (human console)
	if v, ok := e.RevealSecret("x", "dev", "TOK"); !ok || v != "v" {
		t.Fatalf("reveal = %q,%v", v, ok)
	}
}

func TestRenameAndUnsetSecret(t *testing.T) {
	e := newEngine(t)
	e.SetEnv("x", "dev", []string{"api.x"}, policy.Open)
	e.SetEnv("x", "prod", []string{"api.x"}, policy.Open)
	e.SetAuth("x", "bearer", "", "TOK")
	e.SetSecret("x", "dev", "TOK", "d")
	e.SetSecret("x", "prod", "TOK", "p")

	// rename TOK → API_KEY across envs, and auth follows
	if err := e.RenameSecret("x", "TOK", "API_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.RevealSecret("x", "dev", "TOK"); ok {
		t.Fatal("old name should be gone")
	}
	if v, ok := e.RevealSecret("x", "dev", "API_KEY"); !ok || v != "d" {
		t.Fatalf("renamed value = %q,%v", v, ok)
	}
	if s, _ := e.store.GetService("x"); s.Auth == nil || s.Auth.Secret != "API_KEY" {
		t.Fatalf("auth not updated to new name: %+v", s.Auth)
	}
	// collision rejected
	e.SetSecret("x", "dev", "OTHER", "o")
	if err := e.RenameSecret("x", "API_KEY", "OTHER"); err == nil {
		t.Fatal("rename onto an existing name should error")
	}
	// unset
	if err := e.UnsetSecret("x", "dev", "API_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.RevealSecret("x", "dev", "API_KEY"); ok {
		t.Fatal("unset failed")
	}
}

func TestRemoveHostAndDeleteSecret(t *testing.T) {
	e := newEngine(t)
	e.SetEnv("x", "prod", []string{"a.com", "b.com"}, policy.Open)
	if err := e.RemoveHost("x", "prod", "a.com"); err != nil {
		t.Fatal(err)
	}
	ev, _ := e.store.GetEnv("x", "prod")
	if len(ev.Hosts) != 1 || ev.Hosts[0] != "b.com" {
		t.Fatalf("host not removed: %v", ev.Hosts)
	}
	e.SetSecret("x", "dev", "K", "d")
	e.SetSecret("x", "prod", "K", "p")
	if err := e.DeleteSecret("x", "K"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.RevealSecret("x", "dev", "K"); ok {
		t.Fatal("dev value should be gone")
	}
	if _, ok := e.RevealSecret("x", "prod", "K"); ok {
		t.Fatal("prod value should be gone")
	}
}
