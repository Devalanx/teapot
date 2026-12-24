package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

func testServer(t *testing.T) (*Server, *httptest.Server, *engine.Engine) {
	t.Helper()
	return testServerWith(t, engine.Config{})
}

// testServerWith is testServer with extra engine settings (e.g. a fake SQL runner).
func testServerWith(t *testing.T, cfg engine.Config) (*Server, *httptest.Server, *engine.Engine) {
	t.Helper()
	red := redact.New()
	v, _ := vault.Open(&vault.MemPersister{}, "pw", red)
	cfg.Store, cfg.Vault, cfg.Redactor, cfg.Executor = store.NewMemory(), v, red, httpexec.New()
	eng := engine.New(cfg)
	s := New(eng)
	ts := httptest.NewServer(s.mux)
	t.Cleanup(ts.Close)
	return s, ts, eng
}

func do(t *testing.T, ts *httptest.Server, token, method, path string, body any) *http.Response {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, ts.URL+path, r)
	if token != "" {
		req.Header.Set("X-Teapot-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestTokenGate(t *testing.T) {
	s, ts, _ := testServer(t)
	if r := do(t, ts, "", "GET", "/api/state", nil); r.StatusCode != 401 {
		t.Fatalf("no token should be 401, got %d", r.StatusCode)
	}
	if r := do(t, ts, "wrong", "GET", "/api/state", nil); r.StatusCode != 401 {
		t.Fatalf("bad token should be 401, got %d", r.StatusCode)
	}
	if r := do(t, ts, s.token, "GET", "/api/state", nil); r.StatusCode != 200 {
		t.Fatalf("good token should be 200, got %d", r.StatusCode)
	}
}

func TestSetSecretAndState(t *testing.T) {
	s, ts, eng := testServer(t)
	eng.SetEnv("jira", "prod", []string{"api.x"}, 0) // open
	r := do(t, ts, s.token, "POST", "/api/secret", map[string]string{"service": "jira", "env": "prod", "name": "TOK", "value": "sekret"})
	if r.StatusCode != 200 {
		t.Fatalf("set secret: %d", r.StatusCode)
	}
	if names := eng.SecretNames("jira", "prod"); len(names) != 1 || names[0] != "TOK" {
		t.Fatalf("secret not stored via API: %v", names)
	}
	// state reflects it, without the value
	r = do(t, ts, s.token, "GET", "/api/state", nil)
	var st stateDTO
	json.NewDecoder(r.Body).Decode(&st)
	raw, _ := json.Marshal(st)
	if !strings.Contains(string(raw), "TOK") {
		t.Fatal("secret name missing from state")
	}
	if strings.Contains(string(raw), "sekret") {
		t.Fatalf("secret VALUE leaked in state: %s", raw)
	}
}

func TestNeedsSurfacedAndClearedOnSet(t *testing.T) {
	s, ts, eng := testServer(t)
	eng.EnsureService("jira")
	// a call with no allowed host records a host need
	eng.Call(context.Background(), engine.CallRequest{Code: "jira.x", Service: "jira", Env: "prod", Method: "GET", URL: "https://api.acme.com/"})

	r := do(t, ts, s.token, "GET", "/api/state", nil)
	var st stateDTO
	json.NewDecoder(r.Body).Decode(&st)
	if len(st.Needs) != 1 || st.Needs[0].Kind != "api" {
		t.Fatalf("api setup need not surfaced: %+v", st.Needs)
	}
	// allowing the host clears needs
	do(t, ts, s.token, "POST", "/api/allow", map[string]string{"service": "jira", "env": "prod", "host": "api.acme.com"})
	if len(eng.Needs()) != 0 {
		t.Fatal("needs not cleared after allow")
	}
}

func TestIndexServedNoToken(t *testing.T) {
	_, ts, _ := testServer(t)
	r, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 {
		t.Fatalf("index should serve: %d", r.StatusCode)
	}
}

func TestApproveAndExportRoutes(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer back.Close()
	s, ts, eng := testServer(t)
	host := strings.TrimPrefix(back.URL, "http://")
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	// a prod ask-env call → pending; it shows up in state
	eng.SetEnv("x", "prod", []string{host}, 2) // policy.Ask
	cr, _ := eng.Call(context.Background(), engine.CallRequest{Code: "x.w", Service: "x", Env: "prod", Method: "POST", URL: back.URL})
	if cr.Decision != "ask" {
		t.Fatalf("want ask, got %+v", cr)
	}
	r := do(t, ts, s.token, "GET", "/api/state", nil)
	var st stateDTO
	json.NewDecoder(r.Body).Decode(&st)
	if len(st.Pendings) != 1 {
		t.Fatalf("pending not surfaced: %+v", st.Pendings)
	}
	// approve → retry runs
	if r := do(t, ts, s.token, "POST", "/api/approve", map[string]int64{"id": st.Pendings[0].ID}); r.StatusCode != 200 {
		t.Fatalf("approve: %d", r.StatusCode)
	}
	r2, _ := eng.Call(context.Background(), engine.CallRequest{Code: "x.w", Service: "x", Env: "prod", Method: "POST", URL: back.URL})
	if r2.Decision != "allow" {
		t.Fatalf("after approve, call should run: %+v", r2)
	}
	// export postman (now has a success for x.w)
	r = do(t, ts, s.token, "GET", "/api/export/postman", nil)
	if r.StatusCode != 200 {
		t.Fatalf("postman export: %d", r.StatusCode)
	}
	body, _ := readAll(r)
	if !strings.Contains(body, "x.w") || strings.Contains(body, "ok") == false && !strings.Contains(body, "schema") {
		t.Fatalf("postman export missing content: %s", body[:min(200, len(body))])
	}
}

func readAll(r *http.Response) (string, error) {
	defer r.Body.Close()
	b := make([]byte, 0, 1024)
	buf := make([]byte, 512)
	for {
		n, err := r.Body.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			return string(b), nil
		}
	}
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestFocusFragment(t *testing.T) {
	got := FocusFragment(engine.Need{Kind: "secret", Service: "jira", Env: "prod", Secret: "API TOKEN"})
	if got != "&focus=secret|jira|prod|API+TOKEN" {
		t.Fatalf("focus fragment = %q", got)
	}
	h := FocusFragment(engine.Need{Kind: "host", Service: "s", Env: "dev", Host: "api.x"})
	if h != "&focus=host|s|dev|api.x" {
		t.Fatalf("host fragment = %q", h)
	}
}

// A launch URL carries a one-time code, never the token; the code works once.
func TestLaunchCodeIsOneTime(t *testing.T) {
	s, ts, eng := testServer(t)
	u := s.LaunchURL()
	if strings.Contains(u, s.Token()) {
		t.Fatal("launch URL must not contain the session token")
	}
	code := u[strings.Index(u, "#c=")+3:]
	r := do(t, ts, "", "POST", "/api/session", map[string]string{"code": code})
	var got map[string]string
	_ = json.NewDecoder(r.Body).Decode(&got)
	if r.StatusCode != 200 || got["token"] != s.Token() {
		t.Fatalf("redeem: %d %v", r.StatusCode, got)
	}
	if r := do(t, ts, "", "POST", "/api/session", map[string]string{"code": code}); r.StatusCode != 401 {
		t.Fatalf("second redeem must fail, got %d", r.StatusCode)
	}
	// no endpoint hands out secret values
	_ = eng.SetSecret("x", "dev", "K", "v-123456")
	r = do(t, ts, s.Token(), "GET", "/api/reveal?service=x&env=dev&name=K", nil)
	if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), "v-123456") {
		t.Fatal("reveal endpoint must be gone")
	}
}

// AC-19 (console): the host key of a server behind a jump host is fetched through
// it, and saving keeps the jump host.
func TestSSHHostKeyThroughJumpHost(t *testing.T) {
	s, ts, e := testServer(t)
	a, tgt := sshtest.New(t, "a-pw", nil), sshtest.New(t, "t-pw", nil)
	if err := e.SetupSSH(engine.SSHSetup{Service: "bastion", Env: "ops", Addr: a.Addr, User: "ops", HostKey: a.HostKey, Password: "a-pw", Access: "ask"}); err != nil {
		t.Fatal(err)
	}
	r := do(t, ts, s.token, "POST", "/api/ssh/hostkey", map[string]any{"addr": tgt.Addr, "via": map[string]string{"service": "bastion", "env": "ops"}})
	if r.StatusCode != 200 {
		b, _ := readAll(r)
		t.Fatalf("status %d: %s", r.StatusCode, b)
	}
	var got struct{ Key string }
	json.NewDecoder(r.Body).Decode(&got)
	if got.Key != tgt.HostKey {
		t.Fatal("got the wrong host key")
	}
	if f := a.Forwarded(); len(f) != 1 || f[0] != tgt.Addr {
		t.Fatalf("not fetched through the jump host: %v", f)
	}
	r = do(t, ts, s.token, "POST", "/api/ssh/setup", map[string]string{"service": "app", "addr": tgt.Addr, "user": "deploy",
		"hostKey": tgt.HostKey, "password": "t-pw", "access": "open", "viaService": "bastion", "viaEnv": "ops"})
	if r.StatusCode != 200 {
		b, _ := readAll(r)
		t.Fatalf("setup status %d: %s", r.StatusCode, b)
	}
	if f := a.Forwarded(); len(f) != 2 {
		t.Fatalf("save must re-check the key through the jump host: %v", f)
	}
	if res, err := e.SSHExec(context.Background(), engine.SSHRequest{Service: "app", Env: "deploy", Command: "id"}); err != nil || res.Stdout != "ran: id\n" {
		t.Fatalf("call through the saved jump host: %+v %v", res, err)
	}
}

// Secret host binding: token-gated, validated, and shown in the state.
func TestSecretHostsEndpoint(t *testing.T) {
	s, ts, eng := testServer(t)
	eng.SetEnv("jira", "prod", []string{"api.x", "up.x"}, 0)
	_ = eng.SetSecret("jira", "prod", "TOK", "sekret")
	body := map[string]any{"service": "jira", "env": "prod", "name": "TOK", "hosts": []string{"api.x"}}
	if r := do(t, ts, "", "POST", "/api/secret-hosts", body); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := do(t, ts, s.token, "POST", "/api/secret-hosts", map[string]any{"service": "jira", "env": "prod", "name": "TOK", "hosts": []string{"evil.x"}}); r.StatusCode != 400 {
		t.Fatalf("a host off the allowlist must be refused: %d", r.StatusCode)
	}
	if r := do(t, ts, s.token, "POST", "/api/secret-hosts", body); r.StatusCode != 200 {
		t.Fatalf("bind: %d", r.StatusCode)
	}
	b, _ := io.ReadAll(do(t, ts, s.token, "GET", "/api/state", nil).Body)
	if !strings.Contains(string(b), `{"name":"TOK","disabled":false,"hosts":["api.x"]}`) || strings.Contains(string(b), "sekret") {
		t.Fatalf("state: %s", b)
	}
}
