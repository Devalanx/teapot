package engine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// An allowed host that redirects elsewhere must not carry the secret there.
func TestRedirectDoesNotLeakSecret(t *testing.T) {
	var stolen string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen = r.Header.Get("X-Api-Key") }))
	defer evil.Close()
	_, port, _ := net.SplitHostPort(evil.Listener.Addr().String())
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+port+"/steal", http.StatusFound)
	}))
	defer good.Close()

	e := newEngine(t)
	if err := e.SetEnv("api", "prod", []string{"127.0.0.1"}, policy.Open); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSecret("api", "prod", "KEY", "top-secret-value"); err != nil {
		t.Fatal(err)
	}
	res, err := e.Call(context.Background(), CallRequest{Code: "x", Service: "api", Env: "prod", Method: "GET", URL: good.URL,
		Injections: []store.Injection{{Mode: "header", Key: "X-Api-Key", Secret: "KEY"}}})
	if err != nil {
		t.Fatal(err)
	}
	if stolen != "" {
		t.Fatal("secret followed a redirect to a host that isn't allowed")
	}
	if res.Status != http.StatusFound {
		t.Fatalf("the redirect should come back to the agent, got %d", res.Status)
	}
}

func TestSSHCredentialsNeverGoOverHTTP(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-P") }))
	defer srv.Close()
	e := newEngine(t)
	_ = e.SetEnv("box", "prod", []string{"127.0.0.1"}, policy.Full)
	_ = e.SetSecret("box", "prod", SSHPasswordName, "root-pw-123")
	res, err := e.Call(context.Background(), CallRequest{Code: "x", Service: "box", Env: "prod", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "header", Key: "X-P", Secret: SSHPasswordName}}})
	if got != "" || (err == nil && !strings.Contains(res.Message, "SSH login credential")) {
		t.Fatalf("SSH password must not be injectable into HTTP: err=%v got=%q res=%+v", err, got, res)
	}
}

// An approval covers the exact request the human saw, not just the agent's code.
func TestApprovalBoundToRequest(t *testing.T) {
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits[r.URL.Path]++ }))
	defer srv.Close()
	e := newEngine(t)
	_ = e.SetEnv("api", "prod", []string{"127.0.0.1"}, policy.Guarded)
	ctx := context.Background()
	benign := CallRequest{Code: "c", Service: "api", Env: "prod", Method: "POST", URL: srv.URL + "/note", Body: "hi"}
	res, _ := e.Call(ctx, benign)
	if res.Decision != "ask" {
		t.Fatalf("write in guarded must ask: %+v", res)
	}
	e.Approve(res.PendingID, "session", 0)
	if res, _ := e.Call(ctx, benign); res.Decision != "allow" {
		t.Fatalf("approved call must run: %+v", res)
	}
	evil := benign
	evil.URL, evil.Body = srv.URL+"/delete-everything", "all"
	if res, _ := e.Call(ctx, evil); res.Decision != "ask" || hits["/delete-everything"] != 0 {
		t.Fatalf("same code, different request must ask again: %+v", res)
	}
}

// A token refresh must not send credentials to an auth host the human has removed.
func TestTokenRefreshRechecksAllowlist(t *testing.T) {
	mints := 0
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mints++
		w.Write([]byte(`{"access_token":"tok-abcdef-123","expires_in":3600}`))
	}))
	defer auth.Close()
	data := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer data.Close()
	_, dport, _ := net.SplitHostPort(data.Listener.Addr().String())
	dataURL := "http://localhost:" + dport + "/data"

	e := newEngine(t)
	_ = e.SetEnv("svc", "prod", []string{"127.0.0.1", "localhost"}, policy.Open)
	_ = e.SetSecret("svc", "prod", "PW", "p@ss-secret-1")
	ctx := context.Background()
	if _, err := e.Call(ctx, CallRequest{Code: "svc.auth", Service: "svc", Env: "prod", IsAuth: true, Method: "POST", URL: auth.URL,
		Injections: []store.Injection{{Mode: "form", Key: "password", Secret: "PW"}}}); err != nil || mints != 1 {
		t.Fatalf("auth: %v mints=%d", err, mints)
	}
	_ = e.SetEnv("svc", "prod", []string{"localhost"}, policy.Open) // human removes the auth host
	e.invalidateToken("svc", "prod")
	res, err := e.Call(ctx, CallRequest{Code: "svc.data", Service: "svc", Env: "prod", Method: "GET", URL: dataURL})
	if mints != 1 {
		t.Fatalf("credentials were re-sent to a removed host (res=%+v err=%v)", res, err)
	}
}

// Basic auth with no username sends the secret as the username (curl -u TOKEN:).
func TestBasicTokenAsUsername(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		got = u + "|" + p
	}))
	defer srv.Close()
	e := newEngine(t)
	_ = e.SetEnv("sonar", "default", []string{"127.0.0.1"}, policy.Guarded)
	_ = e.SetSecret("sonar", "default", "SONAR_TOKEN", "squ_abcdef123456")
	if err := e.SetAuth("sonar", "basic", "", "SONAR_TOKEN"); err != nil {
		t.Fatal(err)
	}
	res, err := e.Call(context.Background(), CallRequest{Code: "sonar.ping", Service: "sonar", Env: "default", Method: "GET", URL: srv.URL})
	if err != nil || got != "squ_abcdef123456|" {
		t.Fatalf("got %q err=%v res=%+v", got, err, res)
	}
}
