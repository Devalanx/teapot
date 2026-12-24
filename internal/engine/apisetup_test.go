package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
)

// A call to an API Teapot doesn't know waits while the user sets it up in the
// window (host, auth, token), then runs authenticated.
func TestAPISetupWaitsThenRuns(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	e := newEngine(t)
	e.wait = 5 * time.Second
	done := make(chan *CallResult, 1)
	go func() {
		r, _ := e.Call(context.Background(), CallRequest{Code: "x.me", Service: "x", Env: "dev", Method: "GET", URL: srv.URL})
		done <- r
	}()
	waitNeed(t, e)
	if n := e.Needs()[0]; n.Kind != "api" || n.Host != hostOf(t, srv.URL) {
		t.Fatalf("want an api need for the host, got %+v", n)
	}
	if err := e.SetupAPI(APISetup{ForService: "x", ForEnv: "dev", Service: "x", Env: "dev", Host: hostOf(t, srv.URL),
		Mode: "bearer", Secret: "API_TOKEN", Value: "tok123", Access: "guarded"}); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.Decision != "allow" || r.Status != 200 || got != "Bearer tok123" {
			t.Fatalf("call should run authenticated after setup: %+v auth=%q", r, got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("call still waiting after setup")
	}
	if en, _ := e.store.GetEnv("x", "dev"); en.Access != policy.Guarded {
		t.Fatalf("access not applied: %v", en.Access)
	}
}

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
		{"oauth bad client auth", func(s *APISetup) {
			s.Mode, s.Key, s.TokenURL, s.ClientAuth = "oauth2_cc", "cid", "https://login.x/token", "jwt"
		}, "client authentication"},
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

func TestGuessAuth(t *testing.T) {
	cases := []struct {
		r          CallRequest
		host, mode string
		key        string
	}{
		{CallRequest{AuthHint: "header:X-Token"}, "x.io", "header", "X-Token"},
		{CallRequest{Headers: map[string]string{"X-API-Key": ""}}, "x.io", "header", "X-API-Key"},
		{CallRequest{Headers: map[string]string{"Authorization": "Basic"}}, "x.io", "basic", ""},
		{CallRequest{URL: "https://x.io/v1?api_key=&q=1"}, "x.io", "query", "api_key"},
		{CallRequest{URL: "https://gitlab.com/api/v4/user"}, "gitlab.com", "header", "PRIVATE-TOKEN"},
		{CallRequest{URL: "https://sonar.devops.example/api"}, "sonar.devops.example", "basic", ""},
		{CallRequest{URL: "https://unknown.example/"}, "unknown.example", "bearer", ""},
	}
	for _, c := range cases {
		g := guessAuth(c.r, c.host)
		if g.Mode != c.mode || g.Key != c.key || g.From == "" {
			t.Errorf("guessAuth(%+v) = %+v, want %s %s", c.r, g, c.mode, c.key)
		}
	}
}

// The user may set the API up under another name/env than the agent asked for;
// the waiting call follows it and tells the agent.
func TestAPISetupUnderOtherEnv(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.Header.Get("X-API-Key")))
	}))
	defer srv.Close()
	e := newEngine(t)
	e.wait = 5 * time.Second
	done := make(chan *CallResult, 1)
	go func() {
		r, _ := e.Call(context.Background(), CallRequest{Code: "c", Service: "thing", Env: "production", Method: "GET", URL: srv.URL, AuthHint: "header:X-API-Key"})
		done <- r
	}()
	waitNeed(t, e)
	if a := e.Needs()[0].Auth; a == nil || a.Mode != "header" || a.Key != "X-API-Key" {
		t.Fatalf("auth not preselected: %+v", a)
	}
	if err := e.SetupAPI(APISetup{ForService: "thing", ForEnv: "production", Service: "acme", Env: "prod", Host: hostOf(t, srv.URL),
		Mode: "header", Key: "X-API-Key", Secret: "ACME_TOKEN", Value: "k-123456789012", Access: "open"}); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.Decision != "allow" || !strings.Contains(r.Message, `"acme"`) || !strings.Contains(r.Message, `"prod"`) {
		t.Fatalf("call should run under acme/prod and say so: %+v", r)
	}
}
