package engine

import (
	"context"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// bindServer is one test server reachable as 127.0.0.1 and as localhost: two
// hosts of the same env, so a binding can tell them apart.
func bindServer(t *testing.T) (*httptest.Server, *atomic.Int32, string) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(counting(&n))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return srv, &n, port
}

func bearerEnv(t *testing.T, e *Engine) {
	t.Helper()
	apiEnv(t, e, "x", "dev", []string{"127.0.0.1", "localhost"}, policy.Open,
		&store.Injection{Mode: "bearer", Secret: "API_TOKEN"}, nil)
	if err := e.SetSecret("x", "dev", "API_TOKEN", "tok-bound-1"); err != nil {
		t.Fatal(err)
	}
}

// A bound secret goes only to its hosts; an env-allowed but unbound host is refused.
func TestBoundSecretOnlyToItsHosts(t *testing.T) {
	_, n, port := bindServer(t)
	e := newEngine(t)
	bearerEnv(t, e)
	if err := e.SetSecretHosts("x", "dev", "API_TOKEN", []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	r := apiCall(t, e, CallRequest{Service: "x", Env: "dev", URL: "http://localhost:" + port + "/"})
	if r.Decision != "deny" || !strings.Contains(r.Message, `secret "API_TOKEN"`) || !strings.Contains(r.Message, `"localhost"`) || n.Load() != 0 {
		t.Fatalf("unbound host must be refused, naming secret and host: %+v (hits %d)", r, n.Load())
	}
	if r := apiCall(t, e, CallRequest{Service: "x", Env: "dev", URL: "http://127.0.0.1:" + port + "/"}); r.Status != 200 {
		t.Fatalf("bound host must be allowed: %+v", r)
	}
}

// A secret without a binding keeps going to any allowed host.
func TestUnboundSecretUnchanged(t *testing.T) {
	_, _, port := bindServer(t)
	e := newEngine(t)
	bearerEnv(t, e)
	for _, h := range []string{"127.0.0.1", "localhost"} {
		if r := apiCall(t, e, CallRequest{Service: "x", Env: "dev", URL: "http://" + h + ":" + port + "/"}); r.Status != 200 {
			t.Fatalf("%s: %+v", h, r)
		}
	}
}

// A token refresh replays the login with its secrets: the binding holds there too.
func TestBindingAppliesToTokenRefresh(t *testing.T) {
	_, n, port := bindServer(t)
	e := newEngine(t)
	apiEnv(t, e, "x", "dev", []string{"127.0.0.1", "localhost"}, policy.Open, nil, nil)
	_ = e.SetSecret("x", "dev", "PW", "pw-value")
	_ = e.SetSecretHosts("x", "dev", "PW", []string{"127.0.0.1"})
	flow := &store.AuthFlow{Code: "x.login", Env: "dev", Method: "POST", URL: "http://localhost:" + port + "/login",
		Injections: []store.Injection{{Mode: "form", Key: "password", Secret: "PW"}}}
	if err := e.ensureToken(context.Background(), "x", "dev", flow); err == nil || !strings.Contains(err.Error(), "bound") || n.Load() != 0 {
		t.Fatalf("refresh must obey the binding: %v (hits %d)", err, n.Load())
	}
}

// Setup binds the auth secret to the host typed; an OAuth2 client secret to the
// token URL's host, and the minted token still reaches the API host.
func TestSetupBindsSecrets(t *testing.T) {
	e := newEngine(t)
	if err := e.SetupAPI(APISetup{Service: "x", Env: "dev", Host: "api.x", Mode: "bearer", Value: "tok"}); err != nil {
		t.Fatal(err)
	}
	if en, _ := e.store.GetEnv("x", "dev"); !slices.Equal(en.SecretHosts["API_TOKEN"], []string{"api.x"}) {
		t.Fatalf("binding %v", en.SecretHosts)
	}

	o := newOAuthAPI(t)
	_, port, _ := net.SplitHostPort(o.Listener.Addr().String())
	if err := e.SetupAPI(APISetup{Service: "pay", Env: "prod", Host: "127.0.0.1", Mode: "oauth2_cc", Key: "cid",
		TokenURL: "http://localhost:" + port + "/token", Value: "s3cr3t-value", Access: "open"}); err != nil {
		t.Fatal(err)
	}
	if en, _ := e.store.GetEnv("pay", "prod"); !slices.Equal(en.SecretHosts[OAuthSecretName], []string{"localhost"}) {
		t.Fatalf("client secret binding %v", en.SecretHosts)
	}
	if r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"}); r.Status != 200 || o.tokens.Load() != 1 {
		t.Fatalf("%+v tokens %d", r, o.tokens.Load())
	}
	// Bound elsewhere, the client secret never reaches the token URL.
	_ = e.store.SetSecretHosts("pay", "prod", OAuthSecretName, []string{"127.0.0.1"})
	e.invalidateClientToken("pay", "prod")
	if r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"}); r.Decision != "deny" || o.tokens.Load() != 1 {
		t.Fatalf("%+v tokens %d", r, o.tokens.Load())
	}
}

// An existing, unbound secret kept by an edit isn't bound behind the user's back.
func TestSetupKeepsExistingUnbound(t *testing.T) {
	e := newEngine(t)
	bearerEnv(t, e)
	if err := e.SetupAPIWith(APISetup{Service: "x", Env: "dev", Host: "127.0.0.1", Mode: "bearer"}); err != nil {
		t.Fatal(err)
	}
	if en, _ := e.store.GetEnv("x", "dev"); en.SecretHosts != nil {
		t.Fatalf("kept secret got bound: %v", en.SecretHosts)
	}
}

// Rename carries the binding; unset and delete drop it.
func TestBindingFollowsRenameAndDelete(t *testing.T) {
	e := newEngine(t)
	bearerEnv(t, e)
	_ = e.SetSecretHosts("x", "dev", "API_TOKEN", []string{"localhost"})
	if err := e.RenameSecret("x", "API_TOKEN", "TOK2"); err != nil {
		t.Fatal(err)
	}
	en, _ := e.store.GetEnv("x", "dev")
	if _, old := en.SecretHosts["API_TOKEN"]; old || !slices.Equal(en.SecretHosts["TOK2"], []string{"localhost"}) {
		t.Fatalf("after rename %v", en.SecretHosts)
	}
	_ = e.DeleteSecret("x", "TOK2")
	if en, _ := e.store.GetEnv("x", "dev"); en.SecretHosts != nil {
		t.Fatalf("after delete %v", en.SecretHosts)
	}
	_ = e.SetSecret("x", "dev", "T3", "v")
	_ = e.SetSecretHosts("x", "dev", "T3", []string{"localhost"})
	_ = e.UnsetSecret("x", "dev", "T3")
	if en, _ := e.store.GetEnv("x", "dev"); en.SecretHosts != nil {
		t.Fatalf("after unset %v", en.SecretHosts)
	}
}

// Binding is to allowed hosts only, and never for Teapot-minted tokens.
func TestSetSecretHostsRefuses(t *testing.T) {
	e := newEngine(t)
	bearerEnv(t, e)
	for _, c := range []struct{ name, host, want string }{
		{"API_TOKEN", "evil.example", "allow it first"},
		{"API_TOKEN", "<b>", "invalid host"},
		{authTokenName, "localhost", "minted"},
	} {
		if err := e.SetSecretHosts("x", "dev", c.name, []string{c.host}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s→%s: %v", c.name, c.host, err)
		}
	}
}
