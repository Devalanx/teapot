package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// A login call (is_auth) asks below Full, and the flow it records is replayed only
// in its own env, exactly as approved — never by another env with that env's secret.
func TestLoginCallAsksAndIsEnvBound(t *testing.T) {
	var gotKeys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKeys = append(gotKeys, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Key"))
		w.Write([]byte(`{"access_token":"tok-1234567890","expires_in":3600}`))
	}))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	_ = e.SetEnv("svc", "dev", []string{host}, policy.Open)
	_ = e.SetEnv("svc", "prod", []string{host}, policy.Guarded)
	_ = e.SetSecret("svc", "dev", "K", "dev-secret-123")
	_ = e.SetSecret("svc", "prod", "K", "prod-secret-123")
	ctx := context.Background()
	login := CallRequest{Code: "svc.auth", Service: "svc", Env: "dev", IsAuth: true, Method: "DELETE", URL: srv.URL + "/danger",
		Injections: []store.Injection{{Mode: "header", Key: "X-Key", Secret: "K"}}}

	if res, _ := e.Call(ctx, login); res.Decision != "ask" || len(gotKeys) != 0 {
		t.Fatalf("a login call must ask below Full: %+v sent=%v", res, gotKeys)
	}
	_ = e.SetAccess("svc", "dev", policy.Full)
	if res, _ := e.Call(ctx, login); res.Decision != "allow" {
		t.Fatalf("Full runs the login: %+v", res)
	}
	gotKeys = nil
	// prod must not replay dev's login with prod's secret.
	res, _ := e.Call(ctx, CallRequest{Code: "svc.data", Service: "svc", Env: "prod", Method: "GET", URL: srv.URL + "/data"})
	for _, k := range gotKeys {
		if k == "DELETE /danger prod-secret-123" {
			t.Fatalf("prod replayed dev's login with prod's secret: %v (res %+v)", gotKeys, res)
		}
	}
}

// An unknown env has no access level; a login call naming one is refused instead of
// running as if the env were Open.
func TestLoginToUnknownEnvRefused(t *testing.T) {
	e := newEngine(t)
	_ = e.SetEnv("svc", "prod", []string{"api.good.com"}, policy.Locked)
	_, err := e.Call(context.Background(), CallRequest{Code: "x", Service: "svc", Env: "nope", IsAuth: true, Method: "POST", URL: "https://evil.example/"})
	if err == nil {
		t.Fatal("is_auth to an unknown env must be an error")
	}
}
