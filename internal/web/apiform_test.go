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

// The need form posts the waiting call's service/env next to where the user puts
// the API, so the engine can move the call there.
func TestAPIFormCarriesRedirect(t *testing.T) {
	var f apiForm
	if err := json.Unmarshal([]byte(`{"for_service":"thing","for_env":"production","service":"acme","env":"prod","host":"h"}`), &f); err != nil {
		t.Fatal(err)
	}
	if s := f.setup(); s.ForService != "thing" || s.ForEnv != "production" || s.Service != "acme" || s.Env != "prod" {
		t.Fatalf("%+v", s)
	}
}
