package web

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/engine"
)

// fakeSQLRunner stands in for the database drivers.
type fakeSQLRunner struct{ version string }

func (fakeSQLRunner) Exec(context.Context, dbexec.Target, dbexec.Auth, dbexec.DialFunc, dbexec.Request) (dbexec.Result, error) {
	return dbexec.Result{}, nil
}
func (fakeSQLRunner) FetchCert(context.Context, dbexec.Target, dbexec.DialFunc) (*x509.Certificate, error) {
	return nil, errors.New("no TLS here")
}
func (f fakeSQLRunner) Version(context.Context, dbexec.Target, dbexec.Auth, dbexec.DialFunc) (string, error) {
	return f.version, nil
}

// AC-54, AC-57: parse a URL, test, then save; the state shows the login without secrets.
func TestSQLConsoleEndpoints(t *testing.T) {
	s, ts, eng := testServerWith(t, engine.Config{SQL: fakeSQLRunner{version: "PostgreSQL 17"}})
	post := func(path string, body any) (int, map[string]any) {
		resp := do(t, ts, s.token, "POST", path, body) // guarded endpoints need the session token
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if resp := do(t, ts, "", "POST", "/api/sql/test", map[string]any{}); resp.StatusCode == http.StatusOK {
		t.Fatalf("no token must be refused: %d", resp.StatusCode)
	}
	code, u := post("/api/sql/parse-url", map[string]string{"url": "postgres://app:pw-123456@localhost:5432/shop?sslmode=disable"})
	if code != 200 || u["host"] != "localhost" || u["password"] != "pw-123456" || u["engine"] != "postgres" {
		t.Fatalf("%d %v", code, u)
	}
	form := map[string]any{"service": "shop", "engine": "postgres", "host": "localhost", "port": 5432, "database": "shop",
		"user": "app", "password": "pw-123456", "tls": "disable", "access": "open"}
	if code, v := post("/api/sql/test", form); code != 200 || v["version"] != "PostgreSQL 17" {
		t.Fatalf("%d %v", code, v)
	}
	if len(eng.Services()) != 0 { // the store started empty: Test connection must not create anything
		t.Fatal("test saved something")
	}
	if code, out := post("/api/sql/setup", form); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	resp := do(t, ts, s.token, "GET", "/api/state", nil)
	raw, _ := json.Marshal(func() any { var v any; _ = json.NewDecoder(resp.Body).Decode(&v); return v }())
	resp.Body.Close()
	if !strings.Contains(string(raw), `"engine":"postgres"`) || !strings.Contains(string(raw), `"user":"app"`) || strings.Contains(string(raw), "pw-123456") {
		t.Fatalf("state: %s", raw)
	}
	if code, _ := post("/api/sql/user-delete", map[string]string{"service": "shop", "env": "app"}); code != 200 {
		t.Fatalf("delete: %d", code)
	}
}

// AC-35: the setup form carries the least-privilege note.
func TestSetupFormLeastPrivilegeNote(t *testing.T) {
	b, _ := os.ReadFile("assets/index.html")
	if !strings.Contains(string(b), "db_datareader") || !strings.Contains(string(b), "read-only role") {
		t.Fatal("least-privilege note missing from the SQL form")
	}
}
