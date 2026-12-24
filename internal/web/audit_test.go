package web

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/vault"
)

func TestEnvStopAndAuditExport(t *testing.T) {
	v, _ := vault.Open(&vault.MemPersister{}, "pw", redact.New())
	key, _ := v.DeriveKey("teapot-audit")
	s, ts, eng := testServerWith(t, engine.Config{Audit: audit.Open(filepath.Join(t.TempDir(), "audit.log"), key, v)})

	if r := do(t, ts, "", "GET", "/api/audit/export", nil); r.StatusCode != 401 {
		t.Fatalf("export without token: %d", r.StatusCode)
	}
	if r := do(t, ts, s.token, "POST", "/api/env-stop", map[string]any{"env": "prod", "stopped": true}); r.StatusCode != 200 {
		t.Fatalf("env-stop: %d", r.StatusCode)
	}
	if !eng.GlobalEnvs()[3].Stopped {
		t.Fatalf("prod not stopped: %+v", eng.GlobalEnvs())
	}
	r := do(t, ts, s.token, "GET", "/api/audit/export", nil)
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || !strings.Contains(string(b), `"kind":"env_stop"`) || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("export: %d %q", r.StatusCode, b)
	}
	if r := do(t, ts, s.token, "POST", "/api/env-stop", map[string]any{"env": "nope", "stopped": true}); r.StatusCode == 200 {
		t.Fatal("unknown env should fail")
	}
}
