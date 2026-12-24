package web

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

type fakeWinRMRunner struct{ cert *x509.Certificate }

func (fakeWinRMRunner) Run(context.Context, winrmexec.Target, string, winrmexec.DialFunc, winrmexec.Request) (winrmexec.Result, error) {
	z := 0
	return winrmexec.Result{Stdout: "corp\\ops\r\nPowerShell 5.1\r\nWindows Server 2022\r\nelevated: True\r\n", ExitCode: &z}, nil
}
func (f fakeWinRMRunner) FetchCert(context.Context, winrmexec.Target, winrmexec.DialFunc) (*x509.Certificate, error) {
	return f.cert, nil
}

// AC-57: check the certificate, test, then save; the state shows the login without the password.
func TestWinRMConsoleEndpoints(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsSrv.Close()
	s, ts, eng := testServerWith(t, engine.Config{WinRM: fakeWinRMRunner{cert: tlsSrv.Certificate()}})
	post := func(path string, body any) (int, map[string]any) {
		resp := do(t, ts, s.token, "POST", path, body)
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	for _, p := range []string{"/api/winrm/cert", "/api/winrm/test", "/api/winrm/setup", "/api/winrm/user-delete"} {
		if resp := do(t, ts, "", "POST", p, map[string]any{}); resp.StatusCode == http.StatusOK {
			t.Fatalf("%s: no token must be refused: %d", p, resp.StatusCode)
		}
	}
	form := map[string]any{"service": "dc1", "host": "dc1.corp.local", "user": `CORP\ops`, "password": "pw-123456", "access": "ask"}
	code, c := post("/api/winrm/cert", form)
	if code != 200 || c["pin"] != dbexec.CertPin(tlsSrv.Certificate()) {
		t.Fatalf("%d %v", code, c)
	}
	form["cert_pin"] = c["pin"]
	if code, v := post("/api/winrm/test", form); code != 200 || !strings.Contains(v["info"].(string), "elevated: True") {
		t.Fatalf("%d %v", code, v)
	}
	if len(eng.Services()) != 0 {
		t.Fatal("test saved something")
	}
	if code, out := post("/api/winrm/setup", form); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	resp := do(t, ts, s.token, "GET", "/api/state", nil)
	raw, _ := json.Marshal(func() any { var v any; _ = json.NewDecoder(resp.Body).Decode(&v); return v }())
	resp.Body.Close()
	if !strings.Contains(string(raw), `"winrm":{`) || !strings.Contains(string(raw), `CORP\\ops`) || strings.Contains(string(raw), "pw-123456") {
		t.Fatalf("state: %s", raw)
	}
	if code, _ := post("/api/winrm/user-delete", map[string]string{"service": "dc1", "env": "CORP.ops"}); code != 200 {
		t.Fatalf("delete: %d", code)
	}
}

// The Windows form carries the UAC and least-rights notes.
func TestWinRMFormNotes(t *testing.T) {
	b, _ := os.ReadFile("assets/index.html")
	for _, want := range []string{"LocalAccountTokenFilterPolicy", "only the rights it needs", "function winrmForm"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("%q missing from the Windows form", want)
		}
	}
}
