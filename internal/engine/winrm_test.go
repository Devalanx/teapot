package engine

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

type fakeWinRMCall struct {
	T  winrmexec.Target
	PW string
	R  winrmexec.Request
}

type fakeWinRM struct {
	mu     sync.Mutex
	calls  []fakeWinRMCall
	result winrmexec.Result
	err    error
	cert   *x509.Certificate
	onRun  func(dial winrmexec.DialFunc) error
}

func (f *fakeWinRM) Run(ctx context.Context, t winrmexec.Target, pw string, dial winrmexec.DialFunc, r winrmexec.Request) (winrmexec.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeWinRMCall{t, pw, r})
	f.mu.Unlock()
	if f.onRun != nil {
		if err := f.onRun(dial); err != nil {
			return winrmexec.Result{}, err
		}
	}
	return f.result, f.err
}

func (f *fakeWinRM) FetchCert(context.Context, winrmexec.Target, winrmexec.DialFunc) (*x509.Certificate, error) {
	if f.cert == nil {
		return nil, errors.New("no TLS here")
	}
	return f.cert, nil
}

func (f *fakeWinRM) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

var testPin = strings.Repeat("ab", 32)

func zero() *int { z := 0; return &z }

// winrmEngine has one Windows login: service win, env admin, CORP\admin over HTTPS.
func winrmEngine(t *testing.T, access string) (*Engine, *fakeWinRM) {
	t.Helper()
	red := redact.New()
	v, err := vault.Open(&vault.MemPersister{}, "pw", red)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeWinRM{result: winrmexec.Result{Stdout: "ok\r\n", ExitCode: zero()}}
	e := New(Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New(), WinRM: f})
	if err := e.SetupWinRM(WinRMSetup{Service: "win", Env: "admin", Host: "win.test", User: `CORP\admin`,
		Password: "win-pass-123", CertPin: testPin, Access: access}); err != nil {
		t.Fatal(err)
	}
	return e, f
}

func winrmRun(t *testing.T, e *Engine, r WinRMRequest) *WinRMResult {
	t.Helper()
	if r.Service == "" && r.Host == "" {
		r.Service = "win"
	}
	res, err := e.WinRMExec(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestServiceKindWinRM(t *testing.T) {
	e, _ := winrmEngine(t, "ask")
	s, _ := e.store.GetService("win")
	if k, d, _ := e.ServiceKind(s); k != KindWinRM || d != `CORP\admin@win.test:5986` {
		t.Fatalf("%s %s", k, d)
	}
}

// AC-43
func TestWinRMScriptRequired(t *testing.T) {
	e, f := winrmEngine(t, "open")
	for _, s := range []string{"", "   "} {
		if _, err := e.WinRMExec(context.Background(), WinRMRequest{Service: "win", Script: s}); err == nil || err.Error() != "script is required" {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if f.n() != 0 {
		t.Fatal("nothing may run")
	}
}

// AC-3, AC-4
func TestWinRMLockedAndDisabled(t *testing.T) {
	e, f := winrmEngine(t, "locked")
	if r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"}); r.Decision != "deny" || !strings.Contains(r.Message, "forbids this") {
		t.Fatalf("%+v", r)
	}
	_ = e.SetAccess("win", "admin", policy.Open)
	_ = e.SetEnvEnabled("win", "admin", false)
	if r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"}); r.Decision != "deny" || !strings.Contains(r.Message, "is disabled") {
		t.Fatalf("%+v", r)
	}
	acts := e.store.ListActivity(store.ActivityFilter{Service: "win", Limit: 10})
	if f.n() != 0 || len(acts) != 2 || acts[0].Method != "WINRM" {
		t.Fatalf("ran %d, activity %+v", f.n(), acts)
	}
}

// AC-5
func TestWinRMGuardedReadRuns(t *testing.T) {
	e, f := winrmEngine(t, "guarded")
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Service | Sort-Object Status"})
	if r.Decision != "allow" || r.Stdout != "ok\r\n" || r.ExitCode == nil || *r.ExitCode != 0 || !r.Untrusted || f.n() != 1 {
		t.Fatalf("%+v", r)
	}
	c := f.calls[0]
	if c.PW != "win-pass-123" || c.T.User != `CORP\admin` || c.T.Addr != "win.test:5986" || c.T.Pin != testPin || c.T.HTTP ||
		c.R.Timeout != 60*time.Second || c.R.MaxBytes != 1<<20 {
		t.Fatalf("%+v", c)
	}
	if a := e.store.ListActivity(store.ActivityFilter{Service: "win", Limit: 1})[0]; !a.Success || a.Method != "WINRM" {
		t.Fatalf("%+v", a)
	}
}

// AC-6
func TestWinRMGuardedWriteAsks(t *testing.T) {
	e, f := winrmEngine(t, "guarded")
	r := winrmRun(t, e, WinRMRequest{Script: "Restart-Service Spooler"})
	again := winrmRun(t, e, WinRMRequest{Script: "Restart-Service Spooler"})
	p := e.Pendings()
	if r.Decision != "ask" || len(p) != 1 || p[0].Method != "WINRM" || again.PendingID != r.PendingID || f.n() != 0 {
		t.Fatalf("%+v %+v", r, p)
	}
}

// AC-46a: stdin a script doesn't read reaches the runner exactly, unclassified as code.
func TestWinRMStdinIsNotClassified(t *testing.T) {
	e, f := winrmEngine(t, "guarded")
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date", Stdin: "Remove-Item -Recurse C:\\x"})
	if r.Decision != "allow" || f.n() != 1 || f.calls[0].R.Stdin != "Remove-Item -Recurse C:\\x" || f.calls[0].R.Script != "Get-Date" {
		t.Fatalf("%+v", r)
	}
}

// Stdin can't pick a read's target or carry code past the classifier.
func TestWinRMStdinClassified(t *testing.T) {
	ep := Endpoint{Config: map[string]string{}}
	for _, c := range []struct {
		script, stdin string
		eff           policy.Effect
		creds         bool
	}{
		{`Get-Content -Path $TeapotStdin`, `C:\Windows\Panther\unattend.xml`, policy.Write, true},
		{`Get-Content -Path $TeapotStdin`, `C:\logs\app.log`, policy.Write, true},
		{`Get-Variable Teapot* -ValueOnly | Get-Content`, `C:\x`, policy.Write, true},
		{`Invoke-Expression $TeapotStdin`, `Restart-Service x`, policy.Delete, true},
		{`iex $TeapotStdin`, `Get-Date`, policy.Delete, true},
		{`& ([scriptblock]::Create($TeapotStdin))`, `Get-Date`, policy.Delete, true},
		{`$TeapotStdin | powershell -`, `Get-Date`, policy.Delete, true},
		{`$TeapotStdin | cmd`, `dir`, policy.Delete, true},
		{`Get-Date`, `Remove-Item -Recurse C:\data`, policy.Read, false}, // data the script never runs
		{`Get-Date`, `C:\Windows\Panther\unattend.xml`, policy.Read, true},
		{`Get-Date`, `plain data`, policy.Read, false},
		{`Get-Content $TeapotStdin`, ``, policy.Read, false},
	} {
		cl, err := winrmConnector{}.Classify(ep, ConnRequest{Text: c.script, Stdin: c.stdin})
		if err != nil || cl.Effect != c.eff || cl.TouchesCreds != c.creds {
			t.Errorf("%q / %q: got %v creds=%v %v, want %v creds=%v", c.script, c.stdin, cl.Effect, cl.TouchesCreds, err, c.eff, c.creds)
		}
	}
	// End to end: "open" no longer runs a delete smuggled through stdin.
	e, f := winrmEngine(t, "open")
	if r := winrmRun(t, e, WinRMRequest{Script: "Invoke-Expression $TeapotStdin", Stdin: `Remove-Item -Recurse C:\data`}); r.Decision != "ask" || f.n() != 0 {
		t.Fatalf("%+v", r)
	}
}

// A script holding "\nstdin: …" is not the same request as script + stdin.
func TestWinRMCodeUnambiguous(t *testing.T) {
	e, _ := winrmEngine(t, "ask")
	a := e.winrmCode(WinRMRequest{Script: "Restart-Service a\nstdin: b"})
	b := e.winrmCode(WinRMRequest{Script: "Restart-Service a", Stdin: "b"})
	c := e.winrmCode(WinRMRequest{Script: "Restart-Service a\nstdin: b", Stdin: "c"})
	d := e.winrmCode(WinRMRequest{Script: "Restart-Service a", Stdin: "b\nstdin: c"})
	if a == b || c == d || !strings.Contains(b, "Restart-Service a") || !strings.Contains(b, "stdin: b") {
		t.Fatalf("%q %q %q %q", a, b, c, d)
	}
	r := winrmRun(t, e, WinRMRequest{Script: "Restart-Service a", Stdin: "b"})
	e.Approve(r.PendingID, "session", 0)
	if r := winrmRun(t, e, WinRMRequest{Script: "Restart-Service a\nstdin: b"}); r.Decision != "ask" {
		t.Fatal("approval for script+stdin covered a different script")
	}
}

// AC-46
func TestWinRMSecretInScriptRefused(t *testing.T) {
	e, f := winrmEngine(t, "full")
	_, err := e.WinRMExec(context.Background(), WinRMRequest{Service: "win", Script: "Set-Secret {{secret.PIN}}"})
	if err == nil || !strings.Contains(err.Error(), "secret references are only allowed in stdin") || f.n() != 0 {
		t.Fatalf("%v", err)
	}
}

// AC-7, AC-8, AC-46: a secret in stdin asks even at full, then is resolved; logs keep the template.
func TestWinRMStdinSecretAsksAndResolves(t *testing.T) {
	e, f := winrmEngine(t, "full")
	_ = e.SetSecret("win", "admin", "PIN", "4242")
	req := WinRMRequest{Script: "Set-Thing -Value $TeapotStdin", Stdin: "{{secret.PIN}}"}
	r := winrmRun(t, e, req)
	if r.Decision != "ask" || !e.Approve(r.PendingID, "once", 0) {
		t.Fatalf("%+v", r)
	}
	if r = winrmRun(t, e, req); r.Decision != "allow" || f.calls[0].R.Stdin != "4242" {
		t.Fatalf("%+v", r)
	}
	a := e.store.ListActivity(store.ActivityFilter{Service: "win", Limit: 1})[0]
	if strings.Contains(a.Code, "4242") || !strings.Contains(a.Code, "{{secret.PIN}}") {
		t.Fatalf("code %q", a.Code)
	}
}

// AC-10, AC-11: approval covers this exact script and stdin only.
func TestWinRMApprovalIsExact(t *testing.T) {
	e, f := winrmEngine(t, "ask")
	req := WinRMRequest{Script: "Restart-Service Spooler", Stdin: "a"}
	r := winrmRun(t, e, req)
	e.Approve(r.PendingID, "once", 0)
	if r := winrmRun(t, e, req); r.Decision != "allow" {
		t.Fatalf("%+v", r)
	}
	if r := winrmRun(t, e, req); r.Decision != "ask" {
		t.Fatal("once means once")
	}
	r = winrmRun(t, e, req)
	e.Approve(r.PendingID, "session", 0)
	if r := winrmRun(t, e, WinRMRequest{Script: "Restart-Service Spooler", Stdin: "b"}); r.Decision != "ask" {
		t.Fatal("other stdin is another request")
	}
	if f.n() != 1 {
		t.Fatalf("runs %d", f.n())
	}
}

// Connector rows are not HTTP rows (plan 3 decision 9d).
func TestWinRMRowsAreNotHTTP(t *testing.T) {
	e, _ := winrmEngine(t, "ask")
	r := winrmRun(t, e, WinRMRequest{Script: "Restart-Service Spooler"})
	e.Approve(r.PendingID, "session", 0)
	if h := e.ApprovalHistory("win"); len(h) == 0 || h[0].Kind != "winrm" || !strings.Contains(h[0].Action, "Restart-Service Spooler") {
		t.Fatalf("%+v", h)
	}
	r = winrmRun(t, e, WinRMRequest{Script: "Restart-Service Spooler"})
	for _, a := range e.Canonical() {
		if a.Method == "WINRM" {
			t.Fatal("WinRM row exported as an API")
		}
	}
	if _, err := e.RunActivity(context.Background(), r.ActivityID); err == nil || !strings.Contains(err.Error(), "WINRM call") {
		t.Fatalf("%v", err)
	}
}

// AC-12
func TestWinRMMissingPasswordOpensNeed(t *testing.T) {
	e, f := winrmEngine(t, "open")
	_ = e.vault.Delete("win", "admin", WinRMPasswordName)
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "WINRM_PASSWORD") || f.n() != 0 {
		t.Fatalf("%+v", r)
	}
	if n := e.Needs(); len(n) != 1 || n[0].Kind != "secret" || n[0].Secret != WinRMPasswordName {
		t.Fatalf("%+v", n)
	}
}

// AC-13
func TestWinRMDeclinedNeed(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	_ = e.vault.Delete("win", "admin", WinRMPasswordName)
	winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	e.DeclineNeed(e.Needs()[0])
	if r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"}); r.Decision != "deny" || !strings.Contains(r.Message, "declined") {
		t.Fatalf("%+v", r)
	}
}

// AC-14
func TestWinRMOutputMasked(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.result = winrmexec.Result{Stdout: "pw is win-pass-123", Stderr: "again win-pass-123", ExitCode: zero()}
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if strings.Contains(r.Stdout+r.Stderr, "win-pass-123") || !strings.Contains(r.Stdout, "[REDACTED]") {
		t.Fatalf("%+v", r)
	}
	if a := e.store.ListActivity(store.ActivityFilter{Service: "win", Limit: 1})[0]; strings.Contains(a.RespBody, "win-pass-123") {
		t.Fatal("log not masked")
	}
}

// AC-15
func TestWinRMPEMCaptured(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.result = winrmexec.Result{Stdout: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", ExitCode: zero()}
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if len(r.Captured) != 1 || r.Captured[0] != "CAPTURED_1" || strings.Contains(r.Stdout, "AAAA") {
		t.Fatalf("%+v", r)
	}
}

// AC-17
func TestWinRMLongOutputPaged(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.result = winrmexec.Result{Stdout: strings.Repeat("x", 20000), ExitCode: zero()}
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if r.StdoutHandle == "" || len(r.Stdout) >= 20000 || !strings.Contains(r.Message, "result_read") {
		t.Fatalf("handle %q len %d", r.StdoutHandle, len(r.Stdout))
	}
	var all strings.Builder
	for off := 0; ; {
		p, err := e.ReadResult(r.StdoutHandle, off, 0)
		if err != nil {
			t.Fatal(err)
		}
		all.WriteString(p.Data)
		if p.EOF {
			break
		}
		off = p.NextOffset
	}
	if all.Len() != 20000 {
		t.Fatalf("read %d", all.Len())
	}
}

// AC-47
func TestWinRMCredentialScriptsAsk(t *testing.T) {
	e, f := winrmEngine(t, "open")
	for _, s := range []string{`Get-Item HKLM:\SAM`, `cmdkey /list`, `Get-Credential`} {
		if r := winrmRun(t, e, WinRMRequest{Script: s}); r.Decision != "ask" {
			t.Fatalf("%q: %+v", s, r)
		}
	}
	if f.n() != 0 {
		t.Fatal("nothing may run")
	}
}

// AC-48
func TestWinRMTimeoutMessages(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.err = winrmexec.ErrTimedOut
	w := winrmRun(t, e, WinRMRequest{Script: "Restart-Service Spooler", Timeout: 900 * time.Second})
	if w.Decision != "allow" || !strings.Contains(w.Message, "timed out after 300s — the remote shell was closed") ||
		!strings.Contains(w.Message, "outcome unknown, check before retrying") {
		t.Fatalf("%+v", w)
	}
	if f.calls[0].R.Timeout != 5*time.Minute {
		t.Fatalf("cap: %v", f.calls[0].R.Timeout)
	}
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if !strings.Contains(r.Message, "timed out after 60s") || strings.Contains(r.Message, "outcome unknown") {
		t.Fatalf("%+v", r)
	}
}

// AC-44
func TestWinRMCertChangedMessage(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.err = &winrmexec.ConnError{Err: fmt.Errorf("%w: pinned abab…, server sent 0000…", dbexec.ErrCertChanged)}
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if r.Decision != "allow" || !strings.HasPrefix(r.Message, "connection failed: ") || !strings.Contains(r.Message, "certificate CHANGED") ||
		!strings.Contains(r.Message, "Do not retry") {
		t.Fatalf("%+v", r)
	}
}

// Dependency down / login refused
func TestWinRMConnectionFailed(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.err = &winrmexec.ConnError{Err: errors.New("http error 401: ")}
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if !strings.HasPrefix(r.Message, "connection failed: http error 401") || !strings.Contains(r.Message, "refused the login") {
		t.Fatalf("%+v", r)
	}
	if a := e.store.ListActivity(store.ActivityFilter{Service: "win", Limit: 1})[0]; a.Success {
		t.Fatal("a failed call is not a success")
	}
	f.err = errors.New("http error 500: The pipeline has been stopped")
	if r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"}); !strings.HasPrefix(r.Message, "winrm error: ") {
		t.Fatalf("%+v", r)
	}
}

// AC-45 at call time: a jump host removed after setup.
func TestWinRMHTTPWithoutViaDenied(t *testing.T) {
	e, f := winrmEngine(t, "open")
	en, _ := e.store.GetEnv("win", "admin")
	en.WinRM.HTTP, en.WinRM.CertPin, en.WinRM.Via = true, "", nil
	_ = e.store.UpsertEnv("win", en)
	r := winrmRun(t, e, WinRMRequest{Script: "Get-Date"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "WinRM over HTTP is only allowed through a tunnel") || f.n() != 0 {
		t.Fatalf("%+v", r)
	}
}

// Need pre-filled (AC-58's twin): an unknown user, and an unknown host.
func TestWinRMSetupNeedPrefilled(t *testing.T) {
	e, f := winrmEngine(t, "open")
	r := winrmRun(t, e, WinRMRequest{User: "svc_ro", Script: "Get-Date"})
	n := e.Needs()
	if r.Decision != "setup" || len(n) != 1 || n[0].Kind != "winrm" || n[0].Host != "win.test:5986" || n[0].User != "svc_ro" || f.n() != 0 {
		t.Fatalf("%+v %+v", r, n)
	}
	if _, err := e.WinRMExec(context.Background(), WinRMRequest{Host: "admin:pw@other.test", Script: "Get-Date"}); err == nil {
		t.Fatal("a password in host must be refused")
	}
	winrmRun(t, e, WinRMRequest{Host: "ops@corp.local@other.test:5999", Script: "Get-Date"})
	var found bool
	for _, x := range e.Needs() {
		found = found || (x.Service == "other.test" && x.Host == "other.test:5999" && x.User == "ops@corp.local")
	}
	if !found {
		t.Fatalf("%+v", e.Needs())
	}
	// The user matches case-insensitively (Windows names).
	if r := winrmRun(t, e, WinRMRequest{User: `corp\ADMIN`, Script: "Get-Date"}); r.Decision != "allow" || r.Env != "admin" {
		t.Fatalf("%+v", r)
	}
}

func TestWinRMHostParsing(t *testing.T) {
	for in, want := range map[string][3]string{
		"win.test":                {"", "win.test", "5986"},
		`CORP\a@win.test:5985`:    {`CORP\a`, "win.test", "5985"},
		"a@corp.local@[::1]:5986": {"a@corp.local", "::1", "5986"},
	} {
		u, h, p, err := splitWinRMHost(in)
		if err != nil || [3]string{u, h, p} != want {
			t.Errorf("%q: %q %q %q %v", in, u, h, p, err)
		}
	}
	for _, bad := range []string{"https://win.test", "a:pw@win.test", "bad host!"} {
		if _, _, _, err := splitWinRMHost(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// AC-19, AC-23c: through a jump host, the runner's dialer reaches only the endpoint.
func TestWinRMThroughJumpHost(t *testing.T) {
	e, f := winrmEngine(t, "open")
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0") // the "Windows server": echoes
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = io.Copy(c, c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := e.SetupWinRM(WinRMSetup{Service: "win2", Env: "admin", Host: "127.0.0.1", Port: p, HTTP: true, User: "admin",
		Password: "pw", Access: "open", ViaService: "bastion", ViaEnv: "ops"}); err != nil {
		t.Fatal(err)
	}
	f.onRun = func(dial winrmexec.DialFunc) error {
		if _, err := dial(context.Background(), "tcp", "10.9.9.9:5985"); err == nil || !strings.Contains(err.Error(), "address not allowed") {
			return fmt.Errorf("other address must be refused: %v", err)
		}
		c, err := dial(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		_, _ = c.Write([]byte("ping"))
		b := make([]byte, 4)
		_, err = io.ReadFull(c, b)
		return err
	}
	if r := winrmRun(t, e, WinRMRequest{Service: "win2", Script: "Get-Date"}); r.Decision != "allow" || r.Message != "" {
		t.Fatalf("%+v", r)
	}
	if fw := hop.Forwarded(); len(fw) != 1 || fw[0] != ln.Addr().String() {
		t.Fatalf("forwarded %v", fw)
	}
}

// AC-23, AC-23a, AC-23b for WinRM.
func TestWinRMThroughHopRules(t *testing.T) {
	e, f := winrmEngine(t, "open")
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupWinRM(WinRMSetup{Service: "win2", Env: "admin", Host: "10.0.0.5", HTTP: true, User: "admin",
		Password: "pw", Access: "open", ViaService: "bastion", ViaEnv: "ops"}); err != nil {
		t.Fatal(err)
	}
	if r := winrmRun(t, e, WinRMRequest{Service: "win2", Script: "Get-Date"}); r.Decision != "allow" || len(e.Pendings()) != 0 {
		t.Fatalf("ask-level hop must not ask (AC-23b): %+v", r)
	}
	_ = e.SetAccess("bastion", "ops", policy.Locked)
	if r := winrmRun(t, e, WinRMRequest{Service: "win2", Script: "Get-Date"}); r.Decision != "deny" || !strings.Contains(r.Message, "jump host bastion/ops is locked") {
		t.Fatalf("AC-23: %+v", r)
	}
	_ = e.SetAccess("bastion", "ops", policy.Ask)
	_ = e.vault.Delete("bastion", "ops", SSHPasswordName)
	r := winrmRun(t, e, WinRMRequest{Service: "win2", Script: "Get-Date"})
	n := e.Needs()
	if r.Decision != "deny" || len(n) == 0 || n[0].Service != "bastion" || n[0].Kind != "secret" {
		t.Fatalf("AC-23a: %+v %+v", r, n)
	}
	if f.n() != 1 {
		t.Fatalf("only the first call may run, ran %d", f.n())
	}
	if u := e.viaUsers("bastion", "ops"); len(u) != 1 || u[0] != "win2/admin" {
		t.Fatalf("via users %v", u)
	}
}
