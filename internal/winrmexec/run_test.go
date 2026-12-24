package winrmexec

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
)

func runIt(t *testing.T, tg Target, dial DialFunc, r Request) (Result, error) {
	t.Helper()
	if r.Timeout == 0 {
		r.Timeout = 10 * time.Second
	}
	return Client{}.Run(context.Background(), tg, "pw-123", dial, r)
}

// AC-46: the script goes to powershell -NoProfile -Command - over the input stream.
func TestRunSendsScriptOverStdin(t *testing.T) {
	f, tg, dial, asked := newFake(t)
	var line string
	f.respond = func(l string) (string, string, int) { line = l; return "ok\r\n", "warn\r\n", 3 }
	res, err := runIt(t, tg, dial, Request{Script: "Get-Date", Stdin: "data"})
	if err != nil || res.Stdout != "ok\r\n" || res.Stderr != "warn\r\n" || res.ExitCode == nil || *res.ExitCode != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	if f.command != psCommand || !strings.Contains(f.command, "-NoProfile") || !strings.HasSuffix(f.command, "-Command -") {
		t.Fatalf("command %q", f.command)
	}
	if line != string(wrap("Get-Date", "data")) {
		t.Fatalf("line %q", line)
	}
	// Receive polls run alongside Send, so only the order that matters is checked.
	if got := strings.Join(f.actions, ","); !strings.HasPrefix(got, "Create,Command,") || !strings.Contains(got, ",Send") || !strings.HasSuffix(got, "Delete") {
		t.Fatalf("actions %s", got)
	}
	for _, a := range asked() { // AC-22: only the pinned address
		if a != tg.Addr {
			t.Fatalf("dialled %s", a)
		}
	}
}

// AC-46a: the agent's stdin is never sent as text, only inside the base64 line.
func TestRunStdinNeverPlain(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date", Stdin: "Remove-Item C:\\x"}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.Join(f.sends, nil), []byte("Remove-Item")) {
		t.Fatal("stdin text sent in the clear")
	}
}

// AC-44: a changed certificate stops the call in the TLS handshake, before any
// HTTP request (so before any login is sent).
func TestRunPinMismatchBeforeAuth(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	f.ntlm = true
	tg.Pin = strings.Repeat("0", 64)
	_, err := runIt(t, tg, dial, Request{Script: "Get-Date"})
	var ce *ConnError
	if !errors.As(err, &ce) || !errors.Is(err, dbexec.ErrCertChanged) || !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("%v", err)
	}
	if f.requests != 0 {
		t.Fatalf("%d HTTP requests reached the server", f.requests)
	}
	tg.Pin = ""
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date"}); err == nil {
		t.Fatal("HTTPS without a pin must be refused")
	}
}

// AC-56: DOMAIN\user authenticates with NTLM as that domain and user; Basic is never sent.
func TestRunNTLMDomainUser(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	f.ntlm, tg.User = true, `CORP\admin`
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date"}); err != nil {
		t.Fatal(err)
	}
	if f.ntlmDomain != "CORP" || f.ntlmUser != "admin" {
		t.Fatalf("domain %q user %q", f.ntlmDomain, f.ntlmUser)
	}
	for _, a := range f.auths {
		if strings.HasPrefix(a, "Basic ") {
			t.Fatal("NTLM login sent Basic credentials")
		}
	}
}

// AC-56: a UPN stays whole in the user field.
func TestRunNTLMUPN(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	f.ntlm, tg.User = true, "admin@corp.local"
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date"}); err != nil {
		t.Fatal(err)
	}
	if f.ntlmUser != "admin@corp.local" || f.ntlmDomain != "" {
		t.Fatalf("domain %q user %q", f.ntlmDomain, f.ntlmUser)
	}
}

func TestRunBasic(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	tg.Login = "basic"
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date"}); err != nil {
		t.Fatal(err)
	}
	if f.auths[0] != "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:pw-123")) {
		t.Fatalf("auth %q", f.auths[0])
	}
}

func TestRunLoginFailed(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	f.status = http.StatusUnauthorized
	_, err := runIt(t, tg, dial, Request{Script: "Get-Date"})
	var ce *ConnError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "401") {
		t.Fatalf("%v", err)
	}
}

// AC-48: a timeout terminates the command and deletes the shell.
func TestRunTimeoutClosesShell(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	f.hang = true
	start := time.Now()
	_, err := runIt(t, tg, dial, Request{Script: "Start-Sleep 600", Timeout: time.Second})
	if !errors.Is(err, ErrTimedOut) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if !f.signaled || !f.deleted {
		t.Fatalf("signaled %v deleted %v", f.signaled, f.deleted)
	}
}

// Partial failure: output past the cap is cut and the rest discarded; text is valid UTF-8.
func TestRunOutputCap(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	f.respond = func(string) (string, string, int) { return strings.Repeat("x", 2<<20), "bad \xff byte", 0 }
	res, err := runIt(t, tg, dial, Request{Script: "Get-Date", MaxBytes: 1 << 20})
	if err != nil || !res.Truncated || len(res.Stdout) != 1<<20 || res.Stderr != "bad \uFFFD byte" {
		t.Fatalf("len %d trunc %v stderr %q %v", len(res.Stdout), res.Truncated, res.Stderr, err)
	}
}

// A long line goes in chunks of at most 64 KiB; then the input is ended.
func TestRunLargeStdinChunked(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	stdin := strings.Repeat("y", MaxStdin)
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date", Stdin: stdin}); err != nil {
		t.Fatal(err)
	}
	if len(f.sends) < 2 || !bytes.Equal(bytes.Join(f.sends, nil), wrap("Get-Date", stdin)) || !f.stdinEnd {
		t.Fatalf("%d sends, end %v", len(f.sends), f.stdinEnd)
	}
	for _, s := range f.sends {
		if len(s) > 64<<10 {
			t.Fatalf("chunk of %d bytes", len(s))
		}
	}
}

func TestRunLimits(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	for _, r := range []Request{{Script: strings.Repeat("a", MaxScript+1)}, {Script: "Get-Date", Stdin: strings.Repeat("a", MaxStdin+1)}} {
		if _, err := runIt(t, tg, dial, r); err == nil {
			t.Fatal("over the limit must be refused")
		}
	}
	if f.requests != 0 {
		t.Fatal("nothing may be sent")
	}
}

// A user's proxy variables are never used: the call goes to the pinned address only.
func TestRunNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	_, tg, dial, asked := newFake(t)
	if _, err := runIt(t, tg, dial, Request{Script: "Get-Date"}); err != nil {
		t.Fatal(err)
	}
	if a := asked(); len(a) == 0 || a[0] != tg.Addr {
		t.Fatalf("asked %v", a)
	}
}

// AC-22: Run dials only through the given dialer.
func TestRunOnlyPinnedDial(t *testing.T) {
	_, tg, _, _ := newFake(t)
	refused := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("address not allowed") }
	_, err := runIt(t, tg, refused, Request{Script: "Get-Date"})
	var ce *ConnError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "address not allowed") {
		t.Fatalf("%v", err)
	}
}

// Plain HTTP works through the given dialer (the engine allows it only with Via).
func TestRunPlainHTTP(t *testing.T) {
	f := &fakeWSMan{authed: map[string]bool{}, respond: func(string) (string, string, int) { return "hi", "", 0 }}
	srv := httptest.NewServer(f)
	defer srv.Close()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	res, err := runIt(t, Target{Addr: "10.0.0.5:5985", User: "admin", HTTP: true}, dial, Request{Script: "Get-Date"})
	if err != nil || res.Stdout != "hi" {
		t.Fatalf("%+v %v", res, err)
	}
}

// AC-57: fetching the certificate is a TLS handshake only, with no HTTP request and no login.
func TestFetchCertSendsNoLogin(t *testing.T) {
	f, tg, dial, _ := newFake(t)
	c, err := Client{}.FetchCert(context.Background(), tg, dial)
	if err != nil || dbexec.CertPin(c) != tg.Pin {
		t.Fatalf("%v", err)
	}
	if f.requests != 0 {
		t.Fatalf("%d HTTP requests", f.requests)
	}
}

// Fault bodies are reduced to their message.
func TestTidy(t *testing.T) {
	err := tidy(errors.New(`http error 500: ` + envelope("x", `<s:Fault><s:Reason><s:Text xml:lang="en-US">Access is denied.</s:Text></s:Reason></s:Fault>`)))
	if err.Error() != "http error 500: Access is denied." {
		t.Fatalf("%q", err)
	}
}
