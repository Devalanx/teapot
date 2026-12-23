package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
)

func sshEngine(t *testing.T, access policy.Access) (*Engine, *sshtest.Server) {
	t.Helper()
	srv := sshtest.New(t, "hunter2pw", nil)
	e := newEngine(t)
	if err := e.SetSSH("web", "prod", srv.Addr, "deploy", srv.HostKey); err != nil {
		t.Fatal(err)
	}
	if err := e.SetAccess("web", "prod", access); err != nil {
		t.Fatal(err)
	}
	return e, srv
}

// AC-4: a disabled environment refuses every call and runs nothing.
func TestSSHDisabledEnvRefused(t *testing.T) {
	e, _ := sshEngine(t, policy.Full)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	if err := e.SetEnvEnabled("web", "prod", false); err != nil {
		t.Fatal(err)
	}
	res, err := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if err != nil || res.Decision != "deny" || !strings.Contains(res.Message, "is disabled") || res.ExitCode != nil || res.Stdout != "" {
		t.Fatalf("disabled env must refuse: %v %+v", err, res)
	}
	if a := e.Activity(store.ActivityFilter{Service: "web"}); len(a) != 1 || a[0].Decision != "deny" {
		t.Fatalf("the refusal must be logged once: %+v", a)
	}
}

func TestSSHRunsAndMasksStdinSecret(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	e.SetSecret("web", "prod", "DB_PASS", "db-s3cret!")
	ctx := context.Background()

	res, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if err != nil || res.Decision != "allow" || res.Stdout != "ran: uptime\n" || !res.Untrusted {
		t.Fatalf("plain run: %v %+v", err, res)
	}
	// stdin secret: asks even in an open env (remote transforms can't be redacted);
	// once approved it is resolved, echoed back by the remote, and masked
	for _, stdin := range []string{"{{secret.DB_PASS}}", "{{ secret.DB_PASS }}\n"} {
		res, err = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "cat", Stdin: stdin})
		if err != nil || res.Decision != "ask" || res.ExitCode != nil {
			t.Fatalf("secret-bearing command must ask even in open env: %v %+v", err, res)
		}
		e.Approve(res.PendingID, "once", 0)
		res, err = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "cat", Stdin: stdin})
		if err != nil || strings.Contains(res.Stdout, "db-s3cret!") || !strings.Contains(res.Stdout, "[REDACTED]") {
			t.Fatalf("stdin secret leaked or not resolved: %v %+v", err, res)
		}
	}
	// what `echo $DB_PASS | base64` on the remote would print is masked too
	b64 := base64.StdEncoding.EncodeToString([]byte("db-s3cret!\n"))
	if strings.Contains(e.red.Mask(b64), b64) {
		t.Fatal("base64 echo of a secret must be masked")
	}
	// activity holds the template, never the value
	for _, a := range e.Activity(store.ActivityFilter{}) {
		if strings.Contains(a.ReqBody, "db-s3cret!") || strings.Contains(a.RespBody, "db-s3cret!") {
			t.Fatalf("secret in activity log: %+v", a)
		}
	}
	// refs in the command itself are rejected
	if _, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "echo {{secret.DB_PASS}}"}); err == nil {
		t.Fatal("secret ref in command must be rejected")
	}
}

func TestSSHGuardedPolicy(t *testing.T) {
	e, _ := sshEngine(t, policy.Guarded)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	e.SetSecret("web", "prod", "TOK", "tok-value-1")
	ctx := context.Background()
	run := func(cmd, stdin string) *SSHResult {
		res, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: cmd, Stdin: stdin})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := run("ls -la", ""); r.Decision != "allow" {
		t.Fatalf("read-only command should run in guarded: %+v", r)
	}
	if r := run("rm -rf /tmp/x", ""); r.Decision != "ask" || r.PendingID == 0 {
		t.Fatalf("write should ask: %+v", r)
	}
	if r := run("ls; rm -rf /", ""); r.Decision != "ask" {
		t.Fatalf("chained command should ask: %+v", r)
	}
	r := run("cat", "{{secret.TOK}}")
	if r.Decision != "ask" {
		t.Fatalf("secret-bearing command should ask in guarded: %+v", r)
	}
	// approve exactly that command → it runs once
	if !e.Approve(r.PendingID, "once", 0) {
		t.Fatal("approve failed")
	}
	if r2 := run("cat", "{{secret.TOK}}"); r2.Decision != "allow" || strings.Contains(r2.Stdout, "tok-value-1") {
		t.Fatalf("approved run: %+v", r2)
	}
	if r3 := run("cat", "{{secret.TOK}}"); r3.Decision != "ask" {
		t.Fatalf("once grant must be consumed: %+v", r3)
	}
}

func TestSSHLockedAndNotTarget(t *testing.T) {
	e, _ := sshEngine(t, policy.Locked)
	res, _ := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "ls"})
	if res.Decision != "deny" {
		t.Fatalf("locked must deny: %+v", res)
	}
	e.EnsureService("api")
	res, _ = e.SSHExec(context.Background(), SSHRequest{Service: "api", Env: "prod", Command: "ls"})
	if res.Decision != "setup" || len(e.Needs()) == 0 || e.Needs()[0].Kind != "ssh" {
		t.Fatalf("non-ssh env must ask the human to set it up: %+v %v", res, e.Needs())
	}
}

// The agent names only a host Teapot doesn't know: a setup need opens the window,
// the call waits, the human saves the target via SetupSSH, and the SAME call runs.
func TestSSHUnknownHostSetupResumesCall(t *testing.T) {
	srv := sshtest.New(t, "hunter2pw", nil)
	e := newEngine(t)
	e.wait = 5 * time.Second
	var opened []Need
	e.onNeed = func(n Need) { opened = append(opened, n) }
	go func() {
		for len(e.Needs()) == 0 {
			time.Sleep(50 * time.Millisecond)
		}
		n := e.Needs()[0]
		if err := e.SetupSSH(SSHSetup{Service: n.Service, Env: n.Env, Addr: srv.Addr, User: "deploy",
			HostKey: srv.HostKey, Password: "hunter2pw"}); err != nil {
			t.Error(err)
		}
	}()
	res, err := e.SSHExec(context.Background(), SSHRequest{Host: "deploy@" + srv.Addr, Command: "uptime"})
	if err != nil || res.Decision != "allow" || res.Stdout != "ran: uptime\n" {
		t.Fatalf("call should resume after setup: %v %+v", err, res)
	}
	if len(opened) == 0 || opened[0].Kind != "ssh" || opened[0].Host != "deploy@"+srv.Addr {
		t.Fatalf("window should open on an ssh setup need: %+v", opened)
	}
	// the new target defaults to guarded, so a write now asks
	res, _ = e.SSHExec(context.Background(), SSHRequest{Host: srv.Addr, Command: "rm -f /tmp/x"})
	if res.Decision != "ask" {
		t.Fatalf("new target must default to guarded: %+v", res)
	}
	// host alone resolves to the saved target next time (no new need)
	e.ClearNeeds()
	res, _ = e.SSHExec(context.Background(), SSHRequest{Host: srv.Addr, Command: "uptime"})
	if res.Decision != "allow" || len(e.Needs()) != 0 {
		t.Fatalf("known host should resolve: %+v %v", res, e.Needs())
	}
}

func TestSSHSetupTimesOutWithSetupDecision(t *testing.T) {
	e := newEngine(t)
	res, err := e.SSHExec(context.Background(), SSHRequest{Host: "root@203.0.113.9", Command: "uptime"})
	if err != nil || res.Decision != "setup" || !strings.Contains(res.Message, "call again") {
		t.Fatalf("unknown host without wait: %v %+v", err, res)
	}
	n := e.Needs()[0]
	if n.Service != "203.0.113.9" || n.Env != "root" || n.Host != "root@203.0.113.9" { // role named after the user
		t.Fatalf("need: %+v", n)
	}
	if _, err := e.SSHExec(context.Background(), SSHRequest{Command: "uptime"}); err == nil {
		t.Fatal("no service and no host must error")
	}
}

func TestSetupSSHValidates(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	base := SSHSetup{Service: "s", Env: "e", Addr: srv.Addr, User: "u", HostKey: srv.HostKey, Password: "pw"}
	bad := []SSHSetup{
		func() SSHSetup { b := base; b.Password = ""; return b }(),                 // no credential
		func() SSHSetup { b := base; b.HostKey = "garbage"; return b }(),           // bad key
		func() SSHSetup { b := base; b.Access = "sometimes"; return b }(),          // bad access
		func() SSHSetup { b := base; b.Password = ""; b.Key = "nope"; return b }(), // bad private key
	}
	for i, b := range bad {
		if err := e.SetupSSH(b); err == nil {
			t.Fatalf("case %d should fail", i)
		}
	}
	if err := e.SetupSSH(base); err != nil {
		t.Fatal(err)
	}
	env, _ := e.store.GetEnv("s", "e")
	if env.Access != policy.Guarded || env.SSH == nil {
		t.Fatalf("saved env: %+v", env)
	}
}

func TestSSHMissingCredentialWaitsForHuman(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	// no wait configured → immediate deny + needs recorded
	res, _ := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if res.Decision != "deny" || len(e.Needs()) == 0 {
		t.Fatalf("missing credential must deny and record a need: %+v %v", res, e.Needs())
	}
	// with a wait, the call completes once the human saves the secret
	e.wait = 5 * time.Second
	go func() {
		time.Sleep(300 * time.Millisecond)
		e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	}()
	res, _ = e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if res.Decision != "allow" || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("call should resume after the human adds the secret: %+v", res)
	}
}

func TestSSHApprovalWaitAndDeny(t *testing.T) {
	e, _ := sshEngine(t, policy.Ask)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	e.wait = 5 * time.Second
	go func() {
		time.Sleep(300 * time.Millisecond)
		e.Approve(e.Pendings()[0].ID, "once", 0)
	}()
	res, _ := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if res.Decision != "allow" {
		t.Fatalf("should run after approval: %+v", res)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		e.Deny(e.Pendings()[0].ID)
	}()
	res, _ = e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if res.Decision != "deny" || !strings.Contains(res.Message, "denied") {
		t.Fatalf("should deny after human denies: %+v", res)
	}
}

func TestSSHCaptureAndAutoDetect(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	ctx := context.Background()
	res, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "cat",
		Stdin:   "created token=tk_ABCDEF123456 ok\n",
		Capture: []Capture{{Name: "NEW_TOKEN", From: `regex:token=(\S+)`}}})
	if err != nil || len(res.Captured) != 1 || strings.Contains(res.Stdout, "tk_ABCDEF123456") {
		t.Fatalf("capture: %v %+v", err, res)
	}
	if v, _ := e.vault.Get("web", "prod", "NEW_TOKEN"); v != "tk_ABCDEF123456" {
		t.Fatalf("captured value not stored: %q", v)
	}
	// capture never overwrites an existing secret
	res, _ = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "cat",
		Stdin: "token=other-value-9", Capture: []Capture{{Name: "NEW_TOKEN", From: `regex:token=(\S+)`}}})
	if v, _ := e.vault.Get("web", "prod", "NEW_TOKEN"); v != "tk_ABCDEF123456" || len(res.Captured) != 0 {
		t.Fatalf("capture overwrote a secret: %q %+v", v, res)
	}
	// reserved credential names can't be captured into
	if _, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "cat",
		Capture: []Capture{{Name: SSHPasswordName, From: "regex:x"}}}); err == nil {
		t.Fatal("capture into SSH credential must be rejected")
	}
	// a private key in output is auto-captured and masked
	pemKey, _ := sshtest.NewClientKey(t)
	res, _ = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "cat", Stdin: string(pemKey)})
	if strings.Contains(res.Stdout, "PRIVATE KEY") || len(res.Captured) != 1 || !strings.HasPrefix(res.Captured[0], "CAPTURED_") {
		t.Fatalf("private key not auto-captured: %+v", res)
	}
}

func TestSSHChangedHostKeyRefused(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	imposter := sshtest.New(t, "hunter2pw", nil)
	env, _ := e.store.GetEnv("web", "prod")
	e.SetSSH("web", "prod", imposter.Addr, "deploy", env.SSH.HostKey) // same pin, different server
	res, _ := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
	if res.ExitCode != nil || !strings.Contains(res.Message, "ssh error") {
		t.Fatalf("host key mismatch must fail the call: %+v", res)
	}
}

// Access level decides approval, never where a secret may go: an open env still
// refuses to inject a secret into an off-allowlist host.
func TestOpenEnvStillGuardsSecretEgress(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	e := newEngine(t)
	e.SetEnv("x", "local", []string{"only.other.com"}, policy.Open)
	e.SetSecret("x", "local", "TOK", "tok-123456")
	res, _ := e.Call(context.Background(), CallRequest{Code: "x.y", Service: "x", Env: "local", Method: "GET", URL: srv.URL,
		Injections: []store.Injection{{Mode: "bearer", Secret: "TOK"}}})
	if res.Decision != "deny" || hit {
		t.Fatalf("secret must not reach an off-allowlist host in an open env: %+v", res)
	}
}

func TestSSHSudo(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	ctx := context.Background()
	run := func(stdin string) *SSHResult {
		res, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "apt-get install -y 'nginx'", Stdin: stdin, Sudo: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// sudo always asks, even in open
	r := run("")
	if r.Decision != "ask" {
		t.Fatalf("sudo must ask: %+v", r)
	}
	// SSH_PASSWORD is the fallback sudo password; the fake sudo rejects it
	e.Approve(r.PendingID, "session", 0)
	if r = run(""); r.ExitCode == nil || *r.ExitCode != 1 {
		t.Fatalf("wrong sudo password should fail: %+v", r)
	}
	// SUDO_PASSWORD wins; command is shell-quoted; password is not passed on to the command
	e.SetSecret("web", "prod", SudoPasswordName, sshtest.SudoPassword)
	r = run("")
	want := `root ran: 'apt-get install -y '\''nginx'\'''` + "\n"
	if r.ExitCode == nil || *r.ExitCode != 0 || r.Stdout != want {
		t.Fatalf("sudo run: got %q want %q (%+v)", r.Stdout, want, r)
	}
	// user stdin after the password still reaches the command
	e.SetSecret("web", "prod", "X", "x-value-123")
	r2, _ := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "tee /etc/x", Stdin: "data {{secret.X}}", Sudo: true})
	e.Approve(r2.PendingID, "once", 0)
	r2, _ = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "tee /etc/x", Stdin: "data {{secret.X}}", Sudo: true})
	if !strings.HasSuffix(r2.Stdout, "data [REDACTED]") || strings.Contains(r2.Stdout, sshtest.SudoPassword) {
		t.Fatalf("sudo stdin passthrough: %+v", r2)
	}
}

func TestSSHSudoMissingPasswordAsksHuman(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHKeyName, string(mustKey(t)))
	e.Approve(e.recordPending(CallRequest{Code: "ssh(sudo): id", Service: "web", Env: "prod"}, "", "ssh(sudo): id"), "always", 0)
	res, _ := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "id", Sudo: true})
	found := false
	for _, n := range e.Needs() {
		found = found || n.Secret == SudoPasswordName
	}
	if res.Decision != "deny" || !found {
		t.Fatalf("missing sudo password must ask the human for SUDO_PASSWORD: %+v %v", res, e.Needs())
	}
}

func mustKey(t *testing.T) []byte { k, _ := sshtest.NewClientKey(t); return k }

func TestAgentSetSecret(t *testing.T) {
	e := newEngine(t)
	e.EnsureService("db")
	if err := e.AgentSetSecret("db", "dev", "GIVEN", "user-gave-me-this", 0); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.vault.Get("db", "dev", "GIVEN"); v != "user-gave-me-this" {
		t.Fatal("value not stored")
	}
	if e.red.Mask("x user-gave-me-this") != "x [REDACTED]" {
		t.Fatal("stored value must be masked from now on")
	}
	if err := e.AgentSetSecret("db", "dev", "GEN", "", 40); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.vault.Get("db", "dev", "GEN"); len(v) != 40 {
		t.Fatalf("generated length: %d", len(v))
	}
	for _, bad := range []struct {
		name, val string
		gen       int
	}{
		{"GIVEN", "other", 0}, // no overwrite
		{"NEW", "", 0},        // neither
		{"NEW", "v", 10},      // both
		{"bad name!", "v", 0}, // name
		{"NEW", "", 1000},     // too long
	} {
		if err := e.AgentSetSecret("db", "dev", bad.name, bad.val, bad.gen); err == nil {
			t.Fatalf("should reject %+v", bad)
		}
	}
	if err := e.AgentSetSecret("db", "nope", "N", "v", 0); err == nil {
		t.Fatal("unknown env must be rejected")
	}
	if v, _ := e.vault.Get("db", "dev", "GIVEN"); v != "user-gave-me-this" {
		t.Fatal("overwrite attempt changed the value")
	}
}

func TestSSHPagingCwdAndFiles(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	e.SetSecret("web", "prod", "DBPW", "db-pass-4242")
	ctx := context.Background()

	// paging: preview + handle, pages reassemble the full output
	res, _ := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "big"})
	if len(res.Stdout) != e.maxPreview || res.StdoutHandle == "" {
		t.Fatalf("expected preview + handle: len=%d %+v", len(res.Stdout), res.StdoutHandle)
	}
	var all strings.Builder
	for off := 0; ; {
		pg, err := e.ReadResult(res.StdoutHandle, off, 5000)
		if err != nil {
			t.Fatal(err)
		}
		all.WriteString(pg.Data)
		if pg.EOF {
			break
		}
		off = pg.NextOffset
	}
	if all.String() != strings.Repeat("0123456789\n", 2000) {
		t.Fatalf("paged output mismatch: %d bytes", all.Len())
	}
	if _, err := e.ReadResult("r_nope", 0, 10); err == nil {
		t.Fatal("unknown handle must error")
	}

	// cwd: quoted cd prepended, and a read-only command in cwd stays a read
	res, _ = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "ls", Cwd: "/var/my log"})
	if !strings.HasPrefix(res.Stdout, "ran: cd -- '/var/my log' && ls") {
		t.Fatalf("cwd: %q", res.Stdout)
	}
	if _, err := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "ls", Cwd: "{{secret.DBPW}}"}); err == nil {
		t.Fatal("secret ref in cwd must be rejected")
	}

	// upload: text with a secret asks, then writes the resolved value; mode → umask+chmod
	up := SSHFile{Service: "web", Env: "prod", Path: "/etc/app.conf", Content: "pw={{secret.DBPW}}\n", Mode: "600"}
	res, _ = e.SSHUpload(ctx, up)
	if res.Decision != "ask" {
		t.Fatalf("upload with secret must ask: %+v", res)
	}
	e.Approve(res.PendingID, "once", 0)
	res, err := e.SSHUpload(ctx, up)
	if err != nil || !strings.HasPrefix(res.Stdout, "ran: umask 077 && cat > '/etc/app.conf' && chmod 600 '/etc/app.conf'") ||
		!strings.Contains(res.Stdout, "pw=[REDACTED]") || strings.Contains(res.Stdout, "db-pass-4242") {
		t.Fatalf("upload: %v %+v", err, res)
	}
	// binary upload: base64 decoded, no secret resolution
	res, _ = e.SSHUpload(ctx, SSHFile{Service: "web", Env: "prod", Path: "b.bin", Content: base64.StdEncoding.EncodeToString([]byte("{{secret.DBPW}}")), Base64: true})
	if !strings.Contains(res.Stdout, "{{secret.DBPW}}") || res.Decision != "allow" {
		t.Fatalf("base64 upload must write bytes verbatim without asking: %+v", res)
	}
	for _, bad := range []SSHFile{
		{Service: "web", Env: "prod", Path: ""},
		{Service: "web", Env: "prod", Path: "x", Mode: "777; rm"},
		{Service: "web", Env: "prod", Path: "x", Content: "!!", Base64: true},
	} {
		if _, err := e.SSHUpload(ctx, bad); err == nil {
			t.Fatalf("should reject %+v", bad)
		}
	}

	// download: guarded read runs; binary comes back base64
	e.SetAccess("web", "prod", policy.Guarded)
	res, _ = e.SSHDownload(ctx, SSHFile{Service: "web", Env: "prod", Path: "/etc/hosts"})
	if res.Decision != "allow" || !strings.HasPrefix(res.Stdout, "ran: cat -- '/etc/hosts'") {
		t.Fatalf("download should be a read: %+v", res)
	}
	r := policy.Read
	res, _ = e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "bin", effect: &r, binaryOut: true})
	raw, _ := base64.StdEncoding.DecodeString(res.Stdout)
	if res.Encoding != "base64" || len(raw) != 256 || raw[255] != 255 {
		t.Fatalf("binary output: %+v", res)
	}
}

func TestSSHCopy(t *testing.T) {
	e, _ := sshEngine(t, policy.Open)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	ctx := context.Background()
	dir := t.TempDir()
	src := dir + "/src.bin"
	os.WriteFile(src, []byte("BYTES{{secret.X}}"), 0o600)

	// upload: streamed, no secret resolution, a write (open env → runs)
	res, err := e.SSHCopy(ctx, SSHCopy{Service: "web", Env: "prod", Direction: "upload", Local: src, Remote: "/srv/a b.bin", Mode: "640"})
	if err != nil || res.Decision != "allow" || !strings.HasPrefix(res.Stdout, "ran: umask 077 && cat > '/srv/a b.bin' && chmod 640 '/srv/a b.bin'\nBYTES{{secret.X}}") {
		t.Fatalf("upload: %v %+v", err, res)
	}
	// download: always asks, then streams to disk (0600) via a temp file
	dst := dir + "/out.txt"
	d := SSHCopy{Service: "web", Env: "prod", Direction: "download", Local: dst, Remote: "/etc/x"}
	res, _ = e.SSHCopy(ctx, d)
	if res.Decision != "ask" {
		t.Fatalf("download must ask even in open env: %+v", res)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("nothing may be written before approval")
	}
	e.Approve(res.PendingID, "once", 0)
	res, err = e.SSHCopy(ctx, d)
	got, _ := os.ReadFile(dst)
	st, _ := os.Stat(dst)
	wantPerm := st != nil && (runtime.GOOS == "windows" || st.Mode().Perm() == 0o600) // Windows has no Unix modes
	if err != nil || string(got) != "ran: cat -- '/etc/x'\n" || !wantPerm || res.Stdout != "" {
		t.Fatalf("download: %v %+v %q %v", err, res, got, st.Mode())
	}
	// refuses to clobber without overwrite; relative local path refused
	if _, err := e.SSHCopy(ctx, d); err == nil {
		t.Fatal("must not overwrite an existing local file")
	}
	if _, err := e.SSHCopy(ctx, SSHCopy{Service: "web", Env: "prod", Direction: "upload", Local: "rel.txt", Remote: "x"}); err == nil {
		t.Fatal("relative local path must be refused")
	}
	if _, err := e.SSHCopy(ctx, SSHCopy{Service: "web", Env: "prod", Direction: "sideways", Local: src, Remote: "x"}); err == nil {
		t.Fatal("bad direction must be refused")
	}
	entries, _ := os.ReadDir(dir)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), ".teapot-copy-") {
			t.Fatalf("temp file left behind: %s", en.Name())
		}
	}
}

func TestSSHKeyFileFromSSHDir(t *testing.T) {
	pemKey, pub := sshtest.NewClientKey(t)
	srv := sshtest.New(t, "", pub) // key-only server
	e := newEngine(t)
	dir := t.TempDir()
	e.keyDir = dir
	os.WriteFile(dir+"/id_ed25519", pemKey, 0o600)
	os.WriteFile(dir+"/id_ed25519.pub", append(ssh.MarshalAuthorizedKey(pub)[:len(ssh.MarshalAuthorizedKey(pub))-1], []byte(" me@laptop\n")...), 0o644)
	os.WriteFile(dir+"/known_hosts", []byte("x"), 0o644)
	os.WriteFile(dir+"/config", []byte("Host web1\n  HostName 10.1.2.3\n  User deploy\n  Port 2200\n  IdentityFile ~/.ssh/id_ed25519\nHost *\n  User nobody\n"), 0o644)

	keys := e.LocalKeys()
	if len(keys) != 1 || keys[0].Name != "id_ed25519" || keys[0].Fingerprint != ssh.FingerprintSHA256(pub) || keys[0].Comment != "me@laptop" || keys[0].Encrypted {
		t.Fatalf("keys: %+v", keys)
	}
	if h := e.ConfigHint("10.1.2.3"); h.User != "deploy" || h.Port != "2200" || !strings.HasSuffix(h.KeyPath, filepath.FromSlash("/.ssh/id_ed25519")) {
		t.Fatalf("hint by HostName: %+v", h)
	}
	if h := e.ConfigHint("web1"); h.User != "deploy" {
		t.Fatalf("hint by alias: %+v", h)
	}
	if h := e.ConfigHint("other"); h.User != "" { // wildcard blocks are skipped
		t.Fatalf("hint for unknown host: %+v", h)
	}

	// pick the key by path; it's used in place (not copied into the vault)
	if err := e.SetupSSH(SSHSetup{Service: "web", Env: "default", Addr: srv.Addr, User: "u", HostKey: srv.HostKey, KeyFile: dir + "/id_ed25519"}); err != nil {
		t.Fatal(err)
	}
	if e.vault.Has("web", "default", SSHKeyName) {
		t.Fatal("picked key must not be copied into the vault")
	}
	res, err := e.SSHExec(context.Background(), SSHRequest{Service: "web", Command: "uptime"})
	if err != nil || res.Decision != "allow" || res.Stdout != "ran: uptime\n" {
		t.Fatalf("key-file login: %v %+v", err, res)
	}
	// key content echoed by the server is masked
	e.SetAccess("web", "default", policy.Open)
	res, _ = e.SSHExec(context.Background(), SSHRequest{Service: "web", Command: "cat", Stdin: string(pemKey)})
	if strings.Contains(res.Stdout, "PRIVATE KEY") {
		t.Fatalf("key leaked: %q", res.Stdout)
	}
	// only listed keys can be picked
	for _, bad := range []string{dir + "/known_hosts", "/etc/passwd", dir + "/id_ed25519.pub"} {
		if err := e.SetupSSH(SSHSetup{Service: "web", Env: "default", Addr: srv.Addr, User: "u", HostKey: srv.HostKey, KeyFile: bad}); err == nil {
			t.Fatalf("must refuse key file %s", bad)
		}
	}
	// key removed from ~/.ssh → clear deny, not a crash
	os.Remove(dir + "/id_ed25519")
	res, _ = e.SSHExec(context.Background(), SSHRequest{Service: "web", Command: "uptime"})
	if res.Decision != "deny" || !strings.Contains(res.Message, "pick another key") {
		t.Fatalf("missing key file: %+v", res)
	}
}

func TestSSHConfigAliasResolvesSavedTarget(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	dir := t.TempDir()
	e.keyDir = dir
	_, port, _ := strings.Cut(srv.Addr, ":")
	os.WriteFile(dir+"/config", []byte("Host box\n  HostName 127.0.0.1\n  Port "+port+"\n"), 0o644)
	if err := e.SetupSSH(SSHSetup{Service: "box", Env: "default", Addr: srv.Addr, User: "u", HostKey: srv.HostKey, Password: "pw", Access: "open"}); err != nil {
		t.Fatal(err)
	}
	res, _ := e.SSHExec(context.Background(), SSHRequest{Host: "box", Command: "uptime"})
	if res.Decision != "allow" || len(e.Needs()) != 0 {
		t.Fatalf("alias should resolve to the saved target: %+v %v", res, e.Needs())
	}
}

func TestPrivateKeyNeverRevealed(t *testing.T) {
	e := newEngine(t)
	pemKey, _ := sshtest.NewClientKey(t)
	e.SetSecret("s", "prod", SSHKeyName, string(pemKey))
	e.SetSecret("s", "prod", SSHKeyPassName, "kp-123456")
	e.SetSecret("s", "prod", "OTHER", "v-123456")
	for _, n := range []string{SSHKeyName, SSHKeyPassName} {
		if v, ok := e.RevealSecret("s", "prod", n); ok || v != "" {
			t.Fatalf("%s must never be revealed", n)
		}
	}
	if v, ok := e.RevealSecret("s", "prod", "OTHER"); !ok || v != "v-123456" {
		t.Fatal("ordinary secrets stay revealable to the human")
	}
}

func TestSSHFullAccessNeverAsks(t *testing.T) {
	e, _ := sshEngine(t, policy.Full)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	e.SetSecret("web", "prod", SudoPasswordName, sshtest.SudoPassword)
	e.SetSecret("web", "prod", "TOK", "tok-value-77")
	ctx := context.Background()
	for _, r := range []SSHRequest{
		{Service: "web", Env: "prod", Command: "rm -rf /tmp/x; echo done"},
		{Service: "web", Env: "prod", Command: "systemctl restart nginx", Sudo: true},
	} {
		res, err := e.SSHExec(ctx, r)
		if err != nil || res.Decision != "allow" || res.ExitCode == nil {
			t.Fatalf("full must run without asking: %+v → %v %+v", r, err, res)
		}
		if strings.Contains(res.Stdout, "tok-value-77") {
			t.Fatal("secrets are still masked under full")
		}
	}
	// …except a secret the agent puts on the remote: it could be echoed back
	// transformed (rev, od) past masking, so a human sees it even at Full.
	if res, _ := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "rev", Stdin: "{{secret.TOK}}"}); res.Decision != "ask" {
		t.Fatalf("secret in stdin must ask even at full: %+v", res)
	}
	dst := t.TempDir() + "/f"
	res, _ := e.SSHCopy(ctx, SSHCopy{Service: "web", Env: "prod", Direction: "download", Local: dst, Remote: "/etc/x"})
	if res.Decision != "allow" {
		t.Fatalf("full download must not ask: %+v", res)
	}
	if len(e.Pendings()) != 1 { // only the stdin-secret command above
		t.Fatalf("only the secret-in-stdin command may queue under full, got %d", len(e.Pendings()))
	}
}

func TestServiceKind(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	e.SetupSSH(SSHSetup{Service: "web", Env: "default", Addr: srv.Addr, User: "u", HostKey: srv.HostKey, Password: "pw"})
	e.AllowHost("jira", "prod", "acme.atlassian.net")
	e.SetAuth("stripe", "bearer", "", "KEY")
	e.EnsureService("todo")
	want := map[string]string{"web": KindSSH, "jira": KindAPI, "stripe": KindAPI, "todo": KindNew}
	for _, s := range e.Services() {
		k, d, _ := e.ServiceKind(s)
		if k != want[s.Name] {
			t.Fatalf("%s: kind %s want %s (%s)", s.Name, k, want[s.Name], d)
		}
		if s.Name == "web" && d != "u@"+srv.Addr || s.Name == "jira" && d != "acme.atlassian.net" {
			t.Fatalf("%s detail %q", s.Name, d)
		}
	}
	// an SSH server that is also called over HTTP is filed as SSH, flagged also_api
	e.AllowHost("web", "prod", "web.example.com")
	s, _ := e.store.GetService("web")
	if k, _, also := e.ServiceKind(s); k != KindSSH || !also {
		t.Fatalf("mixed: %s %v", k, also)
	}
}

func TestRequestSSHSetup(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	// no wait → "setup" + a need naming the host
	res, err := e.RequestSSHSetup(context.Background(), "188.245.126.10", "", "")
	if err != nil || res.Decision != "setup" || res.Service != "188.245.126.10" || len(e.Needs()) != 1 || e.Needs()[0].Kind != "ssh" {
		t.Fatalf("first ask: %v %+v %v", err, res, e.Needs())
	}
	// with a wait, the human's save completes the same call
	e.wait = 5 * time.Second
	e.ClearNeeds()
	go func() {
		for len(e.Needs()) == 0 {
			time.Sleep(30 * time.Millisecond)
		}
		n := e.Needs()[0]
		e.SetupSSH(SSHSetup{Service: n.Service, Env: n.Env, Addr: srv.Addr, User: "root", HostKey: srv.HostKey, Password: "pw"})
	}()
	res, err = e.RequestSSHSetup(context.Background(), srv.Addr, "box", "")
	if err != nil || res.Decision != "ready" || res.Service != "box" || res.Target != "root@"+srv.Addr {
		t.Fatalf("after save: %v %+v", err, res)
	}
	// already set up → immediate ready, no new need
	e.ClearNeeds()
	res, _ = e.RequestSSHSetup(context.Background(), srv.Addr, "", "")
	if res.Decision != "ready" || len(e.Needs()) != 0 {
		t.Fatalf("known server: %+v %v", res, e.Needs())
	}
	if _, err := e.RequestSSHSetup(context.Background(), "", "", ""); err == nil {
		t.Fatal("empty host must error")
	}
}

// Several login users on one server, each its own role with its own access level.
func TestSSHMultipleUsersAsRoles(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	ctx := context.Background()
	if err := e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "root", HostKey: srv.HostKey, Password: "pw", Access: "ask"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "deploy", HostKey: srv.HostKey, Password: "pw", Access: "full"}); err != nil {
		t.Fatal(err)
	}
	// roles are named after their users
	for _, env := range []string{"root", "deploy"} {
		if en, ok := e.store.GetEnv("web", env); !ok || en.SSH == nil {
			t.Fatalf("role %s missing", env)
		}
	}
	// pick by user: deploy is full → runs; root is ask → asks
	if res, _ := e.SSHExec(ctx, SSHRequest{Service: "web", User: "deploy", Command: "rm -rf /tmp/x"}); res.Decision != "allow" || res.Target != "deploy@"+srv.Addr {
		t.Fatalf("deploy: %+v", res)
	}
	if res, _ := e.SSHExec(ctx, SSHRequest{Host: "root@" + srv.Addr, Command: "ls"}); res.Decision != "ask" {
		t.Fatalf("root: %+v", res)
	}
	// ambiguous without a user → clear error naming the users
	if _, err := e.SSHExec(ctx, SSHRequest{Service: "web", Command: "ls"}); err == nil || !strings.Contains(err.Error(), "deploy") || !strings.Contains(err.Error(), "root") {
		t.Fatalf("ambiguous: %v", err)
	}
	// a new user on a known server opens the form for that user, then the call runs
	e.wait = 5 * time.Second
	go func() {
		for len(e.Needs()) == 0 {
			time.Sleep(30 * time.Millisecond)
		}
		n := e.Needs()[0]
		if n.Service != "web" || n.Env != "backup" || n.Host != "backup@"+srv.Addr {
			t.Errorf("need for new user: %+v", n)
		}
		e.SetupSSH(SSHSetup{Service: n.Service, Env: n.Env, Addr: srv.Addr, User: "backup", HostKey: srv.HostKey, Password: "pw", Access: "full"})
	}()
	res, err := e.SSHExec(ctx, SSHRequest{Host: "backup@" + srv.Addr, Command: "uptime"})
	if err != nil || res.Decision != "allow" || res.Target != "backup@"+srv.Addr {
		t.Fatalf("new user: %v %+v", err, res)
	}
	// console "+ add user" opens a form prefilled with the server address
	e.ClearNeeds()
	if err := e.RequestSSHUser("web"); err != nil || len(e.Needs()) != 1 || e.Needs()[0].Host != srv.Addr || e.Needs()[0].Env != "" {
		t.Fatalf("add user need: %v %+v", err, e.Needs())
	}
}

// The agent asked for a bare host; the human saves the role under the user's name —
// the waiting call must still find it.
func TestSSHWaitFindsRoleNamedAfterUser(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	e.wait = 5 * time.Second
	go func() {
		for len(e.Needs()) == 0 {
			time.Sleep(30 * time.Millisecond)
		}
		n := e.Needs()[0] // env "default" placeholder
		e.SetupSSH(SSHSetup{Service: n.Service, Env: "ubuntu", Addr: srv.Addr, User: "ubuntu", HostKey: srv.HostKey, Password: "pw", Access: "full"})
	}()
	res, err := e.SSHExec(context.Background(), SSHRequest{Host: srv.Addr, Command: "uptime"})
	if err != nil || res.Decision != "allow" || res.Target != "ubuntu@"+srv.Addr {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestGlobalEnvsAndSSHUserManagement(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	ge := func(name string) EnvEdit { return EnvEdit{Name: name} }
	if err := e.SaveGlobalEnvs([]EnvEdit{ge("dev"), ge("prod"), ge("qa")}); err != nil {
		t.Fatal(err)
	}
	if got := store.GlobalEnvNames(e.GlobalEnvs()); strings.Join(got, ",") != "dev,prod,qa" {
		t.Fatalf("global envs: %v", got)
	}
	if e.SaveGlobalEnvs(nil) == nil || e.SaveGlobalEnvs([]EnvEdit{ge("bad name!")}) == nil || e.SaveGlobalEnvs([]EnvEdit{ge("a"), ge("a")}) == nil {
		t.Fatal("empty / bad / duplicate env names must be refused")
	}
	// a new API service gets the global envs
	s, _ := e.EnsureService("billing")
	if len(s.Envs) != 3 || s.Envs["qa"].Access != policy.Ask {
		t.Fatalf("api envs: %+v", s.Envs)
	}
	// an SSH server gets only its users, plus its environment tag
	if err := e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "root", HostKey: srv.HostKey, Password: "pw", Environment: "prod"}); err != nil {
		t.Fatal(err)
	}
	if e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "x", HostKey: srv.HostKey, Password: "pw", Environment: "nope"}) == nil {
		t.Fatal("unknown environment must be refused")
	}
	e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "deploy", HostKey: srv.HostKey, Password: "pw", SudoPassword: "s", Environment: "prod"})
	w, _ := e.store.GetService("web")
	if len(w.Envs) != 2 || w.Environment != "prod" {
		t.Fatalf("ssh server: env=%q envs=%v", w.Environment, w.Envs)
	}
	u, ok := e.SSHUser("web", "deploy")
	if !ok || u.Auth != "password" || !u.HasPassword || !u.HasSudo || u.Fingerprint == "" {
		t.Fatalf("user info: %+v", u)
	}
	// edit without re-typing the password keeps it
	if err := e.SetupSSH(SSHSetup{Service: "web", Env: "deploy", Addr: srv.Addr, User: "deploy", HostKey: srv.HostKey, Access: "full", Environment: "prod"}); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.vault.Get("web", "deploy", SSHPasswordName); v != "pw" {
		t.Fatal("edit must keep the saved password")
	}
	if !e.PinnedMatches("web", srv.Addr, srv.HostKey, nil) || e.PinnedMatches("web", srv.Addr, "other", nil) {
		t.Fatal("pinned match")
	}
	if err := e.DeleteSSHUser("web", "deploy"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.GetEnv("web", "deploy"); ok || e.vault.Has("web", "deploy", SSHPasswordName) {
		t.Fatal("deleted user must take its secrets with it")
	}
}

func TestEnvDefaultsAndRename(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	e := newEngine(t)
	ge := func(name, access string, byKind map[string]string) EnvEdit {
		return EnvEdit{Name: name, Access: access, ByKind: byKind}
	}
	// defaults: dev guarded for everything; prod ask, but SSH locked
	if err := e.SaveGlobalEnvs([]EnvEdit{ge("dev", "guarded", nil), ge("prod", "ask", map[string]string{"ssh": "locked", "api": ""})}); err != nil {
		t.Fatal(err)
	}
	if e.SaveGlobalEnvs([]EnvEdit{ge("dev", "sometimes", nil)}) == nil {
		t.Fatal("unknown access must be refused")
	}
	g := e.GlobalEnvs()
	if g[1].AccessFor("ssh") != policy.Locked || g[1].AccessFor("api") != policy.Ask || len(g[1].ByKind) != 1 {
		t.Fatalf("defaults: %+v", g[1])
	}
	s, _ := e.EnsureService("billing")
	if s.Envs["prod"].Access != policy.Ask || s.Envs["dev"].Access != policy.Guarded {
		t.Fatalf("new API uses env defaults: %+v", s.Envs)
	}
	// data under prod: an API secret + allowed host, an SSH server tagged prod
	e.SetSecret("billing", "prod", "TOKEN", "tok-123456")
	e.AllowHost("billing", "prod", "api.billing.io")
	e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "root", HostKey: srv.HostKey, Password: "pw", Environment: "prod"})

	// rename prod → production
	r := ge("production", "ask", map[string]string{"ssh": "locked"})
	r.From = "prod"
	if err := e.SaveGlobalEnvs([]EnvEdit{ge("dev", "guarded", nil), r}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.store.GetService("billing")
	if _, old := b.Envs["prod"]; old || b.Envs["production"].Hosts[0] != "api.billing.io" {
		t.Fatalf("API env not moved: %+v", b.Envs)
	}
	if v, _ := e.vault.Get("billing", "production", "TOKEN"); v != "tok-123456" || e.vault.Has("billing", "prod", "TOKEN") {
		t.Fatal("API secret not moved with the env")
	}
	w, _ := e.store.GetService("web")
	if w.Environment != "production" || w.Envs["root"].SSH == nil {
		t.Fatalf("SSH tag not renamed, or SSH user touched: %+v", w)
	}
	// rename onto an existing name is refused
	bad := ge("dev", "", nil)
	bad.From = "production"
	if e.SaveGlobalEnvs([]EnvEdit{ge("dev", "", nil), bad}) == nil {
		t.Fatal("rename onto an existing name must fail")
	}
}

func TestGlobalEnvOldFormatLoads(t *testing.T) {
	var g []store.GlobalEnv
	if err := json.Unmarshal([]byte(`["dev",{"name":"prod","access":"ask"}]`), &g); err != nil || g[0].Name != "dev" || g[1].Access != "ask" {
		t.Fatalf("%v %+v", err, g)
	}
}

// The console sends rows as JSON: "from" must survive decoding (an embedded type
// with its own UnmarshalJSON once swallowed it and renames silently did nothing).
func TestEnvEditDecodesFrom(t *testing.T) {
	var rows []EnvEdit
	if err := json.Unmarshal([]byte(`[{"name":"production","from":"prod","by_kind":{"ssh":"locked"}}]`), &rows); err != nil {
		t.Fatal(err)
	}
	if rows[0].From != "prod" || rows[0].Name != "production" || rows[0].ByKind["ssh"] != "locked" {
		t.Fatalf("decoded: %+v", rows[0])
	}
}

// The window is brought up once per question: a retrying agent (same server, any
// command) and a still-waiting approval must not pop it again.
func TestWindowOpensOncePerQuestion(t *testing.T) {
	e := newEngine(t)
	opened := 0
	e.onNeed = func(Need) { opened++ }
	for _, cmd := range []string{"uptime", "uptime", "df -h"} {
		e.SSHExec(context.Background(), SSHRequest{Host: "root@203.0.113.7", Command: cmd})
	}
	if opened != 1 || len(e.Needs()) != 1 {
		t.Fatalf("setup for one server: opened %d times, %d forms", opened, len(e.Needs()))
	}
	srv := sshtest.New(t, "pw", nil)
	e.SetupSSH(SSHSetup{Service: "web", Addr: srv.Addr, User: "root", HostKey: srv.HostKey, Password: "pw", Access: "ask"})
	opened = 0
	for i := 0; i < 3; i++ {
		e.SSHExec(context.Background(), SSHRequest{Service: "web", Command: "rm -f /tmp/x"})
	}
	if opened != 1 {
		t.Fatalf("approval for one command opened the window %d times", opened)
	}
	// normal work never opens it
	opened = 0
	e.SetAccess("web", "root", policy.Full)
	e.SSHExec(context.Background(), SSHRequest{Service: "web", Command: "uptime"})
	if opened != 0 {
		t.Fatal("a call that needs nothing from the user must not open the window")
	}
}
