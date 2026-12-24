package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

// withAudit gives e an audit log keyed from its vault; returns the log's path.
func withAudit(t *testing.T, e *Engine) string {
	t.Helper()
	key, err := e.vault.DeriveKey("teapot-audit")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	e.audit = audit.Open(path, key, e.vault)
	return path
}

func auditRecords(t *testing.T, e *Engine) (string, []audit.Record) {
	t.Helper()
	var buf bytes.Buffer
	if err := e.AuditExport(&buf); err != nil {
		t.Fatal(err)
	}
	var recs []audit.Record
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var r audit.Record
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		recs = append(recs, r)
	}
	return buf.String(), recs
}

func hasRecord(recs []audit.Record, kind, actor, decision string) bool {
	for _, r := range recs {
		if r.Kind == kind && r.Actor == actor && (decision == "" || r.Decision == decision) {
			return true
		}
	}
	return false
}

func echoServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.Write([]byte(r.URL.String() + " " + r.Header.Get("Authorization")))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAuditRecordsDecisionsAndAdminWithoutSecrets(t *testing.T) {
	const secret = "super-secret-xyz"
	e := newEngine(t)
	withAudit(t, e)
	srv := echoServer(t, nil)
	host := hostOf(t, srv.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.SetEnv("jira", "prod", []string{host}, policy.Open))
	must(e.SetSecret("jira", "prod", "API_TOKEN", secret))
	res, err := e.Call(context.Background(), CallRequest{Code: "c", Service: "jira", Env: "prod", Method: "GET",
		URL: srv.URL + "/x?echo=" + secret, Injections: []store.Injection{{Mode: "bearer", Secret: "API_TOKEN"}}})
	if err != nil || res.Decision != "allow" {
		t.Fatalf("call: %v %+v", err, res)
	}
	res, _ = e.Call(context.Background(), CallRequest{Code: "c2", Service: "jira", Env: "prod", Method: "GET", URL: "https://elsewhere.example/",
		Injections: []store.Injection{{Mode: "bearer", Secret: "API_TOKEN"}}})
	if res.Decision != "deny" {
		t.Fatalf("off-allowlist call: %+v", res)
	}
	must(e.AllowHost("jira", "prod", "api.example"))
	must(e.RemoveHost("jira", "prod", "api.example"))
	must(e.SetAccess("jira", "prod", policy.Ask))
	must(e.RenameSecret("jira", "API_TOKEN", "TOKEN"))
	must(e.UnsetSecret("jira", "prod", "TOKEN"))
	must(e.SetEnvEnabled("jira", "prod", false))
	must(e.StopEnv("prod", true))
	must(e.StopEnv("prod", false))

	raw, recs := auditRecords(t, e)
	if strings.Contains(raw, secret) {
		t.Fatalf("a secret value reached audit.log:\n%s", raw)
	}
	for _, w := range []struct{ kind, actor, decision string }{
		{"secret_set", audit.Human, ""}, {"call", audit.Agent, "allow"}, {"call", audit.Agent, "deny"},
		{"host_allow", audit.Human, ""}, {"host_remove", audit.Human, ""}, {"access", audit.Human, ""},
		{"secret_rename", audit.Human, ""}, {"secret_delete", audit.Human, ""}, {"env_disable", audit.Human, ""},
		{"env_stop", audit.Human, "stopped"}, {"env_stop", audit.Human, "resumed"},
	} {
		if !hasRecord(recs, w.kind, w.actor, w.decision) {
			t.Errorf("no %s/%s/%s record in:\n%s", w.kind, w.actor, w.decision, raw)
		}
	}
	if n, err := e.AuditVerify(); err != nil || n != int64(len(recs)) {
		t.Fatalf("verify = %d, %v (want %d)", n, err, len(recs))
	}
}

func TestAuditApprovals(t *testing.T) {
	e, _ := sshEngine(t, policy.Ask)
	withAudit(t, e)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	run := func() *SSHResult {
		res, err := e.SSHExec(context.Background(), SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := run()
	if res.Decision != "ask" || !e.Approve(res.PendingID, "always", 0) {
		t.Fatalf("want a pending ask: %+v", res)
	}
	if res = run(); res.Decision != "allow" {
		t.Fatalf("always grant should run: %+v", res)
	}
	if err := e.DisableAlways(e.ApprovalHistory("web")[0].Key); err != nil {
		t.Fatal(err)
	}
	res = run()
	if !e.Deny(res.PendingID) {
		t.Fatal("deny")
	}
	raw, recs := auditRecords(t, e)
	for _, w := range [][3]string{
		{"ssh_exec", audit.Agent, "ask"}, {"approval", audit.Human, "approved"}, {"ssh_exec", audit.Agent, "allow"},
		{"approval", audit.Human, "disabled"}, {"approval", audit.Human, "denied"},
	} {
		if !hasRecord(recs, w[0], w[1], w[2]) {
			t.Errorf("no %v record in:\n%s", w, raw)
		}
	}
	if strings.Contains(raw, "hunter2pw") {
		t.Fatal("password in audit.log")
	}
}

// The stop switch refuses every kind into the environment before anything runs,
// and resuming lets calls through again.
func TestStoppedEnvRefusesEveryKind(t *testing.T) {
	e, _ := sshEngine(t, policy.Full)
	withAudit(t, e)
	e.SetSecret("web", "prod", SSHPasswordName, "hunter2pw")
	var hits atomic.Int32
	srv := echoServer(t, &hits)
	if err := e.SetEnv("api", "prod", []string{hostOf(t, srv.URL)}, policy.Open); err != nil {
		t.Fatal(err)
	}
	fs := &fakeSQL{}
	fw := &fakeWinRM{result: winrmexec.Result{Stdout: "ok", ExitCode: zero()}}
	e.sql, e.winrm = fs, fw
	if err := e.SetupSQL(SQLSetup{Service: "shop", Env: "app", Engine: "postgres", Host: "127.0.0.1", Port: 5432, Database: "shop",
		User: "app", Password: "db-pass-123", TLS: "disable", Access: "full", Environment: "prod"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupWinRM(WinRMSetup{Service: "win", Env: "admin", Host: "win.test", User: "admin",
		Password: "win-pass-123", CertPin: testPin, Access: "full", Environment: "prod"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	type outcome struct{ decision, message string }
	calls := map[string]func() outcome{
		"call": func() outcome {
			r, _ := e.Call(ctx, CallRequest{Code: "c", Service: "api", Env: "prod", Method: "GET", URL: srv.URL + "/"})
			return outcome{r.Decision, r.Message}
		},
		"ssh_exec": func() outcome {
			r, _ := e.SSHExec(ctx, SSHRequest{Service: "web", Env: "prod", Command: "uptime"})
			return outcome{r.Decision, r.Message}
		},
		"ssh_upload": func() outcome {
			r, _ := e.SSHUpload(ctx, SSHFile{Service: "web", Env: "prod", Path: "/tmp/x", Content: "hi"})
			return outcome{r.Decision, r.Message}
		},
		"ssh_download": func() outcome {
			r, _ := e.SSHDownload(ctx, SSHFile{Service: "web", Env: "prod", Path: "/etc/hostname"})
			return outcome{r.Decision, r.Message}
		},
		"sql_query": func() outcome {
			r, _ := e.SQLQuery(ctx, SQLRequest{Service: "shop", Env: "app", Query: "select 1"})
			return outcome{r.Decision, r.Message}
		},
		"winrm_exec": func() outcome {
			r, _ := e.WinRMExec(ctx, WinRMRequest{Service: "win", Env: "admin", Script: "Get-Date"})
			return outcome{r.Decision, r.Message}
		},
	}
	if err := e.StopEnv("prod", true); err != nil {
		t.Fatal(err)
	}
	for kind, call := range calls {
		if o := call(); o.decision != "deny" || o.message != "the user stopped agents in prod — ask them to resume" {
			t.Errorf("%s while stopped: %+v", kind, o)
		}
	}
	if hits.Load() != 0 || fs.n() != 0 || fw.n() != 0 {
		t.Fatalf("something ran while stopped: http %d sql %d winrm %d", hits.Load(), fs.n(), fw.n())
	}
	_, recs := auditRecords(t, e)
	for kind := range calls {
		if !hasRecord(recs, kind, audit.Agent, "deny") {
			t.Errorf("no audited deny for %s", kind)
		}
	}
	// Another environment is untouched; renaming nothing keeps the switch on save.
	if err := e.SaveGlobalEnvs([]EnvEdit{{Name: "dev"}, {Name: "prod", From: "prod"}}); err != nil {
		t.Fatal(err)
	}
	if o := calls["call"](); o.decision != "deny" {
		t.Fatalf("saving the environments list must keep prod stopped: %+v", o)
	}

	if err := e.StopEnv("prod", false); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"call", "ssh_exec", "sql_query", "winrm_exec"} {
		if o := calls[kind](); o.decision != "allow" {
			t.Errorf("%s after resume: %+v", kind, o)
		}
	}
}

func TestRateLimitTripsAndRecovers(t *testing.T) {
	e := newEngine(t)
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return now }
	srv := echoServer(t, nil)
	for _, s := range []string{"a", "b"} {
		if err := e.SetEnv(s, "dev", []string{hostOf(t, srv.URL)}, policy.Open); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.SaveGlobalEnvs([]EnvEdit{{Name: "dev", From: "dev", RateLimit: 3}, {Name: "prod", From: "prod"}}); err != nil {
		t.Fatal(err)
	}
	call := func(svc string) *CallResult {
		r, err := e.Call(context.Background(), CallRequest{Code: "c", Service: svc, Env: "dev", Method: "GET", URL: srv.URL + "/"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for i := range 3 {
		if r := call("a"); r.Decision != "allow" {
			t.Fatalf("call %d: %+v", i, r)
		}
	}
	if r := call("a"); r.Decision != "deny" || r.Message != "rate limited — slow down" {
		t.Fatalf("4th call in a minute: %+v", r)
	}
	if r := call("b"); r.Decision != "allow" {
		t.Fatalf("another service has its own bucket: %+v", r)
	}
	now = now.Add(20 * time.Second) // 3/min: one call back every 20 s
	if r := call("a"); r.Decision != "allow" {
		t.Fatalf("after 20s: %+v", r)
	}
	if r := call("a"); r.Decision != "deny" {
		t.Fatalf("bucket should be empty again: %+v", r)
	}
	if err := e.SaveGlobalEnvs([]EnvEdit{{Name: "dev", From: "dev", RateLimit: -1}}); err == nil {
		t.Fatal("a negative rate limit must be refused")
	}
}
