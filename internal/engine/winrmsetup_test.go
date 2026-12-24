package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

// AC-45
func TestSetupWinRMHTTPOnlyViaTunnel(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	err := e.SetupWinRM(WinRMSetup{Service: "w", Host: "10.0.0.5", HTTP: true, User: "admin", Password: "p"})
	if err == nil || err.Error() != "WinRM over HTTP is only allowed through a tunnel" {
		t.Fatalf("%v", err)
	}
	if _, ok := e.store.GetService("w"); ok {
		t.Fatal("nothing may be saved")
	}
}

// AC-56 (setup side) and the login rules.
func TestSetupWinRMLoginRules(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	base := WinRMSetup{Service: "w", Host: "w.test", User: "admin", Password: "p", CertPin: testPin}
	for name, mod := range map[string]func(*WinRMSetup){
		"basic over HTTP":   func(s *WinRMSetup) { s.Login, s.HTTP, s.ViaService, s.ViaEnv = "basic", true, "b", "o" },
		"basic with domain": func(s *WinRMSetup) { s.Login, s.User = "basic", `CORP\admin` },
		"unknown login":     func(s *WinRMSetup) { s.Login = "kerberos" },
		"no pin":            func(s *WinRMSetup) { s.CertPin = "" },
		"bad pin":           func(s *WinRMSetup) { s.CertPin = "xyz" },
		"bad cmdlet":        func(s *WinRMSetup) { s.ReadOnly = []string{"rm -rf"} },
		"no user":           func(s *WinRMSetup) { s.User = " " },
		"no password":       func(s *WinRMSetup) { s.Password = "" },
		"bad host":          func(s *WinRMSetup) { s.Host = "bad host!" },
	} {
		s := base
		mod(&s)
		if err := e.SetupWinRM(s); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	for user, env := range map[string]string{`CORP\admin`: "CORP.admin", "admin@corp.local": "admin@corp.local", "Administrator": "Administrator"} {
		s := base
		s.User = user
		if err := e.SetupWinRM(s); err != nil {
			t.Fatalf("%s: %v", user, err)
		}
		if en, ok := e.store.GetEnv("w", env); !ok || en.WinRM == nil || en.WinRM.User != user || en.WinRM.Login != "" {
			t.Fatalf("%s → %+v", user, en)
		}
	}
	s := base
	s.User, s.Login, s.ReadOnly = "local", "basic", []string{"Show-Report", "Show-"}
	if err := e.SetupWinRM(s); err != nil {
		t.Fatal(err)
	}
	if en, _ := e.store.GetEnv("w", "local"); en.WinRM.Login != "basic" || len(en.WinRM.ReadOnly) != 2 {
		t.Fatalf("%+v", en.WinRM)
	}
}

// AC-50, AC-51: a WinRM login named like an SSH user gets its own env.
func TestSetupWinRMOwnEnvBesideSSHUser(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	srv := sshtest.New(t, "pw", nil)
	if err := e.SetSSH("box", "Administrator", "box.test:22", "Administrator", srv.HostKey); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupWinRM(WinRMSetup{Service: "box", Host: "box.test", User: "Administrator", Password: "p", CertPin: testPin}); err != nil {
		t.Fatal(err)
	}
	w, ok := e.store.GetEnv("box", "winrm:Administrator")
	ssh, _ := e.store.GetEnv("box", "Administrator")
	if !ok || w.WinRM == nil || ssh.SSH == nil || ssh.WinRM != nil {
		t.Fatalf("winrm %+v ssh %+v", w, ssh)
	}
	_ = e.SetAccess("box", "winrm:Administrator", policy.Locked)
	_ = e.SetEnvEnabled("box", "winrm:Administrator", false)
	if ssh, _ = e.store.GetEnv("box", "Administrator"); ssh.Access == policy.Locked || ssh.Disabled {
		t.Fatal("access and disabled are per env")
	}
	if err := e.SetupWinRM(WinRMSetup{Service: "box", Env: "Administrator", Host: "box.test", User: "Administrator", Password: "p2", CertPin: testPin}); err == nil {
		t.Fatal("saving WinRM into the SSH env must be refused")
	}
	if _, ok := e.secret("box", "Administrator", WinRMPasswordName); ok {
		t.Fatal("the refused setup wrote a password")
	}
	// The SSH server's host is the WinRM guess for a new Windows login on it.
	if _, err := e.WinRMExec(context.Background(), WinRMRequest{Service: "box", User: "other", Script: "Get-Date"}); err != nil {
		t.Fatal(err)
	}
}

// Plan 3 gap (decision 14c): no kind's setup writes a secret into another kind's env.
func TestSetupKindsDontMix(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	err := e.SetupSQL(SQLSetup{Service: "win", Env: "admin", Engine: "postgres", Host: "127.0.0.1", Port: 5432,
		User: "u", Password: "db-pw", TLS: "disable"})
	if err == nil {
		t.Fatal("a database login can't go into a Windows env")
	}
	for _, n := range e.vault.Names("win", "admin") {
		if n == DBPasswordName {
			t.Fatal("DB_PASSWORD was written before the refusal")
		}
	}
	if err := e.SetupSQL(SQLSetup{Service: "win", Env: "db", Engine: "postgres", Host: "127.0.0.1", Port: 5432,
		User: "u", Password: "db-pw", TLS: "disable"}); err != nil {
		t.Fatal(err)
	}
	err = e.SetupWinRM(WinRMSetup{Service: "win", Env: "db", Host: "w.test", User: "u", Password: "w-pw", CertPin: testPin})
	if err == nil {
		t.Fatal("a Windows login can't go into a database env")
	}
	if _, ok := e.secret("win", "db", WinRMPasswordName); ok {
		t.Fatal("WINRM_PASSWORD was written before the refusal")
	}
}

// AC-53
func TestSetupWinRMDefaultAccess(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	_ = e.store.SetGlobalEnvs([]store.GlobalEnv{{Name: "prod", Access: "open", ByKind: map[string]string{"winrm": "guarded"}}})
	for svc, env := range map[string]string{"a": "prod", "b": ""} {
		if err := e.SetupWinRM(WinRMSetup{Service: svc, Host: "w.test", User: "u", Password: "p", CertPin: testPin, Environment: env}); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := e.store.GetEnv("a", "u")
	b, _ := e.store.GetEnv("b", "u")
	if a.Access != policy.Guarded || b.Access != policy.Ask {
		t.Fatalf("a %v b %v", a.Access, b.Access)
	}
}

// AC-57: Check certificate and Test connection save nothing.
func TestWinRMCertAndTestSaveNothing(t *testing.T) {
	e, f := winrmEngine(t, "open")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	f.cert = srv.Certificate()
	before := len(e.Services())
	form := WinRMSetup{Service: "new", Host: "new.test", User: `CORP\ops`, Password: "form-pw"}
	info, err := e.WinRMCert(context.Background(), form)
	if err != nil || info.Pin != dbexec.CertPin(srv.Certificate()) {
		t.Fatalf("%+v %v", info, err)
	}
	form.CertPin = info.Pin
	f.result = winrmexec.Result{Stdout: "corp\\ops\r\nPowerShell 5.1.17763\r\nWindows Server 2019\r\nelevated: False\r\n", ExitCode: zero()}
	got, err := e.WinRMTest(context.Background(), form)
	if err != nil || got != `corp\ops · PowerShell 5.1.17763 · Windows Server 2019 · elevated: False` {
		t.Fatalf("%q %v", got, err)
	}
	c := f.calls[len(f.calls)-1]
	if c.PW != "form-pw" || c.T.Pin != info.Pin || c.R.Script != winrmTestScript {
		t.Fatalf("%+v", c)
	}
	if len(e.Services()) != before {
		t.Fatal("test saved something")
	}
	if _, err := e.WinRMCert(context.Background(), WinRMSetup{Service: "x", Host: "x.test", User: "u", HTTP: true, ViaService: "b", ViaEnv: "o"}); err == nil {
		t.Fatal("HTTP has no certificate")
	}
}

// A blank password reuses the stored one only for the same server and user.
func TestWinRMStoredLoginOnlyForItsServer(t *testing.T) {
	e, f := winrmEngine(t, "open")
	f.result = winrmexec.Result{Stdout: "x", ExitCode: zero()}
	same := WinRMSetup{Service: "win", Env: "admin", Host: "win.test", User: `CORP\admin`, CertPin: testPin}
	if _, err := e.WinRMTest(context.Background(), same); err != nil || f.calls[0].PW != "win-pass-123" {
		t.Fatalf("%v", err)
	}
	moved := same
	moved.Host = "evil.test"
	if _, err := e.WinRMTest(context.Background(), moved); err == nil || !strings.Contains(err.Error(), "re-enter the password") {
		t.Fatalf("%v", err)
	}
	if err := e.SetupWinRM(moved); err == nil {
		t.Fatal("saving with another host and no password must be refused")
	}
	if err := e.SetupWinRM(same); err != nil {
		t.Fatalf("same server keeps its password: %v", err)
	}
}

func TestDeleteWinRMUser(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	if err := e.DeleteWinRMUser("win", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.GetEnv("win", "admin"); ok || len(e.vault.Names("win", "admin")) != 0 {
		t.Fatal("env and password must be gone")
	}
	if err := e.DeleteWinRMUser("win", "admin"); err == nil {
		t.Fatal("deleting twice must fail")
	}
}
