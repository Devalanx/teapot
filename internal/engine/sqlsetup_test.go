package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
)

// selfSignedCert is a server certificate for name (a copy of dbexec's test helper).
func selfSignedCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// AC-54
func TestParseDBURL(t *testing.T) {
	u, err := ParseDBURL("postgres://app:pw@db:5432/shop?sslmode=verify-full")
	if err != nil || u.Engine != "postgres" || u.Host != "db" || u.Port != 5432 || u.Database != "shop" || u.User != "app" || u.Password != "pw" || u.TLS != "verify-full" {
		t.Fatalf("%+v %v", u, err)
	}
	for in, want := range map[string]DBURL{
		"postgresql://app@db/shop":               {Engine: "postgres", Host: "db", Port: 5432, Database: "shop", User: "app"},
		"mysql://rep:p%40ss@my.test:3307/sales":  {Engine: "mysql", Host: "my.test", Port: 3307, Database: "sales", User: "rep", Password: "p@ss"},
		"sqlserver://sa@sql.test?database=shop":  {Engine: "sqlserver", Host: "sql.test", Port: 1433, Database: "shop", User: "sa"},
		"mssql://sa@[::1]:1500/shop":             {Engine: "sqlserver", Host: "::1", Port: 1500, Database: "shop", User: "sa"},
		"postgres://app@db/shop?sslmode=require": {Engine: "postgres", Host: "db", Port: 5432, Database: "shop", User: "app", TLS: "require"},
	} {
		if got, err := ParseDBURL(in); err != nil || got != want {
			t.Errorf("%s → %+v %v", in, got, err)
		}
	}
	if _, err := ParseDBURL("oracle://x@y/z"); err == nil || !strings.Contains(err.Error(), "postgres, mysql, sqlserver") {
		t.Fatalf("unknown engine: %v", err)
	}
}

// AC-54: from a pasted URL only the password goes to the vault; the URL is stored nowhere.
func TestSetupSQLFromURLStoresOnlyPassword(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	u, _ := ParseDBURL("postgres://reporter:Url-Pw-77@localhost:5432/shop?sslmode=disable")
	if err := e.SetupSQL(SQLSetup{Service: "shop", Engine: u.Engine, Host: u.Host, Port: u.Port, Database: u.Database, User: u.User, Password: u.Password, TLS: u.TLS}); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.vault.Get("shop", "reporter", DBPasswordName); v != "Url-Pw-77" {
		t.Fatal("password not in the vault")
	}
	b, _ := json.Marshal(e.store.ListServices())
	if strings.Contains(string(b), "Url-Pw-77") || strings.Contains(string(b), "postgres://") {
		t.Fatalf("store holds the URL or password: %s", b)
	}
}

// AC-41
func TestSetupSQLTLSDisableOnlyLocalOrVia(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	base := SQLSetup{Service: "x", Engine: "postgres", Port: 5432, User: "u", Password: "p", TLS: "disable"}
	for _, h := range []string{"localhost", "127.0.0.1", "::1"} {
		s := base
		s.Host = h
		if err := e.SetupSQL(s); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
	s := base
	s.Host = "db.example.com"
	if err := e.SetupSQL(s); err == nil || err.Error() != "TLS can only be off through a tunnel or on localhost" {
		t.Fatalf("%v", err)
	}
}

// AC-53
func TestSetupSQLDefaultAccess(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	_ = e.store.SetGlobalEnvs([]store.GlobalEnv{{Name: "prod", Access: "ask", ByKind: map[string]string{"sql": "guarded"}}})
	if err := e.SetupSQL(SQLSetup{Service: "a", Engine: "postgres", Host: "localhost", Port: 5432, User: "u", Password: "p", TLS: "disable", Environment: "prod"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupSQL(SQLSetup{Service: "b", Engine: "postgres", Host: "localhost", Port: 5432, User: "u", Password: "p", TLS: "disable"}); err != nil {
		t.Fatal(err)
	}
	a, _ := e.store.GetEnv("a", "u")
	b, _ := e.store.GetEnv("b", "u")
	if a.Access != policy.Guarded || b.Access != policy.Ask {
		t.Fatalf("a %v b %v", a.Access, b.Access)
	}
}

// AC-50, AC-51: a SQL login named like an SSH user gets its own env.
func TestSetupSQLOwnEnvBesideSSHUser(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	srv := sshtest.New(t, "pw", nil) // only for a valid host key; nothing connects
	if err := e.SetSSH("box", "postgres", "box.test:22", "postgres", srv.HostKey); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupSQL(SQLSetup{Service: "box", Engine: "postgres", Host: "localhost", Port: 5432, User: "postgres", Password: "p", TLS: "disable"}); err != nil {
		t.Fatal(err)
	}
	sq, ok := e.store.GetEnv("box", "sql:postgres")
	ssh, _ := e.store.GetEnv("box", "postgres")
	if !ok || sq.DB == nil || ssh.SSH == nil || ssh.DB != nil {
		t.Fatalf("sql %+v ssh %+v", sq, ssh)
	}
	_ = e.SetAccess("box", "sql:postgres", policy.Locked)
	if ssh, _ = e.store.GetEnv("box", "postgres"); ssh.Access == policy.Locked {
		t.Fatal("access is per env")
	}
	if err := e.SetupSQL(SQLSetup{Service: "box", Env: "postgres", Engine: "postgres", Host: "localhost", Port: 5432, User: "postgres", Password: "p", TLS: "disable"}); err == nil {
		t.Fatal("saving a DB into the SSH env must be refused")
	}
}

// AC-55 (engine side): a Windows login saves (env DOMAIN.user), and a call for
// user CORP\svc reaches it with the NTLM login type.
func TestSetupSQLWindowsLogin(t *testing.T) {
	e, f := sqlEngine(t, "open")
	if err := e.SetupSQL(SQLSetup{Service: "mssql", Engine: "sqlserver", Host: "localhost", Port: 1433, Database: "shop",
		User: `CORP\svc`, Login: "windows", Password: "pw", TLS: "disable", Access: "open"}); err != nil {
		t.Fatal(err)
	}
	if en, ok := e.store.GetEnv("mssql", "CORP.svc"); !ok || en.DB == nil || en.DB.User != `CORP\svc` {
		t.Fatalf("%+v", en)
	}
	if r := query(t, e, SQLRequest{Service: "mssql", User: `CORP\svc`, Query: "SELECT 1"}); r.Decision != "allow" {
		t.Fatalf("%+v", r)
	}
	if c := f.calls[len(f.calls)-1]; c.T.Login != "windows" || c.T.User != `CORP\svc` || c.A.Password != "pw" {
		t.Fatalf("%+v", c)
	}
}

// Decision 9b: a blank password keeps the stored one only for the same server.
func TestStoredLoginOnlyForItsServer(t *testing.T) {
	e, f := sqlEngine(t, "open")
	moved := SQLSetup{Service: "shop", Env: "app", Engine: "postgres", Host: "localhost", Port: 5433, Database: "shop", User: "app", TLS: "disable"}
	if err := e.SetupSQL(moved); err == nil || !strings.Contains(err.Error(), "re-enter the password") {
		t.Fatalf("setup: %v", err)
	}
	if _, err := e.SQLTest(context.Background(), moved); err == nil || f.n() != 0 {
		t.Fatalf("test connection must not send the stored password elsewhere: %v, calls %d", err, f.n())
	}
	same := moved
	same.Port = 5432
	same.Host = "127.0.0.1"
	if err := e.SetupSQL(same); err != nil {
		t.Fatalf("same server keeps its password: %v", err)
	}
}

// AC-52
func TestCaptureReservedNames(t *testing.T) {
	for _, n := range []string{DBPasswordName, DBClientCertName, DBClientKeyName, WinRMPasswordName} {
		if _, err := compileCaptures([]Capture{{Name: n, From: "regex:x"}}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestSetupSQLLoginRules(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	base := SQLSetup{Service: "x", Host: "localhost", Port: 1, TLS: "disable", Password: "p"}
	bad := map[string]SQLSetup{
		"unknown engine":         {Engine: "oracle", User: "u"},
		"cert on sqlserver":      {Engine: "sqlserver", User: "u", Login: "cert"},
		"windows on postgres":    {Engine: "postgres", User: `D\u`, Login: "windows"},
		"windows without domain": {Engine: "sqlserver", User: "u", Login: "windows"},
		"sql login with domain":  {Engine: "sqlserver", User: `D\u`},
		"require without pin":    {Engine: "postgres", User: "u", TLS: "require"},
		"no password":            {Engine: "postgres", User: "nopw", Password: "-"},
		"cert login needs tls":   {Engine: "postgres", User: "u", Login: "cert"},
		"bad CA":                 {Engine: "postgres", User: "u", TLS: "verify-ca", CA: "nope"},
	}
	for name, s := range bad {
		s.Service, s.Host, s.Port = base.Service, base.Host, base.Port
		if s.TLS == "" {
			s.TLS = base.TLS
		}
		switch s.Password {
		case "":
			s.Password = base.Password
		case "-":
			s.Password = ""
		}
		if err := e.SetupSQL(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// AC-57: certificate and test connection save nothing.
func TestSQLCertAndTestConnectionSaveNothing(t *testing.T) {
	e, f := sqlEngine(t, "open")
	cert := selfSignedCert(t, "db.test")
	f.cert, f.version = cert, "PostgreSQL 17.2"
	s := SQLSetup{Service: "new", Engine: "postgres", Host: "db.test", Port: 5432, Database: "shop", User: "u", Password: "pw", TLS: "require"}
	info, err := e.SQLCert(context.Background(), s)
	if err != nil || info.Pin != dbexec.CertPin(cert) || info.Subject == "" {
		t.Fatalf("%+v %v", info, err)
	}
	s.CertPin = info.Pin
	v, err := e.SQLTest(context.Background(), s)
	if err != nil || v != "PostgreSQL 17.2" {
		t.Fatalf("%q %v", v, err)
	}
	last := f.calls[len(f.calls)-1]
	if last.A.Password != "pw" || last.T.TLS.Pin != info.Pin {
		t.Fatalf("test used %+v", last)
	}
	if _, ok := e.store.GetService("new"); ok || e.vault.Has("new", "u", DBPasswordName) {
		t.Fatal("test connection must not save")
	}
}

func TestSetupSQLFromPgpass(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	p := filepath.Join(t.TempDir(), "pgpass")
	_ = os.WriteFile(p, []byte("# comment\nother:5432:*:u:nope\nlocalhost:5432:shop:rep:pa\\:ss\n"), 0o600)
	t.Setenv("PGPASSFILE", p)
	if err := e.SetupSQL(SQLSetup{Service: "x", Engine: "postgres", Host: "localhost", Port: 5432, Database: "shop", User: "rep", TLS: "disable", FromPgpass: true}); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.vault.Get("x", "rep", DBPasswordName); v != "pa:ss" {
		t.Fatalf("got %q", v)
	}
	if err := e.SetupSQL(SQLSetup{Service: "x", Engine: "postgres", Host: "localhost", Port: 5432, Database: "shop", User: "nobody", TLS: "disable", FromPgpass: true}); err == nil {
		t.Fatal("no matching line must be an error")
	}
}

// A jump host used by a database login can't be deleted (plan 2 rule, extended).
func TestDeleteJumpHostUsedByDB(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	hop := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupSQL(SQLSetup{Service: "shop", Env: "app", Engine: "postgres", Host: "db.internal", Port: 5432, User: "app", Password: "p",
		TLS: "disable", ViaService: "bastion", ViaEnv: "ops"}); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteSSHUser("bastion", "ops"); err == nil || !strings.Contains(err.Error(), "shop/app") {
		t.Fatalf("%v", err)
	}
	if err := e.DeleteDBUser("shop", "app"); err != nil || e.vault.Has("shop", "app", DBPasswordName) {
		t.Fatalf("delete login: %v", err)
	}
}

func TestServiceKindSQL(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	s, _ := e.store.GetService("shop")
	if k, d, _ := e.ServiceKind(s); k != KindSQL || d != "postgres://app@127.0.0.1:5432/shop" {
		t.Fatalf("%s %s", k, d)
	}
}
