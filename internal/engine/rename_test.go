package engine

import "testing"

// Plan 3 gap (decision 14b): renaming the global environment "prod" must not
// rename a login whose env happens to be called "prod".
func TestRenameEnvKeepsLogins(t *testing.T) {
	e, _ := winrmEngine(t, "open")
	if err := e.SetupSQL(SQLSetup{Service: "shop", Env: "prod", Engine: "postgres", Host: "127.0.0.1", Port: 5432,
		Database: "shop", User: "prod", Password: "p", TLS: "disable"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupWinRM(WinRMSetup{Service: "win", Env: "prod", Host: "win.test", User: "prod", Password: "p", CertPin: testPin}); err != nil {
		t.Fatal(err)
	}
	_ = e.store.SetServiceEnvironment("shop", "prod")
	if err := e.renameEnv("prod", "production"); err != nil {
		t.Fatal(err)
	}
	if en, ok := e.store.GetEnv("shop", "prod"); !ok || en.DB == nil {
		t.Fatal("the DB login was renamed")
	}
	if en, ok := e.store.GetEnv("win", "prod"); !ok || en.WinRM == nil {
		t.Fatal("the Windows login was renamed")
	}
	if s, _ := e.store.GetService("shop"); s.Environment != "production" {
		t.Fatalf("the service's environment tag must follow: %q", s.Environment)
	}
}
