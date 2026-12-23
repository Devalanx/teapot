package engine

import (
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
)

// setupHop saves svc/user on srv with a password, optionally through via.
func setupHop(t *testing.T, e *Engine, srv *sshtest.Server, svc, user, pw, access string, via *store.ViaRef) error {
	t.Helper()
	s := SSHSetup{Service: svc, Env: user, Addr: srv.Addr, User: user, HostKey: srv.HostKey, Password: pw, Access: access}
	if via != nil {
		s.ViaService, s.ViaEnv = via.Service, via.Env
	}
	return e.SetupSSH(s)
}

func ref(svc, env string) *store.ViaRef { return &store.ViaRef{Service: svc, Env: env} }

// AC-21: loops and chains longer than 3 hops are rejected at setup.
func TestSetupViaRejectsLoopAndLongChains(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil) // setup doesn't connect; one server is enough
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(setupHop(t, e, srv, "h1", "ops", "pw", "ask", nil))
	must(setupHop(t, e, srv, "h2", "ops", "pw", "ask", ref("h1", "ops")))
	must(setupHop(t, e, srv, "h3", "ops", "pw", "ask", ref("h2", "ops")))
	must(setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("h3", "ops"))) // 3 hops: allowed

	cases := []struct {
		name, svc, user string
		via             *store.ViaRef
		want            string
	}{
		{"four hops", "far", "deploy", ref("app", "deploy"), "too many hops"},
		{"loop back", "h1", "ops", ref("h3", "ops"), "tunnel loop"},
		{"self", "solo", "ops", ref("solo", "ops"), "tunnel loop"},
		{"unknown hop", "x", "ops", ref("nope", "ops"), "not a set-up SSH server"},
	}
	for _, c := range cases {
		err := setupHop(t, e, srv, c.svc, c.user, "pw", "ask", c.via)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	// A rejected setup wrote nothing: h1 is still direct.
	if en, _ := e.store.GetEnv("h1", "ops"); en.SSH.Via != nil {
		t.Fatalf("h1 via = %v after a rejected setup", en.SSH.Via)
	}
}

// Re-pinning a host key (CLI SetSSH) keeps the jump host.
func TestSetSSHKeepsVia(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, srv, "bastion", "ops", "pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("bastion", "ops")); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSSH("app", "deploy", srv.Addr, "deploy", srv.HostKey); err != nil {
		t.Fatal(err)
	}
	if en, _ := e.store.GetEnv("app", "deploy"); en.SSH.Via == nil || en.SSH.Via.String() != "bastion/ops" {
		t.Fatalf("via = %v", en.SSH.Via)
	}
}

// A jump host in use can't be deleted, one user at a time or as a whole server.
func TestDeleteJumpHostInUse(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	setupHop(t, e, srv, "bastion", "ops", "pw", "ask", nil)
	setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("bastion", "ops"))
	err := e.DeleteSSHUser("bastion", "ops")
	if err == nil || !strings.Contains(err.Error(), "app/deploy") {
		t.Fatalf("err = %v, want it to name app/deploy", err)
	}
	if err := e.DeleteService("bastion"); err == nil || !strings.Contains(err.Error(), "app/deploy") {
		t.Fatalf("DeleteService: err = %v, want it to name app/deploy", err)
	}
	if err := e.DeleteSSHUser("app", "deploy"); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteSSHUser("bastion", "ops"); err != nil {
		t.Fatalf("unused jump host should delete: %v", err)
	}
}

// A pinned key is only reused when the route is the same as well.
func TestPinnedMatchesComparesVia(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	setupHop(t, e, srv, "bastion", "ops", "pw", "ask", nil)
	setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("bastion", "ops"))
	if !e.PinnedMatches("app", srv.Addr, srv.HostKey, ref("bastion", "ops")) {
		t.Fatal("same server, same route should match")
	}
	if e.PinnedMatches("app", srv.Addr, srv.HostKey, nil) {
		t.Fatal("a different route must re-fetch the key")
	}
}
