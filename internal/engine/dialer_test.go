package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
)

func hopTo(name string, s *sshtest.Server, key, pw string) hopDial {
	return hopDial{name: name, target: sshexec.Target{Addr: s.Addr, User: "ops", HostKey: key}, auth: sshexec.Auth{Password: pw}}
}

// AC-23c: the Dialer connects only to the endpoint's pinned host:port.
func TestDialerRefusesOtherAddresses(t *testing.T) {
	ctx := context.Background()
	srv := sshtest.New(t, "pw", nil)
	d := &pinnedDialer{allowed: srv.Addr}
	for _, c := range []struct{ network, addr string }{
		{"tcp", "127.0.0.1:1"}, {"tcp", "example.com:22"}, {"udp", srv.Addr},
	} {
		if _, err := d.DialContext(ctx, c.network, c.addr); err == nil || !strings.Contains(err.Error(), "address not allowed") {
			t.Errorf("%s %s: err = %v, want address not allowed", c.network, c.addr, err)
		}
	}
	conn, err := d.DialContext(ctx, "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("pinned address refused: %v", err)
	}
	conn.Close()

	// With a jump host, the hop's own address is still not a valid destination.
	hop := sshtest.New(t, "h-pw", nil)
	hd := &pinnedDialer{allowed: srv.Addr, hops: []hopDial{hopTo("hop/ops", hop, hop.HostKey, "h-pw")}}
	if _, err := hd.DialContext(ctx, "tcp", hop.Addr); err == nil || !strings.Contains(err.Error(), "address not allowed") {
		t.Fatalf("hop address as destination: %v", err)
	}
	if n := hop.AuthAttempts(); n != 0 {
		t.Fatal("a refused address must not open the chain")
	}
}

// AC-23c: Env.Hosts (the HTTP allowlist) neither widens nor narrows SSH egress.
func TestSSHIgnoresEnvHosts(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, srv, "box", "ops", "pw", "open", nil); err != nil {
		t.Fatal(err)
	}
	en, _ := e.store.GetEnv("box", "ops")
	en.Hosts = []string{"evil.example"} // doesn't name the server: must not block it
	e.store.UpsertEnv("box", en)
	res, err := e.SSHExec(context.Background(), SSHRequest{Service: "box", Env: "ops", Command: "uptime"})
	if err != nil || res.Stdout != "ran: uptime\n" {
		t.Fatalf("Env.Hosts changed SSH egress: %+v %v", res, err)
	}
}

// AC-19: A → B → target, each hop's key checked, target's own key checked.
func TestDialerChainsHops(t *testing.T) {
	ctx := context.Background()
	a, b, tgt := sshtest.New(t, "a-pw", nil), sshtest.New(t, "b-pw", nil), sshtest.New(t, "t-pw", nil)
	d := &pinnedDialer{allowed: tgt.Addr, hops: []hopDial{hopTo("a/ops", a, a.HostKey, "a-pw"), hopTo("b/ops", b, b.HostKey, "b-pw")}}
	res, err := sshexec.Exec(ctx, sshexec.Target{Addr: tgt.Addr, User: "u", HostKey: tgt.HostKey, Dial: d.DialContext},
		sshexec.Auth{Password: "t-pw"}, sshexec.Request{Command: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "ran: x\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
	if fa, fb := a.Forwarded(), b.Forwarded(); len(fa) != 1 || fa[0] != b.Addr || len(fb) != 1 || fb[0] != tgt.Addr {
		t.Fatalf("A forwarded %v, B forwarded %v", fa, fb)
	}
	// Closing the target connection closes the whole chain (no leaked hop clients).
	deadline := time.Now().Add(3 * time.Second)
	for a.Open()+b.Open()+tgt.Open() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := a.Open() + b.Open() + tgt.Open(); n != 0 {
		t.Fatalf("%d connections still open after the call", n)
	}
}

// AC-20: a changed key on any hop stops the chain there; no later hop or the
// target receives a credential.
func TestDialerHopKeyChanged(t *testing.T) {
	ctx := context.Background()
	a, b, tgt := sshtest.New(t, "a-pw", nil), sshtest.New(t, "b-pw", nil), sshtest.New(t, "t-pw", nil)
	for _, c := range []struct {
		name string
		hops []hopDial
		bad  string
	}{
		{"first hop", []hopDial{hopTo("a/ops", a, tgt.HostKey, "a-pw"), hopTo("b/ops", b, b.HostKey, "b-pw")}, "a/ops"},
		{"second hop", []hopDial{hopTo("a/ops", a, a.HostKey, "a-pw"), hopTo("b/ops", b, a.HostKey, "b-pw")}, "b/ops"},
	} {
		d := &pinnedDialer{allowed: tgt.Addr, hops: c.hops}
		_, err := sshexec.Exec(ctx, sshexec.Target{Addr: tgt.Addr, User: "u", HostKey: tgt.HostKey, Dial: d.DialContext},
			sshexec.Auth{Password: "t-pw"}, sshexec.Request{Command: "x"})
		var he *hopError
		if !errors.As(err, &he) || he.hop != c.bad || !strings.Contains(err.Error(), "host key mismatch") {
			t.Fatalf("%s: err = %v, want a host key mismatch on %s", c.name, err, c.bad)
		}
	}
	if n := b.AuthAttempts() + tgt.AuthAttempts(); n != 0 {
		t.Fatalf("a later hop or the target got %d credential attempts, want 0", n)
	}
}

// AC-23: the console's host-key check doesn't log in to a locked or disabled hop.
func TestFetchHostKeyRefusesLockedHop(t *testing.T) {
	e := newEngine(t)
	hop, tgt := sshtest.New(t, "h-pw", nil), sshtest.New(t, "t-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "h-pw", "locked", nil); err != nil {
		t.Fatal(err)
	}
	_, err := e.FetchHostKey(context.Background(), tgt.Addr, ref("bastion", "ops"))
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("err = %v, want locked", err)
	}
	if n := hop.AuthAttempts(); n != 0 {
		t.Fatalf("locked hop got %d logins", n)
	}
}
