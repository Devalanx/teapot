package sshexec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
)

func TestExecPasswordKeyStdinExitAndPin(t *testing.T) {
	pemKey, pub := sshtest.NewClientKey(t)
	srv := sshtest.New(t, "pw", pub)
	ctx := context.Background()
	tgt := Target{Addr: srv.Addr, User: "u", HostKey: srv.HostKey}

	// password auth, plain command
	res, err := Exec(ctx, tgt, Auth{Password: "pw"}, Request{Command: "uptime"})
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "ran: uptime\n" {
		t.Fatalf("password exec: %v %+v", err, res)
	}
	// key auth, stdin piped through
	res, err = Exec(ctx, tgt, Auth{Key: pemKey}, Request{Command: "cat", Stdin: "hello"})
	if err != nil || string(res.Stdout) != "hello" {
		t.Fatalf("key exec with stdin: %v %+v", err, res)
	}
	// non-zero exit + stderr
	res, err = Exec(ctx, tgt, Auth{Password: "pw"}, Request{Command: "fail"})
	if err != nil || res.ExitCode != 3 || string(res.Stderr) != "boom" {
		t.Fatalf("exit code: %v %+v", err, res)
	}
	// output cap
	res, err = Exec(ctx, tgt, Auth{Password: "pw"}, Request{Command: "cat", Stdin: strings.Repeat("x", 100), MaxOutput: 10})
	if err != nil || len(res.Stdout) != 10 || !res.Truncated {
		t.Fatalf("cap: %v %+v", err, res)
	}
	// wrong password fails
	if _, err := Exec(ctx, tgt, Auth{Password: "nope"}, Request{Command: "x", Timeout: 5 * time.Second}); err == nil {
		t.Fatal("wrong password must fail")
	}
	// a different pinned key is refused (MITM guard)
	other := sshtest.New(t, "pw", nil)
	bad := Target{Addr: srv.Addr, User: "u", HostKey: other.HostKey}
	if _, err := Exec(ctx, bad, Auth{Password: "pw"}, Request{Command: "x"}); err == nil {
		t.Fatal("mismatched host key must be refused")
	}
	// no pin → refused before dialing
	if _, err := Exec(ctx, Target{Addr: srv.Addr, User: "u"}, Auth{Password: "pw"}, Request{Command: "x"}); err == nil {
		t.Fatal("missing host key must be refused")
	}
}

func TestFetchHostKey(t *testing.T) {
	srv := sshtest.New(t, "pw", nil)
	k, err := FetchHostKey(context.Background(), srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	if AuthorizedKey(k) != srv.HostKey {
		t.Fatalf("got %q want %q", AuthorizedKey(k), srv.HostKey)
	}
}

// AC-19: a target reached through a hop still has its own host key checked.
func TestExecThroughHop(t *testing.T) {
	ctx := context.Background()
	hop := sshtest.New(t, "hop-pw", nil)
	tgt := sshtest.New(t, "tgt-pw", nil)
	hc, err := Connect(ctx, Target{Addr: hop.Addr, User: "j", HostKey: hop.HostKey}, Auth{Password: "hop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	res, err := Exec(ctx, Target{Addr: tgt.Addr, User: "u", HostKey: tgt.HostKey, Dial: hc.DialContext},
		Auth{Password: "tgt-pw"}, Request{Command: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "ran: hello\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
	if got := hop.Forwarded(); len(got) != 1 || got[0] != tgt.Addr {
		t.Fatalf("hop forwarded %v, want [%s]", got, tgt.Addr)
	}
}

// AC-19: pinning the wrong key for the target fails before any credential is sent.
func TestExecThroughHopChecksTargetKey(t *testing.T) {
	ctx := context.Background()
	hop := sshtest.New(t, "hop-pw", nil)
	tgt := sshtest.New(t, "tgt-pw", nil)
	hc, err := Connect(ctx, Target{Addr: hop.Addr, User: "j", HostKey: hop.HostKey}, Auth{Password: "hop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	_, err = Exec(ctx, Target{Addr: tgt.Addr, User: "u", HostKey: hop.HostKey, Dial: hc.DialContext},
		Auth{Password: "tgt-pw"}, Request{Command: "hello"})
	if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("err = %v, want host key mismatch", err)
	}
	if n := tgt.AuthAttempts(); n != 0 {
		t.Fatalf("target got %d credential attempts, want 0", n)
	}
}

func TestFetchHostKeyVia(t *testing.T) {
	ctx := context.Background()
	hop := sshtest.New(t, "hop-pw", nil)
	tgt := sshtest.New(t, "tgt-pw", nil)
	hc, err := Connect(ctx, Target{Addr: hop.Addr, User: "j", HostKey: hop.HostKey}, Auth{Password: "hop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	k, err := FetchHostKeyVia(ctx, tgt.Addr, hc.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if AuthorizedKey(k) != tgt.HostKey {
		t.Fatal("got the wrong host key")
	}
}

func TestWithPort(t *testing.T) {
	for in, want := range map[string]string{
		"host": "host:22", "host:2222": "host:2222", "10.0.0.1": "10.0.0.1:22",
		"::1": "[::1]:22", "[::1]": "[::1]:22", "[::1]:2200": "[::1]:2200",
	} {
		if got := WithPort(in, "22"); got != want {
			t.Errorf("WithPort(%q) = %q, want %q", in, got, want)
		}
	}
}
