package dbexec

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func pgTarget(addr, mode, pin, ca string) Target {
	return Target{Engine: "postgres", Addr: addr, Database: "shop", User: "app_ro", TLS: TLS{Mode: mode, Pin: pin, CA: ca}}
}

func ctx5(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func req1() Request {
	return Request{Query: "SELECT 1", Rows: true, MaxRows: 1, MaxBytes: 1 << 10, Timeout: 5 * time.Second}
}

func TestTLSConfigModes(t *testing.T) {
	if c, err := tlsConfig(TLS{Mode: "disable"}, "h"); c != nil || err != nil {
		t.Fatal("disable = no TLS")
	}
	if _, err := tlsConfig(TLS{Mode: "require"}, "h"); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("require without a pin must be refused: %v", err)
	}
	if _, err := tlsConfig(TLS{Mode: "prefer"}, "h"); err == nil {
		t.Fatal("unknown mode")
	}
	if _, err := tlsConfig(TLS{Mode: "verify-ca", CA: "not pem"}, "h"); err == nil {
		t.Fatal("bad CA")
	}
	if _, err := tlsConfig(TLS{Mode: "verify-ca"}, "h"); err == nil || !strings.Contains(err.Error(), "CA certificate") {
		t.Fatalf("verify-ca on system roots alone must be refused: %v", err)
	}
}

// Decision 9e: a pin mismatch is reported as ErrCertChanged even when the
// driver flattens the handshake error into text.
func TestCertChangedSurvivesDriverWrapping(t *testing.T) {
	_, st, _ := tlsConfigState(TLS{Mode: "require", Pin: "00"}, "h")
	st.changed = fmt.Errorf("%w: x", ErrCertChanged)
	err := connErr(fmt.Errorf("TLS Handshake failed: %v", st.changed), st)
	if !errors.Is(err, ErrCertChanged) {
		t.Fatalf("%v", err)
	}
}

// AC-40: verify-full with a certificate for another host fails before the login is sent.
func TestPostgresTLSRefusedBeforeLogin(t *testing.T) {
	cert, ca := selfSigned(t, "other.test")
	addr, got := fakeTLSServer(t, cert, pgPre)
	if _, err := Exec(ctx5(t), pgTarget(addr, "verify-full", "", ca), Auth{Password: "s3cret"}, directDial, req1()); err == nil {
		t.Fatal("connection must fail")
	}
	if s := <-got; s != "" {
		t.Fatalf("server received %q after the failed handshake", s)
	}
}

// AC-40: a pin that does not match → ErrCertChanged, nothing sent. Control: the
// right pin gets as far as the startup message (proves the fake would see a login).
func TestPostgresPinMismatch(t *testing.T) {
	cert, _ := selfSigned(t, "127.0.0.1")
	other, _ := selfSigned(t, "127.0.0.1")
	addr, got := fakeTLSServer(t, cert, pgPre)
	_, err := Exec(ctx5(t), pgTarget(addr, "require", CertPin(other.Leaf), ""), Auth{Password: "s3cret"}, directDial, req1())
	if !errors.Is(err, ErrCertChanged) {
		t.Fatalf("want ErrCertChanged, got %v", err)
	}
	var ce *ConnError
	if !errors.As(err, &ce) {
		t.Fatalf("want a ConnError, got %T", err)
	}
	if s := <-got; s != "" {
		t.Fatalf("server received %q", s)
	}
	addr, got = fakeTLSServer(t, cert, pgPre)
	_, _ = Exec(ctx5(t), pgTarget(addr, "require", CertPin(cert.Leaf), ""), Auth{Password: "s3cret"}, directDial, req1())
	if s := <-got; !strings.Contains(s, "app_ro") {
		t.Fatalf("control: the right pin must reach the startup message, got %q", s)
	}
}

// AC-40, MySQL.
func TestMySQLTLSRefusedBeforeLogin(t *testing.T) {
	cert, ca := selfSigned(t, "other.test")
	addr, got := fakeTLSServer(t, cert, mysqlPre)
	tg := Target{Engine: "mysql", Addr: addr, Database: "shop", User: "app_ro", TLS: TLS{Mode: "verify-full", CA: ca}}
	if _, err := Exec(ctx5(t), tg, Auth{Password: "s3cret"}, directDial, req1()); err == nil {
		t.Fatal("connection must fail")
	}
	if s := <-got; s != "" {
		t.Fatalf("server received %q", s)
	}
	// Control: with a certificate for the right host the login packet arrives,
	// so the fake handshake is good and the failure above was the TLS check.
	good, ca2 := selfSigned(t, "127.0.0.1")
	addr, got = fakeTLSServer(t, good, mysqlPre)
	tg.Addr, tg.TLS.CA = addr, ca2
	_, _ = Exec(ctx5(t), tg, Auth{Password: "s3cret"}, directDial, req1())
	if s := <-got; !strings.Contains(s, "app_ro") {
		t.Fatalf("control: login packet must reach the server, got %q", s)
	}
}

// AC-57: the certificate is fetched without sending a user name or password.
func TestFetchCertSendsNoLogin(t *testing.T) {
	cert, _ := selfSigned(t, "db.test")
	for _, c := range []struct {
		engine string
		pre    func(net.Conn) error
	}{{"postgres", pgPre}, {"mysql", mysqlPre}} {
		addr, got := fakeTLSServer(t, cert, c.pre)
		leaf, err := Drivers{}.FetchCert(ctx5(t), Target{Engine: c.engine, Addr: addr, User: "app_ro", TLS: TLS{Mode: "verify-full"}}, directDial)
		if err != nil || CertPin(leaf) != CertPin(cert.Leaf) {
			t.Fatalf("%s: %v", c.engine, err)
		}
		if s := <-got; s != "" {
			t.Fatalf("%s: server received %q", c.engine, s)
		}
	}
}

// AC-44 (shared): a pinned config accepts only the pinned certificate and
// reports a mismatch.
func TestPinnedTLS(t *testing.T) {
	if _, _, err := PinnedTLS("", "h"); err == nil {
		t.Fatal("a pin is required")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	good := CertPin(srv.Certificate())
	for _, c := range []struct {
		pin string
		ok  bool
	}{{good, true}, {strings.ToUpper(good), true}, {strings.Repeat("0", 64), false}} {
		cfg, changed, err := PinnedTLS(c.pin, "winbox.test")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
		if c.ok {
			if err != nil || changed() != nil {
				t.Fatalf("pin %s: %v %v", c.pin[:8], err, changed())
			}
			conn.Close()
			continue
		}
		if err == nil || !errors.Is(changed(), ErrCertChanged) {
			t.Fatalf("mismatch must fail with ErrCertChanged: %v %v", err, changed())
		}
	}
}
