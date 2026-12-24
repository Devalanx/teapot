// Package dbexec runs one SQL query on Postgres, MySQL or SQL Server over a
// connection the caller dials. It never opens a socket itself, and pins the
// server's TLS certificate.
package dbexec

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// TLS is an endpoint's TLS setting.
type TLS struct {
	Mode string // disable | require | verify-ca | verify-full
	Pin  string // SHA-256 of the server's leaf certificate (DER), hex
	CA   string // PEM; "" = system roots
}

// ErrCertChanged: the server's certificate is not the pinned one.
var ErrCertChanged = errors.New("server certificate CHANGED")

// CertPin is the pin form of a certificate.
func CertPin(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

func short(p string) string {
	if len(p) > 16 {
		return p[:16] + "…"
	}
	return p
}

// tlsState remembers a pin mismatch seen during the handshake. Drivers wrap
// handshake errors in their own text (go-mssqldb with %v), so errors.Is can't
// find ErrCertChanged in what they return.
type tlsState struct {
	mu      sync.Mutex
	changed error
}

func (s *tlsState) get() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

// CheckTLS validates TLS settings the way a connection would build them.
func CheckTLS(t TLS, host string) (*tls.Config, error) { return tlsConfig(t, host) }

// tlsConfig builds the client TLS config for host (nil = no TLS).
func tlsConfig(t TLS, host string) (*tls.Config, error) {
	c, _, err := tlsConfigState(t, host)
	return c, err
}

// PinnedTLS is a client TLS config (TLS 1.2+) that accepts only the server
// certificate pinned as pin, like an SSH host key, plus a probe that returns
// the ErrCertChanged error seen during a handshake (nil if none). For connectors
// that always pin (WinRM).
func PinnedTLS(pin, host string) (*tls.Config, func() error, error) {
	if pin == "" {
		return nil, nil, errors.New("pin the server's certificate first (Check certificate shows it)")
	}
	cfg, st, err := tlsConfigState(TLS{Mode: "require", Pin: pin}, host)
	if err != nil {
		return nil, nil, err
	}
	return cfg, st.get, nil
}

func tlsConfigState(t TLS, host string) (*tls.Config, *tlsState, error) {
	st := &tlsState{}
	c, err := buildTLS(t, host, st)
	return c, st, err
}

func buildTLS(t TLS, host string, st *tlsState) (*tls.Config, error) {
	switch t.Mode {
	case "disable":
		return nil, nil
	case "require", "verify-ca", "verify-full":
	default:
		return nil, fmt.Errorf("unknown TLS mode %q (disable, require, verify-ca, verify-full)", t.Mode)
	}
	if t.Mode == "require" && t.Pin == "" {
		return nil, errors.New("TLS mode require needs a pinned server certificate (Test connection shows it)")
	}
	if t.Mode == "verify-ca" && t.Pin == "" && t.CA == "" {
		// System roots without a host-name check would accept any public certificate.
		return nil, errors.New("TLS mode verify-ca needs the CA certificate (or a pinned server certificate)")
	}
	var roots *x509.CertPool
	if t.CA != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(t.CA)) {
			return nil, errors.New("CA: no certificate found in the PEM")
		}
	}
	// InsecureSkipVerify only turns off Go's default check; VerifyConnection below
	// does the real one and always runs.
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}
		leaf := cs.PeerCertificates[0]
		if t.Pin != "" && !strings.EqualFold(CertPin(leaf), t.Pin) {
			err := fmt.Errorf("%w: pinned %s, server sent %s", ErrCertChanged, short(t.Pin), short(CertPin(leaf)))
			st.mu.Lock()
			st.changed = err
			st.mu.Unlock()
			return err
		}
		if t.Mode == "require" {
			return nil
		}
		opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
		for _, c := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(c)
		}
		if t.Mode == "verify-full" {
			opts.DNSName = host
		}
		_, err := leaf.Verify(opts)
		return err
	}
	return cfg, nil
}
