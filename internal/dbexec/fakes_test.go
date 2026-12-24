package dbexec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// selfSigned makes a CA-capable self-signed certificate for names (DNS or IP).
func selfSigned(t *testing.T, names ...string) (tls.Certificate, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// fakeTLSServer accepts one connection, runs pre (the protocol's plain-text part
// before TLS), then a TLS handshake. Whatever the client sends after the
// handshake (the startup/login message) is delivered on got; nothing = "".
func fakeTLSServer(t *testing.T, cert tls.Certificate, pre func(net.Conn) error) (addr string, got <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- ""
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if pre(c) != nil {
			ch <- ""
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		if tc.Handshake() != nil {
			ch <- ""
			return
		}
		_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 4096)
		n, _ := tc.Read(b)
		ch <- string(b[:n])
	}()
	return ln.Addr().String(), ch
}

// pgPre answers Postgres' SSLRequest with 'S'.
func pgPre(c net.Conn) error {
	b := make([]byte, 8)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(b[4:]) != 80877103 {
		return io.ErrUnexpectedEOF
	}
	_, err := c.Write([]byte{'S'})
	return err
}

// mysqlPre sends a MySQL handshake that offers TLS and reads the SSLRequest
// (which carries no user name).
func mysqlPre(c net.Conn) error {
	var p []byte
	p = append(p, 10)
	p = append(p, "8.0.36-fake\x00"...)
	p = append(p, 1, 0, 0, 0)
	p = append(p, "abcdefgh"...)
	p = append(p, 0)
	caps := uint32(0x0200 | 0x0800 | 0x8000 | 0x00080000) // PROTOCOL_41 | SSL | SECURE_CONNECTION | PLUGIN_AUTH
	p = append(p, byte(caps), byte(caps>>8), 33, 2, 0, byte(caps>>16), byte(caps>>24), 21)
	p = append(p, make([]byte, 10)...)
	p = append(p, "ijklmnopqrst\x00"...)
	p = append(p, "mysql_native_password\x00"...)
	if _, err := c.Write(append([]byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), 0}, p...)); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, 4+32))
	return err
}

func directDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
