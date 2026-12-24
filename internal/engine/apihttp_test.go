package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
)

// apiEnv saves svc/env as an API env: allowed hosts, access, the service's auth
// (nil = none) and HTTP settings (nil = none).
func apiEnv(t *testing.T, e *Engine, svc, env string, hosts []string, access policy.Access, auth *store.Injection, api *store.APIOptions) {
	t.Helper()
	if _, err := e.EnsureService(svc); err != nil {
		t.Fatal(err)
	}
	if err := e.store.UpsertEnv(svc, store.Env{Name: env, Hosts: hosts, Access: access, API: api}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetServiceAuth(svc, auth); err != nil {
		t.Fatal(err)
	}
}

func apiCall(t *testing.T, e *Engine, r CallRequest) *CallResult {
	t.Helper()
	if r.Code == "" {
		r.Code = r.Service + ".t"
	}
	if r.Method == "" {
		r.Method = "GET"
	}
	res, err := e.Call(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// counting is a handler that counts requests and answers "ok".
func counting(n *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { n.Add(1); w.Write([]byte("ok")) })
}

// testPKI is a private CA that issues server and client certificates.
type testPKI struct {
	caPEM string
	ca    *x509.Certificate
	key   *ecdsa.PrivateKey
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Teapot Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &testPKI{caPEM: pemOf("CERTIFICATE", der), ca: ca, key: key}
}

// issue returns a certificate and key (PEM) signed by the CA: a server
// certificate for 127.0.0.1, or a client certificate named cn.
func (p *testPKI) issue(t *testing.T, cn string, client bool) (certPEM, keyPEM string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if client {
		tmpl.ExtKeyUsage, tmpl.IPAddresses = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pemOf("CERTIFICATE", der), pemOf("EC PRIVATE KEY", kb)
}

// server starts an HTTPS server with a certificate from the CA; requireClient
// makes it demand a client certificate from the same CA.
func (p *testPKI) server(t *testing.T, h http.Handler, requireClient bool) *httptest.Server {
	t.Helper()
	cp, kp := p.issue(t, "127.0.0.1", false)
	cert, err := tls.X509KeyPair([]byte(cp), []byte(kp))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if requireClient {
		pool := x509.NewCertPool()
		pool.AddCert(p.ca)
		srv.TLS.ClientCAs, srv.TLS.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// AC-32a: a pinned certificate that changed stops the call in the handshake.
func TestAPIPinnedCertChanged(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	api := &store.APIOptions{Pins: map[string]string{"127.0.0.1": strings.Repeat("ab", 32)}}
	apiEnv(t, e, "pinned", "prod", []string{"127.0.0.1"}, policy.Open, nil, api)
	r := apiCall(t, e, CallRequest{Service: "pinned", Env: "prod", URL: srv.URL + "/x"})
	if r.Status != 0 || !strings.Contains(r.Message, "certificate") || !strings.Contains(r.Message, "CHANGED") {
		t.Fatalf("%+v", r)
	}
	if hits.Load() != 0 {
		t.Fatal("the server must receive no HTTP request")
	}
	api.Pins["127.0.0.1"] = dbexec.CertPin(srv.Certificate())
	apiEnv(t, e, "pinned", "prod", []string{"127.0.0.1"}, policy.Open, nil, api)
	if r := apiCall(t, e, CallRequest{Service: "pinned", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 || hits.Load() != 1 {
		t.Fatalf("the right pin must connect: %+v", r)
	}
}

// AC-32b: a private CA is trusted only when it is set.
func TestAPIPrivateCA(t *testing.T) {
	pki := newPKI(t)
	var hits atomic.Int32
	srv := pki.server(t, counting(&hits), false)
	e := newEngine(t)
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, nil)
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Status != 0 || !strings.Contains(r.Message, "certificate") {
		t.Fatalf("without the CA the handshake must fail: %+v", r)
	}
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{CA: pki.caPEM})
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
}

// AC-32: the client certificate is presented; unset, it opens a secret need.
func TestAPIClientCertificate(t *testing.T) {
	pki := newPKI(t)
	var cn atomic.Value
	srv := pki.server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
	}), true)
	e := newEngine(t)
	apiEnv(t, e, "bank", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{CA: pki.caPEM, ClientCert: true})
	r := apiCall(t, e, CallRequest{Service: "bank", Env: "prod", URL: srv.URL + "/x"})
	if r.Decision != "setup" || !strings.Contains(r.Message, HTTPClientCertName) || !strings.Contains(r.Message, HTTPClientKeyName) {
		t.Fatalf("%+v", r)
	}
	cp, kp := pki.issue(t, "teapot-client", true)
	_ = e.SetSecret("bank", "prod", HTTPClientCertName, cp)
	_ = e.SetSecret("bank", "prod", HTTPClientKeyName, kp)
	if r := apiCall(t, e, CallRequest{Service: "bank", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 || cn.Load() != "teapot-client" {
		t.Fatalf("%+v cn=%v", r, cn.Load())
	}
	if _, ok := e.RevealSecret("bank", "prod", HTTPClientKeyName); ok {
		t.Fatal("the client key is used, never shown")
	}
}

// AC-32c: through a jump host, to allowed hosts only; Via needs allowed hosts.
func TestAPIThroughJumpHost(t *testing.T) {
	e := newEngine(t)
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{Via: ref("bastion", "ops")})
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if fw := hop.Forwarded(); len(fw) != 1 || fw[0] != srv.Listener.Addr().String() {
		t.Fatalf("forwarded %v", fw)
	}
	en, _ := e.store.GetEnv("intra", "prod")
	rt, err := e.routeFor("intra", "prod", en, srv.URL, e.vaultGet("intra", "prod"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.dial(context.Background(), "tcp", "10.9.9.9:80"); err == nil || !strings.Contains(err.Error(), "address not allowed") {
		t.Fatalf("a host off the allowlist must be refused: %v", err)
	}
	if err := e.DeleteSSHUser("bastion", "ops"); err == nil || !strings.Contains(err.Error(), "intra/prod") {
		t.Fatalf("a jump host in use by an API must not be deleted: %v", err)
	}
	apiEnv(t, e, "intra", "prod", nil, policy.Open, nil, &store.APIOptions{Via: ref("bastion", "ops")})
	if r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: srv.URL + "/x"}); r.Decision != "deny" || !strings.Contains(r.Message, "needs allowed hosts") {
		t.Fatalf("%+v", r)
	}
}

// AC-23a: a jump host's missing login opens a need for that hop.
func TestAPIJumpHostLoginMissing(t *testing.T) {
	e := newEngine(t)
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	_ = e.UnsetSecret("bastion", "ops", SSHPasswordName)
	apiEnv(t, e, "intra", "prod", []string{"127.0.0.1"}, policy.Open, nil, &store.APIOptions{Via: ref("bastion", "ops")})
	r := apiCall(t, e, CallRequest{Service: "intra", Env: "prod", URL: "http://127.0.0.1:9/x"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "bastion/ops") {
		t.Fatalf("%+v", r)
	}
	var asked bool
	for _, n := range e.Needs() {
		asked = asked || (n.Service == "bastion" && n.Env == "ops" && n.Secret == SSHPasswordName)
	}
	if !asked {
		t.Fatalf("needs %+v", e.Needs())
	}
}

// AC-32e: the new reserved names are never sent in a header, query or body.
func TestReservedHTTPSecrets(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	apiEnv(t, e, "x", "prod", []string{host}, policy.Open, nil, nil)
	for _, name := range []string{HTTPClientCertName, HTTPClientKeyName, AWSSecretKeyName} {
		_ = e.SetSecret("x", "prod", name, "value-of-"+name)
		r := apiCall(t, e, CallRequest{Service: "x", Env: "prod", URL: srv.URL, Injections: []store.Injection{{Mode: "bearer", Secret: name}}})
		if !strings.Contains(r.Message, "login credential") {
			t.Errorf("%s: %+v", name, r)
		}
		if err := e.SetupAPI("x", "prod", host, "header", "X-Key", name, "v", ""); err == nil || !strings.Contains(err.Error(), "login credential") {
			t.Errorf("%s: setup err = %v", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the server", hits.Load())
	}
}

// Decision 14: a transport error quotes the URL; a query-string secret in it is masked.
func TestTransportErrorMasked(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close() // nothing listens: the request fails to connect
	e := newEngine(t)
	apiEnv(t, e, "q", "prod", []string{"127.0.0.1"}, policy.Open, &store.Injection{Mode: "query", Key: "api_key", Secret: "API_TOKEN"}, nil)
	_ = e.SetSecret("q", "prod", "API_TOKEN", "sekret-123456")
	r := apiCall(t, e, CallRequest{Service: "q", Env: "prod", URL: u + "/x"})
	if !strings.Contains(r.Message, "transport error") || strings.Contains(r.Message, "sekret-123456") {
		t.Fatalf("%+v", r)
	}
}
