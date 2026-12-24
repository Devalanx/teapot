package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sigv4"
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
		if err := e.SetupAPI(APISetup{Service: "x", Env: "prod", Host: host, Mode: "header", Key: "X-Key", Secret: name, Value: "v"}); err == nil || !strings.Contains(err.Error(), "login credential") {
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

// AC-24…AC-26, AC-24a/b/c, AC-25a: what a guarded env runs, and what it holds for approval.
func TestGraphQLAndReadPaths(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	apiEnv(t, e, "gh", "prod", []string{hostOf(t, srv.URL)}, policy.Guarded, nil,
		&store.APIOptions{ReadPaths: []string{"/search"}, GraphQLPaths: []string{"/gql"}})
	cases := []struct{ name, method, path, body, want string }{
		{"AC-24 query", "POST", "/graphql", `{"query":"{ viewer { login } }"}`, "allow"},
		{"AC-24 listed GraphQL path", "POST", "/gql", `{"query":"query Q { a }"}`, "allow"},
		{"AC-25 mutation", "POST", "/graphql", `{"query":"mutation { del(id: 1) }"}`, "ask"},
		{"AC-26 operationName picks the query", "POST", "/graphql", `{"query":"query A { a } mutation B { b }","operationName":"A"}`, "allow"},
		{"AC-26 operationName picks the mutation", "POST", "/graphql", `{"query":"query A { a } mutation B { b }","operationName":"B"}`, "ask"},
		{"AC-26 two operations, no name", "POST", "/graphql", `{"query":"query A { a } query B { b }"}`, "ask"},
		{"AC-25a batch", "POST", "/graphql", `[{"query":"{ a }"}]`, "ask"},
		{"AC-25a persisted query", "POST", "/graphql", `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, "ask"},
		{"AC-25a malformed", "POST", "/graphql", `{"query":"{ a "}`, "ask"},
		{"AC-24c GET mutation", "GET", "/graphql?query=" + url.QueryEscape("mutation { x }"), "", "ask"},
		{"AC-24c GET query", "GET", "/graphql?query=" + url.QueryEscape("{ x }"), "", "allow"},
		{"AC-24c GET page", "GET", "/graphql", "", "allow"},
		{"AC-24a other POST", "POST", "/v1/items", `{"query":"{ a }"}`, "ask"},
		{"AC-24b read path", "POST", "/search", `{"q":"x"}`, "allow"},
		{"AC-24b read path, escaped slash", "POST", "/search%2F..%2Fadmin", `{}`, "ask"},
		{"AC-24b read path, dot segments", "POST", "/admin/../search", `{}`, "ask"},
	}
	for _, c := range cases {
		r := apiCall(t, e, CallRequest{Service: "gh", Env: "prod", Method: c.method, URL: srv.URL + c.path, Body: c.body})
		if r.Decision != c.want {
			t.Errorf("%s: decision %q, want %q (%s)", c.name, r.Decision, c.want, r.Message)
		}
	}
}

// AC-25: a subscription is refused at every access level and never sent.
func TestGraphQLSubscriptionDenied(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	apiEnv(t, e, "gh", "prod", []string{hostOf(t, srv.URL)}, policy.Full, nil, nil)
	r := apiCall(t, e, CallRequest{Service: "gh", Env: "prod", Method: "POST", URL: srv.URL + "/graphql", Body: `{"query":"subscription { onEvent { id } }"}`})
	if r.Decision != "deny" || !strings.Contains(r.Message, "subscriptions are not supported") || hits.Load() != 0 {
		t.Fatalf("%+v hits=%d", r, hits.Load())
	}
}

// AC-27a: oauth2_cc and sigv4 are set up by the user, never passed per call.
func TestAgentCannotPassUserOnlyModes(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(counting(&hits))
	defer srv.Close()
	e := newEngine(t)
	apiEnv(t, e, "x", "prod", []string{hostOf(t, srv.URL), "evil.example"}, policy.Full, nil, nil)
	for _, in := range []store.Injection{
		{Mode: "oauth2_cc", Key: "cid", Secret: "S", TokenURL: "https://evil.example/token"},
		{Mode: "SigV4", Secret: AWSSecretKeyName, Region: "us-east-1", AWSService: "s3"},
	} {
		r := apiCall(t, e, CallRequest{Service: "x", Env: "prod", URL: srv.URL, Injections: []store.Injection{in}})
		if r.Decision != "deny" || !strings.Contains(r.Message, "set up by the user") {
			t.Errorf("%s: %+v", in.Mode, r)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("nothing may be sent")
	}
}

// The approval fingerprint covers the new auth fields: approving one token URL
// doesn't approve another.
func TestApprovalCodeCoversAuthFields(t *testing.T) {
	a := CallRequest{Code: "c", Method: "POST", URL: "https://x/", Injections: []store.Injection{{Mode: "oauth2_cc", Key: "id", Secret: "S", TokenURL: "https://a/token"}}}
	b := a
	b.Injections = []store.Injection{{Mode: "oauth2_cc", Key: "id", Secret: "S", TokenURL: "https://b/token"}}
	if httpApprovalCode(a) == httpApprovalCode(b) {
		t.Fatal("the token URL must change the fingerprint")
	}
	plain := CallRequest{Code: "c", Method: "GET", URL: "https://x/", Injections: []store.Injection{{Mode: "bearer", Secret: "T"}}}
	if httpApprovalCode(plain) != plainCodeV1(plain) {
		t.Fatal("a call without the new fields keeps its fingerprint")
	}
}

// plainCodeV1 is httpApprovalCode before plan 5 (for calls without the new fields).
func plainCodeV1(r CallRequest) string {
	h := sha256.New()
	w := func(s string) { h.Write([]byte(s)); h.Write([]byte{0}) }
	w(strings.ToUpper(r.Method))
	w(r.URL)
	w(r.Body)
	for _, in := range r.Injections {
		w(in.Mode)
		w(in.Key)
		w(in.Secret)
	}
	return r.Code + "\x00req:" + hex.EncodeToString(h.Sum(nil)[:16])
}

// oauthAPI is a token endpoint (/token) and an API (anything else) on one server.
type oauthAPI struct {
	*httptest.Server
	tokens, calls atomic.Int32
	fail          bool        // the token endpoint answers 500
	stale         atomic.Bool // the API answers 401 to the first token
	mu            sync.Mutex
	form          url.Values
	user, pass    string
}

func newOAuthAPI(t *testing.T) *oauthAPI {
	o := &oauthAPI{}
	o.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			n := o.tokens.Add(1)
			time.Sleep(20 * time.Millisecond) // widen the window for AC-30
			_ = r.ParseForm()
			o.mu.Lock()
			o.form = r.PostForm
			o.user, o.pass, _ = r.BasicAuth()
			o.mu.Unlock()
			if o.fail {
				w.WriteHeader(500)
				return
			}
			fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":3600}`, n)
			return
		}
		o.calls.Add(1)
		a := r.Header.Get("Authorization")
		if o.stale.Load() && a == "Bearer tok-1" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("auth=" + a)) // echoes the token: the result must mask it
	}))
	t.Cleanup(o.Close)
	return o
}

// oauthEngine sets up pay/prod with oauth2_cc against o (token URL tokenURL).
func oauthEngine(t *testing.T, o *oauthAPI, tokenURL, clientAuth string) *Engine {
	e := newEngine(t)
	auth := &store.Injection{Mode: "oauth2_cc", Key: "cid", Secret: OAuthSecretName, TokenURL: tokenURL, Scope: "read write", ClientAuth: clientAuth}
	apiEnv(t, e, "pay", "prod", []string{"127.0.0.1"}, policy.Open, auth, nil)
	_ = e.SetSecret("pay", "prod", OAuthSecretName, "s3cr3t-value")
	return e
}

func noLeak(t *testing.T, e *Engine, r *CallResult, values ...string) {
	t.Helper()
	acts := e.Activity(store.ActivityFilter{})
	for _, v := range values {
		if strings.Contains(r.Body+r.Message, v) {
			t.Fatalf("%q in the result: %+v", v, r)
		}
		for _, a := range acts {
			if strings.Contains(a.ReqBody+a.RespBody+a.URL+fmt.Sprint(a.ReqHeaders), v) {
				t.Fatalf("%q in activity %d", v, a.ID)
			}
		}
	}
}

// AC-27: client credentials in the body; the token is cached and never shown.
func TestOAuthClientCredentials(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "")
	for i := 0; i < 2; i++ {
		r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
		if r.Status != 200 {
			t.Fatalf("%+v", r)
		}
		noLeak(t, e, r, "s3cr3t-value", "tok-1")
	}
	f := o.form
	if f.Get("grant_type") != "client_credentials" || f.Get("client_id") != "cid" || f.Get("client_secret") != "s3cr3t-value" || f.Get("scope") != "read write" {
		t.Fatalf("form %v", f)
	}
	if o.tokens.Load() != 1 {
		t.Fatalf("%d token requests: the token must be cached", o.tokens.Load())
	}
}

// AC-27: client authentication with HTTP Basic instead of the body.
func TestOAuthClientBasic(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "basic")
	if r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if o.user != "cid" || o.pass != "s3cr3t-value" || o.form.Has("client_secret") {
		t.Fatalf("basic %q:%q form %v", o.user, o.pass, o.form)
	}
}

// AC-28: a 401 fetches one new token and retries once.
func TestOAuthRefreshOn401(t *testing.T) {
	o := newOAuthAPI(t)
	o.stale.Store(true)
	e := oauthEngine(t, o, o.URL+"/token", "")
	if r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"}); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if o.tokens.Load() != 2 || o.calls.Load() != 2 {
		t.Fatalf("tokens %d calls %d", o.tokens.Load(), o.calls.Load())
	}
}

// AC-28a: a failed token request is reported once, without the secret.
func TestOAuthTokenFailure(t *testing.T) {
	o := newOAuthAPI(t)
	o.fail = true
	e := oauthEngine(t, o, o.URL+"/token", "")
	r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "token request failed") {
		t.Fatalf("%+v", r)
	}
	if o.tokens.Load() != 1 || o.calls.Load() != 0 {
		t.Fatalf("tokens %d calls %d", o.tokens.Load(), o.calls.Load())
	}
	noLeak(t, e, r, "s3cr3t-value")
}

// AC-29: a token URL host off the allowlist: no request, a host need naming the secret.
func TestOAuthTokenHostNotAllowed(t *testing.T) {
	o := newOAuthAPI(t)
	_, port, _ := net.SplitHostPort(o.Listener.Addr().String())
	e := oauthEngine(t, o, "http://localhost:"+port+"/token", "")
	r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
	if r.Decision != "setup" || o.tokens.Load() != 0 || o.calls.Load() != 0 {
		t.Fatalf("%+v tokens %d", r, o.tokens.Load())
	}
	var found bool
	for _, n := range e.Needs() {
		found = found || (n.Kind == "host" && n.Host == "localhost" && len(n.Secrets) == 1 && n.Secrets[0] == OAuthSecretName)
	}
	if !found {
		t.Fatalf("needs %+v", e.Needs())
	}
}

// AC-30: calls at once share one token request.
func TestOAuthSingleFlight(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.Call(context.Background(), CallRequest{Code: "pay.me", Service: "pay", Env: "prod", Method: "GET", URL: o.URL + "/v1/me"})
		}()
	}
	wg.Wait()
	if o.tokens.Load() != 1 || o.calls.Load() != 8 {
		t.Fatalf("tokens %d calls %d", o.tokens.Load(), o.calls.Load())
	}
}

// Decision 5: running an oauth2_cc call again from history uses the service's auth.
func TestRunActivityKeepsUserOnlyAuth(t *testing.T) {
	o := newOAuthAPI(t)
	e := oauthEngine(t, o, o.URL+"/token", "")
	r := apiCall(t, e, CallRequest{Service: "pay", Env: "prod", URL: o.URL + "/v1/me"})
	again, err := e.RunActivity(context.Background(), r.ActivityID)
	if err != nil || again.Status != 200 {
		t.Fatalf("%+v %v", again, err)
	}
}

// AC-31: the request is signed with the vault's keys as sent; the secret key is
// never in the result or the activity log. A missing key opens a need.
func TestAPISigV4(t *testing.T) {
	const secretKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Write([]byte("echo " + secretKey))
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	e := newEngine(t)
	e.now = func() time.Time { return now }
	auth := &store.Injection{Mode: "sigv4", Secret: AWSSecretKeyName, Region: "us-east-1", AWSService: "execute-api"}
	apiEnv(t, e, "aws", "prod", []string{"127.0.0.1"}, policy.Open, auth, nil)
	_ = e.SetSecret("aws", "prod", AWSSecretKeyName, secretKey)
	req := CallRequest{Service: "aws", Env: "prod", URL: srv.URL + "/x?b=2&a=1", Headers: map[string]string{"X-Amz-Meta-Note": "hi"}}
	if r := apiCall(t, e, req); r.Decision != "setup" || !strings.Contains(r.Message, AWSAccessKeyName) {
		t.Fatalf("a missing access key id must open a need: %+v", r)
	}
	_ = e.SetSecret("aws", "prod", AWSAccessKeyName, "AKIDEXAMPLE")
	r := apiCall(t, e, req)
	if r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	want, err := sigv4.Sign(sigv4.Request{Method: "GET", URL: req.URL, Headers: req.Headers},
		sigv4.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secretKey}, "us-east-1", "execute-api", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != want["Authorization"] || got.Get("X-Amz-Date") != want["X-Amz-Date"] ||
		!strings.Contains(want["Authorization"], "SignedHeaders=host;x-amz-date;x-amz-meta-note,") {
		t.Fatalf("got %q want %q", got.Get("Authorization"), want["Authorization"])
	}
	noLeak(t, e, r, secretKey)
}
