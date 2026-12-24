package engine

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/guard"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sigv4"
	"github.com/elitesoft/teapot/internal/store"
)

// Vault names for an API env's credentials (spec §3, plan 5 decision 7).
const (
	HTTPClientCertName = "HTTP_CLIENT_CERT"      // mTLS certificate (PEM)
	HTTPClientKeyName  = "HTTP_CLIENT_KEY"       // mTLS key (PEM): reserved, never shown
	AWSAccessKeyName   = "AWS_ACCESS_KEY_ID"     // sent in the Authorization header anyway
	AWSSecretKeyName   = "AWS_SECRET_ACCESS_KEY" // reserved: only ever signs
	AWSSessionName     = "AWS_SESSION_TOKEN"     // optional
	OAuthSecretName    = "OAUTH_CLIENT_SECRET"   // default name of an OAuth2 client secret
	oauthTokenName     = "__oauth2_token"        // minted by Teapot, write-only
)

var errViaNeedsHosts = errors.New("a jump host needs allowed hosts: through it Teapot reaches only the hosts you list")

// requiredSecrets are the vault names an injection reads.
func requiredSecrets(in store.Injection) []string {
	if strings.EqualFold(in.Mode, "sigv4") {
		return []string{AWSAccessKeyName, AWSSecretKeyName}
	}
	return []string{in.Secret}
}

// vaultGet reads service/env's secrets (internal only: never returned).
func (e *Engine) vaultGet(service, env string) func(string) (string, bool) {
	return func(name string) (string, bool) { return e.vault.Get(service, env, name) }
}

// apiRoute is how one request reaches its host. Zero = the default transport
// (system roots, direct, proxy from the environment).
type apiRoute struct {
	tls   *tls.Config
	dial  httpexec.DialFunc
	probe func() error // a pinned certificate: non-nil after a mismatch
}

// routeFor builds the route to rawURL for service/env (decisions 10, 11): the
// host's pin or the env's CA, the client certificate, and the jump hosts. The
// chain is walked again at every call: a hop edited since can break it.
func (e *Engine) routeFor(service, env string, en store.Env, rawURL string, get func(string) (string, bool)) (apiRoute, error) {
	var rt apiRoute
	api := en.API
	if api == nil {
		return rt, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rt, err
	}
	if strings.EqualFold(u.Scheme, "https") {
		host := strings.ToLower(u.Hostname())
		switch {
		case api.Pins[host] != "":
			rt.tls, rt.probe, err = dbexec.PinnedTLS(api.Pins[host], host)
		case api.CA != "":
			rt.tls, err = dbexec.CheckTLS(dbexec.TLS{Mode: "verify-full", CA: api.CA}, host)
		}
		if err != nil {
			return rt, err
		}
		if api.ClientCert {
			cert, err := clientCert(get)
			if err != nil {
				return rt, err
			}
			if rt.tls == nil {
				rt.tls = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			rt.tls.Certificates = []tls.Certificate{cert}
		}
	}
	if api.Via != nil {
		d, err := e.apiDialer(store.ViaRef{Service: service, Env: env}, api.Via, en.Hosts)
		if err != nil {
			return rt, err
		}
		rt.dial = d.DialContext
	}
	return rt, nil
}

// clientCert loads the mTLS certificate. The parse error is not passed on: it
// would describe the key.
func clientCert(get func(string) (string, bool)) (tls.Certificate, error) {
	c, ok1 := get(HTTPClientCertName)
	k, ok2 := get(HTTPClientKeyName)
	if !ok1 || !ok2 {
		return tls.Certificate{}, errors.New("the client certificate is not set")
	}
	cert, err := tls.X509KeyPair([]byte(c), []byte(k))
	if err != nil {
		return tls.Certificate{}, errors.New("the client certificate and key don't match, or aren't PEM")
	}
	return cert, nil
}

// apiDialer reaches any allowed host, on any port, through via's jump hosts.
func (e *Engine) apiDialer(self store.ViaRef, via *store.ViaRef, hosts []string) (*pinnedDialer, error) {
	if len(hosts) == 0 {
		return nil, errViaNeedsHosts
	}
	chain, err := e.walkVia(self, via)
	if err != nil {
		return nil, err
	}
	if msg := e.hopsUnavailable(chain); msg != "" {
		return nil, errors.New(msg)
	}
	d, err := e.dialerFor("", "", chain)
	if err != nil {
		return nil, err
	}
	d.allowed = "the allowed hosts of " + self.String()
	d.check = func(addr string) error {
		if _, ok := guard.HostAllowed("https://"+addr, hosts); !ok {
			return fmt.Errorf("address not allowed: tcp %s (through the jump host Teapot reaches only %s)", addr, d.allowed)
		}
		return nil
	}
	return d, nil
}

// transportMsg is a failed request's message, masked: a URL can carry a
// query-string secret (decision 14).
func (e *Engine) transportMsg(err error, rt apiRoute) string {
	msg := "transport error: " + e.red.Mask(err.Error())
	if rt.probe != nil && rt.probe() != nil {
		msg += " — the server's certificate CHANGED (possible man-in-the-middle). Do not retry; tell the user to check the certificate again in Teapot."
	}
	return msg
}

// userOnlyMode: auth the human sets up in Teapot's window, never per call (decision 5).
func userOnlyMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "oauth2_cc" || m == "sigv4"
}

const subscriptionMsg = "GraphQL subscriptions are not supported: Teapot sends one request and returns one response"

// httpEffect classifies an HTTP call: GraphQL operations and listed read paths
// first, then the method (decisions 1, 2). refuse is set for a call Teapot never
// sends, at any access level.
func httpEffect(r CallRequest, en store.Env) (eff policy.Effect, refuse string) {
	m := strings.ToUpper(strings.TrimSpace(r.Method))
	u, err := url.Parse(r.URL)
	if err != nil {
		return policy.EffectForMethod(m), ""
	}
	var api store.APIOptions
	if en.API != nil {
		api = *en.API
	}
	if (m == "GET" || m == "POST") && policy.IsGraphQLPath(u, api.GraphQLPaths) {
		switch policy.ClassifyGraphQL(m, r.URL, r.Body) {
		case policy.GQLRead:
			return policy.Read, ""
		case policy.GQLWrite:
			return policy.Write, ""
		case policy.GQLSubscription:
			return policy.Write, subscriptionMsg
		}
	}
	if m == "POST" && policy.PathListed(u, api.ReadPaths) {
		return policy.Read, ""
	}
	return policy.EffectForMethod(m), ""
}

// findMode is the first injection of mode.
func findMode(injs []store.Injection, mode string) (store.Injection, bool) {
	for _, in := range injs {
		if strings.EqualFold(in.Mode, mode) {
			return in, true
		}
	}
	return store.Injection{}, false
}

// oauthKey is the authExp key of service/env's client-credentials token. It
// starts with the service, so DeleteService clears it.
func oauthKey(service, env string) string { return service + "\x00" + env + "\x00oauth2" }

// ensureClientToken makes sure a live client-credentials token is in the vault,
// fetching one when there is none or it expired. Single-flight via authMu (AC-30).
func (e *Engine) ensureClientToken(ctx context.Context, service, env string, en store.Env, in store.Injection) error {
	e.authMu.Lock()
	defer e.authMu.Unlock()
	key := oauthKey(service, env)
	if exp, ok := e.authExp[key]; ok && e.now().Before(exp) && e.vault.Has(service, env, oauthTokenName) {
		return nil
	}
	tok, exp, err := e.fetchClientToken(ctx, service, env, en, in, e.vaultGet(service, env))
	if err != nil {
		return err
	}
	if err := e.vault.Set(service, env, oauthTokenName, tok); err != nil {
		return err
	}
	e.authExp[key] = exp
	return nil
}

func (e *Engine) invalidateClientToken(service, env string) {
	e.authMu.Lock()
	delete(e.authExp, oauthKey(service, env))
	e.authMu.Unlock()
	_ = e.vault.Delete(service, env, oauthTokenName)
}

// fetchClientToken does one client-credentials token request (RFC 6749 §4.4).
// The allowlist is checked here, at every fetch: a host the human removed never
// receives the client secret again. Errors never quote the secret or the body.
func (e *Engine) fetchClientToken(ctx context.Context, service, env string, en store.Env, in store.Injection, get func(string) (string, bool)) (string, time.Time, error) {
	if loginOnly(in.Secret) {
		return "", time.Time{}, fmt.Errorf("%s is a login credential and is never sent to a token endpoint", in.Secret)
	}
	if th, ok := guard.HostAllowed(in.TokenURL, en.Hosts); !ok || len(en.Hosts) == 0 {
		return "", time.Time{}, fmt.Errorf("the token URL's host %q is not allowed for %s/%s", th, service, env)
	}
	if err := hostBound(en.SecretHosts, in.Secret, in.TokenURL); err != nil {
		return "", time.Time{}, err
	}
	secret, ok := get(in.Secret)
	if !ok {
		return "", time.Time{}, fmt.Errorf("%s is not set", in.Secret)
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if in.Scope != "" {
		form.Set("scope", in.Scope)
	}
	req := httpexec.Request{Method: "POST", URL: in.TokenURL,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}}
	if in.ClientAuth == "basic" { // RFC 6749 §2.3.1: each part form-encoded first
		blob := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(in.Key) + ":" + url.QueryEscape(secret)))
		e.red.Add(blob)
		req.Headers["Authorization"] = "Basic " + blob
	} else {
		form.Set("client_id", in.Key)
		form.Set("client_secret", secret)
	}
	req.Body = form.Encode()
	rt, err := e.routeFor(service, env, en, in.TokenURL, get)
	if err != nil {
		return "", time.Time{}, err
	}
	req.TLS, req.Dial = rt.tls, rt.dial
	resp, err := e.exec.Do(ctx, req)
	if err != nil {
		return "", time.Time{}, errors.New(e.transportMsg(err, rt))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", time.Time{}, fmt.Errorf("the token endpoint answered HTTP %d", resp.Status)
	}
	tok, exp := harvestToken(resp.Body, "", "", e.now())
	if tok == "" {
		return "", time.Time{}, errors.New("no access_token in the token endpoint's answer")
	}
	return tok, exp, nil
}

// signAWS signs out as it will be sent (decision 9): the last step before sending.
func signAWS(out *httpexec.Request, in store.Injection, get func(string) (string, bool), now time.Time) error {
	id, ok1 := get(AWSAccessKeyName)
	sk, ok2 := get(AWSSecretKeyName)
	if !ok1 || !ok2 {
		return fmt.Errorf("%s and %s must both be set", AWSAccessKeyName, AWSSecretKeyName)
	}
	st, _ := get(AWSSessionName)
	h, err := sigv4.Sign(sigv4.Request{Method: out.Method, URL: out.URL, Headers: out.Headers, Body: out.Body},
		sigv4.Credentials{AccessKeyID: id, SecretAccessKey: sk, SessionToken: st}, in.Region, in.AWSService, now)
	if err != nil {
		return err
	}
	for k, v := range h {
		out.Headers[k] = v
	}
	return nil
}
