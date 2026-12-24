package engine

import (
	"github.com/elitesoft/teapot/internal/policy"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/guard"
	"github.com/elitesoft/teapot/internal/httpexec"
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
	if msg := hopsUnavailable(chain); msg != "" {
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
