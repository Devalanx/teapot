package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/guard"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// APISetup is the human's answer to an "api" need, or an edit of an API env
// (console form). Blank secret fields keep the saved values.
type APISetup struct {
	// ForService/ForEnv name the request being answered; Service/Env are where the
	// user chose to put the API (blank = the same). The waiting call moves there.
	ForService, ForEnv string
	Service, Env       string
	Host               string // the API's host: added to the allowlist
	BaseURL            string // Test connection's GET (default https://Host/)
	Mode               string // none | bearer | basic | header | query | oauth2_cc | sigv4
	Key                string // header or query name, basic username, OAuth2 client id
	Secret             string // the secret's name (default per mode)
	Value              string // the secret (sigv4: the secret access key)

	TokenURL, Scope, ClientAuth string // oauth2_cc
	Region, AWSService          string // sigv4
	AccessKeyID, SessionToken   string // sigv4

	ClientCert      bool   // mTLS
	CertPEM, KeyPEM string // mTLS
	CA              string // private CA (PEM)
	CertPin         string // the API host's certificate (SHA-256 hex), "" = none

	ViaService, ViaEnv      string
	ReadPaths, GraphQLPaths []string
	Access                  string

	keepAPI bool // SetupAPI: leave the env's HTTP settings as they are
}

// SetupAPI answers an "api" need in one step (name, env, host, auth, token,
// access). It leaves the env's HTTP settings alone; the full form is SetupAPIWith.
func (e *Engine) SetupAPI(a APISetup) error {
	a.keepAPI = true
	return e.SetupAPIWith(a)
}

// apiSecretName refuses a name that is never sent to an API.
func apiSecretName(name string) error {
	switch {
	case name == SSHKeyName || name == SSHKeyPassName || name == SSHPasswordName || name == SudoPasswordName:
		return fmt.Errorf("%s is an SSH secret and can't be sent to an API", name)
	case loginOnly(name) || strings.HasPrefix(name, "__"):
		return fmt.Errorf("%s is a login credential and can't be sent to an API", name)
	}
	return nil
}

func cleanPaths(what string, in []string) ([]string, error) {
	var out []string
	for _, p := range in {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("%s: %q must start with /", what, p)
		}
		out = append(out, p)
	}
	return out, nil
}

// apiConfig validates s and builds what is stored: the service's auth (nil =
// none) and the env's HTTP settings (nil = none). No secrets, no writes.
func (e *Engine) apiConfig(s *APISetup) (*store.Injection, *store.APIOptions, error) {
	s.Host = strings.ToLower(strings.TrimSpace(s.Host))
	if s.Host == "" {
		return nil, nil, errors.New("host is required")
	}
	s.Key, s.Secret = strings.TrimSpace(s.Key), strings.TrimSpace(s.Secret)
	var in *store.Injection
	switch s.Mode {
	case "none":
	case "bearer", "basic", "header", "query":
		if s.Secret == "" {
			s.Secret = "API_TOKEN"
		}
		if err := apiSecretName(s.Secret); err != nil {
			return nil, nil, err
		}
		if (s.Mode == "header" || s.Mode == "query") && s.Key == "" {
			return nil, nil, fmt.Errorf("%s auth needs a name (header name or query parameter)", s.Mode)
		}
		in = &store.Injection{Mode: s.Mode, Key: s.Key, Secret: s.Secret}
	case "oauth2_cc":
		if s.Secret == "" {
			s.Secret = OAuthSecretName
		}
		if err := apiSecretName(s.Secret); err != nil {
			return nil, nil, err
		}
		if s.Key == "" {
			return nil, nil, errors.New("OAuth2 needs the client id")
		}
		u, err := url.Parse(strings.TrimSpace(s.TokenURL))
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, nil, errors.New("OAuth2 needs the token URL (https://…)")
		}
		if s.ClientAuth != "" && s.ClientAuth != "basic" {
			return nil, nil, fmt.Errorf("unknown client authentication %q (form body or basic)", s.ClientAuth)
		}
		in = &store.Injection{Mode: "oauth2_cc", Key: s.Key, Secret: s.Secret, TokenURL: u.String(),
			Scope: strings.TrimSpace(s.Scope), ClientAuth: s.ClientAuth}
	case "sigv4":
		s.Region, s.AWSService = strings.TrimSpace(s.Region), strings.ToLower(strings.TrimSpace(s.AWSService))
		if s.Region == "" || s.AWSService == "" {
			return nil, nil, errors.New("AWS signing needs the region and the service (e.g. us-east-1 and execute-api)")
		}
		in = &store.Injection{Mode: "sigv4", Secret: AWSSecretKeyName, Region: s.Region, AWSService: s.AWSService}
	default:
		return nil, nil, fmt.Errorf("unknown auth mode %q", s.Mode)
	}
	api := &store.APIOptions{CA: strings.TrimSpace(s.CA), ClientCert: s.ClientCert}
	if api.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(api.CA)) {
		return nil, nil, errors.New("CA: no certificate found in the PEM")
	}
	if pin := strings.ToLower(strings.TrimSpace(s.CertPin)); pin != "" {
		if !pinRe.MatchString(pin) {
			return nil, nil, errors.New("the certificate pin is a SHA-256 in hex (64 characters)")
		}
		api.Pins = map[string]string{s.Host: pin}
	}
	if s.ViaService != "" || s.ViaEnv != "" {
		api.Via = &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}
		if err := e.checkVia(s.Service, s.Env, api.Via); err != nil {
			return nil, nil, err
		}
	}
	var err error
	if api.ReadPaths, err = cleanPaths("read paths", s.ReadPaths); err != nil {
		return nil, nil, err
	}
	if api.GraphQLPaths, err = cleanPaths("GraphQL paths", s.GraphQLPaths); err != nil {
		return nil, nil, err
	}
	if api.CA == "" && api.Pins == nil && !api.ClientCert && api.Via == nil && api.ReadPaths == nil && api.GraphQLPaths == nil {
		api = nil
	}
	return in, api, nil
}

// formSecrets are the secrets the form entered, by vault name. Blank fields are
// left out: the saved values are used.
func formSecrets(s APISetup, in *store.Injection) (map[string]string, error) {
	vals := map[string]string{}
	put := func(name, v string) {
		if v != "" {
			vals[name] = v
		}
	}
	if in != nil {
		if in.Mode == "sigv4" {
			put(AWSAccessKeyName, strings.TrimSpace(s.AccessKeyID))
			put(AWSSecretKeyName, s.Value)
			put(AWSSessionName, strings.TrimSpace(s.SessionToken))
		} else {
			put(in.Secret, s.Value)
		}
	}
	if s.ClientCert && (s.CertPEM != "" || s.KeyPEM != "") {
		if _, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM)); err != nil {
			return nil, errors.New("the client certificate and key don't match, or aren't PEM")
		}
		vals[HTTPClientCertName], vals[HTTPClientKeyName] = s.CertPEM, s.KeyPEM
	}
	return vals, nil
}

// apiMissing says which required secret is neither entered nor saved.
func (e *Engine) apiMissing(s APISetup, in *store.Injection, vals map[string]string) error {
	var names []string
	if in != nil {
		names = requiredSecrets(*in)
	}
	if s.ClientCert {
		names = append(names, HTTPClientCertName, HTTPClientKeyName)
	}
	for _, n := range names {
		if _, ok := vals[n]; ok {
			continue
		}
		if _, ok := e.secret(s.Service, s.Env, n); ok {
			continue
		}
		switch {
		case n == HTTPClientCertName || n == HTTPClientKeyName:
			return errors.New("paste the client certificate and its key")
		case n == AWSAccessKeyName:
			return errors.New("enter the AWS access key id")
		case n == AWSSecretKeyName:
			return errors.New("paste the AWS secret access key")
		case in != nil && in.Mode == "oauth2_cc":
			return errors.New("paste the client secret")
		default:
			return errors.New("paste the token or password")
		}
	}
	return nil
}

// SetupAPIWith saves an API env in one step (human-only, console): the allowlist,
// the service's auth, its secrets, the env's HTTP settings and access. The
// agent's waiting call then goes on.
func (e *Engine) SetupAPIWith(s APISetup) (err error) {
	defer func() { e.auditOK(err, "setup_api", s.Service, s.Env, s.Host) }()
	s.Service, s.Env, s.Host = strings.TrimSpace(s.Service), strings.TrimSpace(s.Env), strings.TrimSpace(s.Host)
	if s.Service == "" {
		s.Service = s.ForService
	}
	if s.Env == "" {
		s.Env = s.ForEnv
	}
	if s.ForService == "" && s.ForEnv == "" { // an edit, or a caller answering its own need
		s.ForService, s.ForEnv = s.Service, s.Env
	}
	if s.Service == "" || s.Env == "" {
		return errors.New("service and environment are required")
	}
	if err := store.CheckName("environment", s.Env); err != nil {
		return err
	}
	in, api, err := e.apiConfig(&s)
	if err != nil {
		return err
	}
	var acc policy.Access
	if s.Access != "" {
		a, ok := policy.ParseAccess(s.Access)
		if !ok {
			return fmt.Errorf("bad access level %q", s.Access)
		}
		acc = a
	}
	if cur, ok := e.store.GetEnv(s.Service, s.Env); ok && cur.HasEndpoint() {
		return fmt.Errorf("%s/%s is a %s login: an environment holds one kind of endpoint", s.Service, s.Env, envKind(cur))
	}
	vals, err := formSecrets(s, in)
	if err != nil {
		return err
	}
	if err := e.apiMissing(s, in, vals); err != nil {
		return err
	}
	// Valid: write.
	if err := e.AllowHost(s.Service, s.Env, s.Host); err != nil {
		return err
	}
	if in != nil && in.Mode == "oauth2_cc" { // the human typed the token URL: its host is allowed (AC-29)
		if th, _ := guard.HostAllowed(in.TokenURL, nil); th != "" && th != s.Host {
			if err := e.AllowHost(s.Service, s.Env, th); err != nil {
				return err
			}
		}
	}
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := e.SetSecret(s.Service, s.Env, n, vals[n]); err != nil {
			return err
		}
	}
	if err := e.store.SetServiceAuth(s.Service, in); err != nil {
		return err
	}
	en, _ := e.store.GetEnv(s.Service, s.Env)
	en.Name = s.Env
	for name, hosts := range setupBindings(s, in) {
		// A secret entered here is bound to the host(s) typed with it; one kept
		// from before stays unbound unless it already was (no surprise refusals).
		if _, entered := vals[name]; !entered && len(en.SecretHosts[name]) == 0 {
			continue
		}
		if en.SecretHosts == nil {
			en.SecretHosts = map[string][]string{}
		}
		for _, h := range hosts {
			if !slices.Contains(en.SecretHosts[name], h) {
				en.SecretHosts[name] = append(en.SecretHosts[name], h)
			}
		}
	}
	if !s.keepAPI {
		en.API = api
	}
	if s.Access != "" {
		en.Access = acc
	}
	if err := e.store.UpsertEnv(s.Service, en); err != nil {
		return err
	}
	e.invalidateClientToken(s.Service, s.Env) // the next call fetches a token with the new settings
	e.needMu.Lock()
	out := e.needs[:0]
	for _, x := range e.needs {
		if x.Kind == "api" && x.Service == s.ForService && x.Env == s.ForEnv {
			if e.apiAnswers == nil {
				e.apiAnswers = map[string][2]string{}
			}
			e.apiAnswers[needKey(x)] = [2]string{s.Service, s.Env} // the waiting call moves here
			continue
		}
		out = append(out, x)
	}
	e.needs = out
	e.needMu.Unlock()
	return nil
}

// setupBindings is what saving s binds: the auth secret to the host entered, an
// OAuth2 client secret to its token URL's host. sigv4 keys only sign, never travel.
func setupBindings(s APISetup, in *store.Injection) map[string][]string {
	if in == nil || in.Mode == "sigv4" {
		return nil
	}
	host := s.Host
	if in.Mode == "oauth2_cc" {
		host, _ = guard.HostAllowed(in.TokenURL, nil)
	}
	if host == "" {
		return nil
	}
	return map[string][]string{in.Secret: {host}}
}

// TestAPI sends one GET to the form's base URL with its values (AC-32d). Nothing
// is saved; the answer is the status line only, never the body or headers: the
// entered secrets aren't in the vault yet, so masking couldn't catch an echo.
func (e *Engine) TestAPI(ctx context.Context, s APISetup) (string, error) {
	in, api, err := e.apiConfig(&s)
	if err != nil {
		return "", err
	}
	vals, err := formSecrets(s, in)
	if err != nil {
		return "", err
	}
	if err := e.apiMissing(s, in, vals); err != nil {
		return "", err
	}
	base := strings.TrimSpace(s.BaseURL)
	if base == "" {
		base = "https://" + s.Host + "/"
	}
	if _, ok := guard.HostAllowed(base, []string{s.Host}); !ok {
		return "", fmt.Errorf("the base URL must be on %s", s.Host)
	}
	get := func(n string) (string, bool) {
		if v, ok := vals[n]; ok {
			return v, true
		}
		return e.secret(s.Service, s.Env, n)
	}
	mask := func(msg string) string {
		msg = e.red.Mask(msg)
		for _, v := range vals {
			if len(v) >= 4 {
				msg = strings.ReplaceAll(msg, v, "••••")
			}
		}
		return msg
	}
	en := store.Env{Name: s.Env, Hosts: []string{s.Host}, API: api, SecretHosts: setupBindings(s, in)}
	if in != nil && in.Mode == "oauth2_cc" {
		if th, _ := guard.HostAllowed(in.TokenURL, nil); th != "" {
			en.Hosts = append(en.Hosts, th)
		}
		tok, _, err := e.fetchClientToken(ctx, s.Service, s.Env, en, *in, get)
		if err != nil {
			return "", errors.New(mask("token request failed: " + err.Error()))
		}
		vals[oauthTokenName] = tok
	}
	rt, err := e.routeFor(s.Service, s.Env, en, base, get)
	if err != nil {
		return "", errors.New(mask(err.Error()))
	}
	out := httpexec.Request{Method: "GET", URL: base, Headers: map[string]string{}, TLS: rt.tls, Dial: rt.dial}
	if in != nil {
		if err := e.injectWith(&out, []store.Injection{*in}, en.SecretHosts, get, s.Service+"/"+s.Env); err != nil {
			return "", errors.New(mask(err.Error()))
		}
		if in.Mode == "sigv4" {
			if err := signAWS(&out, *in, get, e.now()); err != nil {
				return "", errors.New(mask(err.Error()))
			}
		}
	}
	resp, err := e.exec.Do(ctx, out)
	if err != nil {
		return "", errors.New(mask(e.transportMsg(err, rt)))
	}
	return fmt.Sprintf("HTTP %d %s", resp.Status, http.StatusText(resp.Status)), nil
}

// APICert fetches the API host's certificate with a TLS handshake only, through
// the form's jump host: no request and no credential is sent (AC-57).
func (e *Engine) APICert(ctx context.Context, s APISetup) (CertInfo, error) {
	host := strings.ToLower(strings.TrimSpace(s.Host))
	if host == "" {
		return CertInfo{}, errors.New("host is required")
	}
	base := strings.TrimSpace(s.BaseURL)
	if base == "" {
		base = "https://" + host + "/"
	}
	u, err := url.Parse(base)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), host) {
		return CertInfo{}, fmt.Errorf("the base URL must be https:// on %s", host)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	var dial httpexec.DialFunc
	if s.ViaService != "" || s.ViaEnv != "" {
		d, err := e.apiDialer(store.ViaRef{Service: s.Service, Env: s.Env}, &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}, []string{host})
		if err != nil {
			return CertInfo{}, err
		}
		dial = d.DialContext
	}
	c, err := httpexec.FetchCert(ctx, net.JoinHostPort(u.Hostname(), port), u.Hostname(), dial)
	if err != nil {
		return CertInfo{}, errors.New(e.red.Mask(err.Error()))
	}
	return CertInfo{Pin: dbexec.CertPin(c), Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames, NotAfter: c.NotAfter}, nil
}
