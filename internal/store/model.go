// Package store persists everything that is NOT a secret value: services and their
// environments (domain allowlist + access level) and the activity log keyed by a
// stable per-API code. The catalog of "what APIs exist" is derived from the
// activity log (latest successful call per code), not authored.
//
// Store is an interface; an in-memory implementation lives here for fast tests and
// ephemeral use, and a SQLite implementation is added behind the same interface.
package store

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

// Env is one environment of a service: where the agent may reach and at what access
// level. Hosts is the exfil guard — empty means unrestricted, non-empty means only
// those hosts may be targeted.
type Env struct {
	Name     string         `json:"name"`
	BaseURL  string         `json:"base_url,omitempty"` // convenience; the agent may also send a full URL
	Hosts    []string       `json:"hosts"`              // allowlist (hostnames, no port); empty = unrestricted
	Access   policy.Access  `json:"access"`
	Disabled bool           `json:"disabled,omitempty"` // a disabled env rejects all agent calls
	SSH      *SSHEndpoint   `json:"ssh,omitempty"`      // set = this env is an SSH target
	DB       *DBEndpoint    `json:"db,omitempty"`       // set = this env is a database login
	WinRM    *WinRMEndpoint `json:"winrm,omitempty"`    // set = this env is a Windows login (WinRM)
	API      *APIOptions    `json:"api,omitempty"`      // HTTP settings of an API env (trust, jump host, read rules)
	// SecretHosts binds a secret (by name) to the only hosts it may be sent to,
	// within the allowlist. A secret without an entry goes to any allowed host.
	SecretHosts map[string][]string `json:"secret_hosts,omitempty"`
}

// HasEndpoint reports whether e is a login (SSH, database or Windows) rather than
// an API environment.
func (e Env) HasEndpoint() bool { return e.SSH != nil || e.DB != nil || e.WinRM != nil }

// SSHEndpoint makes an env an SSH target. HostKey is the human-confirmed pinned
// server key (authorized_keys form). ReadOnly lists command prefixes the agent may
// run without approval in a guarded env; nil = policy.DefaultReadOnly. Credentials
// live in the vault as SSH_KEY (+ optional SSH_KEY_PASSPHRASE) or SSH_PASSWORD.
// Via, when set, is the SSH server (service/env) to connect through.
type SSHEndpoint struct {
	Addr     string   `json:"addr"`
	User     string   `json:"user"`
	HostKey  string   `json:"host_key,omitempty"`
	KeyFile  string   `json:"key_file,omitempty"` // private key used in place (e.g. ~/.ssh/id_ed25519); wins over a stored SSH_KEY
	ReadOnly []string `json:"read_only,omitempty"`
	Via      *ViaRef  `json:"via,omitempty"`
}

// ViaRef names a set-up SSH env used as a jump host.
type ViaRef struct {
	Service string `json:"service"`
	Env     string `json:"env"`
}

func (v ViaRef) String() string { return v.Service + "/" + v.Env }

// DBEndpoint makes an env a database login (one user on one database). The
// password or client certificate lives in the vault (DB_PASSWORD, DB_CLIENT_CERT,
// DB_CLIENT_KEY). CertPin is the SHA-256 (hex) of the server's TLS leaf
// certificate; CA is an optional PEM to verify the chain. Both are public.
type DBEndpoint struct {
	Engine   string   `json:"engine"` // postgres | mysql | sqlserver
	Addr     string   `json:"addr"`   // host:port
	Database string   `json:"database,omitempty"`
	User     string   `json:"user"`
	Login    string   `json:"login,omitempty"` // "" password | cert | windows
	TLS      string   `json:"tls"`             // disable | require | verify-ca | verify-full
	CertPin  string   `json:"cert_pin,omitempty"`
	CA       string   `json:"ca,omitempty"`
	ReadOnly []string `json:"read_only,omitempty"` // extra read statements (leading words)
	Via      *ViaRef  `json:"via,omitempty"`
}

// WinRMEndpoint makes an env a Windows login over WinRM. The password lives in the
// vault as WINRM_PASSWORD. HTTPS (default) pins the server's TLS leaf certificate
// (CertPin, SHA-256 hex, public); HTTP is allowed only through Via. ReadOnly adds
// read cmdlets (Verb-Noun, or Verb- for every noun).
type WinRMEndpoint struct {
	Addr     string   `json:"addr"`            // host:port
	User     string   `json:"user"`            // user, DOMAIN\user or user@domain
	Login    string   `json:"login,omitempty"` // "" NTLM | basic (HTTPS, local accounts)
	HTTP     bool     `json:"http,omitempty"`  // plain HTTP (5985), only through Via
	CertPin  string   `json:"cert_pin,omitempty"`
	ReadOnly []string `json:"read_only,omitempty"`
	Via      *ViaRef  `json:"via,omitempty"`
}

// APIOptions are an API env's HTTP settings (spec §6, HTTP column). Pins maps a
// host (lower case) to the SHA-256 (hex) of its pinned TLS leaf certificate; CA is
// a PEM for a private CA. Both are public. ClientCert presents HTTP_CLIENT_CERT and
// HTTP_CLIENT_KEY from the vault (mTLS). Via is the SSH server to go through (it
// needs a non-empty Hosts). ReadPaths are POST paths that only read; GraphQLPaths
// are GraphQL endpoints besides any path ending in /graphql.
type APIOptions struct {
	CA           string            `json:"ca,omitempty"`
	Pins         map[string]string `json:"pins,omitempty"`
	ClientCert   bool              `json:"client_cert,omitempty"`
	Via          *ViaRef           `json:"via,omitempty"`
	ReadPaths    []string          `json:"read_paths,omitempty"`
	GraphQLPaths []string          `json:"graphql_paths,omitempty"`
}

// Service is an API the agent calls, with one or more environments. Auth is the
// service's default credential SHAPE (mode + slot + secret NAME), configured once by
// the human and auto-applied to every call so the agent never handles secrets. The
// secret VALUE differs per environment (stored in the vault); Auth holds only the
// name. nil Auth means no default auth.
type Service struct {
	Name string `json:"name"`
	// Environment tags an SSH server with one of the global environments
	// (e.g. prod). API services instead have one Env per global environment.
	Environment string         `json:"environment,omitempty"`
	Auth        *Injection     `json:"auth,omitempty"`
	Flow        *AuthFlow      `json:"auth_flow,omitempty"`
	Envs        map[string]Env `json:"envs"`
}

// AuthFlow makes a service self-authenticating: when a call needs a token and none is
// cached, Teapot replays the auth request (the latest successful activity for Code,
// which mints the token) INTERNALLY — the agent never calls it and never sees the
// token. The minted token is cached write-only and injected as a bearer on later
// calls. Code is the auth request's stable code; TokenField/ExpiresField are the JSON
// keys to read from its response (default access_token / expires_in).
type AuthFlow struct {
	Code         string `json:"code"`
	TokenField   string `json:"token_field,omitempty"`
	ExpiresField string `json:"expires_field,omitempty"`
	// Env and the request below pin the flow to the exact login the human approved
	// in that environment; Teapot replays only this request, only for this env.
	Env        string            `json:"env,omitempty"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Injections []Injection       `json:"injections,omitempty"`
}

// Injection describes how a secret is placed into a request, WITHOUT the value.
// Mode ∈ {bearer, basic, header, query, form, oauth2_cc, sigv4}. Key is the header
// name, query key, form field, basic-auth username or OAuth2 client id. Secret is
// the secret NAME (never the value), so an activity can be replayed or exported as
// a {{Secret}} placeholder. oauth2_cc and sigv4 are set up by the human only.
type Injection struct {
	Mode       string `json:"mode"`
	Key        string `json:"key,omitempty"`
	Secret     string `json:"secret"`
	TokenURL   string `json:"token_url,omitempty"`   // oauth2_cc
	Scope      string `json:"scope,omitempty"`       // oauth2_cc
	ClientAuth string `json:"client_auth,omitempty"` // oauth2_cc: "" (form body) | basic
	Region     string `json:"region,omitempty"`      // sigv4, e.g. us-east-1
	AWSService string `json:"aws_service,omitempty"` // sigv4, e.g. s3, execute-api
}

// Activity is one logged call. The response body is already redacted and capped,
// and request headers never contain a secret value (injections are recorded
// symbolically). Keyed (logically) by Code: the latest successful activity for a
// code is that API's canonical definition.
type Activity struct {
	ID         int64             `json:"id"`
	Code       string            `json:"code"`
	Service    string            `json:"service"`
	Env        string            `json:"env"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	ReqHeaders map[string]string `json:"req_headers,omitempty"`
	ReqBody    string            `json:"req_body,omitempty"`
	Injections []Injection       `json:"injections,omitempty"` // symbolic auth, no values
	Decision   string            `json:"decision"`             // allow | ask | deny
	Status     int               `json:"status"`
	Success    bool              `json:"success"`
	RespBody   string            `json:"resp_body,omitempty"` // redacted + capped
	At         time.Time         `json:"at"`
}

// EnvNames lists a service's environments: the standard local/dev/stg/prod first
// (those present), then any others (e.g. "default" for an SSH server) sorted.
func EnvNames(s *Service) []string {
	var out []string
	std := []string{"local", "dev", "stg", "prod"}
	for _, n := range std {
		if _, ok := s.Envs[n]; ok {
			out = append(out, n)
		}
	}
	var rest []string
	for n := range s.Envs {
		if n != "local" && n != "dev" && n != "stg" && n != "prod" {
			rest = append(rest, n)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// GlobalEnv is one environment shared by all services, with the agent's default
// access level there: Access for every type, ByKind overriding it per type
// ("ssh", "api", …). Defaults apply to things set up AFTER they're chosen.
type GlobalEnv struct {
	Name   string            `json:"name"`
	Access string            `json:"access,omitempty"`  // "" = built-in default for the name
	ByKind map[string]string `json:"by_kind,omitempty"` // kind → access; missing = Access
	// Stopped refuses every agent call into this environment, on every service
	// and kind, until the user resumes it.
	Stopped bool `json:"stopped,omitempty"`
	// RateLimit is agent calls per minute per service in this environment
	// (0 = the default).
	RateLimit int `json:"rate_limit,omitempty"`
}

// UnmarshalJSON also accepts the older plain-name form ("prod").
func (g *GlobalEnv) UnmarshalJSON(b []byte) error {
	var name string
	if json.Unmarshal(b, &name) == nil {
		*g = GlobalEnv{Name: name}
		return nil
	}
	type plain GlobalEnv
	return json.Unmarshal(b, (*plain)(g))
}

// AccessFor is the default access for a kind of service in this environment.
func (g GlobalEnv) AccessFor(kind string) policy.Access {
	v := g.ByKind[kind]
	if v == "" {
		v = g.Access
	}
	if a, ok := policy.ParseAccess(v); ok {
		return a
	}
	return DefaultAccess(g.Name)
}

// DefaultGlobalEnvs is the starting list of environments shared by all services.
var DefaultGlobalEnvs = []GlobalEnv{{Name: "local"}, {Name: "dev"}, {Name: "stg"}, {Name: "prod"}}

// EnvNames of a global list.
func GlobalEnvNames(gs []GlobalEnv) []string {
	out := make([]string, 0, len(gs))
	for _, g := range gs {
		out = append(out, g.Name)
	}
	return out
}

// DefaultAccess is the starting AI-access level for a new environment name:
// local open, dev guarded, anything else (stg, prod, custom) ask.
func DefaultAccess(env string) policy.Access {
	switch env {
	case "local":
		return policy.Open
	case "dev":
		return policy.Guarded
	}
	return policy.Ask
}

// DefaultEnvs returns the recommended starter environments for a new service:
// local (open) / dev (guarded) / stg (ask) / prod (ask). Hosts are left empty for
// the human to fill with the real allowed host per env.
func DefaultEnvs() []Env {
	return []Env{
		{Name: "local", Hosts: []string{}, Access: policy.Open},
		{Name: "dev", Hosts: []string{}, Access: policy.Guarded},
		{Name: "stg", Hosts: []string{}, Access: policy.Ask},
		{Name: "prod", Hosts: []string{}, Access: policy.Ask},
	}
}

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.@:+-]{0,79}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9*.:\[\]-]{1,253}$`)
)

// ApprovalRecord is one human decision on a gated call, kept so the console can
// show what was approved or denied and let the human disable an "always" grant.
type ApprovalRecord struct {
	ID       int64     `json:"id"`
	Key      string    `json:"key"` // the grant key (service\x00env\x00exact-request)
	Service  string    `json:"service"`
	Env      string    `json:"env"`
	Kind     string    `json:"kind"`   // ssh | sql | winrm | api | plan
	Action   string    `json:"action"` // the command, or METHOD URL (secrets masked)
	Host     string    `json:"host"`
	Decision string    `json:"decision"` // once | session | duration | always | denied | disabled
	Minutes  int       `json:"minutes,omitempty"`
	Reason   string    `json:"reason,omitempty"` // the agent's stated reason, as shown on the card
	At       time.Time `json:"at"`
}

// maxApprovalRecords bounds the history kept in the store.
const maxApprovalRecords = 2000

// CheckName rejects service/environment names that could carry markup or script
// into the console. Names come from agents, so they are untrusted.
func CheckName(kind, name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid %s name %q: use letters, digits, space and _ . @ : + - (max 80)", kind, name)
	}
	return nil
}

// CheckHost rejects anything that isn't a plain hostname, IP, or *.wildcard.
func CheckHost(h string) error {
	if !hostRe.MatchString(h) {
		return fmt.Errorf("invalid host %q", h)
	}
	return nil
}
