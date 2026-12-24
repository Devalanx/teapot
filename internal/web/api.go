package web

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/export"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// stateDTO is everything the console needs in one call.
type stateDTO struct {
	Services     []svcDTO          `json:"services"`
	Environments []store.GlobalEnv `json:"environments"` // global environments with default access
	Needs        []engineNeed      `json:"needs"`
	Pendings     []engine.Pending  `json:"pendings"`
	Lock         lockDTO           `json:"lock"`
}
type svcDTO struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`                  // ssh | api | new — automatic
	Detail      string   `json:"detail"`                // user@host or first host
	AlsoAPI     bool     `json:"also_api,omitempty"`    // an SSH target that is also used as an API
	Environment string   `json:"environment,omitempty"` // SSH server's global environment
	Auth        *authDTO `json:"auth,omitempty"`
	Envs        []envDTO `json:"envs"`
}
type authDTO struct {
	Mode       string `json:"mode"`
	Key        string `json:"key,omitempty"`
	Secret     string `json:"secret"`
	TokenURL   string `json:"token_url,omitempty"`
	Scope      string `json:"scope,omitempty"`
	ClientAuth string `json:"client_auth,omitempty"`
	Region     string `json:"region,omitempty"`
	AWSService string `json:"aws_service,omitempty"`
}
type envDTO struct {
	Name     string              `json:"name"`
	Access   string              `json:"access"`
	Hosts    []string            `json:"hosts"`
	Disabled bool                `json:"disabled"`
	SSH      string              `json:"ssh,omitempty"`   // user@host:port for an SSH target
	Via      string              `json:"via,omitempty"`   // jump host "service/env"
	Login    *engine.SSHUserInfo `json:"login,omitempty"` // SSH login details (no secret values)
	DB       *dbDTO              `json:"db,omitempty"`    // database login (no secret values)
	WinRM    *winrmDTO           `json:"winrm,omitempty"` // Windows login (no secret values)
	API      *apiDTO             `json:"api,omitempty"`   // API env's HTTP settings (no secret values)
	Secrets  []secretDTO         `json:"secrets"`
}

// dbDTO is a database login for the console. The certificate pin and CA are
// public; passwords and client keys never leave the vault.
type dbDTO struct {
	Engine   string   `json:"engine"`
	Addr     string   `json:"addr"`
	Database string   `json:"database,omitempty"`
	User     string   `json:"user"`
	Login    string   `json:"login,omitempty"`
	TLS      string   `json:"tls"`
	CertPin  string   `json:"cert_pin,omitempty"`
	CA       string   `json:"ca,omitempty"`
	ReadOnly []string `json:"read_only,omitempty"`
}

// winrmDTO is a Windows login for the console. The certificate pin is public;
// the password never leaves the vault.
type winrmDTO struct {
	Addr     string   `json:"addr"`
	User     string   `json:"user"`
	Login    string   `json:"login,omitempty"`
	HTTP     bool     `json:"http,omitempty"`
	CertPin  string   `json:"cert_pin,omitempty"`
	ReadOnly []string `json:"read_only,omitempty"`
}

// apiDTO is an API env's HTTP settings for the console. Pins and the CA are
// public; the client key and every token stay in the vault.
type apiDTO struct {
	CA           string            `json:"ca,omitempty"`
	Pins         map[string]string `json:"pins,omitempty"`
	ClientCert   bool              `json:"client_cert,omitempty"`
	ReadPaths    []string          `json:"read_paths,omitempty"`
	GraphQLPaths []string          `json:"graphql_paths,omitempty"`
}

type secretDTO struct {
	Name     string   `json:"name"`
	Disabled bool     `json:"disabled"`
	Hosts    []string `json:"hosts,omitempty"` // bound hosts; none = any allowed host
}

// engineNeed mirrors engine.Need for JSON (kept local to avoid leaking the type).
type engineNeed struct {
	Kind    string   `json:"kind"`
	Service string   `json:"service"`
	Env     string   `json:"env"`
	Secret  string   `json:"secret,omitempty"`
	Host    string   `json:"host,omitempty"`
	Code    string   `json:"code,omitempty"`
	Secrets []string `json:"secrets,omitempty"`
	// Prefill for the SQL setup form (AC-58).
	Engine   string `json:"engine,omitempty"`
	Database string `json:"database,omitempty"`
	User     string `json:"user,omitempty"`
	// Auth: for an "api" need, the method the setup form preselects.
	Auth *engine.AuthGuess `json:"auth,omitempty"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	out := stateDTO{Services: []svcDTO{}, Needs: []engineNeed{}, Environments: s.eng.GlobalEnvs(), Lock: s.lockState()}
	for _, svc := range s.eng.Services() {
		sd := svcDTO{Name: svc.Name, Envs: []envDTO{}}
		sd.Kind, sd.Detail, sd.AlsoAPI = s.eng.ServiceKind(svc)
		sd.Environment = svc.Environment
		if svc.Auth != nil {
			a := svc.Auth
			sd.Auth = &authDTO{Mode: a.Mode, Key: a.Key, Secret: a.Secret, TokenURL: a.TokenURL, Scope: a.Scope,
				ClientAuth: a.ClientAuth, Region: a.Region, AWSService: a.AWSService}
		}
		for _, name := range store.EnvNames(svc) {
			ev, ok := svc.Envs[name]
			if !ok {
				continue
			}
			hosts := ev.Hosts
			if hosts == nil {
				hosts = []string{}
			}
			secrets := []secretDTO{}
			for _, sn := range s.eng.SecretNames(svc.Name, name) {
				secrets = append(secrets, secretDTO{Name: sn, Disabled: s.eng.SecretDisabled(svc.Name, name, sn), Hosts: ev.SecretHosts[sn]})
			}
			ed := envDTO{Name: name, Access: ev.Access.String(), Hosts: hosts, Disabled: ev.Disabled, Secrets: secrets}
			if ev.SSH != nil {
				ed.SSH = ev.SSH.User + "@" + ev.SSH.Addr
				if ev.SSH.Via != nil {
					ed.Via = ev.SSH.Via.String()
				}
				if u, ok := s.eng.SSHUser(svc.Name, name); ok {
					ed.Login = &u
				}
			}
			if db := ev.DB; db != nil {
				ed.DB = &dbDTO{Engine: db.Engine, Addr: db.Addr, Database: db.Database, User: db.User, Login: db.Login,
					TLS: db.TLS, CertPin: db.CertPin, CA: db.CA, ReadOnly: db.ReadOnly}
				if db.Via != nil {
					ed.Via = db.Via.String()
				}
			}
			if wr := ev.WinRM; wr != nil {
				ed.WinRM = &winrmDTO{Addr: wr.Addr, User: wr.User, Login: wr.Login, HTTP: wr.HTTP, CertPin: wr.CertPin, ReadOnly: wr.ReadOnly}
				if wr.Via != nil {
					ed.Via = wr.Via.String()
				}
			}
			if a := ev.API; a != nil {
				ed.API = &apiDTO{CA: a.CA, Pins: a.Pins, ClientCert: a.ClientCert, ReadPaths: a.ReadPaths, GraphQLPaths: a.GraphQLPaths}
				if a.Via != nil {
					ed.Via = a.Via.String()
				}
			}
			sd.Envs = append(sd.Envs, ed)
		}
		out.Services = append(out.Services, sd)
	}
	for _, n := range s.eng.Needs() {
		out.Needs = append(out.Needs, engineNeed(n))
	}
	out.Pendings = s.eng.Pendings()
	if out.Pendings == nil {
		out.Pendings = []engine.Pending{}
	}
	_ = json.NewEncoder(w).Encode(out)
}

// handleApprove approves a pending call. Scope ∈ {once, session, duration, always};
// Minutes applies to "duration".
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID      int64
		Scope   string
		Minutes int
	}
	if !decode(w, r, &b) {
		return
	}
	if !s.eng.Approve(b.ID, b.Scope, b.Minutes) {
		http.Error(w, "no such pending", http.StatusNotFound)
		return
	}
	ok(w)
}

func (s *Server) handleDeny(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID int64 }
	if !decode(w, r, &b) {
		return
	}
	if !s.eng.Deny(b.ID) {
		http.Error(w, "no such pending", http.StatusNotFound)
		return
	}
	ok(w)
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(s.eng.ApprovalHistory(r.URL.Query().Get("service")))
}

func (s *Server) handleApprovalDisable(w http.ResponseWriter, r *http.Request) {
	var b struct{ Key string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.DisableAlways(b.Key); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleServiceCreate(w http.ResponseWriter, r *http.Request) {
	var b struct{ Name string }
	if !decode(w, r, &b) {
		return
	}
	if _, err := s.eng.EnsureService(b.Name); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleServiceDelete(w http.ResponseWriter, r *http.Request) {
	var b struct{ Name string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.DeleteService(b.Name); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

// handleActivityRun re-executes a past call and returns the redacted result.
func (s *Server) handleActivityRun(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID int64 }
	if !decode(w, r, &b) {
		return
	}
	res, err := s.eng.RunActivity(r.Context(), b.ID)
	if err != nil {
		httpErr(w, err)
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (s *Server) handleActivityDelete(w http.ResponseWriter, r *http.Request) {
	var b struct{ ID int64 }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.DeleteActivity(b.ID); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleExportCurl(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	a, found := s.eng.GetActivity(id)
	if !found {
		http.Error(w, "no such activity", http.StatusNotFound)
		return
	}
	// Placeholders only: no console endpoint returns a secret value.
	out, err := export.CurlPlaceholder(a)
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(out))
}

func (s *Server) handleExportPostman(w http.ResponseWriter, r *http.Request) {
	raw, err := export.Postman("Teapot export", s.eng.Canonical())
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="teapot.postman_collection.json"`)
	_, _ = w.Write(raw)
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	acts := s.eng.Activity(store.ActivityFilter{Limit: 50, Service: r.URL.Query().Get("service")})
	if acts == nil {
		acts = []store.Activity{}
	}
	_ = json.NewEncoder(w).Encode(acts)
}

func (s *Server) handleSecret(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Env, Name, Value string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.SetSecret(b.Service, b.Env, b.Name, b.Value); err != nil {
		httpErr(w, err)
		return
	}
	s.eng.ClearNeeds() // the human acted; drop stale prompts
	ok(w)
}

func (s *Server) handleAllow(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Env, Host string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.AllowHost(b.Service, b.Env, b.Host); err != nil {
		httpErr(w, err)
		return
	}
	s.eng.ClearNeeds()
	ok(w)
}

func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Env, Access string }
	if !decode(w, r, &b) {
		return
	}
	a, valid := policy.ParseAccess(b.Access)
	if !valid {
		http.Error(w, "bad access level", http.StatusBadRequest)
		return
	}
	if err := s.eng.SetAccess(b.Service, b.Env, a); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Mode, Key, Secret string }
	if !decode(w, r, &b) {
		return
	}
	var err error
	if b.Mode == "none" || b.Mode == "" {
		err = s.eng.ClearAuth(b.Service)
	} else {
		err = s.eng.SetAuth(b.Service, b.Mode, b.Key, b.Secret)
	}
	if err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleNeedDismiss(w http.ResponseWriter, r *http.Request) {
	var b engineNeed
	if !decode(w, r, &b) {
		return
	}
	s.eng.DeclineNeed(engine.Need(b)) // the user's "no": the agent's call ends with a refusal
	ok(w)
}

func (s *Server) handleClearNeeds(w http.ResponseWriter, r *http.Request) {
	s.eng.ClearNeeds()
	ok(w)
}

func (s *Server) handleEnvEnabled(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Service, Env string
		Enabled      bool
	}
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.SetEnvEnabled(b.Service, b.Env, b.Enabled); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleSecretEnabled(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Service, Env, Name string
		Enabled            bool
	}
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.SetSecretEnabled(b.Service, b.Env, b.Name, b.Enabled); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

// handleSecretHosts sets the hosts one secret is bound to (empty = unbound).
func (s *Server) handleSecretHosts(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Service, Env, Name string
		Hosts              []string
	}
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.SetSecretHosts(b.Service, b.Env, b.Name, b.Hosts); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleSecretUnset(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Env, Name string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.UnsetSecret(b.Service, b.Env, b.Name); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleRemoveHost(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Env, Host string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.RemoveHost(b.Service, b.Env, b.Host); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleSecretDelete(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Name string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.DeleteSecret(b.Service, b.Name); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

func (s *Server) handleSecretRename(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Old, New string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.RenameSecret(b.Service, b.Old, b.New); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

// handleReveal returns a secret value to the HUMAN console only (loopback + token).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func ok(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"}) }
func httpErr(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func (s *Server) handlePref(w http.ResponseWriter, r *http.Request) {
	var b struct{ Key, Value string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.SetUIPref(b.Key, b.Value); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
