package web

import (
	"context"
	"net/http"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
)

// sqlForm is the console's SQL setup form. Secrets in it go to the vault only.
type sqlForm struct {
	Service     string   `json:"service"`
	Env         string   `json:"env"`
	Engine      string   `json:"engine"`
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	Database    string   `json:"database"`
	User        string   `json:"user"`
	Login       string   `json:"login"`
	Password    string   `json:"password"`
	ClientCert  string   `json:"client_cert"`
	ClientKey   string   `json:"client_key"`
	FromPgpass  bool     `json:"from_pgpass"`
	TLS         string   `json:"tls"`
	CertPin     string   `json:"cert_pin"`
	CA          string   `json:"ca"`
	Access      string   `json:"access"`
	Environment string   `json:"environment"`
	ReadOnly    []string `json:"read_only"`
	ViaService  string   `json:"via_service"`
	ViaEnv      string   `json:"via_env"`
}

func (f sqlForm) setup() engine.SQLSetup {
	return engine.SQLSetup{Service: f.Service, Env: f.Env, Engine: f.Engine, Host: f.Host, Port: f.Port, Database: f.Database,
		User: f.User, Login: f.Login, Password: f.Password, ClientCert: f.ClientCert, ClientKey: f.ClientKey, FromPgpass: f.FromPgpass,
		TLS: f.TLS, CertPin: f.CertPin, CA: f.CA, Access: f.Access, Environment: f.Environment, ReadOnly: f.ReadOnly,
		ViaService: f.ViaService, ViaEnv: f.ViaEnv}
}

// handleSQLParseURL fills the form from a pasted URL. The password goes back to
// this console form only; the URL itself is never stored.
func (s *Server) handleSQLParseURL(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL string `json:"url"`
	}
	if !decode(w, r, &in) {
		return
	}
	u, err := engine.ParseDBURL(in.URL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"engine": u.Engine, "host": u.Host, "port": u.Port, "database": u.Database,
		"user": u.User, "password": u.Password, "tls": u.TLS})
}

// handleSQLCert fetches the server's TLS certificate without logging in (AC-57).
func (s *Server) handleSQLCert(w http.ResponseWriter, r *http.Request) {
	var f sqlForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info, err := s.eng.SQLCert(ctx, f.setup())
	if err != nil {
		http.Error(w, "could not get the certificate: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, info)
}

// handleSQLTest logs in with the form's values and shows the server version.
// Nothing is saved (AC-57).
func (s *Server) handleSQLTest(w http.ResponseWriter, r *http.Request) {
	var f sqlForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	v, err := s.eng.SQLTest(ctx, f.setup())
	if err != nil {
		http.Error(w, "connection failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]string{"version": v})
}

func (s *Server) handleSQLSetup(w http.ResponseWriter, r *http.Request) {
	var f sqlForm
	if !decode(w, r, &f) {
		return
	}
	if err := s.eng.SetupSQL(f.setup()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleSQLUserDelete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Service string `json:"service"`
		Env     string `json:"env"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := s.eng.DeleteDBUser(in.Service, in.Env); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
