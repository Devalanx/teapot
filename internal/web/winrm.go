package web

import (
	"context"
	"net/http"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
)

// winrmForm is the console's Windows setup form. The password goes to the vault only.
type winrmForm struct {
	Service     string   `json:"service"`
	Env         string   `json:"env"`
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	HTTP        bool     `json:"http"`
	User        string   `json:"user"`
	Login       string   `json:"login"`
	Password    string   `json:"password"`
	CertPin     string   `json:"cert_pin"`
	Access      string   `json:"access"`
	Environment string   `json:"environment"`
	ReadOnly    []string `json:"read_only"`
	ViaService  string   `json:"via_service"`
	ViaEnv      string   `json:"via_env"`
}

func (f winrmForm) setup() engine.WinRMSetup {
	return engine.WinRMSetup{Service: f.Service, Env: f.Env, Host: f.Host, Port: f.Port, HTTP: f.HTTP, User: f.User, Login: f.Login,
		Password: f.Password, CertPin: f.CertPin, Access: f.Access, Environment: f.Environment, ReadOnly: f.ReadOnly,
		ViaService: f.ViaService, ViaEnv: f.ViaEnv}
}

// handleWinRMCert fetches the server's TLS certificate without logging in (AC-57).
func (s *Server) handleWinRMCert(w http.ResponseWriter, r *http.Request) {
	var f winrmForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info, err := s.eng.WinRMCert(ctx, f.setup())
	if err != nil {
		http.Error(w, "could not get the certificate: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, info)
}

// handleWinRMTest logs in and shows who Teapot is on the server. Nothing is saved (AC-57).
func (s *Server) handleWinRMTest(w http.ResponseWriter, r *http.Request) {
	var f winrmForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	info, err := s.eng.WinRMTest(ctx, f.setup())
	if err != nil {
		http.Error(w, "connection failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]string{"info": info})
}

func (s *Server) handleWinRMSetup(w http.ResponseWriter, r *http.Request) {
	var f winrmForm
	if !decode(w, r, &f) {
		return
	}
	if err := s.eng.SetupWinRM(f.setup()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleWinRMUserDelete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Service string `json:"service"`
		Env     string `json:"env"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := s.eng.DeleteWinRMUser(in.Service, in.Env); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
