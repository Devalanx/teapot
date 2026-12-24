package web

import (
	"context"
	"net/http"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
)

// apiForm is the console's API setup form. Names are lower case, so the short
// form older consoles post (service, env, host, mode, key, secret, value,
// access) decodes too.
type apiForm struct {
	ForService   string   `json:"for_service"` // the waiting call's service/env (a need)
	ForEnv       string   `json:"for_env"`
	Service      string   `json:"service"`
	Env          string   `json:"env"`
	Host         string   `json:"host"`
	BaseURL      string   `json:"base_url"`
	Mode         string   `json:"mode"`
	Key          string   `json:"key"`
	Secret       string   `json:"secret"`
	Value        string   `json:"value"`
	TokenURL     string   `json:"token_url"`
	Scope        string   `json:"scope"`
	ClientAuth   string   `json:"client_auth"`
	Region       string   `json:"region"`
	AWSService   string   `json:"aws_service"`
	AccessKeyID  string   `json:"access_key_id"`
	SessionToken string   `json:"session_token"`
	ClientCert   bool     `json:"client_cert"`
	CertPEM      string   `json:"cert_pem"`
	KeyPEM       string   `json:"key_pem"`
	CA           string   `json:"ca"`
	CertPin      string   `json:"cert_pin"`
	ViaService   string   `json:"via_service"`
	ViaEnv       string   `json:"via_env"`
	ReadPaths    []string `json:"read_paths"`
	GraphQLPaths []string `json:"graphql_paths"`
	Access       string   `json:"access"`
}

func (f apiForm) setup() engine.APISetup {
	return engine.APISetup{ForService: f.ForService, ForEnv: f.ForEnv, Service: f.Service, Env: f.Env, Host: f.Host, BaseURL: f.BaseURL, Mode: f.Mode, Key: f.Key,
		Secret: f.Secret, Value: f.Value, TokenURL: f.TokenURL, Scope: f.Scope, ClientAuth: f.ClientAuth, Region: f.Region,
		AWSService: f.AWSService, AccessKeyID: f.AccessKeyID, SessionToken: f.SessionToken, ClientCert: f.ClientCert,
		CertPEM: f.CertPEM, KeyPEM: f.KeyPEM, CA: f.CA, CertPin: f.CertPin, ViaService: f.ViaService, ViaEnv: f.ViaEnv,
		ReadPaths: f.ReadPaths, GraphQLPaths: f.GraphQLPaths, Access: f.Access}
}

func (s *Server) handleAPISetup(w http.ResponseWriter, r *http.Request) {
	var f apiForm
	if !decode(w, r, &f) {
		return
	}
	if err := s.eng.SetupAPIWith(f.setup()); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

// handleAPICert fetches the API host's TLS certificate: a handshake, no request (AC-57).
func (s *Server) handleAPICert(w http.ResponseWriter, r *http.Request) {
	var f apiForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info, err := s.eng.APICert(ctx, f.setup())
	if err != nil {
		http.Error(w, "could not get the certificate: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, info)
}

// handleAPITest sends one GET with the form's values; nothing is saved (AC-32d).
func (s *Server) handleAPITest(w http.ResponseWriter, r *http.Request) {
	var f apiForm
	if !decode(w, r, &f) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	info, err := s.eng.TestAPI(ctx, f.setup())
	if err != nil {
		http.Error(w, "connection failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]string{"info": info})
}
