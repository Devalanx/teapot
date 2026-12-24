package web

import (
	"bytes"
	"net/http"
)

// handleEnvStop is the header's Stop/Resume switch for one global environment.
func (s *Server) handleEnvStop(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Env     string
		Stopped bool
	}
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.StopEnv(b.Env, b.Stopped); err != nil {
		httpErr(w, err)
		return
	}
	ok(w)
}

// handleAuditExport downloads the audit log (JSONL). There is no route that
// edits or deletes it.
func (s *Server) handleAuditExport(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	if err := s.eng.AuditExport(&buf); err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="teapot-audit.jsonl"`)
	_, _ = w.Write(buf.Bytes())
}
