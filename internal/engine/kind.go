package engine

import (
	"fmt"
	"net"

	"github.com/elitesoft/teapot/internal/store"
)

// Service kinds, derived automatically from configuration and use — never set by hand.
const (
	KindSSH = "ssh" // at least one env is an SSH target
	KindAPI = "api" // HTTP: default auth, an allowed host, or past HTTP calls
	KindNew = "new" // nothing set up yet
)

// ServiceKind classifies a service and gives a one-line detail for the sidebar
// (user@host for SSH, the first allowed host for an API). A service that is both
// an SSH target and an API is filed as SSH (its primary use); also reports api.
func (e *Engine) ServiceKind(s *store.Service) (kind, detail string, alsoAPI bool) {
	var sshDetail, apiHost string
	users := 0
	for _, name := range store.EnvNames(s) {
		en := s.Envs[name]
		if en.SSH != nil {
			users++
			if sshDetail == "" {
				sshDetail = en.SSH.User + "@" + en.SSH.Addr
			} else if _, h, p := splitTarget(en.SSH.Addr); h != "" {
				sshDetail = fmt.Sprintf("%d users · %s", users, net.JoinHostPort(h, p))
			}
		}
		if len(en.Hosts) > 0 && apiHost == "" {
			apiHost = en.Hosts[0]
		}
	}
	isAPI := s.Auth != nil || s.Flow != nil || apiHost != ""
	if !isAPI {
		for _, a := range e.store.ListActivity(store.ActivityFilter{Service: s.Name, Limit: 50}) {
			if a.Method != "SSH" {
				isAPI = true
				break
			}
		}
	}
	switch {
	case sshDetail != "":
		return KindSSH, sshDetail, isAPI
	case isAPI:
		if apiHost == "" {
			apiHost = "no host allowed yet"
		}
		return KindAPI, apiHost, false
	default:
		return KindNew, "not set up", false
	}
}
