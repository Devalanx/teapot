package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elitesoft/teapot/internal/store"
)

// RequestSSHSetup is the agent asking the human to add a server: Teapot opens its
// window on the setup form (address, host-key check, login, access) and waits.
// A server that's already set up returns at once. Host is user@host[:port], a bare
// host, or a ~/.ssh/config alias; service/env optionally name it.
func (e *Engine) RequestSSHSetup(ctx context.Context, host, service, env string) (*SSHResult, error) {
	if strings.TrimSpace(host) == "" && service == "" {
		return nil, errors.New("give the server as host (user@host, host, or an ~/.ssh/config alias)")
	}
	orig := SSHRequest{Host: host, Service: service, Env: env}
	r := orig
	if err := e.resolveSSHTarget(&r); err != nil {
		return nil, err
	}
	ready := func() (string, bool) {
		nr, ok := e.sshReady(orig)
		if !ok {
			return "", false
		}
		r.Service, r.Env = nr.Service, nr.Env
		en, _ := e.store.GetEnv(r.Service, r.Env)
		return en.SSH.User + "@" + en.SSH.Addr, true
	}
	if t, ok := ready(); ok {
		return &SSHResult{Decision: "ready", Service: r.Service, Env: r.Env, Target: t,
			Message: fmt.Sprintf("already set up as %s/%s — use ssh_exec with service %q", r.Service, r.Env, r.Service)}, nil
	}
	need := host
	if s, ok := e.store.GetService(r.Service); ok && host == "" {
		for _, name := range store.EnvNames(s) {
			if en := s.Envs[name]; en.SSH != nil {
				need = en.SSH.Addr
				break
			}
		}
	}
	nd := Need{Kind: "ssh", Service: r.Service, Env: r.Env, Host: need, Code: "setup " + host}
	if e.Declined(nd) {
		return &SSHResult{Decision: "deny", Service: r.Service, Env: r.Env, Message: declinedMsg("server " + need)}, nil
	}
	e.recordNeed(nd)
	waited := e.waitFor(ctx, func() bool { _, ok := ready(); return ok || e.Declined(nd) })
	if e.Declined(nd) {
		return &SSHResult{Decision: "deny", Service: r.Service, Env: r.Env, Message: declinedMsg("server " + need)}, nil
	}
	if !waited {
		return &SSHResult{Decision: "setup", Service: r.Service, Env: r.Env,
			Message: "The Teapot window is open for the user to add this server (login user, key or password, access). " +
				"Tell them to finish it there, then call ssh_setup again (or just run ssh_exec)."}, nil
	}
	e.DismissNeed(nd) // answered (a timed-out one stays so the user can finish; × dismisses it)
	t, _ := ready()
	return &SSHResult{Decision: "ready", Service: r.Service, Env: r.Env, Target: t,
		Message: fmt.Sprintf("the user added %s as %s/%s — use ssh_exec with service %q", t, r.Service, r.Env, r.Service)}, nil
}
