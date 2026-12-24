package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

const (
	defaultWinRMTimeout = 60 * time.Second
	maxWinRMTimeout     = 5 * time.Minute
	winrmReadCap        = 1 << 20
)

// WinRMRequest is one winrm_exec call.
type WinRMRequest struct {
	Service, Env string
	Host         string // [user@]host[:port] for a server not set up yet (port 5986)
	User         string
	Script       string
	Stdin        string // data for $TeapotStdin; may hold {{secret.NAME}}
	Timeout      time.Duration
	Reason       string // the agent's note for the human; not part of the key
}

// WinRMResult is what the agent gets back.
type WinRMResult struct {
	Decision     string   `json:"decision"`
	ExitCode     *int     `json:"exit_code,omitempty"`
	Stdout       string   `json:"stdout,omitempty"`
	Stderr       string   `json:"stderr,omitempty"`
	StdoutHandle string   `json:"stdout_handle,omitempty"`
	StderrHandle string   `json:"stderr_handle,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
	Captured     []string `json:"captured,omitempty"`
	Untrusted    bool     `json:"untrusted,omitempty"`
	Target       string   `json:"target,omitempty"`
	Service      string   `json:"service,omitempty"`
	Env          string   `json:"env,omitempty"`
	ActivityID   int64    `json:"activity_id,omitempty"`
	PendingID    int64    `json:"pending_id,omitempty"`
	Message      string   `json:"message,omitempty"`
}

// winrmConnector implements Connector over e.winrm.
type winrmConnector struct{ run WinRMRunner }

func (winrmConnector) Kind() string { return KindWinRM }

func (winrmConnector) Classify(ep Endpoint, req ConnRequest) (Classification, error) {
	var ro []string
	if s := ep.Config["read_only"]; s != "" {
		ro = strings.Split(s, "\n")
	}
	eff, err := policy.ClassifyPowerShell(req.Text, ro)
	creds := policy.TouchesWinCredentials(req.Text) || policy.TouchesWinCredentials(req.Stdin)
	// Stdin is data, but the script chooses what to do with it. With stdin set:
	//   - a script that may run it as code (iex, script blocks, & or ., a shell…),
	//     or stdin naming a delete command, is a Delete;
	//   - a script that reads $TeapotStdin at all is at least a Write and touches
	//     credentials (stdin may pick the path it reads), so it asks below Full.
	if req.Stdin != "" {
		if policy.PSRunsStdin(req.Text) { // stdin the script never runs is just data, whatever it says
			eff = policy.Delete
		}
		if policy.PSUsesStdin(req.Text) {
			eff, creds = max(eff, policy.Write), true
		}
	}
	return Classification{Effect: eff, TouchesCreds: creds}, err
}

func (winrmConnector) Secrets(Endpoint, ConnRequest) []string { return []string{WinRMPasswordName} }

func (c winrmConnector) Execute(ctx context.Context, ep Endpoint, creds map[string]string, req ConnRequest, dial Dialer) (Output, error) {
	res, err := c.run.Run(ctx, winrmTarget(ep), creds[WinRMPasswordName], dial.DialContext,
		winrmexec.Request{Script: req.Text, Stdin: req.Stdin, Timeout: req.Timeout, MaxBytes: winrmReadCap})
	return Output{Stdout: res.Stdout, Stderr: res.Stderr, ExitCode: res.ExitCode, Truncated: res.Truncated}, err
}

func winrmEndpointOf(service, env string, w *store.WinRMEndpoint) Endpoint {
	http := ""
	if w.HTTP {
		http = "1"
	}
	return Endpoint{Service: service, Env: env, Addr: w.Addr, User: w.User, Config: map[string]string{
		"login": w.Login, "http": http, "cert_pin": w.CertPin, "read_only": strings.Join(w.ReadOnly, "\n")}}
}

func winrmTarget(ep Endpoint) winrmexec.Target {
	return winrmexec.Target{Addr: ep.Addr, User: ep.User, Login: ep.Config["login"], HTTP: ep.Config["http"] == "1", Pin: ep.Config["cert_pin"]}
}

func winrmLabel(w *store.WinRMEndpoint) string {
	l := w.User + "@" + w.Addr
	if w.HTTP {
		l += " (HTTP)"
	}
	return l
}

// WinRMExec runs one PowerShell script for the agent through the shared pipeline.
func (e *Engine) WinRMExec(ctx context.Context, r WinRMRequest) (*WinRMResult, error) {
	if secretRef.MatchString(r.Script) {
		return nil, errors.New("secret references are only allowed in stdin, not in script (the script is logged and shown) — read them from $TeapotStdin")
	}
	if _, err := policy.ClassifyPowerShell(r.Script, nil); errors.Is(err, policy.ErrEmptyScript) {
		return nil, err
	}
	if len(r.Script) > winrmexec.MaxScript || len(r.Stdin) > winrmexec.MaxStdin {
		return nil, fmt.Errorf("script is limited to %d KiB and stdin to %d KiB", winrmexec.MaxScript>>10, winrmexec.MaxStdin>>10)
	}
	if r.Timeout <= 0 {
		r.Timeout = defaultWinRMTimeout
	}
	r.Timeout = min(r.Timeout, maxWinRMTimeout)
	orig := r
	hint, err := e.resolveWinRMTarget(&r)
	if err != nil {
		return nil, err
	}
	env, ok := e.store.GetEnv(r.Service, r.Env)
	if !ok || env.WinRM == nil {
		need := Need{Kind: KindWinRM, Service: r.Service, Env: r.Env, Host: hint, User: r.User, Code: e.winrmCode(r)}
		ready := func() bool {
			nr := orig
			if _, err := e.resolveWinRMTarget(&nr); err != nil {
				return false
			}
			en, ok := e.store.GetEnv(nr.Service, nr.Env)
			if ok && en.WinRM != nil {
				r.Service, r.Env = nr.Service, nr.Env
			}
			return ok && en.WinRM != nil
		}
		notReady := fmt.Sprintf("%s/%s is not set up yet. Teapot opened its window for the user to add this Windows login (server, user, password, certificate). "+
			"Tell the user, and call again with the same arguments once they've saved it.", r.Service, r.Env)
		if s := e.gateSetup(ctx, need, "Windows server "+r.User+"@"+hint, ready, notReady); s != nil {
			return e.winrmLog(r, "", &WinRMResult{Decision: s.Decision, Message: s.Message}), nil
		}
		env, _ = e.store.GetEnv(r.Service, r.Env)
	}
	w := env.WinRM
	target := winrmLabel(w)
	if w.HTTP && w.Via == nil { // AC-45 at call time
		return e.winrmLog(r, target, &WinRMResult{Decision: "deny", Target: target,
			Message: errHTTPNeedsVia.Error() + " — ask the user to set a jump host or switch to HTTPS in the Teapot window"}), nil
	}
	cr := e.runConnector(ctx, winrmConnector{run: e.winrm}, connCall{
		Endpoint: winrmEndpointOf(r.Service, r.Env, w), Env: env, Via: w.Via, DefPort: winrmPort(w),
		Req:  ConnRequest{Text: r.Script, Stdin: r.Stdin, Timeout: r.Timeout},
		Code: e.winrmCode(r), Target: target, What: "script", Request: e.winrmRequestText(r), Reason: r.Reason,
	})
	if cr.Fatal != nil {
		return nil, cr.Fatal
	}
	res := &WinRMResult{Decision: "allow", Target: target}
	if cr.Stop != nil {
		res.Decision, res.Message, res.PendingID = cr.Stop.Decision, cr.Stop.Message, cr.Stop.PendingID
		return e.winrmLog(r, target, res), nil
	}
	res.ExitCode, res.Truncated, res.Captured = cr.Out.ExitCode, cr.Out.Truncated, cr.Captured
	res.Stdout, res.StdoutHandle = e.page(cr.Out.Stdout)
	res.Stderr, res.StderrHandle = e.page(cr.Out.Stderr)
	if cr.Err != nil {
		res.ExitCode = nil // the script didn't finish: no exit code to report
		res.Message = e.winrmErrMsg(cr, r, w)
	}
	if res.StdoutHandle != "" || res.StderrHandle != "" {
		res.Message = joinMsg(res.Message, "output longer than shown — read the rest with result_read")
	}
	if res.Truncated {
		res.Message = joinMsg(res.Message, "output past 1 MiB was cut")
	}
	if len(res.Captured) > 0 {
		res.Message = joinMsg(res.Message, fmt.Sprintf("stored %v as secrets (masked in output)", res.Captured))
	}
	res.Untrusted = true
	return e.winrmLog(r, target, res), nil
}

func (e *Engine) winrmErrMsg(cr connResult, r WinRMRequest, w *store.WinRMEndpoint) string {
	var he *hopError
	var ce *winrmexec.ConnError
	switch {
	case errors.Is(cr.Err, winrmexec.ErrTimedOut):
		msg := fmt.Sprintf("timed out after %ds — the remote shell was closed", int(r.Timeout/time.Second))
		if cr.Effect != policy.Read {
			msg += " — outcome unknown, check before retrying"
		}
		return msg
	case errors.As(cr.Err, &he):
		return hopFailMsg(cr.ErrMsg, he)
	case errors.As(cr.Err, &ce):
		msg := "connection failed: " + cr.ErrMsg
		switch {
		case errors.Is(cr.Err, dbexec.ErrCertChanged): // AC-44
			msg += " — the server's certificate CHANGED (possible man-in-the-middle). Do not retry; tell the user to verify the server and set it up again in the Teapot window."
		case strings.Contains(cr.ErrMsg, "http error 401"):
			msg += " — the server refused the login; ask the user to check the user and password in the Teapot window"
		case w.HTTP:
			msg += ` — over HTTP the server must allow unencrypted WinRM (winrm set winrm/config/service @{AllowUnencrypted="true"}); HTTPS avoids this`
		}
		return msg
	}
	return "winrm error: " + cr.ErrMsg
}

// winrmCode is the approval/activity key and what the human sees: the exact
// script and stdin template, masked. With stdin, the header gives both lengths so
// the split is unambiguous (a script can't fake a "stdin" part).
func (e *Engine) winrmCode(r WinRMRequest) string {
	c := "winrm: " + r.Script
	if r.Stdin != "" {
		c = fmt.Sprintf("winrm (script %d bytes, stdin %d bytes): %s\nstdin: %s", len(r.Script), len(r.Stdin), r.Script, r.Stdin)
	}
	return e.red.Mask(c)
}

// winrmRequestText is the script and its stdin (template form) for the approval card.
func (e *Engine) winrmRequestText(r WinRMRequest) string {
	c := r.Script
	if r.Stdin != "" {
		c += "\n--- stdin ($TeapotStdin) ---\n" + r.Stdin
	}
	return e.red.Mask(c)
}

func (e *Engine) winrmLog(r WinRMRequest, target string, res *WinRMResult) *WinRMResult {
	res.Service, res.Env = r.Service, r.Env
	status := 0
	if res.ExitCode != nil {
		status = *res.ExitCode
	}
	resp := res.Stdout
	if len(resp) > e.maxPreview {
		resp = resp[:runeCut(resp, e.maxPreview)]
	}
	id, _ := e.store.AppendActivity(store.Activity{Code: e.winrmCode(r), Service: r.Service, Env: r.Env, Method: "WINRM",
		URL: "winrm://" + target, ReqBody: e.winrmCode(r), Decision: res.Decision, Status: status,
		Success:  res.Decision == "allow" && res.ExitCode != nil && *res.ExitCode == 0, // a failed connection has no exit code
		RespBody: resp, At: e.now()})
	res.ActivityID = id
	e.auditRec("winrm_exec", r.Service, r.Env, audit.Agent, res.Decision, e.winrmCode(r)+" @ "+target)
	return res
}

// splitWinRMHost reads [user@]host[:port]; the user is split off at the last @
// (a UPN user has its own @). The port defaults to 5986.
func splitWinRMHost(s string) (user, host, port string, err error) {
	if strings.Contains(s, "://") {
		return "", "", "", errors.New("host is [user@]host[:port], without https://")
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		user, s = s[:i], s[i+1:]
	}
	if strings.Contains(user, ":") {
		return "", "", "", errors.New("don't put a password in host — Teapot asks the user for it")
	}
	host, port = s, "5986"
	if h, p, e := net.SplitHostPort(s); e == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	if err := store.CheckHost(host); err != nil {
		return "", "", "", err
	}
	return user, host, port, nil
}

// resolveWinRMTarget fills Service/Env like resolveSQLTarget: by host, then by
// user among the service's Windows logins (names compare case-insensitively).
// hint is host:port to prefill a setup form.
func (e *Engine) resolveWinRMTarget(r *WinRMRequest) (hint string, err error) {
	if r.Host != "" {
		user, host, port, err := splitWinRMHost(r.Host)
		if err != nil {
			return "", err
		}
		hint = net.JoinHostPort(host, port)
		if r.User == "" {
			r.User = user
		}
		if r.Service == "" {
			r.Service = host
			for _, s := range e.store.ListServices() {
				for _, en := range s.Envs {
					if en.WinRM != nil && sameAddr(en.WinRM.Addr, hint) {
						r.Service = s.Name
					}
				}
			}
		}
	}
	if r.Service == "" {
		return "", errors.New("give service (from list_services), or host as [user@]host[:port]")
	}
	var logins []string
	only := ""
	if s, ok := e.store.GetService(r.Service); ok {
		for _, name := range store.EnvNames(s) {
			en := s.Envs[name]
			if en.SSH != nil && hint == "" { // a server known by SSH: same host, WinRM port
				if _, h, _ := splitTarget(en.SSH.Addr); h != "" {
					hint = net.JoinHostPort(h, "5986")
				}
			}
			if en.WinRM == nil {
				continue
			}
			if r.Host == "" {
				hint = en.WinRM.Addr // a Windows login's own address wins over the SSH guess
			}
			if r.Env == "" && r.User != "" && strings.EqualFold(en.WinRM.User, r.User) {
				r.Env = name
			}
			logins = append(logins, en.WinRM.User+" (env "+name+")")
			only = name
		}
	}
	switch {
	case r.Env != "":
	case r.User != "":
		r.Env = e.envNameFor(r.Service, KindWinRM, r.User)
	case len(logins) == 1:
		r.Env = only
	case len(logins) > 1:
		return hint, fmt.Errorf("%s has several Windows logins: %s — pass user (or env)", r.Service, strings.Join(logins, ", "))
	default:
		return hint, errors.New("pass user: the Windows account to use")
	}
	return hint, nil
}
