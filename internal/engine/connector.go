package engine

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

// SQLRunner reaches databases (dbexec.Drivers; a fake in tests).
type SQLRunner interface {
	Exec(ctx context.Context, t dbexec.Target, a dbexec.Auth, dial dbexec.DialFunc, r dbexec.Request) (dbexec.Result, error)
	FetchCert(ctx context.Context, t dbexec.Target, dial dbexec.DialFunc) (*x509.Certificate, error)
	Version(ctx context.Context, t dbexec.Target, a dbexec.Auth, dial dbexec.DialFunc) (string, error)
}

// WinRMRunner reaches Windows servers (winrmexec.Client; a fake in tests).
type WinRMRunner interface {
	Run(ctx context.Context, t winrmexec.Target, password string, dial winrmexec.DialFunc, r winrmexec.Request) (winrmexec.Result, error)
	FetchCert(ctx context.Context, t winrmexec.Target, dial winrmexec.DialFunc) (*x509.Certificate, error)
}

// hopFailMsg is the message for a jump-host failure, with plan 2's hint when its
// host key changed (AC-20, as SSHExec says it; shared by the connectors).
func hopFailMsg(errMsg string, he *hopError) string {
	msg := "connection failed: " + errMsg
	if strings.Contains(he.Error(), "host key mismatch") {
		msg += " — the jump host's host key CHANGED (possible man-in-the-middle). Do not retry; tell the user to verify " +
			he.hop + " and set it up again in the Teapot window."
	}
	return msg
}

// The connector contract (spec §1): plain data in and out, so phase-2 plugins
// can implement it over a wire. SSH predates it and keeps its own path.

// Endpoint is a pinned target. Config holds the kind's settings as strings.
type Endpoint struct {
	Service, Env string
	Addr, User   string
	Config       map[string]string
}

// ConnRequest is one agent call in template form ({{secret.X}} unresolved).
type ConnRequest struct {
	Text    string // command, query or script
	Params  []any  // SQL parameters
	Stdin   string
	Timeout time.Duration
	MaxRows int
}

// Classification is what the gate needs from a connector.
type Classification struct {
	Effect       policy.Effect
	TouchesCreds bool
	AlwaysAsk    bool
}

// Output is a connector's raw (unmasked) result.
type Output struct {
	Columns        []string
	Rows           [][]any
	RowsAffected   *int64
	Stdout, Stderr string
	ExitCode       *int
	Truncated      bool
}

// Connector is one protocol behind the shared gate.
type Connector interface {
	Kind() string
	Classify(ep Endpoint, req ConnRequest) (Classification, error)
	Secrets(ep Endpoint, req ConnRequest) []string // login credential names in the vault
	Execute(ctx context.Context, ep Endpoint, creds map[string]string, req ConnRequest, dial Dialer) (Output, error)
}

// connectorMethod: activity/pending rows written by a connector, not HTTP calls.
func connectorMethod(m string) bool { return m == "SSH" || m == "SQL" || m == "WINRM" }

// connCall is one call through runConnector.
type connCall struct {
	Endpoint Endpoint
	Env      store.Env // the target env, as read before the call
	Via      *store.ViaRef
	DefPort  string
	Req      ConnRequest
	Code     string // masked exact request
	Target   string // shown to the human
	What     string // "query", "script"
	Request  string // the whole request (masked) for the approval card
	Reason   string // the agent's note for the human
}

// connResult: Fatal when the request itself is invalid (returned to the agent as
// an error, nothing logged as allowed); Stop when the gate stopped the call;
// otherwise Out (masked) and Err (masked text in ErrMsg) from executing. Effect is
// the classification, for messages such as "outcome unknown".
type connResult struct {
	Fatal    error
	Stop     *gateStop
	Effect   policy.Effect
	Out      Output
	Err      error
	ErrMsg   string
	Captured []string
}

// runConnector is the shared pipeline after target resolution and setup (spec §1,
// steps 2–8): disabled env, jump hosts, policy and approval, login and hop
// secrets, the pinned Dialer, execution, capture and masking.
func (e *Engine) runConnector(ctx context.Context, c Connector, call connCall) connResult {
	ep, svc, env := call.Endpoint, call.Endpoint.Service, call.Endpoint.Env
	deny := func(msg string) connResult { return connResult{Stop: &gateStop{Decision: "deny", Message: msg}} }
	if call.Env.Disabled {
		return deny("environment " + svc + "/" + env + " is disabled — enable it in Teapot to use it")
	}
	if msg := e.agentGuard(svc, env); msg != "" {
		return deny(msg)
	}
	chainFor := func() ([]viaHop, string) {
		chain, err := e.walkVia(store.ViaRef{Service: svc, Env: env}, call.Via)
		if err != nil {
			return nil, err.Error() + " — ask the user to fix the \"Through\" setting in the Teapot window"
		}
		return chain, e.hopsUnavailable(chain)
	}
	chain, msg := chainFor()
	if msg != "" {
		return deny(msg)
	}
	cl, err := c.Classify(ep, call.Req)
	if err != nil {
		return connResult{Fatal: err}
	}
	refs := refNames(call.Req.Stdin)
	for _, p := range call.Req.Params {
		if s, ok := p.(string); ok {
			refs = append(refs, refNames(s)...)
		}
	}
	g := gateCall{Kind: c.Kind(), Service: svc, Env: env, Code: call.Code, Target: call.Target, What: call.What,
		Request: call.Request, Reason: call.Reason, Access: call.Env.Access, Effect: cl.Effect, Refs: refs, AgentRefs: refs, TouchesCreds: cl.TouchesCreds, AlwaysAsk: cl.AlwaysAsk}
	if s := e.gateApprove(ctx, g); s != nil {
		return connResult{Stop: s}
	}
	logins := c.Secrets(ep, call.Req)
	if s := e.gateSecrets(ctx, g, func() []string { return e.missing(svc, env, append(append([]string{}, logins...), refs...)) }); s != nil {
		return connResult{Stop: s}
	}
	for _, h := range chain { // a hop's missing login opens a need for that hop (AC-23a)
		hg := gateCall{Kind: "ssh", Service: h.ref.Service, Env: h.ref.Env, Code: g.Code, Target: h.env.SSH.User + "@" + h.env.SSH.Addr, What: g.What}
		if s := e.gateSecrets(ctx, hg, func() []string { return e.sshMissing(h.ref.Service, h.ref.Env, nil) }); s != nil {
			return connResult{Stop: s}
		}
	}
	if chain, msg = chainFor(); msg != "" { // the waits may have changed a hop
		return deny(msg)
	}
	dialer, err := e.dialerFor(ep.Addr, call.DefPort, chain)
	if err != nil {
		return deny(err.Error() + " — ask the user to fix the jump host's login in the Teapot window")
	}
	creds := map[string]string{}
	for _, n := range logins {
		if v, ok := e.secret(svc, env, n); ok {
			creds[n] = v
		}
	}
	req := call.Req
	resolve := func(t string) string {
		return secretRef.ReplaceAllStringFunc(t, func(m string) string {
			v, _ := e.secret(svc, env, secretRef.FindStringSubmatch(m)[1])
			return v
		})
	}
	req.Stdin = resolve(req.Stdin)
	req.Params = make([]any, len(call.Req.Params))
	for i, p := range call.Req.Params {
		if s, ok := p.(string); ok {
			p = resolve(s)
		}
		req.Params[i] = p
	}
	out, err := c.Execute(ctx, ep, creds, req, dialer)
	res := connResult{Err: err, Effect: cl.Effect}
	if err != nil {
		res.ErrMsg = e.red.Mask(err.Error())
	}
	// Capture PEM keys from the raw output, then mask (gate.go).
	var raw []byte
	for _, row := range out.Rows {
		for _, v := range row {
			if s, ok := v.(string); ok {
				raw = append(append(raw, s...), '\n')
			}
		}
	}
	o := e.gateOutput(svc, env, nil, append(raw, out.Stdout...), []byte(out.Stderr))
	res.Captured = o.Captured
	out.Stdout, out.Stderr = e.red.Mask(out.Stdout), o.Stderr
	for i, col := range out.Columns {
		out.Columns[i] = e.red.Mask(col)
	}
	for _, row := range out.Rows {
		for i, v := range row {
			row[i] = e.maskCell(v)
		}
	}
	res.Out = out
	return res
}

// maskCell masks one value. A number or bool whose text is a secret becomes the
// string [REDACTED].
func (e *Engine) maskCell(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return e.red.Mask(x)
	default:
		s := fmt.Sprint(x)
		if m := e.red.Mask(s); m != s {
			return m
		}
		return x
	}
}

// missing lists the names that aren't set (or are disabled) for svc/env.
func (e *Engine) missing(service, env string, names []string) []string {
	var out []string
	for _, n := range names {
		if _, ok := e.secret(service, env, n); !ok {
			out = append(out, n)
		}
	}
	return out
}
