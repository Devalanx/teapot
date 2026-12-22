package engine

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/store"
	"golang.org/x/crypto/ssh"
)

// Reserved vault names for an SSH env's credential.
const (
	SSHKeyName        = "SSH_KEY"
	SSHKeyPassName    = "SSH_KEY_PASSPHRASE"
	SSHPasswordName   = "SSH_PASSWORD"
	SudoPasswordName  = "SUDO_PASSWORD"
	maxSSHTimeout     = 5 * time.Minute
	defaultSSHTimeout = 60 * time.Second
)

// secretRef matches {{secret.NAME}} (spaces inside the braces allowed).
var secretRef = regexp.MustCompile(`\{\{\s*secret\.([A-Za-z0-9_.-]+)\s*\}\}`)

// privateKeyPEM finds PEM private-key blocks in output and captures them. Best-effort
// defense in depth only: an encoded or partial key won't match. The boundary is the
// gate: commands naming credential files ask first (policy.TouchesCredentials).
var privateKeyPEM = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

// SSHRequest is what the agent brings. Secret references ({{secret.NAME}}) are
// allowed only in Stdin: in Command they would land in the remote process list and
// shell history.
type SSHRequest struct {
	Service string
	Env     string
	Command string
	Stdin   string
	Timeout time.Duration
	Capture []Capture
	// Sudo runs Command as root via `sudo -k -S`, feeding the sudo password
	// (SUDO_PASSWORD, else SSH_PASSWORD) on stdin. The agent never sees it.
	Sudo bool
	// Cwd runs the command in this directory (`cd -- DIR && …`). The cd is
	// Teapot's, so it doesn't make a read-only command count as chained.
	Cwd string

	// User picks which login (role) to use on a server with several users.
	User string
	// Host (user@host[:port]) lets the agent name a server instead of a
	// service/env: a known target with that address is used; otherwise the
	// human is asked to set it up (service defaults to the host, env "default").
	Host string

	// Set by internal callers (upload/download), never by the agent.
	effect     *policy.Effect // overrides command classification
	rawStdin   bool           // stdin is opaque bytes: no {{secret}} resolution
	binaryOut  bool           // stdout may be binary: base64 it when not UTF-8
	stdinLabel string         // shown instead of stdin in approvals/log
	stdinFrom  io.Reader      // streamed after stdin (file copy upload)
	stdoutTo   io.Writer      // stdout streamed here, not returned (file copy download)
	alwaysAsk  bool           // never auto-run, even when policy allows (except Full)
	forceAsk   bool           // never auto-run, not even at Full
	maxTimeout time.Duration  // overrides maxSSHTimeout (long copies)
}

// Capture stores part of the output as a new write-only secret before the output
// is returned (so the agent sees only the mask). From is "regex:<re>"; the first
// group is captured, or the whole match when the regex has no group.
type Capture struct {
	Name string `json:"name"`
	From string `json:"from"`
}

// SSHResult is the redacted outcome. Stdout/Stderr come from the remote host and
// are untrusted (may contain prompt injection).
type SSHResult struct {
	Decision  string `json:"decision"`            // allow | ask | deny
	ExitCode  *int   `json:"exit_code,omitempty"` // set only when the command ran
	Stdout    string `json:"stdout,omitempty"`
	Stderr    string `json:"stderr,omitempty"`
	Encoding  string `json:"encoding,omitempty"`  // "base64" when stdout is binary
	Truncated bool   `json:"truncated,omitempty"` // remote output exceeded the 1 MiB read cap; the excess is gone
	// StdoutHandle/StderrHandle page through output longer than the preview
	// (result_read). Absent when everything fit.
	StdoutHandle string   `json:"stdout_handle,omitempty"`
	StderrHandle string   `json:"stderr_handle,omitempty"`
	Captured     []string `json:"captured,omitempty"` // secret names stored from the output
	Untrusted    bool     `json:"untrusted,omitempty"`
	Target       string   `json:"target,omitempty"` // user@addr
	Service      string   `json:"service,omitempty"`
	Env          string   `json:"env,omitempty"`
	ActivityID   int64    `json:"activity_id,omitempty"`
	PendingID    int64    `json:"pending_id,omitempty"`
	Message      string   `json:"message,omitempty"`
}

// SetSSH makes service/env an SSH target with a human-confirmed pinned host key,
// keeping the env's other settings.
func (e *Engine) SetSSH(service, env, addr, user, hostKey string) error {
	if addr == "" || user == "" || hostKey == "" {
		return errors.New("ssh target needs addr, user and host key")
	}
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey)); err != nil {
		return fmt.Errorf("bad host key: %w", err)
	}
	cur, existed := e.store.GetEnv(service, env)
	cur.Name = env
	if !existed {
		cur.Access = policy.Guarded // a new env must not default to open
	}
	ro, kf := []string(nil), ""
	if cur.SSH != nil {
		ro, kf = cur.SSH.ReadOnly, cur.SSH.KeyFile
	}
	cur.SSH = &store.SSHEndpoint{Addr: addr, User: user, HostKey: hostKey, ReadOnly: ro, KeyFile: kf}
	return e.store.UpsertEnv(service, cur)
}

// SSHExec runs an agent command through the full gate: target check, policy
// (with approval wait), credential + stdin-secret resolution (with need wait),
// execution against the pinned host, capture, redaction, and audit.
func (e *Engine) SSHExec(ctx context.Context, r SSHRequest) (*SSHResult, error) {
	if strings.TrimSpace(r.Command) == "" {
		return nil, errors.New("command is required")
	}
	if secretRef.MatchString(r.Command) || secretRef.MatchString(r.Cwd) {
		return nil, errors.New("secret references are only allowed in stdin, not in command or cwd (they would show in the remote process list)")
	}
	caps, err := compileCaptures(r.Capture)
	if err != nil {
		return nil, err
	}
	if r.Timeout <= 0 {
		r.Timeout = defaultSSHTimeout
	}
	if limit := max(r.maxTimeout, maxSSHTimeout); r.Timeout > limit {
		r.Timeout = limit
	}
	orig := r // as the agent asked: re-resolved after setup (the role may get the user's name)
	if err := e.resolveSSHTarget(&r); err != nil {
		return nil, err
	}
	// Unknown or half-configured target: open the Teapot window on a setup form
	// (host, user, host-key confirmation, credential) and wait for the human.
	env, ok := e.store.GetEnv(r.Service, r.Env)
	if !ok || env.SSH == nil || env.SSH.Addr == "" || env.SSH.HostKey == "" {
		host := r.Host
		if host == "" && ok && env.SSH != nil {
			host = env.SSH.User + "@" + env.SSH.Addr
		}
		if host == "" { // known server, new user: prefill its address
			if s, found := e.store.GetService(r.Service); found {
				for _, name := range store.EnvNames(s) {
					if en := s.Envs[name]; en.SSH != nil {
						host = en.SSH.Addr
						break
					}
				}
			}
		}
		if u, h, _ := splitTarget(host); u == "" && r.User != "" && h != "" {
			host = r.User + "@" + host
		}
		need := Need{Kind: "ssh", Service: r.Service, Env: r.Env, Host: host, Code: e.sshCode(r)}
		if e.Declined(need) {
			return e.sshLog(r, "", &SSHResult{Decision: "deny", Message: declinedMsg("server " + host)}), nil
		}
		e.recordNeed(need)
		ready := func() bool {
			nr, ok := e.sshReady(orig)
			if ok {
				r.Service, r.Env = nr.Service, nr.Env
			}
			return ok
		}
		if !e.waitFor(ctx, func() bool { return e.Declined(need) || ready() }) {
			return e.sshLog(r, "", &SSHResult{Decision: "setup",
				Message: fmt.Sprintf("%s/%s is not set up yet. Teapot opened its window for the user to add this server (host, user, key or password). "+
					"Tell the user, and call again with the same arguments once they've saved it.", r.Service, r.Env)}), nil
		}
		if e.Declined(need) {
			return e.sshLog(r, "", &SSHResult{Decision: "deny", Message: declinedMsg("server " + host)}), nil
		}
		e.DismissNeed(need) // answered (a timed-out one stays so the user can finish; Decline refuses it)
		env, _ = e.store.GetEnv(r.Service, r.Env)
	}
	target := env.SSH.User + "@" + env.SSH.Addr
	if env.Disabled {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
			Message: fmt.Sprintf("environment %s/%s is disabled — enable it in Teapot to use it", r.Service, r.Env)}), nil
	}

	// Policy. A command that carries a secret is never auto-run, at any access level:
	// once a secret is on a remote shell, the remote can transform and print it
	// (rev, od, sed, cut …) in ways redaction can't catch, so a human must see the
	// command. A session/always grant keeps repeats of the same command quiet.
	sudoLine := ""
	if r.Sudo { // password line first; -k makes sudo always read it (no cached timestamp)
		sudoLine = "{{secret." + e.sudoSecretName(r.Service, r.Env) + "}}\n"
	}
	refs := refNames(sudoLine)
	var stdinRefs []string // secrets the AGENT placed: the remote can echo them back transformed
	if !r.rawStdin {
		stdinRefs = refNames(r.Stdin)
		refs = append(refs, stdinRefs...)
	}
	effect := policy.ClassifyCommand(r.Command, env.SSH.ReadOnly)
	if r.effect != nil {
		effect = *r.effect
	}
	decision := policy.Decide(env.Access, effect)
	// A command that names credential files (keys, shadow, .env, cloud creds) also
	// asks: masking can't catch a key read in any form but plain PEM.
	credRead := policy.TouchesCredentials(r.Command)
	if (len(refs) > 0 || r.alwaysAsk || credRead) && decision == policy.Allow && env.Access != policy.Full {
		decision = policy.AskHuman
	}
	// Even at Full: a secret the agent put in stdin, or overwriting a local file,
	// always needs a human. Full skips approval for commands, never for these.
	// (Sudo alone stays automatic at Full — Teapot feeds the password to sudo itself.)
	if (len(stdinRefs) > 0 || r.forceAsk) && decision == policy.Allow {
		decision = policy.AskHuman
	}
	switch decision {
	case policy.Deny:
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target, Message: "the environment's access level forbids this command"}), nil
	case policy.AskHuman:
		code := e.sshCode(r)
		if !e.consumeApproval(r.Service, r.Env, code) {
			cr := CallRequest{Code: code, Service: r.Service, Env: r.Env, Method: "SSH", URL: "ssh://" + target}
			pid := e.recordPending(cr, target, code) // the code IS the exact command
			approved, denied := e.waitApproval(ctx, r.Service, r.Env, code, pid)
			if denied {
				return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target, Message: "the user denied this command"}), nil
			}
			if !approved {
				return e.sshLog(r, target, &SSHResult{Decision: "ask", Target: target, PendingID: pid,
					Message: "the user didn't approve this command in time — tell them; retry the same command to ask again"}), nil
			}
		}
	}

	// Credentials and stdin secrets. Missing ones open the Teapot window and wait.
	missing := e.sshMissing(r.Service, r.Env, refs)
	if len(missing) > 0 {
		var asked []Need
		for _, m := range missing {
			asked = append(asked, Need{Kind: "secret", Service: r.Service, Env: r.Env, Secret: m, Code: e.sshCode(r)})
		}
		anyDeclined := func() string {
			for _, n := range asked {
				if e.Declined(n) {
					return n.Secret
				}
			}
			return ""
		}
		if d := anyDeclined(); d != "" {
			return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target, Message: declinedMsg(d + " for " + r.Service + "/" + r.Env)}), nil
		}
		for _, n := range asked {
			e.recordNeed(n)
		}
		ok := e.waitFor(ctx, func() bool { return anyDeclined() != "" || len(e.sshMissing(r.Service, r.Env, refs)) == 0 })
		if d := anyDeclined(); d != "" {
			return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target, Message: declinedMsg(d + " for " + r.Service + "/" + r.Env)}), nil
		}
		if !ok {
			return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
				Message: fmt.Sprintf("secret(s) %v not set for %s/%s — the user was asked to enter them in Teapot; retry after they do", missing, r.Service, r.Env)}), nil
		}
	}
	auth := sshexec.Auth{}
	if env.SSH.KeyFile != "" { // a key the user picked from ~/.ssh, read per call
		b, err := e.readKeyFile(env.SSH.KeyFile)
		if err != nil {
			return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
				Message: err.Error() + " — ask the user to pick another key in the Teapot window"}), nil
		}
		auth.Key = b
	} else if k, ok := e.secret(r.Service, r.Env, SSHKeyName); ok {
		auth.Key = []byte(k)
	}
	if auth.Key != nil {
		auth.KeyPassphrase, _ = e.secret(r.Service, r.Env, SSHKeyPassName)
	}
	auth.Password, _ = e.secret(r.Service, r.Env, SSHPasswordName)
	resolve := func(t string) string {
		return secretRef.ReplaceAllStringFunc(t, func(m string) string {
			v, _ := e.secret(r.Service, r.Env, secretRef.FindStringSubmatch(m)[1])
			return v
		})
	}
	stdin := r.Stdin
	if !r.rawStdin {
		stdin = resolve(stdin)
	}
	stdin = resolve(sudoLine) + stdin

	command := r.Command
	if r.Cwd != "" {
		command = "cd -- " + shQuote(r.Cwd) + " && " + command
	}
	if r.Sudo {
		command = "sudo -k -S -p '' -- sh -c " + shQuote(command)
	}
	out, err := sshexec.Exec(ctx, sshexec.Target{Addr: env.SSH.Addr, User: env.SSH.User, HostKey: env.SSH.HostKey},
		auth, sshexec.Request{Command: command, Stdin: stdin, Timeout: r.Timeout, StdinReader: r.stdinFrom, StdoutWriter: r.stdoutTo})
	if err != nil {
		msg := "ssh error: " + e.red.Mask(err.Error())
		if strings.Contains(err.Error(), "host key mismatch") {
			msg += " — the server's host key CHANGED (possible man-in-the-middle). Do not retry; tell the user to verify the server and set it up again in the Teapot window (call ssh_setup)."
		}
		return e.sshLog(r, target, &SSHResult{Decision: "allow", Target: target, Message: msg}), nil
	}

	// Capture BEFORE masking: stored values register with the redactor, so the
	// output below comes back with them masked.
	exit := out.ExitCode
	res := &SSHResult{Decision: "allow", Target: target, ExitCode: &exit, Truncated: out.Truncated, Untrusted: true}
	for _, c := range caps {
		m := c.re.FindStringSubmatch(string(out.Stdout))
		if m == nil {
			continue
		}
		val := m[0]
		if len(m) > 1 {
			val = m[1]
		}
		if err := e.storeCaptured(r.Service, r.Env, c.name, val); err != nil {
			res.Message = joinMsg(res.Message, err.Error())
			continue
		}
		res.Captured = append(res.Captured, c.name)
	}
	for _, blob := range [][]byte{out.Stdout, out.Stderr} {
		for _, pk := range privateKeyPEM.FindAllString(string(blob), -1) {
			if name, err := e.storeAuto(r.Service, r.Env, pk); err == nil {
				res.Captured = append(res.Captured, name)
			}
		}
	}
	stdout := e.red.Mask(string(out.Stdout))
	if r.binaryOut && !utf8.ValidString(stdout) {
		stdout, res.Encoding = base64.StdEncoding.EncodeToString([]byte(stdout)), "base64"
	}
	res.Stdout, res.StdoutHandle = e.page(stdout)
	res.Stderr, res.StderrHandle = e.page(e.red.Mask(string(out.Stderr)))
	if res.StdoutHandle != "" || res.StderrHandle != "" {
		res.Message = joinMsg(res.Message, "output is longer than shown — read the rest with result_read")
	}
	if len(res.Captured) > 0 {
		res.Message = joinMsg(res.Message, fmt.Sprintf("stored %v as secrets (masked in output); reference them as {{secret.NAME}} in stdin", res.Captured))
	}
	return e.sshLog(r, target, res), nil
}

// sshMissing lists the credential/stdin secrets not set (or disabled) for svc/env.
func (e *Engine) sshMissing(service, env string, refs []string) []string {
	var miss []string
	_, hasKey := e.secret(service, env, SSHKeyName)
	if en, ok := e.store.GetEnv(service, env); ok && en.SSH != nil && en.SSH.KeyFile != "" {
		hasKey = true
	}
	_, hasPw := e.secret(service, env, SSHPasswordName)
	if !hasKey && !hasPw {
		miss = append(miss, SSHKeyName, SSHPasswordName) // either one unblocks
	}
	for _, n := range refs {
		if _, ok := e.secret(service, env, n); !ok {
			miss = append(miss, n)
		}
	}
	return miss
}

// secret reads an enabled secret value (internal use only — never returned).
func (e *Engine) secret(service, env, name string) (string, bool) {
	if e.store.IsSecretDisabled(service, env, name) {
		return "", false
	}
	return e.vault.Get(service, env, name)
}

// storeCaptured saves a captured value under name. It never overwrites an
// existing secret: output is agent-influenced, so overwriting would let the agent
// destroy or replace a credential the human set.
func (e *Engine) storeCaptured(service, env, name, val string) error {
	if val == "" {
		return fmt.Errorf("capture %s matched an empty value", name)
	}
	if e.vault.Has(service, env, name) {
		return fmt.Errorf("capture %s not stored: a secret with that name already exists", name)
	}
	return e.vault.Set(service, env, name, val)
}

// storeAuto stores an auto-detected secret under the first free CAPTURED_<n>.
func (e *Engine) storeAuto(service, env, val string) (string, error) {
	for _, n := range e.vault.Names(service, env) { // already stored → same name
		if v, _ := e.vault.Get(service, env, n); v == val {
			return n, nil
		}
	}
	for i := 1; ; i++ {
		name := fmt.Sprintf("CAPTURED_%d", i)
		if !e.vault.Has(service, env, name) {
			return name, e.vault.Set(service, env, name, val)
		}
	}
}

// waitFor polls cond until it holds, ctx ends, or the configured wait elapses.
// A zero wait checks once (tests and the CLI don't block).
func (e *Engine) waitFor(ctx context.Context, cond func() bool) bool {
	if cond() {
		return true
	}
	if e.wait <= 0 {
		return false
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(e.wait)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
			if cond() {
				return true
			}
		}
	}
}

// waitApproval waits for the human to approve or deny pending pid.
func (e *Engine) waitApproval(ctx context.Context, service, env, code string, pid int64) (approved, denied bool) {
	defer func() {
		if !approved && !denied && e.wait > 0 {
			e.expirePending(pid) // the call gave up waiting: take it off the screen
		}
	}()
	e.waitFor(ctx, func() bool {
		if e.consumeApproval(service, env, code) {
			approved = true
			return true
		}
		if !e.hasPending(pid) {
			denied = true // removed without a grant
			return true
		}
		return false
	})
	return approved, denied
}

func (e *Engine) hasPending(id int64) bool {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	for _, p := range e.pendings {
		if p.ID == id {
			return true
		}
	}
	return false
}

// sshLog appends an activity row (command and stdin template only — never a
// resolved secret) and returns res with ActivityID set.
func (e *Engine) sshLog(r SSHRequest, target string, res *SSHResult) *SSHResult {
	body := e.sshCode(r)
	status := 0
	if res.ExitCode != nil {
		status = *res.ExitCode
	}
	id, _ := e.store.AppendActivity(store.Activity{
		Code: e.sshCode(r), Service: r.Service, Env: r.Env, Method: "SSH", URL: "ssh://" + target,
		ReqBody: body, Decision: res.Decision, Status: status,
		Success:  res.ExitCode != nil && *res.ExitCode == 0,
		RespBody: res.Stdout, At: e.now(),
	})
	res.ActivityID = id
	return res
}

// sshCode is the approval/activity key: the exact command (and stdin template),
// so approving one command never approves another. Masked, because it is shown in
// the console and persisted (activity log, "always" approvals).
func (e *Engine) sshCode(r SSHRequest) string { return e.red.Mask(rawSSHCode(r)) }

func rawSSHCode(r SSHRequest) string {
	c := "ssh: "
	if r.Sudo {
		c = "ssh(sudo): "
	}
	if r.Cwd != "" {
		c += "[in " + r.Cwd + "] "
	}
	c += r.Command
	switch {
	case r.stdinLabel != "":
		c += " <<< " + r.stdinLabel
	case len(r.Stdin) > 200: // long stdin: show a head + digest, still unique per content
		sum := sha256.Sum256([]byte(r.Stdin))
		c += fmt.Sprintf(" <<< %s… (%d bytes, sha256 %x)", r.Stdin[:120], len(r.Stdin), sum[:6])
	case r.Stdin != "":
		c += " <<< " + r.Stdin // template form: {{secret.X}}, not the value
	}
	return c
}

// sudoSecretName picks the sudo password: SUDO_PASSWORD, else SSH_PASSWORD (often
// the same on servers), else SUDO_PASSWORD (missing → the human is asked for it).
func (e *Engine) sudoSecretName(service, env string) string {
	if _, ok := e.secret(service, env, SudoPasswordName); ok {
		return SudoPasswordName
	}
	if _, ok := e.secret(service, env, SSHPasswordName); ok {
		return SSHPasswordName
	}
	return SudoPasswordName
}

// shQuote single-quotes s for a POSIX shell.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func refNames(s string) []string {
	var out []string
	for _, m := range secretRef.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

type compiledCapture struct {
	name string
	re   *regexp.Regexp
}

func compileCaptures(cs []Capture) ([]compiledCapture, error) {
	var out []compiledCapture
	for _, c := range cs {
		if strings.TrimSpace(c.Name) == "" {
			return nil, errors.New("capture needs a name")
		}
		if c.Name == SSHKeyName || c.Name == SSHKeyPassName || c.Name == SSHPasswordName || c.Name == SudoPasswordName {
			return nil, fmt.Errorf("capture name %s is reserved for the SSH credential", c.Name)
		}
		expr, ok := strings.CutPrefix(c.From, "regex:")
		if !ok {
			return nil, fmt.Errorf("capture %s: from must be \"regex:<pattern>\"", c.Name)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("capture %s: %w", c.Name, err)
		}
		out = append(out, compiledCapture{name: c.Name, re: re})
	}
	return out, nil
}

func joinMsg(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// resolveSSHTarget fills Service/Env. With only Host, it reuses a target whose
// address matches; otherwise it names a new one after the host (env "default").
// With a service but no env, it picks the service's only SSH env.
func (e *Engine) resolveSSHTarget(r *SSHRequest) error {
	u, host, port := splitTarget(r.Host)
	if r.User == "" {
		r.User = u
	}
	if r.Service == "" && host == "" {
		return errors.New("give service (from list_services), or host as user@host[:port]")
	}
	if r.Service == "" {
		alias := host
		if h := e.ConfigHint(host); h.HostName != "" { // ~/.ssh/config alias → real host
			host = h.HostName
			if port == "" && h.Port != "" {
				port = h.Port
			}
		}
		r.Service = alias
		if svc := e.findSSHService(host, port); svc != "" {
			r.Service = svc
		}
	}
	if r.Env != "" {
		return nil
	}
	// Each SSH user of a server is its own env ("role"): its login, credential and
	// access level. Pick by user, else the only one; a new user becomes a new role.
	var roles []string
	if s, ok := e.store.GetService(r.Service); ok {
		for _, name := range store.EnvNames(s) {
			en := s.Envs[name]
			if en.SSH == nil {
				continue
			}
			if r.User != "" && en.SSH.User == r.User {
				r.Env = name
				return nil
			}
			roles = append(roles, en.SSH.User+" (env "+name+")")
		}
	}
	switch {
	case r.User != "":
		r.Env = r.User // not set up yet: the setup form adds this user
	case len(roles) == 1:
		for name, en := range e.mustService(r.Service).Envs {
			if en.SSH != nil {
				r.Env = name
			}
		}
	case len(roles) > 1:
		return fmt.Errorf("%s has several SSH users: %s — pass user (or env)", r.Service, strings.Join(roles, ", "))
	default:
		r.Env = "default"
	}
	return nil
}

func (e *Engine) mustService(name string) *store.Service {
	s, _ := e.store.GetService(name)
	if s == nil {
		return &store.Service{Envs: map[string]store.Env{}}
	}
	return s
}

// sshReady re-resolves the agent's request (as it first asked) and reports whether
// that target is fully set up. Re-resolving matters: the human may save the server
// under a role named after the user rather than the placeholder env.
func (e *Engine) sshReady(orig SSHRequest) (SSHRequest, bool) {
	r := orig
	if e.resolveSSHTarget(&r) != nil {
		return r, false
	}
	en, ok := e.store.GetEnv(r.Service, r.Env)
	if !ok || en.SSH == nil || en.SSH.HostKey == "" {
		return r, false
	}
	return r, len(e.sshMissing(r.Service, r.Env, nil)) == 0
}

// RequestSSHUser opens the setup form to add another login user (role) to a known
// server — the console's "+ add user". The new role is named after the user.
func (e *Engine) RequestSSHUser(service string) error {
	s, ok := e.store.GetService(service)
	if !ok {
		return fmt.Errorf("no service %q", service)
	}
	for _, name := range store.EnvNames(s) {
		if en := s.Envs[name]; en.SSH != nil {
			e.recordNeed(Need{Kind: "ssh", Service: service, Env: "", Host: en.SSH.Addr, Code: "add user"})
			return nil
		}
	}
	return fmt.Errorf("%s is not an SSH server", service)
}

// splitTarget parses [user@]host[:port] (port "" when absent).
func splitTarget(t string) (user, host, port string) {
	if i := strings.LastIndex(t, "@"); i >= 0 {
		user, t = t[:i], t[i+1:]
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		return user, h, p
	}
	return user, strings.Trim(t, "[]"), ""
}

// SSHSetup is the human's answer to an "ssh" need (from the console form).
type SSHSetup struct {
	Service, Env, Addr, User, HostKey string
	Access                            string // full|open|guarded|ask|locked; default guarded
	Password, Key, KeyPassphrase      string // one of Password / Key / KeyFile (unless already stored)
	KeyFile                           string // a private key in ~/.ssh, used in place (see LocalKeys)
	Environment                       string // global environment this server belongs to (optional)
	SudoPassword                      string // optional
}

// SetupSSH saves a whole SSH target in one step: pinned host key, user, access
// level and credentials. Human-only (console); the waiting agent call resumes.
func (e *Engine) SetupSSH(s SSHSetup) error {
	if s.Env == "" { // a role is named after its login user unless named otherwise
		s.Env = s.User
	}
	if s.Service == "" || s.Env == "" {
		return errors.New("service and env are required")
	}
	acc := policy.Guarded
	if s.Access != "" {
		a, ok := policy.ParseAccess(s.Access)
		if !ok {
			return fmt.Errorf("unknown access %q", s.Access)
		}
		acc = a
	}
	if s.Key == "" && s.Password == "" && s.KeyFile == "" && len(e.sshMissing(s.Service, s.Env, nil)) > 0 {
		return errors.New("add a private key or a password")
	}
	// Validate everything before writing anything.
	if s.KeyFile != "" {
		lk, ok := e.localKey(s.KeyFile)
		if !ok {
			return fmt.Errorf("%s is not a private key in %s", s.KeyFile, e.sshDir())
		}
		s.KeyFile = lk.Path
		b, err := os.ReadFile(lk.Path)
		if err != nil {
			return err
		}
		if lk.Encrypted && s.KeyPassphrase == "" {
			return fmt.Errorf("%s is protected — enter its passphrase", lk.Name)
		}
		if err := sshexec.ValidateKey(b, s.KeyPassphrase); err != nil {
			return fmt.Errorf("%s: %w", lk.Name, err)
		}
	}
	if s.Key != "" {
		if err := sshexec.ValidateKey([]byte(s.Key), s.KeyPassphrase); err != nil {
			return fmt.Errorf("private key: %w", err)
		}
	}
	// An SSH server is its users (roles): don't seed it with the API environments.
	if _, ok := e.store.GetService(s.Service); !ok {
		if _, err := e.store.UpsertService(s.Service); err != nil {
			return err
		}
	}
	if s.Environment != "" {
		if !slices.Contains(store.GlobalEnvNames(e.store.GlobalEnvs()), s.Environment) {
			return fmt.Errorf("unknown environment %q", s.Environment)
		}
	}
	if err := e.store.SetServiceEnvironment(s.Service, s.Environment); err != nil {
		return err
	}
	// Credentials first, then the target: the waiting call resumes as soon as the
	// host key lands, so the credential must already be there.
	if s.Key != "" {
		if err := e.SetSecret(s.Service, s.Env, SSHKeyName, s.Key); err != nil {
			return err
		}
		if s.KeyPassphrase != "" {
			if err := e.SetSecret(s.Service, s.Env, SSHKeyPassName, s.KeyPassphrase); err != nil {
				return err
			}
		}
	}
	if s.Password != "" {
		if err := e.SetSecret(s.Service, s.Env, SSHPasswordName, s.Password); err != nil {
			return err
		}
	}
	if s.SudoPassword != "" {
		if err := e.SetSecret(s.Service, s.Env, SudoPasswordName, s.SudoPassword); err != nil {
			return err
		}
	}
	if s.KeyFile != "" && s.KeyPassphrase == "" {
		_ = e.vault.Delete(s.Service, s.Env, SSHKeyPassName) // don't pair a new key with an old passphrase
	}
	if err := e.SetSSH(s.Service, s.Env, s.Addr, s.User, s.HostKey); err != nil {
		return err
	}
	// The key choice rides on the target: a picked file wins; pasting a key or
	// choosing a password clears an earlier pick.
	if en, ok := e.store.GetEnv(s.Service, s.Env); ok && en.SSH != nil && (s.KeyFile != "" || s.Key != "" || s.Password != "") {
		en.SSH.KeyFile = s.KeyFile
		if err := e.store.UpsertEnv(s.Service, en); err != nil {
			return err
		}
	}
	if err := e.SetAccess(s.Service, s.Env, acc); err != nil {
		return err
	}
	e.ClearNeeds()
	return nil
}

// DeleteSSHUser removes one login user (role) of a server: its login, credentials
// and access level. The server itself stays.
func (e *Engine) DeleteSSHUser(service, env string) error {
	en, ok := e.store.GetEnv(service, env)
	if !ok || en.SSH == nil {
		return fmt.Errorf("%s has no SSH user %q", service, env)
	}
	for _, n := range e.vault.Names(service, env) {
		_ = e.vault.Delete(service, env, n)
	}
	return e.store.DeleteEnv(service, env)
}

// SSHUserInfo describes a login user for the console — never a secret value.
type SSHUserInfo struct {
	Auth        string `json:"auth"`               // "key" or "password"
	KeyName     string `json:"key_name,omitempty"` // ~/.ssh file name when Auth is key
	HasPassword bool   `json:"has_password"`
	HasSudo     bool   `json:"has_sudo"`
	Fingerprint string `json:"fingerprint,omitempty"` // pinned host key
	HostKey     string `json:"host_key,omitempty"`    // pinned host key (public)
}

func (e *Engine) SSHUser(service, env string) (SSHUserInfo, bool) {
	en, ok := e.store.GetEnv(service, env)
	if !ok || en.SSH == nil {
		return SSHUserInfo{}, false
	}
	u := SSHUserInfo{Auth: "password", HostKey: en.SSH.HostKey}
	_, u.HasPassword = e.secret(service, env, SSHPasswordName)
	_, u.HasSudo = e.secret(service, env, SudoPasswordName)
	if en.SSH.KeyFile != "" {
		u.Auth, u.KeyName = "key", filepath.Base(en.SSH.KeyFile)
	} else if _, k := e.secret(service, env, SSHKeyName); k {
		u.Auth, u.KeyName = "key", "(stored key)"
	}
	if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(en.SSH.HostKey)); err == nil {
		u.Fingerprint = ssh.FingerprintSHA256(pk)
	}
	return u, true
}

// GlobalEnvs: the environments every service can use, with default access.
func (e *Engine) GlobalEnvs() []store.GlobalEnv { return e.store.GlobalEnvs() }

// EnvEdit is one row of the environments editor. From is the current name when
// the row is a rename (empty for a new environment).
type EnvEdit struct { // flat on purpose: embedding GlobalEnv would inherit its UnmarshalJSON and drop From
	Name   string            `json:"name"`
	Access string            `json:"access,omitempty"`
	ByKind map[string]string `json:"by_kind,omitempty"`
	From   string            `json:"from,omitempty"`
}

// SaveGlobalEnvs replaces the environment list: renames are applied everywhere
// first (APIs' environments with their secrets and settings, SSH servers' tag,
// saved approvals), then the list with its default access levels is stored.
func (e *Engine) SaveGlobalEnvs(rows []EnvEdit) error {
	seen := map[string]bool{}
	var out []store.GlobalEnv
	for _, r := range rows {
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" {
			return errors.New("environment name is empty")
		}
		if !secretNameRe.MatchString(r.Name) {
			return fmt.Errorf("environment name %q: use letters, digits, _ . -", r.Name)
		}
		if seen[r.Name] {
			return fmt.Errorf("environment %q is listed twice", r.Name)
		}
		seen[r.Name] = true
		for _, v := range append([]string{r.Access}, mapValues(r.ByKind)...) {
			if _, ok := policy.ParseAccess(v); v != "" && !ok {
				return fmt.Errorf("unknown access %q for %s", v, r.Name)
			}
		}
		for k, v := range r.ByKind { // drop "same as default"
			if v == "" {
				delete(r.ByKind, k)
			}
		}
		out = append(out, store.GlobalEnv{Name: r.Name, Access: r.Access, ByKind: r.ByKind})
	}
	if len(out) == 0 {
		return errors.New("keep at least one environment")
	}
	current := store.GlobalEnvNames(e.store.GlobalEnvs())
	for _, r := range rows {
		if r.From != "" && r.From != strings.TrimSpace(r.Name) {
			if !slices.Contains(current, r.From) {
				return fmt.Errorf("no environment %q to rename", r.From)
			}
			if err := e.renameEnv(r.From, strings.TrimSpace(r.Name)); err != nil {
				return err
			}
		}
	}
	return e.store.SetGlobalEnvs(out)
}

// renameEnv moves everything filed under environment old to new.
func (e *Engine) renameEnv(old, new string) error {
	for _, s := range e.store.ListServices() {
		if s.Environment == old {
			if err := e.store.SetServiceEnvironment(s.Name, new); err != nil {
				return err
			}
		}
		en, ok := s.Envs[old]
		if !ok || en.SSH != nil { // SSH envs are users, not global environments
			continue
		}
		if _, clash := s.Envs[new]; clash {
			return fmt.Errorf("%s already has an environment %q", s.Name, new)
		}
		for _, n := range e.vault.Names(s.Name, old) {
			v, _ := e.vault.Get(s.Name, old, n)
			if err := e.vault.Set(s.Name, new, n, v); err != nil {
				return err
			}
			if e.store.IsSecretDisabled(s.Name, old, n) {
				_ = e.store.SetSecretDisabled(s.Name, new, n, true)
			}
			_ = e.vault.Delete(s.Name, old, n)
		}
		en.Name = new
		if err := e.store.UpsertEnv(s.Name, en); err != nil {
			return err
		}
		if err := e.store.DeleteEnv(s.Name, old); err != nil {
			return err
		}
		if err := e.store.MoveAlwaysApproved(s.Name, old, new); err != nil {
			return err
		}
	}
	return nil
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// PinnedMatches reports whether service already pins hostKey for addr (an edit
// that doesn't change the server needn't reach it again).
func (e *Engine) PinnedMatches(service, addr, hostKey string) bool {
	s, ok := e.store.GetService(service)
	if !ok || hostKey == "" {
		return false
	}
	for _, en := range s.Envs {
		if en.SSH != nil && en.SSH.Addr == addr && en.SSH.HostKey == hostKey {
			return true
		}
	}
	return false
}

// findSSHService finds the server a host refers to: by name first, then — so an
// IP finds a server saved under its hostname (or the other way round) — by the
// addresses both resolve to.
func (e *Engine) findSSHService(host, port string) string {
	type cand struct{ svc, host, port string }
	var cs []cand
	for _, s := range e.store.ListServices() {
		for _, en := range s.Envs {
			if en.SSH == nil {
				continue
			}
			_, h, p := splitTarget(en.SSH.Addr)
			if strings.EqualFold(h, host) && (port == "" || port == p) {
				return s.Name
			}
			cs = append(cs, cand{s.Name, h, p})
		}
	}
	want := resolveIPs(host)
	if len(want) == 0 {
		return ""
	}
	for _, c := range cs {
		if port != "" && port != c.port {
			continue
		}
		for ip := range resolveIPs(c.host) {
			if want[ip] {
				return c.svc
			}
		}
	}
	return ""
}

// resolveIPs returns host's addresses (an IP resolves to itself). Bounded by a
// short timeout so an unreachable resolver never stalls a call.
func resolveIPs(host string) map[string]bool {
	out := map[string]bool{}
	if ip := net.ParseIP(host); ip != nil {
		out[ip.String()] = true
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			out[ip.String()] = true
		}
	}
	return out
}
