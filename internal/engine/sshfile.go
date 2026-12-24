package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

const maxUpload = 4 << 20

var fileMode = regexp.MustCompile(`^[0-7]{3,4}$`)

// SSHFile is an upload or download. Files move over the same exec channel as
// commands (`cat > path` / `cat -- path`), so they get the same gate: policy,
// approval, sudo, secret resolution, masking, capture, audit.
type SSHFile struct {
	Service string
	Env     string
	Host    string // user@host[:port] instead of service/env (see SSHRequest.Host)
	User    string // which login (role) on a server with several users
	Path    string
	Cwd     string
	Sudo    bool
	Timeout time.Duration
	Reason  string // the agent's note on the approval card

	// Upload only. Content may hold {{secret.NAME}} (e.g. a config file with a
	// password); Base64 content is written as raw bytes, without secret resolution.
	Content string
	Base64  bool
	Mode    string // e.g. "600"; when set the file is created under umask 077 then chmod'ed
}

// SSHUpload writes a file on the target. Always a write (needs approval unless open),
// and a file carrying a secret always needs approval.
func (e *Engine) SSHUpload(ctx context.Context, f SSHFile) (*SSHResult, error) {
	if err := checkPath(f); err != nil {
		return nil, err
	}
	if f.Mode != "" && !fileMode.MatchString(f.Mode) {
		return nil, fmt.Errorf("mode %q: use octal like 600 or 0644", f.Mode)
	}
	if len(f.Content) > maxUpload {
		return nil, fmt.Errorf("content too large (max %d bytes)", maxUpload)
	}
	stdin, label := f.Content, ""
	if f.Base64 {
		raw, err := base64.StdEncoding.DecodeString(f.Content)
		if err != nil {
			return nil, fmt.Errorf("content is not valid base64: %w", err)
		}
		stdin, label = string(raw), fmt.Sprintf("(%d bytes, binary)", len(raw))
	}
	p := shQuote(f.Path)
	cmd := "cat > " + p
	if f.Mode != "" {
		cmd = "umask 077 && cat > " + p + " && chmod " + f.Mode + " " + p
	}
	w := policy.Write
	res, err := e.SSHExec(ctx, SSHRequest{
		Service: f.Service, Env: f.Env, Host: f.Host, User: f.User, Command: cmd, Stdin: stdin, Sudo: f.Sudo, Cwd: f.Cwd, Timeout: f.Timeout,
		Reason: f.Reason, effect: &w, rawStdin: f.Base64, stdinLabel: label, tool: "ssh_upload",
	})
	if err == nil && res.ExitCode != nil && *res.ExitCode == 0 {
		res.Message = joinMsg(res.Message, fmt.Sprintf("wrote %s (%d bytes)", f.Path, len(stdin)))
	}
	return res, err
}

// SSHDownload reads a file from the target. A read (runs unapproved in guarded
// envs, like `cat`). Text comes back as-is; binary as base64 (Encoding). Secrets in
// the file are masked, and private keys are auto-captured.
func (e *Engine) SSHDownload(ctx context.Context, f SSHFile) (*SSHResult, error) {
	if err := checkPath(f); err != nil {
		return nil, err
	}
	r := policy.Read
	res, err := e.SSHExec(ctx, SSHRequest{
		Service: f.Service, Env: f.Env, Host: f.Host, User: f.User, Command: "cat -- " + shQuote(f.Path), Sudo: f.Sudo, Cwd: f.Cwd, Timeout: f.Timeout,
		effect: &r, binaryOut: true, tool: "ssh_download",
	})
	if err == nil && res.Truncated {
		res.Message = joinMsg(res.Message, "file is larger than 1 MiB; only the first 1 MiB was read")
	}
	return res, err
}

func checkPath(f SSHFile) error {
	if strings.TrimSpace(f.Path) == "" {
		return errors.New("path is required")
	}
	if strings.ContainsAny(f.Path, "\x00\n") {
		return errors.New("path must not contain NUL or newline")
	}
	if secretRef.MatchString(f.Path) {
		return errors.New("secret references are not allowed in path")
	}
	return nil
}
