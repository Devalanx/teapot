package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

const (
	defaultCopyTimeout = 10 * time.Minute
	maxCopyTimeout     = 30 * time.Minute
)

// SSHCopy is scp: a file moves between THIS machine and the server, streamed, so
// its bytes never pass through the agent's context. Direction is "upload" (Local →
// Remote) or "download" (Remote → Local). Local must be an absolute path.
type SSHCopy struct {
	Service, Env, Host string
	User               string // which login (role) on a server with several users
	Direction          string
	Local, Remote      string
	Cwd                string // remote directory for a relative Remote
	Sudo               bool
	Mode               string // upload: octal permissions for the remote file
	Overwrite          bool   // download: replace an existing local file
	Timeout            time.Duration
	Reason             string // the agent's note on the approval card
}

// SSHCopy runs a copy through the same gate as commands. Uploads are writes.
// Downloads always need approval: the file lands on local disk UNMASKED, where the
// agent could read it, so a human decides.
func (e *Engine) SSHCopy(ctx context.Context, c SSHCopy) (*SSHResult, error) {
	if !filepath.IsAbs(c.Local) {
		return nil, errors.New("local path must be absolute")
	}
	c.Local = filepath.Clean(c.Local)
	if err := checkPath(SSHFile{Path: c.Remote}); err != nil {
		return nil, err
	}
	if c.Mode != "" && !fileMode.MatchString(c.Mode) {
		return nil, fmt.Errorf("mode %q: use octal like 600 or 0644", c.Mode)
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultCopyTimeout
	}
	r := SSHRequest{Service: c.Service, Env: c.Env, Host: c.Host, User: c.User, Sudo: c.Sudo, Cwd: c.Cwd,
		Timeout: c.Timeout, Reason: c.Reason, maxTimeout: maxCopyTimeout, rawStdin: true, tool: "ssh_copy"}
	p := shQuote(c.Remote)

	switch c.Direction {
	case "upload":
		local, err := checkLocal(c.Local, false)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(local)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", c.Local)
		}
		r.Command = "cat > " + p
		if c.Mode != "" {
			r.Command = "umask 077 && cat > " + p + " && chmod " + c.Mode + " " + p
		}
		w := policy.Write
		r.effect, r.stdinFrom = &w, f
		r.stdinLabel = fmt.Sprintf("(local file %s, %d bytes)", c.Local, st.Size())
		res, err := e.SSHExec(ctx, r)
		if err == nil && res.ExitCode != nil && *res.ExitCode == 0 {
			res.Message = joinMsg(res.Message, fmt.Sprintf("copied %s → %s (%d bytes)", c.Local, c.Remote, st.Size()))
		}
		return res, err

	case "download":
		local, err := checkLocal(c.Local, true)
		if err != nil {
			return nil, err
		}
		c.Local = local
		exists := false
		if _, err := os.Stat(c.Local); err == nil {
			if !c.Overwrite {
				return nil, fmt.Errorf("%s exists — pass overwrite:true to replace it", c.Local)
			}
			exists = true
		}
		tmp, err := os.CreateTemp(filepath.Dir(c.Local), ".teapot-copy-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(tmp.Name()) // no-op after a successful rename
		cw := &countWriter{w: tmp}
		rd := policy.Read
		r.Command = "cat -- " + p
		r.effect, r.stdoutTo, r.alwaysAsk, r.forceAsk = &rd, cw, true, exists
		r.stdinLabel = "→ local file " + c.Local
		res, err := e.SSHExec(ctx, r)
		closeErr := tmp.Close()
		if err != nil || res.ExitCode == nil || *res.ExitCode != 0 {
			return res, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if err := os.Rename(tmp.Name(), c.Local); err != nil {
			return nil, err
		}
		res.Message = joinMsg(res.Message, fmt.Sprintf("copied %s → %s (%d bytes, unmasked, mode 600)", c.Remote, c.Local, cw.n))
		return res, nil
	}
	return nil, errors.New(`direction must be "upload" or "download"`)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
