package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

// WinRMSetup is the human's answer to a "winrm" need (console form).
type WinRMSetup struct {
	Service, Env        string
	Host                string
	Port                int
	HTTP                bool
	User, Login         string // login: "" NTLM | basic
	Password            string
	CertPin             string
	Access, Environment string
	ReadOnly            []string
	ViaService, ViaEnv  string
}

var (
	errHTTPNeedsVia = errors.New("WinRM over HTTP is only allowed through a tunnel") // AC-45
	pinRe           = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	psCmdlet        = regexp.MustCompile(`^[A-Za-z]+-[A-Za-z0-9]*$`)
)

func winrmPort(w *store.WinRMEndpoint) string {
	if w.HTTP {
		return "5985"
	}
	return "5986"
}

// winrmEndpoint validates s and builds the stored endpoint (no secrets, no writes).
func (e *Engine) winrmEndpoint(s *WinRMSetup) (*store.WinRMEndpoint, error) {
	if err := store.CheckHost(s.Host); err != nil {
		return nil, err
	}
	if s.Port == 0 {
		s.Port = 5986
		if s.HTTP {
			s.Port = 5985
		}
	}
	if s.Port < 1 || s.Port > 65535 {
		return nil, fmt.Errorf("bad port %d", s.Port)
	}
	s.User = strings.TrimSpace(s.User)
	if s.User == "" {
		return nil, errors.New("user is required")
	}
	var via *store.ViaRef
	if s.ViaService != "" || s.ViaEnv != "" {
		via = &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}
	}
	if s.HTTP && via == nil {
		return nil, errHTTPNeedsVia
	}
	switch s.Login {
	case "":
	case "basic":
		if s.HTTP {
			return nil, errors.New("Basic sends the password as plain text: use it only over HTTPS")
		}
		if strings.Contains(s.User, `\`) {
			return nil, errors.New(`Basic works with local accounts only — use NTLM for DOMAIN\user`)
		}
	default:
		return nil, fmt.Errorf("unknown login %q (NTLM or basic)", s.Login)
	}
	pin := strings.ToLower(strings.TrimSpace(s.CertPin))
	if s.HTTP {
		pin = ""
	} else if pin == "" {
		return nil, errors.New("pin the server's certificate first (Check certificate shows it)")
	} else if !pinRe.MatchString(pin) {
		return nil, errors.New("the certificate pin is a SHA-256 in hex (64 characters)")
	}
	ro := make([]string, 0, len(s.ReadOnly))
	for _, c := range s.ReadOnly {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		if !psCmdlet.MatchString(c) {
			return nil, fmt.Errorf("extra reads: %q is not a cmdlet (Verb-Noun, or Verb- for every noun)", c)
		}
		ro = append(ro, c)
	}
	return &store.WinRMEndpoint{Addr: net.JoinHostPort(s.Host, strconv.Itoa(s.Port)), User: s.User, Login: s.Login,
		HTTP: s.HTTP, CertPin: pin, ReadOnly: ro, Via: via}, nil
}

// SetupWinRM saves a Windows login in one step (human-only, console).
func (e *Engine) SetupWinRM(s WinRMSetup) (err error) {
	defer func() { e.auditOK(err, "setup_winrm", s.Service, s.Env, s.User+"@"+s.Host) }()
	if s.Service == "" {
		return errors.New("service is required")
	}
	w, err := e.winrmEndpoint(&s)
	if err != nil {
		return err
	}
	if s.Env == "" {
		s.Env = e.envNameFor(s.Service, KindWinRM, s.User)
	}
	if cur, ok := e.store.GetEnv(s.Service, s.Env); ok && (cur.SSH != nil || cur.DB != nil) {
		return fmt.Errorf("%s/%s is a %s login: an environment holds one kind of endpoint", s.Service, s.Env, envKind(cur))
	}
	if w.Via != nil {
		if err := e.checkVia(s.Service, s.Env, w.Via); err != nil {
			return err
		}
	}
	if s.Password == "" {
		if err := e.storedWinRMLoginFits(s.Service, s.Env, w); err != nil {
			return err
		}
		if len(e.missing(s.Service, s.Env, []string{WinRMPasswordName})) > 0 {
			return errors.New("add the password")
		}
	}
	acc := policy.Ask // AC-53
	if s.Environment != "" {
		globals := e.store.GlobalEnvs()
		i := slices.IndexFunc(globals, func(g store.GlobalEnv) bool { return g.Name == s.Environment })
		if i < 0 {
			return fmt.Errorf("unknown environment %q", s.Environment)
		}
		acc = globals[i].AccessFor(KindWinRM)
	}
	if s.Access != "" {
		a, ok := policy.ParseAccess(s.Access)
		if !ok {
			return fmt.Errorf("unknown access %q", s.Access)
		}
		acc = a
	}
	// Valid: write. The secret first, then the endpoint (a waiting call resumes when it lands).
	if _, ok := e.store.GetService(s.Service); !ok {
		if _, err := e.store.UpsertService(s.Service); err != nil {
			return err
		}
	}
	if err := e.store.SetServiceEnvironment(s.Service, s.Environment); err != nil {
		return err
	}
	if s.Password != "" {
		if err := e.SetSecret(s.Service, s.Env, WinRMPasswordName, s.Password); err != nil {
			return err
		}
	}
	en, ok := e.store.GetEnv(s.Service, s.Env)
	if !ok {
		en = store.Env{Name: s.Env, Hosts: []string{}}
	}
	en.WinRM, en.Access = w, acc
	if err := e.store.UpsertEnv(s.Service, en); err != nil {
		return err
	}
	e.ClearNeeds()
	return nil
}

// storedWinRMLoginFits lets a blank password mean "keep the stored one" only for
// the server and user it was saved for (as plan 3's decision 9b).
func (e *Engine) storedWinRMLoginFits(service, env string, w *store.WinRMEndpoint) error {
	cur, ok := e.store.GetEnv(service, env)
	if !ok || cur.WinRM == nil {
		return nil // nothing stored: the "add the password" check decides
	}
	if !sameAddr(cur.WinRM.Addr, w.Addr) || cur.WinRM.HTTP != w.HTTP || !strings.EqualFold(cur.WinRM.User, w.User) || !sameVia(cur.WinRM.Via, w.Via) {
		return errors.New("re-enter the password: the server changed since it was saved")
	}
	return nil
}

// winrmTestScript shows who Teapot logged in as and whether the session is
// elevated (UAC remote restrictions filter non-built-in local admins).
const winrmTestScript = `$id=[Security.Principal.WindowsIdentity]::GetCurrent();` +
	`$id.Name;"PowerShell $($PSVersionTable.PSVersion)";(Get-CimInstance Win32_OperatingSystem).Caption;` +
	`"elevated: $(([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"`

// winrmDial builds the pinned dialer for a form's endpoint (through its jump host).
func (e *Engine) winrmDial(w *store.WinRMEndpoint) (Dialer, error) {
	chain, err := e.walkVia(store.ViaRef{}, w.Via)
	if err != nil {
		return nil, err
	}
	if msg := e.hopsUnavailable(chain); msg != "" {
		return nil, errors.New(msg)
	}
	return e.dialerFor(w.Addr, winrmPort(w), chain)
}

// WinRMCert fetches the server's certificate with a TLS handshake only: no login
// is sent (AC-57).
func (e *Engine) WinRMCert(ctx context.Context, s WinRMSetup) (CertInfo, error) {
	if s.HTTP {
		return CertInfo{}, errors.New("plain HTTP has no certificate")
	}
	s.CertPin = strings.Repeat("0", 64) // validate the rest of the form; the pin is what we're fetching
	w, err := e.winrmEndpoint(&s)
	if err != nil {
		return CertInfo{}, err
	}
	d, err := e.winrmDial(w)
	if err != nil {
		return CertInfo{}, err
	}
	c, err := e.winrm.FetchCert(ctx, winrmTarget(winrmEndpointOf("", "", w)), d.DialContext)
	if err != nil {
		return CertInfo{}, errors.New(e.red.Mask(err.Error()))
	}
	return CertInfo{Pin: dbexec.CertPin(c), Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames, NotAfter: c.NotAfter}, nil
}

// WinRMTest logs in with the form's values and runs winrmTestScript. Nothing is
// saved (AC-57). An empty password uses the stored one (editing a login).
func (e *Engine) WinRMTest(ctx context.Context, s WinRMSetup) (string, error) {
	w, err := e.winrmEndpoint(&s)
	if err != nil {
		return "", err
	}
	pw := s.Password
	if pw == "" {
		env := s.Env
		if env == "" {
			env = e.envNameFor(s.Service, KindWinRM, s.User)
		}
		if err := e.storedWinRMLoginFits(s.Service, env, w); err != nil {
			return "", err
		}
		var ok bool
		if pw, ok = e.secret(s.Service, env, WinRMPasswordName); !ok {
			return "", errors.New("add the password")
		}
	}
	d, err := e.winrmDial(w)
	if err != nil {
		return "", err
	}
	res, err := e.winrm.Run(ctx, winrmTarget(winrmEndpointOf("", "", w)), pw, d.DialContext,
		winrmexec.Request{Script: winrmTestScript, Timeout: 30 * time.Second, MaxBytes: 64 << 10})
	if err != nil {
		return "", errors.New(e.red.Mask(err.Error()))
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		return "", errors.New(e.red.Mask("the test script failed: " + strings.TrimSpace(res.Stderr)))
	}
	var parts []string
	for _, l := range strings.Split(res.Stdout, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			parts = append(parts, l)
		}
	}
	return e.red.Mask(strings.Join(parts, " · ")), nil
}

// DeleteWinRMUser removes one Windows login (its password and env).
func (e *Engine) DeleteWinRMUser(service, env string) error {
	en, ok := e.store.GetEnv(service, env)
	if !ok || en.WinRM == nil {
		return fmt.Errorf("%s has no Windows login %q", service, env)
	}
	for _, n := range e.vault.Names(service, env) {
		_ = e.vault.Delete(service, env, n)
	}
	return e.store.DeleteEnv(service, env)
}
