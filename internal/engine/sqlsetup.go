package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// DBURL is a parsed connection URL. It is never stored.
type DBURL struct {
	Engine, Host string
	Port         int
	Database     string
	User         string
	Password     string
	TLS          string
}

var engineAlias = map[string]string{"postgres": "postgres", "postgresql": "postgres", "mysql": "mysql", "mariadb": "mysql", "sqlserver": "sqlserver", "mssql": "sqlserver"}

// ParseDBURL reads engine://user:password@host:port/database?sslmode=… (AC-54).
func ParseDBURL(s string) (DBURL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return DBURL{}, fmt.Errorf("connection URL: %w", err)
	}
	eng, ok := engineAlias[strings.ToLower(u.Scheme)]
	if !ok {
		return DBURL{}, fmt.Errorf("unknown engine %q: use postgres, mysql, sqlserver", u.Scheme)
	}
	d := DBURL{Engine: eng, Host: u.Hostname(), Database: strings.TrimPrefix(u.Path, "/")}
	if d.Host == "" {
		return DBURL{}, errors.New("connection URL has no host")
	}
	d.Port, _ = strconv.Atoi(defaultDBPort[eng])
	if p := u.Port(); p != "" {
		if d.Port, err = strconv.Atoi(p); err != nil {
			return DBURL{}, fmt.Errorf("bad port %q", p)
		}
	}
	if u.User != nil {
		d.User = u.User.Username()
		d.Password, _ = u.User.Password()
	}
	q := u.Query()
	if db := q.Get("database"); db != "" && d.Database == "" {
		d.Database = db
	}
	if m := q.Get("sslmode"); m != "" {
		d.TLS = m
	}
	return d, nil
}

// SQLSetup is the human's answer to a "sql" need (console form).
type SQLSetup struct {
	Service, Env          string
	Engine, Host          string
	Port                  int
	Database, User        string
	Login                 string // "" password | cert | windows
	Password              string
	ClientCert, ClientKey string // PEM
	FromPgpass            bool   // read the password from .pgpass now
	TLS, CertPin, CA      string
	Access, Environment   string
	ReadOnly              []string
	ViaService, ViaEnv    string
}

func isLocal(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

// sqlEndpoint validates s and builds the stored endpoint (no secrets, no writes).
func (e *Engine) sqlEndpoint(s *SQLSetup) (*store.DBEndpoint, error) {
	if _, ok := defaultDBPort[s.Engine]; !ok {
		return nil, fmt.Errorf("unknown engine %q: use postgres, mysql, sqlserver", s.Engine)
	}
	if err := store.CheckHost(s.Host); err != nil {
		return nil, err
	}
	if s.Port == 0 {
		s.Port, _ = strconv.Atoi(defaultDBPort[s.Engine])
	}
	if s.Port < 1 || s.Port > 65535 {
		return nil, fmt.Errorf("bad port %d", s.Port)
	}
	if strings.TrimSpace(s.User) == "" {
		return nil, errors.New("user is required")
	}
	domain := strings.Contains(s.User, `\`)
	switch s.Login {
	case "":
		if s.Engine == "sqlserver" && domain {
			return nil, errors.New(`a SQL Server SQL login can't contain "\" — choose Windows login for DOMAIN\user`)
		}
	case "cert":
		if s.Engine == "sqlserver" {
			return nil, errors.New("client certificates are for Postgres and MySQL")
		}
	case "windows":
		if s.Engine != "sqlserver" || !domain {
			return nil, errors.New(`Windows login is for SQL Server, as DOMAIN\user`)
		}
	default:
		return nil, fmt.Errorf("unknown login %q", s.Login)
	}
	var via *store.ViaRef
	if s.ViaService != "" || s.ViaEnv != "" {
		via = &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}
	}
	if s.TLS == "disable" && via == nil && !isLocal(s.Host) {
		return nil, errors.New("TLS can only be off through a tunnel or on localhost")
	}
	if s.TLS == "disable" && s.Login == "cert" {
		return nil, errors.New("a client certificate needs TLS")
	}
	if _, err := dbexec.CheckTLS(dbexec.TLS{Mode: s.TLS, Pin: s.CertPin, CA: s.CA}, s.Host); err != nil {
		return nil, err
	}
	return &store.DBEndpoint{Engine: s.Engine, Addr: net.JoinHostPort(s.Host, strconv.Itoa(s.Port)), Database: s.Database, User: s.User,
		Login: s.Login, TLS: s.TLS, CertPin: strings.ToLower(s.CertPin), CA: s.CA, ReadOnly: s.ReadOnly, Via: via}, nil
}

// SetupSQL saves a database login in one step (human-only, console).
func (e *Engine) SetupSQL(s SQLSetup) (err error) {
	defer func() { e.auditOK(err, "setup_sql", s.Service, s.Env, s.Engine+"://"+s.User+"@"+s.Host) }()
	if s.Service == "" {
		return errors.New("service is required")
	}
	db, err := e.sqlEndpoint(&s)
	if err != nil {
		return err
	}
	if s.Env == "" {
		s.Env = e.envNameFor(s.Service, "sql", s.User)
	}
	if cur, ok := e.store.GetEnv(s.Service, s.Env); ok && (cur.SSH != nil || cur.WinRM != nil) {
		return fmt.Errorf("%s/%s is a %s login: an environment holds one kind of endpoint", s.Service, s.Env, envKind(cur))
	}
	if db.Via != nil {
		if err := e.checkVia(s.Service, s.Env, db.Via); err != nil {
			return err
		}
	}
	if s.FromPgpass {
		pw, ok := pgpassPassword(s.Host, strconv.Itoa(s.Port), s.Database, s.User)
		if !ok {
			return fmt.Errorf("no line for %s@%s:%d/%s in .pgpass", s.User, s.Host, s.Port, s.Database)
		}
		s.Password = pw
	}
	if s.Password == "" && s.ClientCert == "" {
		if err := e.storedLoginFits(s.Service, s.Env, db); err != nil {
			return err
		}
	}
	switch s.Login {
	case "cert":
		if s.ClientCert != "" || s.ClientKey != "" {
			if _, err := tls.X509KeyPair([]byte(s.ClientCert), []byte(s.ClientKey)); err != nil {
				return fmt.Errorf("client certificate: %w", err)
			}
		} else if len(e.missing(s.Service, s.Env, []string{DBClientCertName, DBClientKeyName})) > 0 {
			return errors.New("add the client certificate and its key")
		}
	default:
		if s.Password == "" && len(e.missing(s.Service, s.Env, []string{DBPasswordName})) > 0 {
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
		acc = globals[i].AccessFor(KindSQL)
	}
	if s.Access != "" {
		a, ok := policy.ParseAccess(s.Access)
		if !ok {
			return fmt.Errorf("unknown access %q", s.Access)
		}
		acc = a
	}
	// Valid: write. Secrets first, then the endpoint (a waiting call resumes when it lands).
	if _, ok := e.store.GetService(s.Service); !ok {
		if _, err := e.store.UpsertService(s.Service); err != nil {
			return err
		}
	}
	if err := e.store.SetServiceEnvironment(s.Service, s.Environment); err != nil {
		return err
	}
	for _, kv := range [][2]string{{DBPasswordName, s.Password}, {DBClientCertName, s.ClientCert}, {DBClientKeyName, s.ClientKey}} {
		if kv[1] != "" {
			if err := e.SetSecret(s.Service, s.Env, kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	en, ok := e.store.GetEnv(s.Service, s.Env)
	if !ok {
		en = store.Env{Name: s.Env, Hosts: []string{}}
	}
	en.DB, en.Access = db, acc
	if err := e.store.UpsertEnv(s.Service, en); err != nil {
		return err
	}
	e.ClearNeeds()
	return nil
}

// CertInfo is a server certificate shown for confirmation.
type CertInfo struct {
	Pin      string    `json:"pin"`
	Subject  string    `json:"subject"`
	Issuer   string    `json:"issuer"`
	DNSNames []string  `json:"dns_names,omitempty"`
	NotAfter time.Time `json:"not_after"`
}

// sqlDial builds the pinned dialer for a setup form's endpoint (through its jump host).
func (e *Engine) sqlDial(db *store.DBEndpoint) (Dialer, error) {
	chain, err := e.walkVia(store.ViaRef{}, db.Via)
	if err != nil {
		return nil, err
	}
	if msg := e.hopsUnavailable(chain); msg != "" {
		return nil, errors.New(msg)
	}
	return e.dialerFor(db.Addr, defaultDBPort[db.Engine], chain)
}

// SQLCert fetches the server's certificate without logging in (AC-57).
func (e *Engine) SQLCert(ctx context.Context, s SQLSetup) (CertInfo, error) {
	// Validate the rest of the form; the TLS mode and pin are what we're fetching for.
	s.TLS, s.CertPin, s.CA = "verify-full", "", ""
	db, err := e.sqlEndpoint(&s)
	if err != nil {
		return CertInfo{}, err
	}
	d, err := e.sqlDial(db)
	if err != nil {
		return CertInfo{}, err
	}
	c, err := e.sql.FetchCert(ctx, dbTarget(dbEndpoint("", "", db)), d.DialContext)
	if err != nil {
		return CertInfo{}, errors.New(e.red.Mask(err.Error()))
	}
	return CertInfo{Pin: dbexec.CertPin(c), Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames, NotAfter: c.NotAfter}, nil
}

// SQLTest logs in with the form's values and returns the server version. Nothing
// is saved (AC-57). An empty password uses the stored one (editing a login).
func (e *Engine) SQLTest(ctx context.Context, s SQLSetup) (string, error) {
	db, err := e.sqlEndpoint(&s)
	if err != nil {
		return "", err
	}
	env := s.Env
	if env == "" {
		env = e.envNameFor(s.Service, "sql", s.User)
	}
	a := dbexec.Auth{Password: s.Password, ClientCert: s.ClientCert, ClientKey: s.ClientKey}
	if s.FromPgpass {
		a.Password, _ = pgpassPassword(s.Host, strconv.Itoa(s.Port), s.Database, s.User)
	}
	if a.Password == "" && a.ClientCert == "" {
		if err := e.storedLoginFits(s.Service, env, db); err != nil {
			return "", err
		}
		a.Password, _ = e.secret(s.Service, env, DBPasswordName)
		a.ClientCert, _ = e.secret(s.Service, env, DBClientCertName)
		a.ClientKey, _ = e.secret(s.Service, env, DBClientKeyName)
	}
	d, err := e.sqlDial(db)
	if err != nil {
		return "", err
	}
	v, err := e.sql.Version(ctx, dbTarget(dbEndpoint("", "", db)), a, d.DialContext)
	if err != nil {
		return "", errors.New(e.red.Mask(err.Error()))
	}
	return e.red.Mask(v), nil
}

// storedLoginFits allows a blank password/certificate on the form to mean "keep
// the stored one" only for the server it was saved for (decision 9b).
func (e *Engine) storedLoginFits(service, env string, db *store.DBEndpoint) error {
	cur, ok := e.store.GetEnv(service, env)
	if !ok || cur.DB == nil {
		return nil // nothing stored: the "add the password" check decides
	}
	if cur.DB.Engine != db.Engine || !sameAddr(cur.DB.Addr, db.Addr) || cur.DB.Database != db.Database || !sameVia(cur.DB.Via, db.Via) {
		return errors.New("re-enter the password: the server changed since it was saved")
	}
	return nil
}

// DeleteDBUser removes one database login (its credentials and env).
func (e *Engine) DeleteDBUser(service, env string) error {
	en, ok := e.store.GetEnv(service, env)
	if !ok || en.DB == nil {
		return fmt.Errorf("%s has no database login %q", service, env)
	}
	for _, n := range e.vault.Names(service, env) {
		_ = e.vault.Delete(service, env, n)
	}
	return e.store.DeleteEnv(service, env)
}

// pgpassPassword reads the matching password from the user's .pgpass
// (PGPASSFILE, else %APPDATA%\postgresql\pgpass.conf or ~/.pgpass).
func pgpassPassword(host, port, db, user string) (string, bool) {
	path := os.Getenv("PGPASSFILE")
	if path == "" {
		if runtime.GOOS == "windows" {
			path = filepath.Join(os.Getenv("APPDATA"), "postgresql", "pgpass.conf")
		} else if h, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(h, ".pgpass")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := splitPgpass(line)
		if len(fields) != 5 {
			continue
		}
		match := func(pat, v string) bool { return pat == "*" || pat == v }
		if match(fields[0], host) && match(fields[1], port) && match(fields[2], db) && match(fields[3], user) {
			return fields[4], true
		}
	}
	return "", false
}

// splitPgpass splits on ':' honouring \: and \\ escapes.
func splitPgpass(line string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case c == ':':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}
