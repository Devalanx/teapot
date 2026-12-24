package dbexec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	_ "github.com/microsoft/go-mssqldb/integratedauth/ntlm" // registers "ntlm"
	"github.com/microsoft/go-mssqldb/msdsn"
)

// DialFunc connects to addr. The engine's is pinned to one address and carries
// any jump hosts.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Target is one database login's endpoint (no secrets).
type Target struct {
	Engine, Addr, Database, User string
	Login                        string // "" password | cert | windows
	TLS                          TLS
}

// Auth holds the secrets for one connection.
type Auth struct {
	Password              string
	ClientCert, ClientKey string // PEM
}

// pinned dials t.Addr whatever address the driver asks for: a resolved IP, the
// socket address of a Postgres cancel request.
func pinned(t Target, dial DialFunc) DialFunc {
	return func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, "tcp", t.Addr) }
}

// hostDialer makes go-mssqldb hand us the host name instead of resolving it on
// this machine (the name may only resolve behind a jump host).
type hostDialer struct {
	host string
	dial DialFunc
}

func (h hostDialer) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	return h.dial(ctx, n, a)
}
func (h hostDialer) HostName() string { return h.host }

func hostPort(addr string) (string, int, error) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("bad port in %q", addr)
	}
	return h, n, nil
}

func pgConfig(t Target, a Auth, tc *tls.Config, dial DialFunc, timeout time.Duration) (*pgx.ConnConfig, error) {
	host, port, err := hostPort(t.Addr)
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig("sslmode=disable")
	if err != nil {
		return nil, err
	}
	// ParseConfig also read PG* variables and .pgpass: overwrite all of it.
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = host, uint16(port), t.Database, t.User, a.Password
	cfg.TLSConfig, cfg.Fallbacks = tc, nil
	cfg.RuntimeParams = map[string]string{"application_name": "teapot"}
	if timeout > 0 { // the server stops the statement itself
		cfg.RuntimeParams["statement_timeout"] = strconv.FormatInt(timeout.Milliseconds(), 10)
	}
	cfg.ValidateConnect, cfg.ConnectTimeout = nil, 0
	cfg.DialFunc = pgconn.DialFunc(pinned(t, dial))
	cfg.LookupFunc = func(_ context.Context, h string) ([]string, error) { return []string{h}, nil }
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec // extended protocol, no statement cache: one statement per call
	// On ctx cancel, send a real cancel request (through pinned()) instead of only closing the socket.
	cfg.BuildContextWatcherHandler = func(pc *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.CancelRequestContextWatcherHandler{Conn: pc, CancelRequestDelay: 0, DeadlineDelay: time.Second}
	}
	return cfg, nil
}

func mysqlConfig(t Target, a Auth, tc *tls.Config, dial DialFunc, timeout time.Duration) *mysql.Config {
	c := mysql.NewConfig()
	c.Net, c.Addr, c.User, c.Passwd, c.DBName = "tcp", t.Addr, t.User, a.Password, t.Database
	c.TLS = tc
	c.DialFunc = pinned(t, dial)
	c.AllowFallbackToPlaintext, c.AllowCleartextPasswords = false, false
	c.MultiStatements, c.InterpolateParams = false, false
	c.ParseTime = true
	if timeout > 0 { // MySQL stops a SELECT itself after this
		c.Params = map[string]string{"max_execution_time": strconv.FormatInt(timeout.Milliseconds(), 10)}
	}
	return c
}

// connErr is a failure before the query ran, as ErrCertChanged when the
// handshake saw a pin mismatch, whatever the driver made of it.
func connErr(err error, st *tlsState) error {
	if ch := st.get(); ch != nil {
		return &ConnError{ch}
	}
	return &ConnError{err}
}

func mssqlConfig(t Target, a Auth, tc *tls.Config) msdsn.Config {
	host, port, _ := hostPort(t.Addr)
	c := msdsn.Config{Host: host, Port: uint64(port), Database: t.Database, User: t.User, Password: a.Password,
		Encryption: msdsn.EncryptionDisabled, Protocols: []string{"tcp"}, Parameters: map[string]string{"app name": "teapot"}}
	if tc != nil {
		c.Encryption, c.TLSConfig = msdsn.EncryptionRequired, tc
	}
	if t.Login == "windows" {
		c.Parameters["authenticator"] = "ntlm"
	}
	return c
}

// open builds a one-connection *sql.DB. tc overrides the endpoint's TLS config
// (FetchCert); nil means build it from t.TLS. The returned state reports a pin
// mismatch seen during the handshake (nil when tc was given).
func open(t Target, a Auth, dial DialFunc, tc *tls.Config, timeout time.Duration) (*sql.DB, *tlsState, error) {
	host, _, err := hostPort(t.Addr)
	if err != nil {
		return nil, nil, err
	}
	var st *tlsState
	if tc == nil {
		if tc, st, err = tlsConfigState(t.TLS, host); err != nil {
			return nil, nil, err
		}
	}
	if t.Login == "cert" {
		if tc == nil {
			return nil, nil, errors.New("a client certificate needs TLS")
		}
		cert, err := tls.X509KeyPair([]byte(a.ClientCert), []byte(a.ClientKey))
		if err != nil {
			return nil, nil, fmt.Errorf("client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	var db *sql.DB
	switch t.Engine {
	case "postgres":
		cfg, err := pgConfig(t, a, tc, dial, timeout)
		if err != nil {
			return nil, nil, err
		}
		db = stdlib.OpenDB(*cfg)
	case "mysql":
		conn, err := mysql.NewConnector(mysqlConfig(t, a, tc, dial, timeout))
		if err != nil {
			return nil, nil, err
		}
		db = sql.OpenDB(conn)
	case "sqlserver":
		c := mssql.NewConnectorConfig(mssqlConfig(t, a, tc))
		c.Dialer = hostDialer{host: host, dial: pinned(t, dial)}
		db = sql.OpenDB(c)
	default:
		return nil, nil, fmt.Errorf("unknown engine %q (postgres, mysql, sqlserver)", t.Engine)
	}
	db.SetMaxOpenConns(1)
	return db, st, nil
}

var errGotCert = errors.New("teapot: certificate captured")

// FetchCert reads the server's TLS certificate for the human to confirm. The
// handshake is aborted as soon as the certificate arrives, so no login is sent.
func (Drivers) FetchCert(ctx context.Context, t Target, dial DialFunc) (*x509.Certificate, error) {
	host, _, err := hostPort(t.Addr)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				leaf = cs.PeerCertificates[0]
			}
			return errGotCert
		}}
	t.Login, t.User = "", "teapot-cert-check"
	db, _, err := open(t, Auth{}, dial, tc, 0)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	c, err := db.Conn(ctx)
	if err == nil {
		c.Close()
	}
	if leaf == nil {
		return nil, fmt.Errorf("the server did not offer TLS: %w", err)
	}
	return leaf, nil
}

// Version logs in and reads the server version (Test connection).
func (Drivers) Version(ctx context.Context, t Target, a Auth, dial DialFunc) (string, error) {
	q := map[string]string{"postgres": "SELECT version()", "mysql": "SELECT VERSION()", "sqlserver": "SELECT @@VERSION"}[t.Engine]
	r, err := Drivers{}.Exec(ctx, t, a, dial, Request{Query: q, Rows: true, MaxRows: 1, MaxBytes: 4096, Timeout: 30 * time.Second})
	if err != nil {
		return "", err
	}
	if len(r.Rows) != 1 || len(r.Rows[0]) != 1 {
		return "", errors.New("no version returned")
	}
	return fmt.Sprint(r.Rows[0][0]), nil
}
