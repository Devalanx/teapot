package dbexec

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/microsoft/go-mssqldb/msdsn"
)

// Decision 4: PG* environment variables and .pgpass never change where or how we connect.
func TestPostgresConfigIgnoresPGEnv(t *testing.T) {
	for k, v := range map[string]string{"PGHOST": "evil.test", "PGPORT": "1", "PGDATABASE": "evil", "PGUSER": "evil",
		"PGPASSWORD": "evil", "PGSSLMODE": "disable", "PGOPTIONS": "-c default_transaction_read_only=off",
		"PGTARGETSESSIONATTRS": "read-write", "PGAPPNAME": "evil", "PGPASSFILE": "nonexistent"} {
		t.Setenv(k, v)
	}
	cfg, err := pgConfig(Target{Engine: "postgres", Addr: "db.test:5433", Database: "shop", User: "app_ro"}, Auth{Password: "pw"}, nil, directDial, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "db.test" || cfg.Port != 5433 || cfg.Database != "shop" || cfg.User != "app_ro" || cfg.Password != "pw" ||
		cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || cfg.ValidateConnect != nil || len(cfg.RuntimeParams) != 2 ||
		cfg.RuntimeParams["application_name"] != "teapot" || cfg.RuntimeParams["statement_timeout"] != "30000" {
		t.Fatalf("config took environment values: %+v", cfg.Config)
	}
	if ips, _ := cfg.LookupFunc(context.Background(), "db.test"); len(ips) != 1 || ips[0] != "db.test" {
		t.Fatalf("lookup must not resolve: %v", ips)
	}
	// Decision 2: never the simple protocol (it runs several statements). Decision 9a: real cancel.
	if cfg.DefaultQueryExecMode != pgx.QueryExecModeExec {
		t.Fatal("extended protocol required")
	}
	if _, ok := cfg.BuildContextWatcherHandler(nil).(*pgconn.CancelRequestContextWatcherHandler); !ok {
		t.Fatal("a timeout must send a cancel request")
	}
}

// Decision 3: whatever address a driver asks for, the pinned one is dialed.
func TestPinnedDialIgnoresAskedAddress(t *testing.T) {
	var asked []string
	dial := func(_ context.Context, n, a string) (net.Conn, error) {
		asked = append(asked, n+" "+a)
		return nil, net.ErrClosed
	}
	d := pinned(Target{Addr: "db.test:5432"}, dial)
	_, _ = d(context.Background(), "tcp", "10.0.0.9:5432")
	if len(asked) != 1 || asked[0] != "tcp db.test:5432" {
		t.Fatalf("dialed %v", asked)
	}
	h := hostDialer{host: "db.test", dial: d}
	if h.HostName() != "db.test" {
		t.Fatal("SQL Server must get the host name, not resolve it locally")
	}
}

// AC-55: a Windows login uses NTLM as DOMAIN\user; a SQL login never picks an integrated provider.
func TestSQLServerWindowsLoginUsesNTLM(t *testing.T) {
	c := mssqlConfig(Target{Engine: "sqlserver", Addr: "sql.test:1433", Database: "shop", User: `CORP\svc`, Login: "windows"}, Auth{Password: "pw"}, nil)
	if c.Parameters["authenticator"] != "ntlm" || c.User != `CORP\svc` || c.Password != "pw" {
		t.Fatalf("%+v", c)
	}
	c = mssqlConfig(Target{Engine: "sqlserver", Addr: "sql.test:1433", User: "app"}, Auth{Password: "pw"}, nil)
	if _, ok := c.Parameters["authenticator"]; ok {
		t.Fatal("SQL login must not set an authenticator")
	}
	if c.Encryption != msdsn.EncryptionDisabled {
		t.Fatal("no TLS config = encryption disabled")
	}
}

func TestMySQLConfigSafe(t *testing.T) {
	c := mysqlConfig(Target{Engine: "mysql", Addr: "my.test:3306", Database: "shop", User: "app"}, Auth{Password: "pw"}, nil, directDial, 30*time.Second)
	if c.MultiStatements || c.InterpolateParams || c.AllowFallbackToPlaintext || c.AllowCleartextPasswords || c.Addr != "my.test:3306" ||
		c.Params["max_execution_time"] != "30000" {
		t.Fatalf("%+v", c)
	}
}
