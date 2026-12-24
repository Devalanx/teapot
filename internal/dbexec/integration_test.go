//go:build integration

// Real-server checks. Each reads "host:port|user|password|database" from its
// variable and skips when unset, e.g. with Docker:
//
//	docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=pw postgres:17
//	docker run -d -p 3306:3306 -e MYSQL_ROOT_PASSWORD=pw -e MYSQL_DATABASE=it mysql:8.4
//	docker run -d -p 1433:1433 -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Pw-123456' mcr.microsoft.com/mssql/server:2022-latest
//	$env:TEAPOT_IT_POSTGRES='127.0.0.1:5432|postgres|pw|postgres'
//	go test -tags integration ./internal/dbexec/
package dbexec

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func itTarget(t *testing.T, env, engine string) (Target, Auth) {
	v := os.Getenv(env)
	if v == "" {
		t.Skip(env + " not set")
	}
	p := strings.SplitN(v, "|", 4)
	if len(p) != 4 {
		t.Fatalf("%s: want host:port|user|password|database", env)
	}
	tls := TLS{Mode: "disable"}
	if engine == "sqlserver" && os.Getenv(env+"_TLS_PIN") != "" {
		tls = TLS{Mode: "require", Pin: os.Getenv(env + "_TLS_PIN")}
	}
	return Target{Engine: engine, Addr: p[0], User: p[1], Database: p[3], TLS: tls}, Auth{Password: p[2]}
}

func itRun(t *testing.T, tg Target, a Auth, q string, read bool) (Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return Exec(ctx, tg, a, directDial, Request{Query: q, Read: read, Rows: true, MaxRows: 10, MaxBytes: 1 << 20, Timeout: 20 * time.Second})
}

// AC-34 (Postgres): a data-changing function called from a SELECT fails read-only.
func TestIntegrationReadOnlyPostgres(t *testing.T) {
	tg, a := itTarget(t, "TEAPOT_IT_POSTGRES", "postgres")
	for _, q := range []string{"CREATE TABLE IF NOT EXISTS teapot_it (x int)",
		"CREATE OR REPLACE FUNCTION teapot_it_ins() RETURNS int LANGUAGE sql AS $$ INSERT INTO teapot_it VALUES (1) RETURNING x $$"} {
		if _, err := Exec(context.Background(), tg, a, directDial, Request{Query: q, MaxRows: 1, MaxBytes: 1, Timeout: 20 * time.Second}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := itRun(t, tg, a, "SELECT teapot_it_ins()", true); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("want read-only error, got %v", err)
	}
	if r, err := itRun(t, tg, a, "SELECT count(*) FROM teapot_it", true); err != nil || len(r.Rows) == 0 || r.Rows[0][0] != int64(0) {
		t.Fatalf("nothing may have been written: %+v %v", r, err)
	}
}

// AC-34 (MySQL): a write inside a Read fails read-only.
func TestIntegrationReadOnlyMySQL(t *testing.T) {
	tg, a := itTarget(t, "TEAPOT_IT_MYSQL", "mysql")
	_, _ = Exec(context.Background(), tg, a, directDial, Request{Query: "CREATE TABLE IF NOT EXISTS teapot_it (x int)", MaxRows: 1, MaxBytes: 1, Timeout: 20 * time.Second})
	if _, err := itRun(t, tg, a, "INSERT INTO teapot_it VALUES (1)", true); err == nil || !strings.Contains(strings.ToUpper(err.Error()), "READ ONLY") {
		t.Fatalf("want read-only error, got %v", err)
	}
}

// Version (AC-57) on each server.
func TestIntegrationVersion(t *testing.T) {
	for env, eng := range map[string]string{"TEAPOT_IT_POSTGRES": "postgres", "TEAPOT_IT_MYSQL": "mysql", "TEAPOT_IT_MSSQL": "sqlserver"} {
		t.Run(eng, func(t *testing.T) {
			tg, a := itTarget(t, env, eng)
			v, err := Drivers{}.Version(context.Background(), tg, a, directDial)
			if err != nil || v == "" {
				t.Fatalf("%q %v", v, err)
			}
		})
	}
}

// AC-55: a Windows login authenticates with NTLM as DOMAIN\user.
// TEAPOT_IT_MSSQL_NTLM = "host:port|DOMAIN\user|password|database".
func TestIntegrationNTLM(t *testing.T) {
	tg, a := itTarget(t, "TEAPOT_IT_MSSQL_NTLM", "sqlserver")
	tg.Login = "windows"
	r, err := itRun(t, tg, a, "SELECT SUSER_SNAME()", true)
	if err != nil || len(r.Rows) == 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if s, _ := r.Rows[0][0].(string); !strings.EqualFold(s, tg.User) {
		t.Fatalf("logged in as %q, want %q", s, tg.User)
	}
}
