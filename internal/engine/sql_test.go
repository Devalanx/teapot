package engine

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

// fakeSQL records what the engine asked of the database layer.
type fakeSQL struct {
	mu      sync.Mutex
	calls   []fakeSQLCall
	result  dbexec.Result
	err     error
	cert    *x509.Certificate
	version string
	onExec  func(dial dbexec.DialFunc) error
}

type fakeSQLCall struct {
	T dbexec.Target
	A dbexec.Auth
	R dbexec.Request
}

func (f *fakeSQL) Exec(ctx context.Context, t dbexec.Target, a dbexec.Auth, dial dbexec.DialFunc, r dbexec.Request) (dbexec.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeSQLCall{t, a, r})
	f.mu.Unlock()
	if f.onExec != nil {
		if err := f.onExec(dial); err != nil {
			return dbexec.Result{}, err
		}
	}
	res := f.result // copy rows: the engine masks in place
	res.Rows = nil
	for _, row := range f.result.Rows {
		res.Rows = append(res.Rows, append([]any(nil), row...))
	}
	res.Columns = append([]string(nil), f.result.Columns...)
	return res, f.err
}
func (f *fakeSQL) FetchCert(context.Context, dbexec.Target, dbexec.DialFunc) (*x509.Certificate, error) {
	return f.cert, f.err
}
func (f *fakeSQL) Version(_ context.Context, t dbexec.Target, a dbexec.Auth, _ dbexec.DialFunc) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeSQLCall{T: t, A: a})
	f.mu.Unlock()
	return f.version, f.err
}
func (f *fakeSQL) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func sqlEngine(t *testing.T, access string) (*Engine, *fakeSQL) {
	t.Helper()
	red := redact.New()
	v, err := vault.Open(&vault.MemPersister{}, "pw", red)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSQL{result: dbexec.Result{Columns: []string{"id", "name"}, Rows: [][]any{{int64(1), "a"}}}}
	e := New(Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New(), SQL: f})
	if err := e.SetupSQL(SQLSetup{Service: "shop", Env: "app", Engine: "postgres", Host: "127.0.0.1", Port: 5432, Database: "shop",
		User: "app", Password: "db-pass-123", TLS: "disable", Access: access}); err != nil {
		t.Fatal(err)
	}
	return e, f
}

func query(t *testing.T, e *Engine, r SQLRequest) *SQLResult {
	t.Helper()
	if r.Service == "" {
		r.Service = "shop"
	}
	res, err := e.SQLQuery(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// AC-33
func TestSQLQueryRequired(t *testing.T) {
	e, f := sqlEngine(t, "open")
	for _, q := range []string{"", "-- only a comment"} {
		if _, err := e.SQLQuery(context.Background(), SQLRequest{Service: "shop", Query: q}); err == nil || err.Error() != "query is required" {
			t.Fatalf("%q: %v", q, err)
		}
	}
	if f.n() != 0 {
		t.Fatal("nothing may run")
	}
}

// AC-36
func TestSQLSecretInQueryRefused(t *testing.T) {
	e, f := sqlEngine(t, "full")
	_, err := e.SQLQuery(context.Background(), SQLRequest{Service: "shop", Query: "SELECT '{{secret.DB_PASSWORD}}'"})
	if err == nil || !strings.Contains(err.Error(), "secret references are only allowed in params") || f.n() != 0 {
		t.Fatalf("%v, calls %d", err, f.n())
	}
}

// AC-3, AC-4
func TestSQLLockedAndDisabled(t *testing.T) {
	e, f := sqlEngine(t, "locked")
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "deny" || !strings.Contains(r.Message, "forbids this") {
		t.Fatalf("%+v", r)
	}
	_ = e.SetAccess("shop", "app", policy.Open)
	en, _ := e.store.GetEnv("shop", "app")
	en.Disabled = true
	_ = e.store.UpsertEnv("shop", en)
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "deny" || !strings.Contains(r.Message, "is disabled") {
		t.Fatalf("%+v", r)
	}
	if f.n() != 0 {
		t.Fatal("nothing may run")
	}
	acts := e.store.ListActivity(store.ActivityFilter{Service: "shop", Limit: 10})
	if len(acts) != 2 || acts[0].Decision != "deny" || acts[0].Method != "SQL" {
		t.Fatalf("activity: %+v", acts)
	}
}

// AC-5, AC-34 (engine side): a guarded Read runs at once, read-only, with the login.
func TestSQLGuardedReadRuns(t *testing.T) {
	e, f := sqlEngine(t, "guarded")
	r := query(t, e, SQLRequest{Query: "SELECT id, name FROM t"})
	if r.Decision != "allow" || len(e.Pendings()) != 0 || f.n() != 1 {
		t.Fatalf("%+v", r)
	}
	c := f.calls[0]
	if !c.R.Read || !c.R.Rows || c.A.Password != "db-pass-123" || c.T.Addr != "127.0.0.1:5432" || c.T.Database != "shop" {
		t.Fatalf("%+v", c)
	}
	if c.R.Timeout != 30*time.Second || c.R.MaxRows != 100 {
		t.Fatalf("defaults: %+v", c.R)
	}
}

// AC-6
func TestSQLGuardedWriteAsks(t *testing.T) {
	e, f := sqlEngine(t, "guarded")
	r := query(t, e, SQLRequest{Query: "UPDATE t SET a = 1"})
	p := e.Pendings()
	if r.Decision != "ask" || r.PendingID == 0 || len(p) != 1 || p[0].Method != "SQL" || f.n() != 0 {
		t.Fatalf("%+v %+v", r, p)
	}
}

// AC-7, AC-8, AC-37: a secret in params is bound, asks even at full, and the log keeps the template.
func TestSQLParamsSecretBoundAndAsks(t *testing.T) {
	e, f := sqlEngine(t, "full")
	_ = e.SetSecret("shop", "app", "API_KEY", "k-9f8e7d")
	req := SQLRequest{Query: "UPDATE users SET key = $1 WHERE id = $2", Params: []any{"{{secret.API_KEY}}", float64(7)}}
	r := query(t, e, req)
	if r.Decision != "ask" {
		t.Fatalf("agent-placed secret must ask at full: %+v", r)
	}
	if !e.Approve(r.PendingID, "once", 0) {
		t.Fatal("approve")
	}
	if r = query(t, e, req); r.Decision != "allow" || f.n() != 1 {
		t.Fatalf("%+v", r)
	}
	if got := f.calls[0].R.Args; got[0] != "k-9f8e7d" || got[1] != float64(7) {
		t.Fatalf("args %v", got)
	}
	for _, a := range e.store.ListActivity(store.ActivityFilter{Service: "shop", Limit: 10}) {
		if strings.Contains(a.ReqBody, "k-9f8e7d") || !strings.Contains(a.ReqBody, "{{secret.API_KEY}}") {
			t.Fatalf("activity: %q", a.ReqBody)
		}
	}
	// AC-8: at full, a query with only Teapot-placed secrets (the login) runs.
	if r := query(t, e, SQLRequest{Query: "UPDATE t SET a = 1"}); r.Decision != "allow" {
		t.Fatalf("%+v", r)
	}
}

// AC-7 at every level below full: a secret in params asks.
func TestSQLSecretRefAsksBelowFull(t *testing.T) {
	for _, acc := range []string{"open", "guarded", "ask"} {
		e, f := sqlEngine(t, acc)
		_ = e.SetSecret("shop", "app", "K", "v-123456")
		if r := query(t, e, SQLRequest{Query: "SELECT * FROM t WHERE k = $1", Params: []any{"{{secret.K}}"}}); r.Decision != "ask" || f.n() != 0 {
			t.Fatalf("%s: %+v", acc, r)
		}
	}
}

// AC-23, AC-23a, AC-23b through the connector pipeline: a locked hop refuses, a
// hop's missing login opens a need for the hop, and an ask-level hop asks nothing
// when the target is open.
func TestSQLThroughHopRules(t *testing.T) {
	e, f := sqlEngine(t, "open")
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.SetupSQL(SQLSetup{Service: "shop", Env: "app", Engine: "postgres", Host: "db.internal", Port: 5432, Database: "shop",
		User: "app", Password: "db-pass-123", TLS: "disable", Access: "open", ViaService: "bastion", ViaEnv: "ops"}); err != nil {
		t.Fatal(err)
	}
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "allow" || len(e.Pendings()) != 0 {
		t.Fatalf("ask-level hop must not ask (AC-23b): %+v", r)
	}
	_ = e.SetAccess("bastion", "ops", policy.Locked)
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "deny" || !strings.Contains(r.Message, "jump host bastion/ops is locked") {
		t.Fatalf("AC-23: %+v", r)
	}
	_ = e.SetAccess("bastion", "ops", policy.Ask)
	_ = e.vault.Delete("bastion", "ops", SSHPasswordName)
	r := query(t, e, SQLRequest{Query: "SELECT 1"})
	n := e.Needs()
	if r.Decision != "deny" || len(n) == 0 || n[0].Service != "bastion" || n[0].Env != "ops" || n[0].Kind != "secret" {
		t.Fatalf("AC-23a: %+v %+v", r, n)
	}
	if f.n() != 1 {
		t.Fatalf("only the first call may run, ran %d", f.n())
	}
}

// AC-10, AC-11
func TestSQLApprovalIsExact(t *testing.T) {
	e, f := sqlEngine(t, "ask")
	req := SQLRequest{Query: "SELECT * FROM t WHERE id = $1", Params: []any{float64(1)}}
	r := query(t, e, req)
	e.Approve(r.PendingID, "once", 0)
	if r := query(t, e, req); r.Decision != "allow" {
		t.Fatalf("%+v", r)
	}
	if r := query(t, e, req); r.Decision != "ask" {
		t.Fatal("once means once")
	}
	r = query(t, e, req)
	e.Approve(r.PendingID, "session", 0)
	req.Params = []any{float64(2)}
	if r := query(t, e, req); r.Decision != "ask" {
		t.Fatal("other params must ask again")
	}
	if f.n() != 1 {
		t.Fatalf("runs %d", f.n())
	}
}

// AC-12
func TestSQLMissingPasswordOpensNeed(t *testing.T) {
	e, f := sqlEngine(t, "open")
	_ = e.vault.Delete("shop", "app", DBPasswordName)
	r := query(t, e, SQLRequest{Query: "SELECT 1"})
	if r.Decision != "deny" || !strings.Contains(r.Message, "DB_PASSWORD") || !strings.Contains(r.Message, "retry after") || f.n() != 0 {
		t.Fatalf("%+v", r)
	}
	if n := e.Needs(); len(n) != 1 || n[0].Kind != "secret" || n[0].Secret != DBPasswordName {
		t.Fatalf("%+v", n)
	}
}

// AC-13
func TestSQLDeclinedNeed(t *testing.T) {
	e, _ := sqlEngine(t, "open")
	_ = e.vault.Delete("shop", "app", DBPasswordName)
	query(t, e, SQLRequest{Query: "SELECT 1"})
	e.DeclineNeed(e.Needs()[0])
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "deny" || !strings.Contains(r.Message, "declined") || len(e.Needs()) != 0 {
		t.Fatalf("%+v", r)
	}
}

// AC-38
func TestSQLCredentialTablesAsk(t *testing.T) {
	e, f := sqlEngine(t, "open")
	if r := query(t, e, SQLRequest{Query: "SELECT rolname, rolpassword FROM pg_authid"}); r.Decision != "ask" || f.n() != 0 {
		t.Fatalf("%+v", r)
	}
}

// AC-39
func TestSQLRowsShape(t *testing.T) {
	e, f := sqlEngine(t, "open")
	f.result = dbexec.Result{Columns: []string{"a", "a", "b"}, Rows: [][]any{{int64(1), int64(2), nil}}, Truncated: true}
	r := query(t, e, SQLRequest{Query: "SELECT 1 a, 2 a, null b", MaxRows: 5000})
	if f.calls[0].R.MaxRows != 1000 {
		t.Fatalf("max_rows cap: %d", f.calls[0].R.MaxRows)
	}
	if len(r.Rows) != 1 || r.Rows[0]["a"] != int64(1) || r.Rows[0]["a_2"] != int64(2) || r.Rows[0]["b"] != nil || !r.Truncated {
		t.Fatalf("%+v", r)
	}
	if strings.Join(r.Columns, ",") != "a,a_2,b" {
		t.Fatalf("columns %v", r.Columns)
	}
}

// AC-14
func TestSQLOutputMasked(t *testing.T) {
	e, f := sqlEngine(t, "open")
	_ = e.SetSecret("shop", "app", "PIN", "4242")
	f.result = dbexec.Result{Columns: []string{"note", "pin"}, Rows: [][]any{{"pw is db-pass-123", int64(4242)}}}
	r := query(t, e, SQLRequest{Query: "SELECT note, pin FROM t"})
	if r.Rows[0]["note"] != "pw is [REDACTED]" || r.Rows[0]["pin"] != "[REDACTED]" {
		t.Fatalf("%+v", r.Rows)
	}
	f.err = errors.New(`password authentication failed: "db-pass-123"`)
	f.result = dbexec.Result{}
	r = query(t, e, SQLRequest{Query: "SELECT 1"})
	if strings.Contains(r.Message, "db-pass-123") || !strings.Contains(r.Message, "[REDACTED]") {
		t.Fatalf("%q", r.Message)
	}
	for _, a := range e.store.ListActivity(store.ActivityFilter{Service: "shop", Limit: 10}) {
		if strings.Contains(a.RespBody, "db-pass-123") || strings.Contains(a.RespBody, "4242") {
			t.Fatalf("activity: %q", a.RespBody)
		}
	}
}

// AC-15
func TestSQLPEMInRowCaptured(t *testing.T) {
	e, f := sqlEngine(t, "open")
	pemKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
	f.result = dbexec.Result{Columns: []string{"k"}, Rows: [][]any{{pemKey}}}
	r := query(t, e, SQLRequest{Query: "SELECT k FROM keys"})
	if len(r.Captured) != 1 || r.Captured[0] != "CAPTURED_1" || strings.Contains(r.Rows[0]["k"].(string), "AAAA") {
		t.Fatalf("%+v", r)
	}
}

// AC-17
func TestSQLLongResultPaged(t *testing.T) {
	e, f := sqlEngine(t, "open")
	f.result = dbexec.Result{Columns: []string{"t"}}
	for i := 0; i < 100; i++ {
		f.result.Rows = append(f.result.Rows, []any{strings.Repeat("x", 200)})
	}
	r := query(t, e, SQLRequest{Query: "SELECT t FROM big"})
	if r.RowsHandle == "" || len(r.Rows) == 0 || len(r.Rows) >= 100 || r.RowCount != 100 {
		t.Fatalf("rows %d handle %q", len(r.Rows), r.RowsHandle)
	}
	var all []map[string]any
	var buf strings.Builder
	for off := 0; ; {
		p, err := e.ReadResult(r.RowsHandle, off, 0)
		if err != nil {
			t.Fatal(err)
		}
		buf.WriteString(p.Data)
		if p.EOF {
			break
		}
		off = p.NextOffset
	}
	if json.Unmarshal([]byte(buf.String()), &all) != nil || len(all) != 100 {
		t.Fatalf("paged JSON has %d rows", len(all))
	}
}

// AC-42
func TestSQLTimeoutMessages(t *testing.T) {
	e, f := sqlEngine(t, "full")
	f.err = dbexec.ErrTimedOut
	if r := query(t, e, SQLRequest{Query: "SELECT pg_sleep(99)", Timeout: 10 * time.Minute}); r.Message != "timed out after 300s" || f.calls[0].R.Timeout != 5*time.Minute {
		t.Fatalf("%+v", r)
	}
	if r := query(t, e, SQLRequest{Query: "UPDATE t SET a = 1"}); r.Message != "timed out after 30s — outcome unknown, check before retrying" {
		t.Fatalf("%q", r.Message)
	}
}

// AC-40 (engine side)
func TestSQLCertChangedMessage(t *testing.T) {
	e, f := sqlEngine(t, "open")
	f.err = &dbexec.ConnError{Err: fmt.Errorf("%w: pinned ab, server sent cd", dbexec.ErrCertChanged)}
	r := query(t, e, SQLRequest{Query: "SELECT 1"})
	if r.Decision != "allow" || !strings.HasPrefix(r.Message, "connection failed: ") || !strings.Contains(r.Message, "certificate CHANGED") || !strings.Contains(r.Message, "Do not retry") {
		t.Fatalf("%q", r.Message)
	}
}

// Failure case "Dependency down"; a query error is not a connection failure.
func TestSQLConnectionFailed(t *testing.T) {
	e, f := sqlEngine(t, "open")
	f.err = &dbexec.ConnError{Err: errors.New("dial tcp 127.0.0.1:5432: connection refused")}
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "allow" || !strings.HasPrefix(r.Message, "connection failed: ") {
		t.Fatalf("%+v", r)
	}
	f.err = errors.New(`relation "nope" does not exist`)
	f.result = dbexec.Result{Columns: []string{"a"}, Rows: [][]any{{int64(1)}}}
	if r := query(t, e, SQLRequest{Query: "SELECT * FROM nope"}); !strings.HasPrefix(r.Message, "sql error: ") || len(r.Rows) != 1 {
		t.Fatalf("partial rows must come back with the error: %+v", r)
	}
}

// AC-19 / AC-23c for SQL: the connection goes through the jump host to the pinned address only.
func TestSQLThroughJumpHost(t *testing.T) {
	e, f := sqlEngine(t, "open")
	hop := sshtest.New(t, "hop-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "hop-pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0") // the "database": echoes what it gets
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.Copy(c, c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := e.SetupSQL(SQLSetup{Service: "shop", Env: "app", Engine: "postgres", Host: "127.0.0.1", Port: p, Database: "shop",
		User: "app", Password: "db-pass-123", TLS: "disable", Access: "open", ViaService: "bastion", ViaEnv: "ops"}); err != nil {
		t.Fatal(err)
	}
	f.onExec = func(dial dbexec.DialFunc) error {
		if _, err := dial(context.Background(), "tcp", "10.9.9.9:5432"); err == nil || !strings.Contains(err.Error(), "address not allowed") {
			return fmt.Errorf("other address must be refused: %v", err)
		}
		c, err := dial(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		_, _ = c.Write([]byte("ping"))
		b := make([]byte, 4)
		_, err = io.ReadFull(c, b)
		return err
	}
	if r := query(t, e, SQLRequest{Query: "SELECT 1"}); r.Decision != "allow" || r.Message != "" {
		t.Fatalf("%+v", r)
	}
	if fw := hop.Forwarded(); len(fw) != 1 || fw[0] != ln.Addr().String() {
		t.Fatalf("forwarded %v", fw)
	}
}

// AC-58
func TestSQLSetupNeedPrefilled(t *testing.T) {
	e, f := sqlEngine(t, "open")
	r := query(t, e, SQLRequest{User: "app_ro", Query: "SELECT 1"})
	n := e.Needs()
	if r.Decision != "setup" || len(n) != 1 || n[0].Kind != "sql" || n[0].Host != "127.0.0.1:5432" || n[0].Database != "shop" ||
		n[0].Engine != "postgres" || n[0].User != "app_ro" || f.n() != 0 {
		t.Fatalf("%+v %+v", r, n)
	}
	// Unknown server by URL: prefilled from it; a password in it is refused.
	if _, err := e.SQLQuery(context.Background(), SQLRequest{Host: "postgres://u:pw@db.test/x", Query: "SELECT 1"}); err == nil {
		t.Fatal("a password in host must be refused")
	}
	if _, err := e.SQLQuery(context.Background(), SQLRequest{Host: "mysql://rep@other.test:3307/sales", Query: "SELECT 1"}); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, x := range e.Needs() { // the service is named after the host
		found = found || (x.Service == "other.test" && x.Host == "other.test:3307" && x.Engine == "mysql" && x.Database == "sales" && x.User == "rep")
	}
	if !found {
		t.Fatalf("%+v", e.Needs())
	}
}

// Decision 9c: a database login is never sent over HTTP call.
func TestDBCredentialsNeverGoOverHTTP(t *testing.T) {
	e, _ := sqlEngine(t, "full")
	_ = e.SetEnv("shop", "web", []string{"127.0.0.1"}, policy.Full)
	for _, n := range []string{DBPasswordName, DBClientCertName, DBClientKeyName, WinRMPasswordName} {
		_ = e.SetSecret("shop", "web", n, "login-value-"+n)
		r, err := e.Call(context.Background(), CallRequest{Code: "x", Service: "shop", Env: "web", Method: "GET", URL: "http://127.0.0.1:9/",
			Injections: []store.Injection{{Mode: "bearer", Secret: n}}})
		if err == nil && (r == nil || !strings.Contains(r.Message, "login credential")) {
			t.Fatalf("%s was injected: %+v", n, r)
		}
	}
}

// Decision 9d: SQL approvals are recorded as sql with the query; SQL rows aren't exported or re-run as HTTP.
func TestSQLRowsAreNotHTTP(t *testing.T) {
	e, _ := sqlEngine(t, "ask")
	r := query(t, e, SQLRequest{Query: "UPDATE t SET a = 1"})
	e.Approve(r.PendingID, "once", 0)
	h := e.ApprovalHistory("shop")
	if len(h) == 0 || h[0].Kind != "sql" || !strings.Contains(h[0].Action, "UPDATE t SET a = 1") {
		t.Fatalf("%+v", h)
	}
	query(t, e, SQLRequest{Query: "UPDATE t SET a = 1"}) // runs: a success row exists
	for _, a := range e.Canonical() {
		if a.Method == "SQL" {
			t.Fatal("SQL row exported as an API")
		}
	}
	if _, err := e.RunActivity(context.Background(), r.ActivityID); err == nil || !strings.Contains(err.Error(), "SQL call") {
		t.Fatalf("a SQL row must not be replayed as HTTP: %v", err)
	}
}
