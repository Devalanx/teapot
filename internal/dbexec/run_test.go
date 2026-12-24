package dbexec

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDB records how run used it.
type fakeDB struct {
	mu                    sync.Mutex
	txOpts                []driver.TxOptions
	committed, rolledBack int
	queries, execs        []string
	rows                  [][]driver.Value
	cols                  []string
	failAfter             int // >0: error after this many rows
}

type fakeConn struct{ db *fakeDB }
type fakeTx struct{ db *fakeDB }
type fakeRows struct {
	db *fakeDB
	i  int
}

func (c fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c fakeConn) Close() error                        { return nil }
func (c fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("use BeginTx") }
func (c fakeConn) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.db.txOpts = append(c.db.txOpts, o)
	return fakeTx(c), nil
}
func (t fakeTx) Commit() error   { t.db.mu.Lock(); t.db.committed++; t.db.mu.Unlock(); return nil }
func (t fakeTx) Rollback() error { t.db.mu.Lock(); t.db.rolledBack++; t.db.mu.Unlock(); return nil }
func (c fakeConn) QueryContext(ctx context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.db.mu.Lock()
	c.db.queries = append(c.db.queries, q)
	c.db.mu.Unlock()
	if q == "SLEEP" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &fakeRows{db: c.db}, nil
}
func (c fakeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.db.mu.Lock()
	c.db.execs = append(c.db.execs, q)
	c.db.mu.Unlock()
	return driver.RowsAffected(3), nil
}
func (r *fakeRows) Columns() []string { return r.db.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.db.failAfter > 0 && r.i == r.db.failAfter {
		return errors.New("connection reset mid-result")
	}
	if r.i == len(r.db.rows) {
		return io.EOF
	}
	copy(dest, r.db.rows[r.i])
	r.i++
	return nil
}

type fakeConnector struct{ db *fakeDB }

func (f fakeConnector) Connect(context.Context) (driver.Conn, error) { return fakeConn(f), nil }
func (f fakeConnector) Driver() driver.Driver                        { return nil }

func fakeConnFor(t *testing.T, db *fakeDB) *sql.Conn {
	t.Helper()
	c, err := sql.OpenDB(fakeConnector{db}).Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// AC-34: a Read on Postgres/MySQL runs in a read-only transaction that is rolled back, never committed.
func TestRunReadUsesReadOnlyTxAndRollsBack(t *testing.T) {
	for _, eng := range []string{"postgres", "mysql"} {
		db := &fakeDB{cols: []string{"a"}, rows: [][]driver.Value{{int64(1)}}}
		if _, err := run(context.Background(), fakeConnFor(t, db), eng, Request{Query: "SELECT 1", Read: true, Rows: true, MaxRows: 10, MaxBytes: 1 << 20}); err != nil {
			t.Fatal(err)
		}
		if len(db.txOpts) != 1 || !db.txOpts[0].ReadOnly || db.rolledBack != 1 || db.committed != 0 {
			t.Fatalf("%s: tx %+v rb %d commit %d", eng, db.txOpts, db.rolledBack, db.committed)
		}
	}
}

// AC-35: SQL Server Reads run without a transaction; Writes never get one.
func TestRunSQLServerReadHasNoTx(t *testing.T) {
	db := &fakeDB{cols: []string{"a"}}
	_, _ = run(context.Background(), fakeConnFor(t, db), "sqlserver", Request{Query: "SELECT 1", Read: true, Rows: true, MaxRows: 1, MaxBytes: 1 << 20})
	res, _ := run(context.Background(), fakeConnFor(t, db), "mysql", Request{Query: "UPDATE t SET a=1", MaxRows: 1, MaxBytes: 1 << 20})
	if len(db.txOpts) != 0 || len(db.execs) != 1 || res.RowsAffected == nil || *res.RowsAffected != 3 {
		t.Fatalf("tx %+v execs %v res %+v", db.txOpts, db.execs, res)
	}
}

// Decision 2: a Postgres write never uses ExecContext (pgx would use the simple protocol).
func TestRunPostgresNeverExec(t *testing.T) {
	db := &fakeDB{cols: []string{}}
	_, _ = run(context.Background(), fakeConnFor(t, db), "postgres", Request{Query: "UPDATE t SET a=1", MaxRows: 1, MaxBytes: 1 << 20})
	if len(db.execs) != 0 || len(db.queries) != 1 {
		t.Fatalf("execs %v queries %v", db.execs, db.queries)
	}
}

// AC-39: at most MaxRows rows, truncated when more existed; the byte cap also truncates.
func TestRunMaxRowsAndCap(t *testing.T) {
	db := &fakeDB{cols: []string{"a", "b"}}
	for i := 0; i < 5; i++ {
		db.rows = append(db.rows, []driver.Value{int64(i), []byte("x")})
	}
	r, _ := run(context.Background(), fakeConnFor(t, db), "postgres", Request{Query: "q", Rows: true, MaxRows: 3, MaxBytes: 1 << 20})
	if len(r.Rows) != 3 || !r.Truncated || r.Columns[1] != "b" || r.Rows[0][1] != "x" {
		t.Fatalf("%+v", r)
	}
	r, _ = run(context.Background(), fakeConnFor(t, db), "postgres", Request{Query: "q", Rows: true, MaxRows: 5, MaxBytes: 1 << 20})
	if len(r.Rows) != 5 || r.Truncated {
		t.Fatalf("exactly MaxRows rows is not truncated: %+v", r)
	}
	r, _ = run(context.Background(), fakeConnFor(t, db), "postgres", Request{Query: "q", Rows: true, MaxRows: 5, MaxBytes: 5})
	if len(r.Rows) >= 5 || !r.Truncated {
		t.Fatalf("byte cap: %+v", r)
	}
}

func TestCellForms(t *testing.T) {
	ts := time.Date(2026, 12, 24, 1, 2, 3, 0, time.UTC)
	for in, want := range map[any]any{"s": "s", int64(2): int64(2), true: true, ts: "2026-12-24T01:02:03Z"} {
		if got := cell(in); got != want {
			t.Errorf("%v → %v", in, got)
		}
	}
	if got := cell([]byte{0xff, 0xfe}); !strings.HasPrefix(got.(string), "base64:") {
		t.Errorf("binary: %v", got)
	}
}

// Failure case "Partial failure": rows read so far come back with the error.
func TestRunPartialRowsThenError(t *testing.T) {
	db := &fakeDB{cols: []string{"a"}, rows: [][]driver.Value{{int64(1)}, {int64(2)}, {int64(3)}}, failAfter: 2}
	r, err := run(context.Background(), fakeConnFor(t, db), "postgres", Request{Query: "q", Rows: true, MaxRows: 10, MaxBytes: 1 << 20})
	if err == nil || len(r.Rows) != 2 {
		t.Fatalf("rows %d err %v", len(r.Rows), err)
	}
}

// AC-42: a query that outlives its timeout is reported as ErrTimedOut.
func TestRunTimeout(t *testing.T) {
	db := &fakeDB{}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := run(ctx, fakeConnFor(t, db), "postgres", Request{Query: "SLEEP", Rows: true, MaxRows: 1, MaxBytes: 1})
	if !errors.Is(timeoutErr(ctx, err), ErrTimedOut) {
		t.Fatalf("%v", err)
	}
}
