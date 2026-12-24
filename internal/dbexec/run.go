package dbexec

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

// Request is one query.
type Request struct {
	Query    string
	Args     []any
	Read     bool // read-only transaction, always rolled back (postgres, mysql)
	Rows     bool // QueryContext (rows) rather than ExecContext (rows affected)
	MaxRows  int
	MaxBytes int // cap over all cell text
	Timeout  time.Duration
}

// Result is what came back. Rows hold nil, bool, int64, float64 or string.
type Result struct {
	Columns      []string
	Rows         [][]any
	Truncated    bool
	RowsAffected *int64
}

// ErrTimedOut: the query outlived its timeout and was cancelled.
var ErrTimedOut = errors.New("timed out")

// ConnError is a failure before the query ran (dial, TLS, login).
type ConnError struct{ Err error }

func (c *ConnError) Error() string { return c.Err.Error() }
func (c *ConnError) Unwrap() error { return c.Err }

// Drivers runs queries with the real drivers (engine.Config.SQL's default).
type Drivers struct{}

// Exec opens one connection through dial, runs r and closes it.
func (Drivers) Exec(ctx context.Context, t Target, a Auth, dial DialFunc, r Request) (Result, error) {
	db, st, err := open(t, a, dial, nil, r.Timeout)
	if err != nil {
		return Result{}, &ConnError{err}
	}
	defer db.Close()
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		if errors.Is(timeoutErr(ctx, err), ErrTimedOut) && st.get() == nil {
			return Result{}, &ConnError{fmt.Errorf("no connection within %s", r.Timeout)}
		}
		return Result{}, connErr(err, st)
	}
	defer conn.Close()
	res, err := run(ctx, conn, t.Engine, r)
	return res, timeoutErr(ctx, err)
}

// Exec is Drivers{}.Exec, for tests in this package.
func Exec(ctx context.Context, t Target, a Auth, dial DialFunc, r Request) (Result, error) {
	return Drivers{}.Exec(ctx, t, a, dial, r)
}

func timeoutErr(ctx context.Context, err error) error {
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimedOut
	}
	return err
}

type queryer interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func run(ctx context.Context, conn *sql.Conn, engine string, r Request) (Result, error) {
	var out Result
	var q queryer = conn
	if r.Read && engine != "sqlserver" { // SQL Server has no read-only transaction (spec §4)
		tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return out, err
		}
		defer tx.Rollback() // a Read never commits
		q = tx
	}
	// Postgres: always QueryContext. pgx runs ExecContext without arguments on
	// the simple protocol, which executes every statement in the text.
	if !r.Rows && engine != "postgres" {
		res, err := q.ExecContext(ctx, r.Query, r.Args...)
		if err != nil {
			return out, err
		}
		if n, err := res.RowsAffected(); err == nil {
			out.RowsAffected = &n
		}
		return out, nil
	}
	rows, err := q.QueryContext(ctx, r.Query, r.Args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	if out.Columns, err = rows.Columns(); err != nil {
		return out, err
	}
	size := 0
	for rows.Next() {
		if len(out.Rows) == r.MaxRows {
			out.Truncated = true
			break
		}
		vals := make([]any, len(out.Columns))
		ptrs := make([]any, len(vals))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return out, err
		}
		row := make([]any, len(vals))
		for i, v := range vals {
			row[i] = cell(v)
			size += len(fmt.Sprint(row[i]))
		}
		if size > r.MaxBytes {
			out.Truncated = true
			break
		}
		out.Rows = append(out.Rows, row)
	}
	return out, rows.Err()
}

func cell(v any) any {
	switch x := v.(type) {
	case nil, bool, int64, float64, string:
		return x
	case []byte:
		if utf8.Valid(x) {
			return string(x)
		}
		return "base64:" + base64.StdEncoding.EncodeToString(x)
	case time.Time:
		return x.Format(time.RFC3339Nano)
	default:
		return fmt.Sprint(x)
	}
}
