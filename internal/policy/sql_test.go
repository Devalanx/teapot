package policy

import (
	"errors"
	"testing"
)

// AC-33
func TestClassifySQL(t *testing.T) {
	cases := []struct {
		engine, q string
		want      Effect
	}{
		{EnginePostgres, "SELECT 1", Read},
		{EngineMySQL, "show tables", Read},
		{EngineMySQL, "DESCRIBE t", Read},
		{EnginePostgres, "EXPLAIN SELECT 1", Read},
		{EnginePostgres, "EXPLAIN ANALYZE SELECT 1", Write},
		{EnginePostgres, "EXPLAIN (ANALYZE, BUFFERS) UPDATE t SET a = 1", Write},
		{EnginePostgres, "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x", Delete},
		{EnginePostgres, "WITH x AS (UPDATE t SET a=1 RETURNING *) SELECT * FROM x", Write},
		{EnginePostgres, "WITH x AS (SELECT 1) SELECT * FROM x", Read},
		{EnginePostgres, "INSERT INTO t VALUES (1)", Write},
		{EnginePostgres, "update t set a=1", Write},
		{EnginePostgres, "CREATE TABLE t (a int)", Write},
		{EnginePostgres, "GRANT ALL ON t TO u", Write},
		{EnginePostgres, "SELECT * INTO t2 FROM t", Write},
		{EnginePostgres, "DELETE FROM t", Delete},
		{EnginePostgres, "drop table t", Delete},
		{EnginePostgres, "TRUNCATE t", Delete},
		{EnginePostgres, "SELECT 1; SELECT 2", Write},
		{EnginePostgres, "SELECT 1; DROP TABLE t", Delete},
		{EnginePostgres, "SELECT 1;", Read},
		{EnginePostgres, "/* x */ DROP TABLE t", Delete},
		{EnginePostgres, "-- note\nSELECT 1", Read},
		{EnginePostgres, "SELECT 'a; DROP TABLE t'", Read},
		{EnginePostgres, "SELECT 'delete me'", Read},
		{EnginePostgres, "SELECT $$; DROP TABLE t$$", Read},
		{EnginePostgres, "SELECT $tag$ x $tag$; DROP TABLE t", Delete},
		{EnginePostgres, "SELECT 1 # 2; DROP TABLE t", Delete},
		{EngineMySQL, "SELECT 1 # ; DROP TABLE t", Read},
		{EngineMySQL, "SELECT 1 --1; DROP TABLE t", Delete},
		{EngineMySQL, "SELECT 1 -- x; DROP TABLE t", Read},
		{EngineMySQL, "SELECT 1 /*! ; DROP TABLE t */", Delete},
		{EngineMySQL, `SELECT 'it\'s; DROP TABLE t'`, Read},
		{EngineSQLServer, "SELECT [a;b] FROM t", Read},
		{EnginePostgres, "SELECT 'unterminated", Delete},
		{EnginePostgres, "/* unterminated SELECT 1", Delete},
		{EngineSQLServer, "SELECT 1 AS [a]]'] ; DROP TABLE t --']", Delete},
		{EnginePostgres, "SELECT 1 /* /* */ ' */ ; DROP TABLE t -- '", Delete},
		{EngineSQLServer, "SELECT 1 /* /* */ ' */ ; DROP TABLE t -- '", Delete},
		{EnginePostgres, `UPDATE t SET a=E'\'' ; DROP TABLE t; --'`, Delete},
		{EnginePostgres, "UPDATE t AS x$a$ SET a=1; DROP TABLE t; SELECT 1 AS y$a$", Delete},
		{EngineSQLServer, "SELECT 1 DROP TABLE t", Delete},
		{EngineSQLServer, "SELECT 1 EXEC xp_cmdshell 'dir'", Write},
		{EnginePostgres, "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", Delete},
		{EnginePostgres, "EXPLAIN ANALYZE DELETE FROM t", Delete},
		{EnginePostgres, "SELECT a$b FROM t", Read},
		{EnginePostgres, "SELECT 'drop table'", Read},
		{EnginePostgres, "CALL p()", Write},
		{EngineSQLServer, "EXEC sp_who", Write},
		{EnginePostgres, "USE shop", Write},
		{EnginePostgres, "VACUUM", Write},
	}
	for _, c := range cases {
		got, err := ClassifySQL(c.engine, c.q, nil)
		if err != nil || got != c.want {
			t.Errorf("%s %q = %v, %v; want %v", c.engine, c.q, got, err, c.want)
		}
	}
}

// AC-33: empty or only comments.
func TestClassifySQLEmpty(t *testing.T) {
	for _, q := range []string{"", "  ", "-- x", "/* a */ ;", ";"} {
		if _, err := ClassifySQL(EnginePostgres, q, nil); !errors.Is(err, ErrEmptyQuery) {
			t.Errorf("%q: err %v", q, err)
		}
	}
	if _, err := ClassifySQL(EngineMySQL, "# only", nil); !errors.Is(err, ErrEmptyQuery) {
		t.Errorf("mysql # comment: %v", err)
	}
}

// Extra read statements (setup "Rules"): whole leading words, case-insensitive.
func TestClassifySQLReadOnlyRules(t *testing.T) {
	if e, _ := ClassifySQL(EnginePostgres, "call report_daily()", []string{"CALL report_daily"}); e != Read {
		t.Fatal("rule must make it a Read")
	}
	if e, _ := ClassifySQL(EnginePostgres, "CALL report_dailyx()", []string{"CALL report_daily"}); e != Write {
		t.Fatal("a rule matches whole words only")
	}
	if e, _ := ClassifySQL(EnginePostgres, "CALL report_daily(); DROP TABLE t", []string{"CALL report_daily"}); e != Delete {
		t.Fatal("a rule never covers a second statement")
	}
}

// AC-38
func TestTouchesDBCredentials(t *testing.T) {
	for _, q := range []string{"SELECT * FROM pg_authid", "select rolpassword from PG_SHADOW", "SELECT * FROM mysql.user",
		"SELECT * FROM `mysql`.`user`", "SELECT * FROM sys.sql_logins", "SELECT * FROM [sys].[credentials]", `SELECT * FROM "pg_authid"`,
		"SELECT * FROM mysql.global_priv", "SELECT * FROM pg_user_mappings", "SELECT pg_read_file('x')",
		"SELECT LOAD_FILE('/etc/x')", "SELECT LOGINPROPERTY('sa','PasswordHash')"} {
		if !TouchesDBCredentials(q) {
			t.Errorf("%q must touch credentials", q)
		}
	}
	for _, q := range []string{"SELECT * FROM users", "SELECT * FROM mysql_users", "SELECT user FROM t"} {
		if TouchesDBCredentials(q) {
			t.Errorf("%q must not", q)
		}
	}
}

func TestReturnsRows(t *testing.T) {
	for q, want := range map[string]bool{
		"SELECT 1": true, "with x as (select 1) select * from x": true, "SHOW TABLES": true, "EXEC sp_who": true,
		"INSERT INTO t VALUES (1) RETURNING id": true, "INSERT INTO t OUTPUT inserted.id VALUES (1)": true,
		"INSERT INTO t VALUES (1)": false, "UPDATE t SET a = 1": false, "DELETE FROM t": false,
	} {
		if got := ReturnsRows(EngineMySQL, q); got != want {
			t.Errorf("%q = %v", q, got)
		}
	}
}

// Never panics, on any engine.
func FuzzClassifySQL(f *testing.F) {
	for _, s := range []string{"SELECT 1", "SELECT 1; DROP TABLE t", "'", "/*", "$a$", "-- x\n;", "/*! x */", "[a]]", "/* /* */"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		for _, en := range []string{EnginePostgres, EngineMySQL, EngineSQLServer} {
			_, _ = ClassifySQL(en, q, nil)
			_ = ReturnsRows(en, q)
		}
	})
}
