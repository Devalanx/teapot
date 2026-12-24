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
		{EngineSQLServer, "SELECT 1 EXEC xp_cmdshell 'dir'", Delete},
		{EnginePostgres, "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", Delete},
		{EnginePostgres, "EXPLAIN ANALYZE DELETE FROM t", Delete},
		{EnginePostgres, "SELECT a$b FROM t", Read},
		{EnginePostgres, "SELECT 'drop table'", Read},
		{EnginePostgres, "CALL p()", Delete},
		{EngineSQLServer, "EXEC sp_who", Delete},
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
	if e, _ := ClassifySQL(EnginePostgres, "CALL report_dailyx()", []string{"CALL report_daily"}); e != Delete {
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

// Holes that skipped approval: SQL Server batches, server-side functions,
// dynamic SQL, MySQL version comments, EXPLAIN/DESCRIBE ANALYZE.
func TestClassifySQLHoles(t *testing.T) {
	cases := []struct {
		engine, q string
		want      Effect
	}{
		// SQL Server: no read-only transaction, batches without ";".
		{EngineSQLServer, "SELECT 1 SHUTDOWN WITH NOWAIT", Delete},
		{EngineSQLServer, "SELECT 1 KILL 57", Delete},
		{EngineSQLServer, "SELECT 1 RESTORE DATABASE prod FROM DISK='x' WITH REPLACE", Delete},
		{EngineSQLServer, "SELECT 1 DENY SELECT ON t TO u", Delete},
		{EngineSQLServer, "SELECT 1 RECONFIGURE", Write},
		{EngineSQLServer, "SELECT 1 RECEIVE * FROM q", Write},
		{EngineSQLServer, "SELECT * FROM OPENQUERY(lnk,'DELETE FROM t')", Delete},
		{EngineSQLServer, "SELECT 1 UPDATETEXT t.c @p 0 NULL 'x'", Write},
		{EngineSQLServer, "SELECT 1 WRITETEXT t.c @p 'x'", Write},
		{EngineSQLServer, "SELECT 1 SET @a = 1", Write},
		{EngineSQLServer, "SELECT 1 WAITFOR DELAY '00:01'", Write},
		{EngineSQLServer, "SELECT TOP 10 a, COUNT(*) AS n FROM t WITH (NOLOCK) LEFT JOIN u ON t.id = u.id WHERE a IS NOT NULL GROUP BY a ORDER BY n DESC", Read},
		{EngineSQLServer, "WITH x AS (SELECT 1 AS a) SELECT a FROM x UNION ALL SELECT 2 ORDER BY a OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY", Read},
		{EngineSQLServer, "SELECT CASE WHEN a BETWEEN 1 AND 2 THEN 'x' ELSE 'y' END, ROW_NUMBER() OVER (PARTITION BY b ORDER BY c) FROM t CROSS APPLY f(t.a)", Read},
		// Postgres functions with side effects inside a read-only transaction.
		{EnginePostgres, "SELECT pg_terminate_backend(123)", Write},
		{EnginePostgres, "SELECT pg_cancel_backend(123)", Write},
		{EnginePostgres, "SELECT pg_reload_conf()", Write},
		{EnginePostgres, "SELECT pg_promote()", Write},
		{EnginePostgres, "SELECT set_config('a.b', 'c', false)", Write},
		{EnginePostgres, "SELECT pg_advisory_lock(1)", Write},
		{EnginePostgres, "SELECT pg_try_advisory_xact_lock(1)", Write},
		{EnginePostgres, "SELECT pg_rotate_logfile()", Write},
		{EnginePostgres, "SELECT pg_switch_wal()", Write},
		{EnginePostgres, "SELECT pg_create_restore_point('x')", Write},
		{EnginePostgres, "SELECT dblink_exec('host=x', 'DROP TABLE t')", Delete},
		{EnginePostgres, "SELECT * FROM dblink('host=x', 'SELECT 1') AS t(a int)", Delete},
		{EnginePostgres, "SELECT lo_export(1, '/tmp/x')", Delete},
		{EnginePostgres, "SELECT lo_import('/etc/passwd')", Delete},
		{EnginePostgres, "COPY t TO PROGRAM 'rm -rf /'", Delete},
		// Dynamic SQL and stored code.
		{EnginePostgres, "DO $$BEGIN DROP TABLE t; END$$", Delete},
		{EngineSQLServer, "EXEC('DROP TABLE t')", Delete},
		{EngineSQLServer, "EXEC sp_executesql N'DELETE FROM t'", Delete},
		{EngineSQLServer, "sp_executesql N'DELETE FROM t'", Delete},
		{EngineMySQL, "PREPARE s FROM 'DROP TABLE t'", Delete},
		{EngineMySQL, "EXECUTE s", Delete},
		{EngineMySQL, "CALL p()", Delete},
		{EnginePostgres, "CREATE OR REPLACE FUNCTION f() RETURNS int AS $$ DELETE FROM t RETURNING 1 $$ LANGUAGE sql", Delete},
		{EnginePostgres, "CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", Delete},
		{EnginePostgres, "CREATE RULE r AS ON INSERT TO t DO INSTEAD NOTHING", Delete},
		{EngineMySQL, "CREATE PROCEDURE p() BEGIN END", Delete},
		{EnginePostgres, "INSERT INTO t VALUES (1) ON CONFLICT DO NOTHING", Write},
		{EnginePostgres, "CREATE TABLE rules (a int)", Write},
		// MySQL version comments and optimizer hints can't be read.
		{EngineMySQL, "/*!99999 ' */ DELETE FROM users /*' */", Delete},
		{EngineMySQL, "SELECT 1 /*!99999 ' */ INTO OUTFILE '/tmp/x' /*' */", Delete},
		{EngineMySQL, "SELECT /*+ MAX_EXECUTION_TIME(1) */ 1", Delete},
		// EXPLAIN / DESCRIBE ANALYZE run the inner statement.
		{EnginePostgres, "EXPLAIN ANALYSE UPDATE t SET a = 1", Write},
		{EnginePostgres, "EXPLAIN ANALYSE DELETE FROM t", Delete},
		{EngineMySQL, "DESC ANALYZE UPDATE t SET a = 1", Write},
		{EngineMySQL, "DESCRIBE ANALYZE INSERT INTO t VALUES (1)", Write},
		{EngineMySQL, "DESCRIBE ANALYZE DELETE FROM t", Delete},
		{EngineMySQL, "DESCRIBE t", Read},
	}
	for _, c := range cases {
		got, err := ClassifySQL(c.engine, c.q, nil)
		if err != nil || got != c.want {
			t.Errorf("%s %q = %v, %v; want %v", c.engine, c.q, got, err, c.want)
		}
	}
}

// AC-38: names hidden by comments, Unicode escapes or string-built queries.
func TestTouchesDBCredentialsBypass(t *testing.T) {
	for _, q := range []string{
		`SELECT * FROM U&"pg\0061uthid"`, "SELECT * FROM mysql/**/.user", "SELECT * FROM sys/**/.sql_logins",
		"SELECT * FROM sys/* x */./* y */sql_logins", "SELECT * FROM/**/pg_authid",
		"SELECT query_to_xml('select rolpassword from pg_aut'||'hid',true,false,'')",
		"SELECT query_to_xmlschema('x',true,false,'')", "SELECT cursor_to_xml(c,1,false,false,'')", "SELECT table_to_xml('t',true,false,'')",
		`SELECT * FROM OPENROWSET(BULK 'c:\secret', SINGLE_CLOB) AS x`, "SELECT * FROM OPENDATASOURCE('SQLNCLI','x').db.dbo.t",
		"SELECT pg_ls_dir('.')", "SELECT pg_stat_file('postgresql.conf')", "SELECT lo_get(1)", "SELECT pg_read_binary_file('x')",
		"SELECT passwd FROM pg_user", "SELECT * FROM pg_shadow", "SELECT * FROM pg_authid", "SELECT * FROM mysql.user", "SELECT * FROM sys.sql_logins",
	} {
		if !TouchesDBCredentials(q) {
			t.Errorf("%q must touch credentials", q)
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
