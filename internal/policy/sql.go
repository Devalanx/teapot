package policy

import (
	"errors"
	"regexp"
	"strings"
)

// SQL engines. They differ in comment and quote syntax.
const (
	EnginePostgres  = "postgres"
	EngineMySQL     = "mysql"
	EngineSQLServer = "sqlserver"
)

// ErrEmptyQuery: nothing but whitespace and comments.
var ErrEmptyQuery = errors.New("query is required")

var (
	dollarTag   = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_]*)?\$`)
	leadWord    = regexp.MustCompile(`^[A-Z]+`)
	deleteWord  = regexp.MustCompile(`\b(DELETE|DROP|TRUNCATE)\b`)
	selectWrite = regexp.MustCompile(`\b(INSERT|UPDATE|MERGE|INTO|ALTER|CREATE|GRANT|REVOKE|EXEC|EXECUTE|CALL|COPY)\b`)
	analyze     = regexp.MustCompile(`\bANALY[SZ]E\b`)
	rowsWord    = regexp.MustCompile(`\b(RETURNING|OUTPUT)\b`)
	// Code whose effect hides in a string or a stored body: dynamic SQL,
	// anonymous blocks, routine definitions, remote queries, server files.
	dynamicSQL = regexp.MustCompile(`^DO\b|\b(EXEC|EXECUTE|SP_EXECUTESQL|PREPARE|CALL|OPENQUERY|OPENROWSET|OPENDATASOURCE|` +
		`DBLINK\w*|LO_EXPORT|LO_IMPORT|LO_UNLINK)\b|\bCOPY\b.*\bPROGRAM\b|` +
		`\b(CREATE|ALTER)\b[^(]*?\b(FUNCTION|PROCEDURE|PROC|TRIGGER|RULE|EVENT)\b`)
	// Postgres functions that act on the server even inside a read-only transaction.
	sideEffectFn = regexp.MustCompile(`\b(PG_TERMINATE_BACKEND|PG_CANCEL_BACKEND|PG_RELOAD_CONF|PG_PROMOTE|SET_CONFIG|` +
		`PG_(TRY_)?ADVISORY_\w+|PG_ROTATE_LOGFILE\w*|PG_SWITCH_WAL|PG_SWITCH_XLOG|PG_CREATE_RESTORE_POINT|` +
		`PG_LOG_BACKEND_MEMORY_CONTEXTS|PG_\w*REPLICATION_SLOT\w*|NEXTVAL|SETVAL)\b`)
	// SQL Server runs a batch without ";", so a statement keyword inside a
	// SELECT starts another statement. These are the destructive ones.
	tsqlDelete = regexp.MustCompile(`\b(SHUTDOWN|KILL|RESTORE|ALTER|DENY|REVOKE)\b`)
	tsqlWord   = regexp.MustCompile(`[A-Z_@#][A-Z0-9_@#$]*`)
	dbCred     = regexp.MustCompile(`(?i)\b(pg_authid|pg_shadow|pg_user(_mappings?)?|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_get|` +
		`(query|cursor|table|schema|database)_to_xml\w*|openrowset|opendatasource|bulk|load_file|loginproperty|` +
		`mysql\s*\.\s*(user|global_priv)|sys\s*\.\s*sql_logins|sys\s*\.\s*credentials)\b|\bU&`)
	sqlComment = regexp.MustCompile(`(?s)/\*.*?\*/|--[^\n]*|#[^\n]*`)
)

// tsqlStatementWord: SQL Server reserved keywords outside the query
// vocabulary (SELECT, FROM, JOIN, CASE, OVER, …), plus non-reserved words that
// start a statement. Reserved words can't be bare identifiers, so one of these
// in a SELECT means another statement in the batch.
var tsqlStatementWord = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`ADD ALTER AUTHORIZATION BACKUP BEGIN BREAK BROWSE BULK CASCADE CHECK CHECKPOINT CLOSE
		CLUSTERED COLUMN COMMIT COMPUTE CONSTRAINT CONTINUE CREATE CURSOR DATABASE DBCC DEALLOCATE DECLARE DEFAULT
		DELETE DENY DISK DISTRIBUTED DOUBLE DROP DUMP ERRLVL EXEC EXECUTE EXIT EXTERNAL FILE FILLFACTOR FOREIGN
		FUNCTION GOTO GRANT IDENTITY IDENTITY_INSERT IDENTITYCOL IF INDEX INSERT INTO KEY KILL LINENO LOAD MERGE
		NATIONAL NOCHECK NONCLUSTERED OF OFF OFFSETS OPEN OPENDATASOURCE OPENQUERY OPENROWSET OPENXML PLAN PRECISION
		PRIMARY PRINT PROC PROCEDURE PUBLIC RAISERROR READ READTEXT RECONFIGURE REFERENCES REPLICATION RESTORE
		RESTRICT RETURN REVERT REVOKE ROLLBACK ROWCOUNT ROWGUIDCOL RULE SAVE SCHEMA SECURITYAUDIT
		SEMANTICKEYPHRASETABLE SEMANTICSIMILARITYDETAILSTABLE SEMANTICSIMILARITYTABLE SET SETUSER SHUTDOWN
		STATISTICS TABLE TEXTSIZE TO TRAN TRANSACTION TRIGGER TRUNCATE TSEQUAL UNIQUE UPDATE UPDATETEXT USE
		VARYING VIEW WAITFOR WHILE WRITETEXT
		RECEIVE SEND GET MOVE THROW ENABLE DISABLE SP_EXECUTESQL`) {
		tsqlStatementWord[w] = true
	}
}

func identChar(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= 0x80
}

// sqlStatements removes comments, replaces each string literal with an empty
// one and splits on ; outside quotes. Quoted identifiers are kept (bracketed
// ones as [x]). ok is false when the text can't be read with certainty: a quote
// or comment that never ends, or a backslash in a Postgres string (E-string
// escapes make its end depend on server settings).
func sqlStatements(engine, q string) (stmts []string, ok bool) {
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(q); {
		c := q[i]
		next := byte(0)
		if i+1 < len(q) {
			next = q[i+1]
		}
		switch {
		case c == '-' && next == '-' && (engine != EngineMySQL || i+2 >= len(q) || q[i+2] <= ' '),
			c == '#' && engine == EngineMySQL:
			if j := strings.IndexByte(q[i:], '\n'); j >= 0 {
				i += j
			} else {
				i = len(q)
			}
			cur.WriteByte(' ')
		case c == '/' && next == '*':
			if i+2 < len(q) && (q[i+2] == '!' || q[i+2] == '+') { // MySQL runs /*! … */; hints shift quoting
				return nil, false
			}
			j, ok := commentEnd(engine, q, i)
			if !ok {
				return nil, false
			}
			i = j
			cur.WriteByte(' ')
		case c == '\'':
			j, ok := quoteEnd(engine, q, i)
			if !ok || (engine == EnginePostgres && strings.IndexByte(q[i:j], '\\') >= 0) {
				return nil, false
			}
			cur.WriteString("''")
			i = j
		case c == '"' || (c == '`' && engine == EngineMySQL):
			j, ok := quoteEnd(engine, q, i)
			if !ok {
				return nil, false
			}
			if engine == EngineMySQL && c == '"' { // a string in MySQL's default mode
				cur.WriteString("''")
			} else {
				cur.WriteString(q[i:j])
			}
			i = j
		case c == '[' && engine == EngineSQLServer:
			j := i + 1
			for ; j < len(q); j++ {
				if q[j] == ']' {
					if j+1 < len(q) && q[j+1] == ']' { // ]] is an escaped ]
						j++
						continue
					}
					break
				}
			}
			if j >= len(q) {
				return nil, false
			}
			cur.WriteString("[x]")
			i = j + 1
		case c == '$' && engine == EnginePostgres && (i == 0 || !identChar(q[i-1])) && dollarTag.MatchString(q[i:]):
			tag := dollarTag.FindString(q[i:])
			j := strings.Index(q[i+len(tag):], tag)
			if j < 0 {
				return nil, false
			}
			cur.WriteString("''")
			i += len(tag) + j + len(tag)
		case c == ';':
			flush()
			i++
		default:
			cur.WriteByte(c)
			i++
		}
	}
	flush()
	return stmts, true
}

// commentEnd returns the index just past the block comment starting at q[i].
// Postgres and SQL Server nest block comments; MySQL does not.
func commentEnd(engine, q string, i int) (int, bool) {
	depth := 0
	for j := i; j+1 < len(q); j++ {
		switch {
		case q[j] == '/' && q[j+1] == '*' && (depth == 0 || engine != EngineMySQL):
			depth++
			j++
		case q[j] == '*' && q[j+1] == '/':
			depth--
			j++
			if depth == 0 {
				return j + 1, true
			}
		}
	}
	return 0, false
}

// quoteEnd returns the index just past the quote starting at q[i]. A doubled
// quote is an escaped quote; MySQL also escapes with a backslash in strings.
func quoteEnd(engine, q string, i int) (int, bool) {
	quote := q[i]
	for j := i + 1; j < len(q); j++ {
		switch {
		case engine == EngineMySQL && quote != '`' && q[j] == '\\':
			j++
		case q[j] == quote && j+1 < len(q) && q[j+1] == quote:
			j++
		case q[j] == quote:
			return j + 1, true
		}
	}
	return 0, false
}

func norm(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), " ")) }

func classifyStmt(engine, s string, readOnly []string) Effect {
	u := norm(s)
	if deleteWord.MatchString(u) { // anywhere: CTEs, MERGE … DELETE, T-SQL batches
		return Delete
	}
	if engine == EngineSQLServer && tsqlDelete.MatchString(u) {
		return Delete
	}
	for _, ro := range readOnly {
		if p := norm(ro); p != "" && (u == p || strings.HasPrefix(u, p+" ") || strings.HasPrefix(u, p+"(")) {
			if dynamicSQL.MatchString(u[len(p):]) {
				return Delete
			}
			return Read
		}
	}
	if dynamicSQL.MatchString(u) {
		return Delete
	}
	lead := leadWord.FindString(u)
	if engine == EngineSQLServer { // no read-only transaction: only a plain query reads
		if (lead == "SELECT" || lead == "WITH") && tsqlPlainQuery(u) && !sideEffectFn.MatchString(u) {
			return Read
		}
		return Write
	}
	switch lead {
	case "SELECT", "WITH":
		if selectWrite.MatchString(u) || sideEffectFn.MatchString(u) {
			return Write
		}
		return Read
	case "SHOW":
		return Read
	case "EXPLAIN", "DESCRIBE", "DESC": // ANALYZE runs the statement
		if analyze.MatchString(u) || sideEffectFn.MatchString(u) {
			return Write
		}
		return Read
	}
	return Write
}

// tsqlPlainQuery: no word of u starts or belongs to another statement.
func tsqlPlainQuery(u string) bool {
	for _, w := range tsqlWord.FindAllString(u, -1) {
		if tsqlStatementWord[w] {
			return false
		}
	}
	return true
}

// ClassifySQL classifies a query for policy.Decide. Unknown statements are
// Write. Several statements are a Write, or a Delete if any of them is (spec
// AC-33). Text that can't be read with certainty is a Delete, so it asks.
// readOnly lists extra leading words that make a single statement a Read.
func ClassifySQL(engine, q string, readOnly []string) (Effect, error) {
	stmts, ok := sqlStatements(engine, q)
	if !ok {
		return Delete, nil
	}
	switch len(stmts) {
	case 0:
		return Write, ErrEmptyQuery
	case 1:
		return classifyStmt(engine, stmts[0], readOnly), nil
	}
	eff := Write
	for _, s := range stmts {
		if classifyStmt(engine, s, nil) == Delete {
			eff = Delete
		}
	}
	return eff, nil
}

// ReturnsRows reports whether the query should run with QueryContext (it can
// return rows) rather than ExecContext (rows affected).
func ReturnsRows(engine, q string) bool {
	stmts, ok := sqlStatements(engine, q)
	if !ok || len(stmts) == 0 {
		return true
	}
	u := norm(stmts[0])
	switch leadWord.FindString(u) {
	case "SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "EXEC", "EXECUTE", "CALL", "VALUES", "TABLE":
		return true
	}
	return rowsWord.MatchString(u)
}

// TouchesDBCredentials: the query names a table or function that holds logins,
// password hashes or server files, or builds a query from strings (query_to_xml)
// or Unicode-escaped names (U&"…") that could hide one. Such queries ask below
// Full (AC-38). Name-based, best effort; checked with and without comments.
func TouchesDBCredentials(q string) bool {
	unquote := strings.NewReplacer(`"`, "", "`", "", "[", "", "]", "")
	return dbCred.MatchString(unquote.Replace(q)) || dbCred.MatchString(unquote.Replace(sqlComment.ReplaceAllString(q, "")))
}
