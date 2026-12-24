package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// Reserved vault names for database and WinRM logins (AC-52).
const (
	DBPasswordName    = "DB_PASSWORD"
	DBClientCertName  = "DB_CLIENT_CERT"
	DBClientKeyName   = "DB_CLIENT_KEY"
	WinRMPasswordName = "WINRM_PASSWORD"
)

const (
	defaultSQLTimeout = 30 * time.Second
	maxSQLTimeout     = 5 * time.Minute
	defaultMaxRows    = 100
	maxMaxRows        = 1000
	sqlReadCap        = 1 << 20
)

var defaultDBPort = map[string]string{"postgres": "5432", "mysql": "3306", "sqlserver": "1433"}

// SQLRequest is one sql_query call.
type SQLRequest struct {
	Service, Env string
	Host         string // engine://user@host[:port]/database, for a server not set up yet
	User         string
	Query        string
	Params       []any
	MaxRows      int
	Timeout      time.Duration
	Reason       string // the agent's note for the human; not part of the key
}

// SQLResult is what the agent gets back.
type SQLResult struct {
	Decision     string           `json:"decision"`
	Service      string           `json:"service,omitempty"`
	Env          string           `json:"env,omitempty"`
	Target       string           `json:"target,omitempty"`
	Columns      []string         `json:"columns,omitempty"`
	Rows         []map[string]any `json:"rows,omitempty"`
	RowCount     int              `json:"row_count"`
	RowsHandle   string           `json:"rows_handle,omitempty"`
	RowsAffected *int64           `json:"rows_affected,omitempty"`
	Truncated    bool             `json:"truncated,omitempty"`
	Captured     []string         `json:"captured,omitempty"`
	PendingID    int64            `json:"pending_id,omitempty"`
	Message      string           `json:"message,omitempty"`
	ActivityID   int64            `json:"activity_id,omitempty"`
	Untrusted    bool             `json:"untrusted,omitempty"`
}

// sqlConnector implements Connector over e.sql.
type sqlConnector struct{ run SQLRunner }

func (sqlConnector) Kind() string { return "sql" }

func (sqlConnector) Classify(ep Endpoint, req ConnRequest) (Classification, error) {
	var ro []string
	if s := ep.Config["read_only"]; s != "" {
		ro = strings.Split(s, "\n")
	}
	eff, err := policy.ClassifySQL(ep.Config["engine"], req.Text, ro)
	return Classification{Effect: eff, TouchesCreds: policy.TouchesDBCredentials(req.Text)}, err
}

func (sqlConnector) Secrets(ep Endpoint, _ ConnRequest) []string {
	if ep.Config["login"] == "cert" {
		return []string{DBClientCertName, DBClientKeyName}
	}
	return []string{DBPasswordName}
}

func (c sqlConnector) Execute(ctx context.Context, ep Endpoint, creds map[string]string, req ConnRequest, dial Dialer) (Output, error) {
	cl, _ := c.Classify(ep, req)
	engine := ep.Config["engine"]
	res, err := c.run.Exec(ctx, dbTarget(ep),
		dbexec.Auth{Password: creds[DBPasswordName], ClientCert: creds[DBClientCertName], ClientKey: creds[DBClientKeyName]},
		dial.DialContext, dbexec.Request{Query: req.Text, Args: req.Params, Read: cl.Effect == policy.Read,
			// Postgres always reads rows (dbexec never uses ExecContext there).
			Rows:    engine == "postgres" || policy.ReturnsRows(engine, req.Text),
			MaxRows: req.MaxRows, MaxBytes: sqlReadCap, Timeout: req.Timeout})
	return Output{Columns: res.Columns, Rows: res.Rows, RowsAffected: res.RowsAffected, Truncated: res.Truncated}, err
}

func dbEndpoint(service, env string, db *store.DBEndpoint) Endpoint {
	return Endpoint{Service: service, Env: env, Addr: db.Addr, User: db.User, Config: map[string]string{
		"engine": db.Engine, "database": db.Database, "login": db.Login, "tls": db.TLS, "cert_pin": db.CertPin, "ca": db.CA,
		"read_only": strings.Join(db.ReadOnly, "\n")}}
}

func dbTarget(ep Endpoint) dbexec.Target {
	return dbexec.Target{Engine: ep.Config["engine"], Addr: ep.Addr, Database: ep.Config["database"], User: ep.User, Login: ep.Config["login"],
		TLS: dbexec.TLS{Mode: ep.Config["tls"], Pin: ep.Config["cert_pin"], CA: ep.Config["ca"]}}
}

func dbLabel(db *store.DBEndpoint) string {
	return db.Engine + "://" + db.User + "@" + db.Addr + "/" + db.Database
}

// SQLQuery runs one query for the agent through the shared pipeline.
func (e *Engine) SQLQuery(ctx context.Context, r SQLRequest) (*SQLResult, error) {
	if secretRef.MatchString(r.Query) {
		return nil, errors.New("secret references are only allowed in params, not in query (the database would log them)")
	}
	if strings.TrimSpace(r.Query) == "" {
		return nil, policy.ErrEmptyQuery
	}
	if r.Timeout <= 0 {
		r.Timeout = defaultSQLTimeout
	}
	r.Timeout = min(r.Timeout, maxSQLTimeout)
	if r.MaxRows <= 0 {
		r.MaxRows = defaultMaxRows
	}
	r.MaxRows = min(r.MaxRows, maxMaxRows)
	orig := r
	hint, err := e.resolveSQLTarget(&r)
	if err != nil {
		return nil, err
	}
	env, ok := e.store.GetEnv(r.Service, r.Env)
	dialect := hint.Engine
	if ok && env.DB != nil {
		dialect = env.DB.Engine
	}
	if dialect == "" {
		dialect = policy.EnginePostgres
	}
	if _, err := policy.ClassifySQL(dialect, r.Query, nil); errors.Is(err, policy.ErrEmptyQuery) {
		return nil, err // only comments, in this engine's syntax (AC-33): before any setup or connection
	}
	if !ok || env.DB == nil {
		need := Need{Kind: "sql", Service: r.Service, Env: r.Env, Host: hint.Addr, Engine: hint.Engine, Database: hint.Database, User: r.User, Code: e.sqlCode(r)}
		ready := func() bool {
			nr := orig
			if _, err := e.resolveSQLTarget(&nr); err != nil {
				return false
			}
			en, ok := e.store.GetEnv(nr.Service, nr.Env)
			if ok && en.DB != nil {
				r.Service, r.Env = nr.Service, nr.Env
			}
			return ok && en.DB != nil
		}
		notReady := fmt.Sprintf("%s/%s is not set up yet. Teapot opened its window for the user to add this database login (server, user, password, TLS). "+
			"Tell the user, and call again with the same arguments once they've saved it.", r.Service, r.Env)
		if s := e.gateSetup(ctx, need, "database "+r.User+"@"+hint.Addr, ready, notReady); s != nil {
			return e.sqlLog(r, "", &SQLResult{Decision: s.Decision, Message: s.Message}), nil
		}
		env, _ = e.store.GetEnv(r.Service, r.Env)
	}
	db := env.DB
	target := dbLabel(db)
	cr := e.runConnector(ctx, sqlConnector{run: e.sql}, connCall{
		Endpoint: dbEndpoint(r.Service, r.Env, db), Env: env, Via: db.Via, DefPort: defaultDBPort[db.Engine],
		Req:  ConnRequest{Text: r.Query, Params: r.Params, Timeout: r.Timeout, MaxRows: r.MaxRows},
		Code: e.sqlCode(r), Target: target, What: "query", Request: e.sqlRequestText(r), Reason: r.Reason,
	})
	if cr.Fatal != nil {
		return nil, cr.Fatal
	}
	res := &SQLResult{Decision: "allow", Target: target}
	if cr.Stop != nil {
		res.Decision, res.Message, res.PendingID = cr.Stop.Decision, cr.Stop.Message, cr.Stop.PendingID
		return e.sqlLog(r, target, res), nil
	}
	res.Captured, res.Truncated, res.RowsAffected = cr.Captured, cr.Out.Truncated, cr.Out.RowsAffected
	e.sqlRows(res, cr.Out)
	if cr.Err != nil {
		res.Message = e.sqlErrMsg(cr, r)
	}
	if res.RowsHandle != "" {
		res.Message = joinMsg(res.Message, "more rows than shown — read the full JSON array with result_read")
	}
	if len(res.Captured) > 0 {
		res.Message = joinMsg(res.Message, fmt.Sprintf("stored %v as secrets (masked in rows)", res.Captured))
	}
	res.Untrusted = true
	return e.sqlLog(r, target, res), nil
}

func (e *Engine) sqlErrMsg(cr connResult, r SQLRequest) string {
	var he *hopError
	var ce *dbexec.ConnError
	switch {
	case errors.Is(cr.Err, dbexec.ErrTimedOut):
		msg := fmt.Sprintf("timed out after %ds", int(r.Timeout/time.Second))
		if cr.Effect != policy.Read {
			msg += " — outcome unknown, check before retrying"
		}
		return msg
	case errors.As(cr.Err, &he):
		return hopFailMsg(cr.ErrMsg, he)
	case errors.As(cr.Err, &ce):
		msg := "connection failed: " + cr.ErrMsg
		if errors.Is(cr.Err, dbexec.ErrCertChanged) {
			msg += " — the server's certificate CHANGED (possible man-in-the-middle). Do not retry; tell the user to verify the server and set it up again in the Teapot window."
		}
		return msg
	}
	return "sql error: " + cr.ErrMsg
}

// sqlRows turns masked rows into objects (duplicate names get _2, _3…) and pages them.
func (e *Engine) sqlRows(res *SQLResult, out Output) {
	cols := make([]string, len(out.Columns))
	seen := map[string]int{}
	for i, c := range out.Columns {
		seen[c]++
		cols[i] = c
		if n := seen[c]; n > 1 {
			cols[i] = fmt.Sprintf("%s_%d", c, n)
		}
	}
	res.Columns = cols
	objs := make([]map[string]any, 0, len(out.Rows))
	for _, row := range out.Rows {
		o := make(map[string]any, len(cols))
		for i, c := range cols {
			if i < len(row) {
				o[c] = row[i]
			}
		}
		objs = append(objs, o)
	}
	res.RowCount = len(objs)
	full, _ := json.Marshal(objs)
	if len(full) <= e.maxPreview {
		res.Rows = objs
		e.remember(string(full))
		return
	}
	defer func() { shown, _ := json.Marshal(res.Rows); e.remember(string(shown)) }()
	size := 2
	for _, o := range objs {
		b, _ := json.Marshal(o)
		if size+len(b)+1 > e.maxPreview {
			break
		}
		size += len(b) + 1
		res.Rows = append(res.Rows, o)
	}
	res.RowsHandle = e.stash(string(full))
}

// sqlCode is the approval/activity key: the exact query and parameters in
// template form, masked.
func (e *Engine) sqlCode(r SQLRequest) string {
	c := "sql: " + r.Query
	if len(r.Params) > 0 {
		b, _ := json.Marshal(r.Params)
		c += " params " + string(b)
	}
	return e.red.Mask(c)
}

// sqlRequestText is the query and its parameters (template form) for the approval card.
func (e *Engine) sqlRequestText(r SQLRequest) string {
	c := r.Query
	if len(r.Params) > 0 {
		b, _ := json.MarshalIndent(r.Params, "", "  ")
		c += "\n--- params ---\n" + string(b)
	}
	return e.red.Mask(c)
}

func (e *Engine) sqlLog(r SQLRequest, target string, res *SQLResult) *SQLResult {
	res.Service, res.Env = r.Service, r.Env
	body, _ := json.Marshal(res.Rows)
	resp := string(body)
	if len(resp) > e.maxPreview {
		resp = resp[:runeCut(resp, e.maxPreview)]
	}
	failed := strings.HasPrefix(res.Message, "sql error") || strings.HasPrefix(res.Message, "connection failed") || strings.HasPrefix(res.Message, "timed out")
	id, _ := e.store.AppendActivity(store.Activity{Code: e.sqlCode(r), Service: r.Service, Env: r.Env, Method: "SQL",
		URL: "sql://" + target, ReqBody: e.sqlCode(r), Decision: res.Decision,
		Success: res.Decision == "allow" && !failed, RespBody: resp, At: e.now()})
	res.ActivityID = id
	e.auditRec("sql_query", r.Service, r.Env, audit.Agent, res.Decision, e.sqlCode(r)+" @ "+target)
	return res
}

// resolveSQLTarget fills Service/Env like resolveSSHTarget: by host URL, then by
// user among the service's database logins. hint prefills a setup form.
func (e *Engine) resolveSQLTarget(r *SQLRequest) (hint store.DBEndpoint, err error) {
	if r.Host != "" {
		u, err := ParseDBURL(r.Host)
		if err != nil {
			return hint, err
		}
		if u.Password != "" {
			return hint, errors.New("don't put a password in host — Teapot asks the user for it")
		}
		hint = store.DBEndpoint{Engine: u.Engine, Addr: net.JoinHostPort(u.Host, strconv.Itoa(u.Port)), Database: u.Database}
		if r.User == "" {
			r.User = u.User
		}
		if r.Service == "" {
			r.Service = u.Host
			for _, s := range e.store.ListServices() {
				for _, en := range s.Envs {
					if en.DB != nil && en.DB.Engine == hint.Engine && sameAddr(en.DB.Addr, hint.Addr) && en.DB.Database == hint.Database {
						r.Service = s.Name
					}
				}
			}
		}
	}
	if r.Service == "" {
		return hint, errors.New("give service (from list_services), or host as engine://user@host[:port]/database")
	}
	var roles []string
	only := ""
	if s, ok := e.store.GetService(r.Service); ok {
		for _, name := range store.EnvNames(s) {
			en := s.Envs[name]
			if en.DB == nil {
				continue
			}
			if hint.Addr == "" {
				hint = store.DBEndpoint{Engine: en.DB.Engine, Addr: en.DB.Addr, Database: en.DB.Database}
			}
			if r.Env == "" && r.User != "" && en.DB.User == r.User {
				r.Env = name
			}
			roles = append(roles, en.DB.User+" (env "+name+")")
			only = name
		}
	}
	switch {
	case r.Env != "":
	case r.User != "":
		r.Env = e.envNameFor(r.Service, "sql", r.User)
	case len(roles) == 1:
		r.Env = only
	case len(roles) > 1:
		return hint, fmt.Errorf("%s has several database logins: %s — pass user (or env)", r.Service, strings.Join(roles, ", "))
	default:
		return hint, errors.New("pass user: the database login to use")
	}
	return hint, nil
}

// envKind is the kind of login an env holds ("" for an API environment).
func envKind(en store.Env) string {
	switch {
	case en.SSH != nil:
		return KindSSH
	case en.WinRM != nil:
		return KindWinRM
	case en.DB != nil:
		return KindSQL
	}
	return ""
}

// envNameFor names a new env for a login of kind: the user name, or
// "<kind>:<user>" when that name is already another kind's env (spec §1, AC-50).
// Env names can't hold "\", so DOMAIN\user becomes DOMAIN.user (calls still
// match on the endpoint's User).
func (e *Engine) envNameFor(service, kind, user string) string {
	user = strings.ReplaceAll(user, `\`, ".")
	s, ok := e.store.GetService(service)
	if !ok {
		return user
	}
	en, ok := s.Envs[user]
	if !ok || envKind(en) == kind || (envKind(en) == "" && len(en.Hosts) == 0) {
		return user
	}
	return kind + ":" + user
}
