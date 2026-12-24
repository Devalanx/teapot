// Package hardened is Teapot's hardened mode (PLAN_PHASE6 E, Linux + systemd): the
// broker runs as its own system user `teapot` (`teapot daemon`), so the human's
// processes — and the agent among them — can't read the vault or mint console
// sessions. The agent reaches it through `teapot mcp`, which becomes a byte-for-byte
// stdio↔unix-socket proxy; the socket only accepts the configured human (and root),
// checked with SO_PEERCRED.
package hardened

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

// Fixed locations. The binary and the config are root-owned so neither the human
// nor the agent can swap what the daemon runs or whom it trusts.
const (
	ConfigPath = "/etc/teapot/hardened.json"
	DataDir    = "/var/lib/teapot"
	BinPath    = "/usr/local/lib/teapot/teapot"
	UnitName   = "teapot.service"
	UnitPath   = "/etc/systemd/system/" + UnitName
	User       = "teapot"
	// DefaultSocket is where the daemon serves MCP; the event stream sits next to it.
	DefaultSocket = "/run/teapot/teapot.sock"
	// DefaultConsole: port 418 ("I'm a teapot") is privileged, so while the daemon
	// is down no unprivileged process can bind it and pose as the login page.
	DefaultConsole = "127.0.0.1:418"
)

// Config is /etc/teapot/hardened.json.
type Config struct {
	Socket     string `json:"socket"`
	AllowedUID uint32 `json:"allowed_uid"` // the human allowed on the sockets (root always is)
	DaemonUID  uint32 `json:"daemon_uid"`  // the teapot user: the console must be served by it
	Console    string `json:"console"`     // loopback host:port of the console
}

// EventsSocket is the side channel streaming needs to the proxy (JSON lines).
func (c Config) EventsSocket() string { return filepath.Join(filepath.Dir(c.Socket), "events.sock") }

// ConsoleURL is the console's login page.
func (c Config) ConsoleURL() string { return "http://" + c.Console + "/" }

// Validate rejects a config the daemon must not run with.
func (c Config) Validate() error {
	if !filepath.IsAbs(c.Socket) {
		return fmt.Errorf("socket %q must be an absolute path", c.Socket)
	}
	host, port, err := net.SplitHostPort(c.Console)
	if err != nil {
		return fmt.Errorf("console %q: %w", c.Console, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("console %q must be a loopback IP", c.Console)
	}
	if p, err := strconv.Atoi(port); err != nil || p <= 0 || p > 65535 {
		return fmt.Errorf("console %q: bad port", c.Console)
	}
	if c.AllowedUID == 0 {
		return errors.New("allowed_uid must be the human's uid, not root")
	}
	return nil
}

// Marshal renders the config file.
func (c Config) Marshal() []byte {
	b, _ := json.MarshalIndent(c, "", "  ")
	return append(b, '\n')
}

// Load reads and validates the config at path.
func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// Enabled reports whether hardened mode is configured on this machine.
func Enabled() bool {
	_, err := os.Stat(ConfigPath)
	return err == nil
}
