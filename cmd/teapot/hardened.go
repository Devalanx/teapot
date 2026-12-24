package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/hardened"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/mcp"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
	"github.com/elitesoft/teapot/internal/web"
)

// Hardened mode (PLAN_PHASE6 E): see internal/hardened.

// dataFiles are what moves between the human's data dir and the daemon's.
var dataFiles = []string{"store.json", "vault.bin", "audit.log"}

func cmdHardened(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: teapot hardened install --user <login> | uninstall [--purge] | status")
	}
	switch args[0] {
	case "install":
		return hardenedInstall(args[1:])
	case "uninstall":
		return hardenedUninstall(args[1:])
	case "status":
		return hardenedStatus()
	}
	return fmt.Errorf("unknown hardened command %q (install|uninstall|status)", args[0])
}

// cmdDaemon is the broker in hardened mode, run by systemd as user teapot. It
// starts locked and has no passphrase source at all: the human unlocks by logging
// in to the console with the passphrase.
func cmdDaemon(args []string) error {
	fs := newFlags("daemon")
	cfgPath := fs.String("config", hardened.ConfigPath, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := hardened.Load(*cfgPath)
	if err != nil {
		return err
	}
	dir := os.Getenv("TEAPOT_DIR")
	if dir == "" {
		dir = hardened.DataDir
		os.Setenv("TEAPOT_DIR", dir) // ssh_copy refuses paths in TEAPOT_DIR
	}
	st, err := store.OpenFile(filepath.Join(dir, "store.json"))
	if err != nil {
		return err
	}
	red := redact.New()
	v := vault.OpenLocked(vault.FilePersister{Path: filepath.Join(dir, "vault.bin")}, red)
	auditKey := func() []byte {
		if v.Locked() {
			return nil
		}
		k, err := v.DeriveKey(auditLabel)
		if err != nil {
			return nil
		}
		return k
	}
	hub := hardened.NewHub()
	e := engine.New(engine.Config{Store: st, Vault: v, Redactor: red, Executor: httpexec.New(), Wait: time.Minute,
		OnNeed: func(n engine.Need) {
			hub.Publish(hardened.Event{Kind: n.Kind, Service: n.Service, Env: n.Env, Detail: web.NeedDetail(n)})
		},
		Audit: audit.OpenFunc(filepath.Join(dir, "audit.log"), auditKey, v)})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if d := idleLock(); d > 0 {
		e.SetIdleLock(d)
		e.StartIdleLock(ctx, max(min(time.Minute, d/4), time.Second))
	}
	url, err := web.NewHardened(e).Start(cfg.Console)
	if err != nil {
		return err
	}
	mcpLn, err := hardened.Listen(cfg.Socket, cfg.AllowedUID)
	if err != nil {
		return err
	}
	evLn, err := hardened.Listen(cfg.EventsSocket(), cfg.AllowedUID)
	if err != nil {
		return err
	}
	go func() { _ = hub.Serve(ctx, evLn) }()
	fmt.Fprintf(os.Stderr, "teapot daemon: locked; MCP on %s for uid %d; log in at %s\n", cfg.Socket, cfg.AllowedUID, url)
	return hardened.ServeMCP(ctx, mcpLn, mcp.NewServer(e))
}

// mcpProxy is `teapot mcp` in hardened mode: stdio ↔ the daemon's socket, byte for
// byte. It never opens a vault. When the daemon reports a need, it opens the
// console's login page (no secret in the URL).
func mcpProxy() error {
	cfg, err := hardened.Load(hardened.ConfigPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var mu sync.Mutex
	opened := map[string]time.Time{} // per request: a new one (an approval) always pops
	go hardened.WatchEvents(ctx, cfg.EventsSocket(), 5*time.Second, func(ev hardened.Event) {
		mu.Lock()
		defer mu.Unlock()
		key := web.FocusFor(ev.Kind, ev.Service, ev.Env, ev.Detail)
		if time.Since(opened[key]) < 8*time.Second {
			return
		}
		if !hardened.ConsoleServedByDaemon(cfg) {
			fmt.Fprintf(os.Stderr, "teapot mcp: %s isn't served by the teapot user — not opening it\n", cfg.Console)
			return
		}
		for k, t := range opened {
			if time.Since(t) > time.Minute {
				delete(opened, k)
			}
		}
		opened[key] = time.Now()
		_ = web.OpenApp(cfg.ConsoleURL() + "#" + key)
	})
	fmt.Fprintln(os.Stderr, "teapot mcp: hardened mode — proxying to", cfg.Socket)
	return hardened.Proxy(ctx, os.Stdin, os.Stdout, cfg.Socket)
}

// ---- install / uninstall / status ----

func step(format string, a ...any) { fmt.Printf("==> "+format+"\n", a...) }

func run(name string, args ...string) error {
	fmt.Printf("    $ %s %s\n", name, strings.Join(args, " "))
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

// preflight: hardened install/uninstall need Linux, systemd and root.
func preflight() error {
	if runtime.GOOS != "linux" {
		return errors.New("hardened mode is Linux only")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("hardened mode needs systemd (no /run/systemd/system)")
	}
	if os.Geteuid() != 0 {
		return errors.New("run it as root: sudo teapot hardened …")
	}
	return nil
}

func lookupIDs(name string) (*user.User, uint32, uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, 0, 0, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return nil, 0, 0, fmt.Errorf("user %s: bad uid/gid", name)
	}
	return u, uint32(uid), uint32(gid), nil
}

func hardenedInstall(args []string) error {
	fs := newFlags("hardened install")
	login := fs.String("user", "", "the login whose agents may use Teapot")
	console := fs.String("console", hardened.DefaultConsole, "loopback host:port of the console")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *login == "" {
		return errors.New("usage: sudo teapot hardened install --user <login>")
	}
	if err := preflight(); err != nil {
		return err
	}
	human, uid, _, err := lookupIDs(*login)
	if err != nil {
		return err
	}
	if uid == 0 {
		return errors.New("--user must be your normal login, not root")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}

	if _, _, _, err := lookupIDs(hardened.User); err != nil {
		step("create system user and group %q", hardened.User)
		if err := run("useradd", "--system", "--user-group", "--home-dir", hardened.DataDir, "--no-create-home", "--shell", "/usr/sbin/nologin", hardened.User); err != nil {
			return err
		}
	} else {
		step("system user %q exists", hardened.User)
	}
	_, tuid, tgid, err := lookupIDs(hardened.User)
	if err != nil {
		return err
	}

	if exe != hardened.BinPath {
		step("install %s → %s (root:root 0755: you can't replace what the daemon runs)", exe, hardened.BinPath)
		if err := installFile(exe, hardened.BinPath, 0o755, 0, 0); err != nil {
			return err
		}
	}

	step("data dir %s (teapot:teapot 0700)", hardened.DataDir)
	if err := os.MkdirAll(hardened.DataDir, 0o700); err != nil {
		return err
	}
	if err := chownMode(hardened.DataDir, tuid, tgid, 0o700); err != nil {
		return err
	}
	if err := offerMove(filepath.Join(human.HomeDir, ".config", "teapot"), uid, tuid, tgid); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(hardened.DataDir, "vault.bin")); os.IsNotExist(err) {
		if err := createVault(tuid, tgid); err != nil {
			return err
		}
	}

	cfg := hardened.Config{Socket: hardened.DefaultSocket, AllowedUID: uid, DaemonUID: tuid, Console: *console}
	if err := cfg.Validate(); err != nil {
		return err
	}
	step("write %s (only uid %d (%s) and root may use the sockets)", hardened.ConfigPath, uid, *login)
	if err := writeRootFile(hardened.ConfigPath, cfg.Marshal()); err != nil {
		return err
	}
	step("write %s and start it", hardened.UnitPath)
	if err := writeRootFile(hardened.UnitPath, []byte(hardened.Unit())); err != nil {
		return err
	}
	for _, c := range [][]string{{"daemon-reload"}, {"enable", hardened.UnitName}, {"restart", hardened.UnitName}} {
		if err := run("systemctl", c...); err != nil {
			return err
		}
	}
	warnPort(cfg.Console)
	fmt.Printf(`
Hardened mode is on.
  - Restart your Claude Code sessions: "teapot mcp" now proxies to %s.
  - Log in at %s with your vault passphrase (after every daemon restart too).
  - SSH keys must be pasted into the console; the daemon can't read ~/.ssh.
  - teapot hardened status shows the state.
`, cfg.Socket, cfg.ConsoleURL())
	return nil
}

// offerMove copies the human's existing Teapot data into the daemon's data dir if
// they say so. It never needs the passphrase: the vault is checked when the human
// logs in. Existing files in the data dir are never overwritten. This runs as root
// on paths an agent can plant, so each file must be a regular file (not a symlink)
// owned by the login user (openUserFile) — never e.g. a link to /etc/shadow.
func offerMove(src string, owner, uid, gid uint32) error {
	var found []string
	for _, f := range dataFiles {
		if _, err := os.Stat(filepath.Join(src, f)); err == nil {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		fmt.Printf("    no existing Teapot data in %s\n", src)
		return nil
	}
	fmt.Printf("    found %s in %s\n    copy it to %s? [y/N] ", strings.Join(found, ", "), src, hardened.DataDir)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		fmt.Println("    not copied")
		return nil
	}
	for _, f := range found {
		dst := filepath.Join(hardened.DataDir, f)
		if _, err := os.Stat(dst); err == nil {
			fmt.Printf("    %s already exists — left alone\n", dst)
			continue
		}
		step("copy %s → %s (teapot:teapot 0600)", filepath.Join(src, f), dst)
		in, err := openUserFile(filepath.Join(src, f), owner)
		if err != nil {
			return err
		}
		err = installFrom(in, dst, 0o600, uid, gid)
		in.Close()
		if err != nil {
			return err
		}
	}
	fmt.Printf("    once you've logged in to the console and see your services, delete the old copy\n    (%s): your agents can still read it.\n", src)
	return nil
}

// createVault makes a new, empty vault in the data dir with a passphrase typed
// twice at this terminal. The daemon never creates one: otherwise whoever logged
// in first (an agent, say) would pick the passphrase.
func createVault(uid, gid uint32) error {
	path := filepath.Join(hardened.DataDir, "vault.bin")
	step("create an empty vault %s (teapot:teapot 0600)", path)
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return errors.New("no vault to copy: run the install in a terminal to choose the vault passphrase")
	}
	pass, err := readHidden("    New vault passphrase: ")
	if err != nil {
		return err
	}
	if len(pass) < 12 {
		return errors.New("use at least 12 characters")
	}
	again, err := readHidden("    Again: ")
	if err != nil {
		return err
	}
	if again != pass {
		return errors.New("the passphrases differ")
	}
	if _, err := vault.Open(vault.FilePersister{Path: path}, pass, nil); err != nil {
		return err
	}
	return chownMode(path, uid, gid, 0o600)
}

// installFile copies src to dst (temp file + rename) with mode and owner.
func installFile(src, dst string, mode os.FileMode, uid, gid uint32) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return installFrom(in, dst, mode, uid, gid)
}

func installFrom(in io.Reader, dst string, mode os.FileMode, uid, gid uint32) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := chownMode(tmp, uid, gid, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func chownMode(path string, uid, gid uint32, mode os.FileMode) error {
	if err := os.Chown(path, int(uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// writeRootFile writes a root-owned 0644 file (its folder root-owned 0755).
func writeRootFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := chownMode(tmp, 0, 0, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// warnPort: an unprivileged console port could be taken by any process while the
// daemon is down (the proxy then refuses to open it, but say so now).
func warnPort(console string) {
	_, p, _ := net.SplitHostPort(console)
	port, _ := strconv.Atoi(p)
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
	if err != nil {
		return
	}
	if start, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && port >= start {
		fmt.Printf("    warning: console port %d is not privileged here (unprivileged ports start at %d)\n", port, start)
	}
}

func hardenedUninstall(args []string) error {
	fs := newFlags("hardened uninstall")
	purge := fs.Bool("purge", false, "also delete "+hardened.DataDir+" and the teapot user")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := preflight(); err != nil {
		return err
	}
	cfg, cfgErr := hardened.Load(hardened.ConfigPath)
	step("stop and disable %s", hardened.UnitName)
	_ = run("systemctl", "disable", "--now", hardened.UnitName)
	step("remove %s, %s and %s", hardened.UnitPath, hardened.ConfigPath, filepath.Dir(hardened.BinPath))
	for _, p := range []string{hardened.UnitPath, hardened.ConfigPath} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = os.Remove(filepath.Dir(hardened.ConfigPath)) // only if empty
	if err := os.RemoveAll(filepath.Dir(hardened.BinPath)); err != nil {
		return err
	}
	_ = run("systemctl", "daemon-reload")
	if *purge {
		step("delete %s and the %q user", hardened.DataDir, hardened.User)
		if err := os.RemoveAll(hardened.DataDir); err != nil {
			return err
		}
		_ = run("userdel", hardened.User)
		fmt.Println("Hardened mode is off; its data is deleted.")
		return nil
	}
	login, home := "<you>", "~<you>"
	if cfgErr == nil {
		if u, err := user.LookupId(strconv.FormatUint(uint64(cfg.AllowedUID), 10)); err == nil {
			login, home = u.Username, u.HomeDir
		}
	}
	dst := filepath.Join(home, ".config", "teapot")
	fmt.Printf("Hardened mode is off; \"teapot mcp\" runs in your session again. Your data stays in %s.\nTo use it in normal mode:\n", hardened.DataDir)
	fmt.Printf("  sudo install -d -o %s -m 700 %s\n", login, dst)
	for _, f := range dataFiles {
		fmt.Printf("  sudo install -o %s -m 600 %s %s/\n", login, filepath.Join(hardened.DataDir, f), dst)
	}
	fmt.Printf("then: sudo teapot hardened uninstall --purge   (deletes %s and the teapot user)\n", hardened.DataDir)
	return nil
}

func hardenedStatus() error {
	cfg, err := hardened.Load(hardened.ConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("mode:    normal (hardened mode not installed)")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Println("mode:    hardened")
	active, _ := exec.Command("systemctl", "is-active", hardened.UnitName).Output()
	enabled, _ := exec.Command("systemctl", "is-enabled", hardened.UnitName).Output()
	fmt.Printf("unit:    %s (%s, %s)\n", hardened.UnitName, orNone(active), orNone(enabled))
	sock := "missing"
	if _, err := os.Stat(cfg.Socket); err == nil {
		sock = "present"
		if c, err := net.DialTimeout("unix", cfg.Socket, 2*time.Second); err == nil {
			c.Close()
			sock = "accepting connections"
		} else {
			sock = "not reachable: " + err.Error()
		}
	}
	fmt.Printf("socket:  %s (%s; uid %d allowed)\n", cfg.Socket, sock, cfg.AllowedUID)
	fmt.Printf("console: %s\n", cfg.ConsoleURL())
	fmt.Printf("vault:   %s\n", vaultState(cfg))
	return nil
}

func orNone(b []byte) string {
	if s := strings.TrimSpace(string(b)); s != "" {
		return s
	}
	return "unknown"
}

// vaultState asks the console whether the vault is locked (no login needed).
func vaultState(cfg hardened.Config) string {
	cl := http.Client{Timeout: 2 * time.Second}
	r, err := cl.Get(cfg.ConsoleURL() + "api/mode")
	if err != nil {
		return "unknown (console not reachable)"
	}
	defer r.Body.Close()
	var m struct{ Hardened, Locked bool }
	if json.NewDecoder(r.Body).Decode(&m) != nil || !m.Hardened {
		return "unknown (not the hardened console)"
	}
	if m.Locked {
		return "locked — log in at " + cfg.ConsoleURL()
	}
	return "unlocked"
}
