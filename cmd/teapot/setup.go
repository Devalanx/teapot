package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/elitesoft/teapot/claude"
	"github.com/elitesoft/teapot/internal/web"
)

// version is set at release time (-ldflags "-X main.version=…").
var version = "dev"

// cmdSetup wires Teapot into Claude Code for the current user: the skill, the
// guard hook, the deny rules and the MCP server. It is what install.sh does,
// for a binary installed by a package manager (brew, winget, deb/rpm). Safe to re-run.
func cmdSetup(_ []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	bin = stablePath(bin)
	dir := filepath.Join(home, ".claude")
	say := func(s string) { fmt.Println("==> " + s) }

	say("Claude Code skill and guard hook")
	files := map[string][]byte{
		filepath.Join(dir, "skills", "teapot", "SKILL.md"): claude.Skill,
		filepath.Join(dir, "hooks", "teapot-guard.py"):     claude.GuardHook,
	}
	for p, b := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o755); err != nil {
			return err
		}
	}

	say("Claude Code settings: guard hook, deny rules, no Claude co-author lines")
	py := pythonCmd()
	if py == "" {
		fmt.Println("   python3 not found — the guard hook needs it; install Python and re-run `teapot setup`")
		py = "python3"
	}
	if err := mergeSettings(filepath.Join(dir, "settings.json"), py+" ~/.claude/hooks/teapot-guard.py", bin); err != nil {
		return err
	}

	say("Claude Code MCP server")
	if c, err := exec.LookPath("claude"); err == nil {
		_ = exec.Command(c, "mcp", "remove", "-s", "user", "teapot").Run()
		out, err := exec.Command(c, "mcp", "add", "-s", "user", "teapot", "--", bin, "mcp").CombinedOutput()
		if err != nil {
			return fmt.Errorf("claude mcp add: %v: %s", err, out)
		}
	} else {
		fmt.Printf("   claude CLI not found — run this once it's installed:\n   claude mcp add -s user teapot -- %s mcp\n", bin)
	}

	if runtime.GOOS == "linux" {
		if _, app, ok := web.BundledApp(); ok {
			say("App menu entry")
			if err := writeDesktopEntry(home, bin, filepath.Join(app, "icon.png")); err != nil {
				return err
			}
		}
	}

	say("Done. Restart Claude Code sessions so they load Teapot.")
	fmt.Println("   So Teapot unlocks without you typing the passphrase each time, run once:")
	fmt.Println("     teapot unlock --remember    (stores it in the OS keychain, not a file)")
	return nil
}

// stablePath prefers the `teapot` found on PATH when it is this same binary: a
// package manager's link (brew's bin/teapot) survives upgrades, while the
// resolved file (Cellar/teapot/<version>/…) is deleted by the next one.
func stablePath(exe string) string {
	p, err := exec.LookPath("teapot")
	if err != nil {
		return exe
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	a, err1 := os.Stat(p)
	b, err2 := os.Stat(exe)
	if err1 == nil && err2 == nil && os.SameFile(a, b) {
		return p
	}
	return exe
}

// writeDesktopEntry puts Teapot in the Linux app menu (freedesktop .desktop file).
// The icon is copied into the user's icon theme and named, not referenced by path:
// a package's own folder (brew's Cellar/teapot/<version>) goes away on upgrade.
func writeDesktopEntry(home, bin, iconSrc string) error {
	b, err := os.ReadFile(iconSrc)
	if err != nil {
		return err
	}
	ip := filepath.Join(home, ".local", "share", "icons", "hicolor", "512x512", "apps", "teapot.png")
	if err := os.MkdirAll(filepath.Dir(ip), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(ip, b, 0o644); err != nil {
		return err
	}
	icon := "teapot"
	p := filepath.Join(home, ".local", "share", "applications", "teapot.desktop")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	entry := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=Teapot
GenericName=Credential broker
Comment=Lets AI agents use SSH and APIs without seeing your secrets
Exec="%s" app
Icon=%s
Terminal=false
Categories=Development;Security;
StartupWMClass=Teapot
Keywords=SSH;API;secrets;MCP;vault;
`, bin, icon)
	return os.WriteFile(p, []byte(entry), 0o644)
}

// cmdApp opens the desktop app a package installed next to this binary.
func cmdApp(_ []string) error {
	electron, app, ok := web.BundledApp()
	if !ok {
		return errors.New("the desktop app isn't installed with this teapot (macOS and Windows packages are command-line only for now); `teapot ui` opens the console in a browser window")
	}
	cmd := exec.Command(electron, app)
	cmd.Env = web.AppEnv()
	return cmd.Start()
}

func pythonCmd() string {
	names := []string{"python3"}
	if runtime.GOOS == "windows" {
		names = append(names, "python", "py")
	}
	for _, n := range names {
		if _, err := exec.LookPath(n); err == nil {
			return n
		}
	}
	return ""
}

// mergeSettings adds the guard hook, the deny rules and the no-attribution
// settings to Claude Code's settings.json, keeping everything else in it.
func mergeSettings(path, hookCmd, bin string) error {
	s := map[string]any{}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("%s is not valid JSON (%v) — fix it and re-run", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	obj := func(m map[string]any, k string) map[string]any {
		if v, ok := m[k].(map[string]any); ok {
			return v
		}
		v := map[string]any{}
		m[k] = v
		return v
	}
	hooks := obj(s, "hooks")
	pre, _ := hooks["PreToolUse"].([]any)
	has := false
	for _, e := range pre {
		em, _ := e.(map[string]any)
		hs, _ := em["hooks"].([]any)
		for _, h := range hs {
			if hm, _ := h.(map[string]any); hm["command"] == hookCmd {
				has = true
			}
		}
	}
	if !has {
		pre = append(pre, map[string]any{"matcher": "Bash", "hooks": []any{map[string]any{
			"type": "command", "command": hookCmd, "timeout": 10, "statusMessage": "teapot-guard"}}})
	}
	hooks["PreToolUse"] = pre

	// Keep agents away from the vault and keys, and from what Teapot trusts: its
	// binary, the guard hook and the Claude Code settings that load them.
	perms := obj(s, "permissions")
	deny, _ := perms["deny"].([]any)
	for _, r := range []string{"Read(~/.config/teapot/**)", "Edit(~/.config/teapot/**)", "Read(~/.ssh/**)", "Edit(~/.ssh/**)",
		"Read(~/.cache/claude-cli-nodejs/**/mcp-logs-teapot/**)", "Edit(~/.claude/hooks/teapot-guard.py)",
		"Edit(" + bin + ")", "Edit(~/.claude/settings.json)", "Edit(~/.claude.json)", "Edit(~/.claude/hooks/**)"} {
		if !slices.Contains(deny, any(r)) {
			deny = append(deny, r)
		}
	}
	perms["deny"] = deny
	s["includeCoAuthoredBy"] = false
	s["attribution"] = map[string]any{"commit": "", "pr": ""}

	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
