package web

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// appFlags strip the "browser chrome" from --app mode: no first-run, no default-
// browser check, no background update checks or update nag, no sync, no download
// bubble, and the password manager off (so saving a secret never pops a save-password
// prompt). It still depends on a Chromium-family browser being installed, but behaves
// like a dedicated app window.
func appFlags(profile string) []string {
	return []string{
		"--user-data-dir=" + profile,
		"--class=Teapot",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-background-mode",
		"--disable-breakpad",
		"--disable-client-side-phishing-detection",
		"--disable-default-apps",
		"--no-service-autorun",
		"--no-pings",
		"--password-store=basic",
		"--disable-features=Translate,DownloadBubble,DownloadBubbleV2,OptimizationHints,MediaRouter,InterestFeedContentSuggestions,AutofillServerCommunication",
	}
}

// openElectron launches the Teapot Electron app attached to url, when both
// TEAPOT_ELECTRON (the electron binary) and TEAPOT_DESKTOP (the app directory) are
// set. The app is single-instance, so a repeat launch focuses the running window and
// loads the new url (which carries &focus=… for the blocked item) rather than opening
// a second window — that's how a "need" surfaces the UI. Returns an error (ignored by
// the caller) when not configured, so OpenApp falls through to the browser path.
func openElectron(url string) error {
	bin, dir := os.Getenv("TEAPOT_ELECTRON"), os.Getenv("TEAPOT_DESKTOP")
	if bin == "" || dir == "" {
		var ok bool
		if bin, dir, ok = BundledApp(); !ok {
			return os.ErrNotExist
		}
	}
	// The URL carries a one-time console login: hand it over stdin, never argv
	// (any same-user process can read /proc/<pid>/cmdline).
	cmd := exec.Command(bin, dir, "--url-stdin")
	cmd.Env = AppEnv()
	cmd.Stdin = strings.NewReader(url + "\n")
	return startReaped(cmd)
}

// startReaped starts a GUI process and waits for it in the background, so a
// long-running Teapot doesn't collect a <defunct> entry per window it opens.
func startReaped(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// BundledApp finds the desktop app a package installed next to this binary:
// desktop/{electron,app} beside it (archive), in ../libexec (Homebrew) or in
// ../lib/teapot (deb/rpm). It returns the Electron binary and the app folder.
func BundledApp() (electron, app string, ok bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", false
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	dir := filepath.Dir(exe)
	name := "electron"
	if runtime.GOOS == "windows" {
		name = "electron.exe"
	}
	for _, d := range []string{
		filepath.Join(dir, "desktop"),
		filepath.Join(dir, "..", "libexec", "desktop"),
		filepath.Join(dir, "..", "lib", "teapot", "desktop"),
	} {
		e, a := filepath.Join(d, "electron", name), filepath.Join(d, "app")
		if fi, err := os.Stat(e); err == nil && fi.Mode().IsRegular() {
			if _, err := os.Stat(filepath.Join(a, "main.js")); err == nil {
				return filepath.Clean(e), filepath.Clean(a), true
			}
		}
	}
	return "", "", false
}

// AppEnv is the environment for the desktop app: TEAPOT_BIN names this binary,
// the one the app trusts to start the daemon and hand the passphrase to.
func AppEnv() []string {
	env := os.Environ()
	if os.Getenv("TEAPOT_BIN") == "" {
		if exe, err := os.Executable(); err == nil {
			if p, err := filepath.EvalSymlinks(exe); err == nil {
				env = append(env, "TEAPOT_BIN="+p)
			}
		}
	}
	return env
}

// OpenApp opens url as an app-like window. Preference order:
//  1. the Teapot Electron app (TEAPOT_ELECTRON + TEAPOT_DESKTOP) — single-instance;
//  2. a Chromium-family browser in --app mode with the browser chrome suppressed;
//  3. the default browser.
func OpenApp(url string) error {
	if err := openElectron(url); err == nil {
		return nil
	}
	profile := chromeProfileDir()
	flags := append([]string{"--app=" + url}, appFlags(profile)...)
	flags = append(flags, "--window-size=1060,740")
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		for _, b := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge", "vivaldi"} {
			if p, err := exec.LookPath(b); err == nil {
				return startReaped(exec.Command(p, flags...))
			}
		}
	}
	if runtime.GOOS == "darwin" {
		for _, b := range []string{"Google Chrome", "Chromium", "Brave Browser"} {
			if err := startReaped(exec.Command("open", "-na", b, "--args", "--app="+url, "--user-data-dir="+profile)); err == nil {
				return nil
			}
		}
	}
	return OpenBrowser(url)
}

func chromeProfileDir() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "teapot", "chrome")
	_ = os.MkdirAll(filepath.Join(dir, "Default"), 0o700)
	// Seed preferences that disable the password manager + default-browser check, so
	// setting a secret never triggers a save-password prompt. Written once.
	prefs := filepath.Join(dir, "Default", "Preferences")
	if _, err := os.Stat(prefs); os.IsNotExist(err) {
		_ = os.WriteFile(prefs, []byte(`{"credentials_enable_service":false,"profile":{"password_manager_enabled":false,"exit_type":"Normal","exited_cleanly":true},"browser":{"check_default_browser":false}}`), 0o600)
	}
	return dir
}

// OpenBrowser best-effort opens url in the user's default browser.
func OpenBrowser(url string) error {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	case "windows":
		cmd = "rundll32"
		args = []string{"url.dll,FileProtocolHandler"}
	default:
		cmd = "xdg-open"
	}
	args = append(args, url)
	return startReaped(exec.Command(cmd, args...))
}
