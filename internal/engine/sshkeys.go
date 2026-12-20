package engine

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// LocalKey is a private key file in the user's ~/.ssh, described WITHOUT its
// content: the console lists these so the human can pick one by name.
type LocalKey struct {
	Name        string `json:"name"` // file name, e.g. id_ed25519
	Path        string `json:"path"`
	Type        string `json:"type,omitempty"`        // e.g. ssh-ed25519
	Fingerprint string `json:"fingerprint,omitempty"` // SHA256:…
	Comment     string `json:"comment,omitempty"`     // from the .pub file
	Encrypted   bool   `json:"encrypted"`             // needs a passphrase
}

// SSHConfigHint is what ~/.ssh/config says about a host (empty fields = not set).
type SSHConfigHint struct {
	HostName string `json:"hostname,omitempty"` // real address when host is an alias
	User     string `json:"user,omitempty"`
	Port     string `json:"port,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
}

// sshDir is where keys are listed from; tests point it elsewhere.
func (e *Engine) sshDir() string {
	if e.keyDir != "" {
		return e.keyDir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".ssh")
}

// LocalKeys lists the private keys in ~/.ssh (skipping public keys, known_hosts,
// config and anything else that isn't a private key).
func (e *Engine) LocalKeys() []LocalKey {
	dir := e.sshDir()
	entries, _ := os.ReadDir(dir)
	var out []LocalKey
	for _, en := range entries {
		p := filepath.Join(dir, en.Name())
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 || strings.HasSuffix(en.Name(), ".pub") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil || !bytes.Contains(b, []byte("PRIVATE KEY-----")) {
			continue
		}
		k := LocalKey{Name: en.Name(), Path: p}
		if signer, err := ssh.ParsePrivateKey(b); err == nil {
			k.Type, k.Fingerprint = signer.PublicKey().Type(), ssh.FingerprintSHA256(signer.PublicKey())
		} else {
			var pm *ssh.PassphraseMissingError
			if !errors.As(err, &pm) {
				continue // not a key we can use
			}
			k.Encrypted = true
			if pm.PublicKey != nil {
				k.Type, k.Fingerprint = pm.PublicKey.Type(), ssh.FingerprintSHA256(pm.PublicKey)
			}
		}
		if pub, err := os.ReadFile(p + ".pub"); err == nil {
			if pk, comment, _, _, err := ssh.ParseAuthorizedKey(pub); err == nil {
				k.Comment = comment
				if k.Fingerprint == "" {
					k.Type, k.Fingerprint = pk.Type(), ssh.FingerprintSHA256(pk)
				}
			}
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LocalKeyPath returns the path of the ~/.ssh private key with this file name.
func (e *Engine) LocalKeyPath(name string) (string, bool) {
	for _, k := range e.LocalKeys() {
		if k.Name == name {
			return k.Path, true
		}
	}
	return "", false
}

// localKey returns the listed key at path; only files LocalKeys offers are usable.
func (e *Engine) localKey(path string) (LocalKey, bool) {
	for _, k := range e.LocalKeys() {
		if k.Path == filepath.Clean(path) {
			return k, true
		}
	}
	return LocalKey{}, false
}

// ConfigHint reads ~/.ssh/config for a host (matched by Host alias or HostName,
// exact names only — wildcard patterns are skipped). First value wins, like ssh.
// ponytail: no Include/Match support; add if people rely on them.
func (e *Engine) ConfigHint(host string) SSHConfigHint {
	f, err := os.Open(filepath.Join(e.sshDir(), "config"))
	if err != nil || host == "" {
		return SSHConfigHint{}
	}
	defer f.Close()
	type block struct {
		names []string
		kv    map[string]string
	}
	var blocks []block
	cur := -1
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, _ := strings.Cut(strings.Join(strings.Fields(strings.Replace(line, "=", " ", 1)), " "), " ")
		key = strings.ToLower(key)
		if key == "host" {
			blocks = append(blocks, block{names: strings.Fields(val), kv: map[string]string{}})
			cur = len(blocks) - 1
			continue
		}
		if cur >= 0 {
			if _, set := blocks[cur].kv[key]; !set {
				blocks[cur].kv[key] = val
			}
		}
	}
	var h SSHConfigHint
	for _, b := range blocks {
		match := strings.EqualFold(b.kv["hostname"], host)
		for _, n := range b.names {
			if !strings.ContainsAny(n, "*?!") && strings.EqualFold(n, host) {
				match = true
			}
		}
		if !match {
			continue
		}
		if h.HostName == "" {
			h.HostName = b.kv["hostname"]
		}
		if h.User == "" {
			h.User = b.kv["user"]
		}
		if h.Port == "" {
			h.Port = b.kv["port"]
		}
		if h.KeyPath == "" && b.kv["identityfile"] != "" {
			p := b.kv["identityfile"]
			if strings.HasPrefix(p, "~/") {
				home, _ := os.UserHomeDir()
				p = filepath.Join(home, p[2:])
			}
			h.KeyPath = filepath.Clean(p)
		}
	}
	return h
}

// readKeyFile loads a referenced key for one call and registers it with the
// redactor first, so an echo of it in output is masked like any secret.
func (e *Engine) readKeyFile(path string) ([]byte, error) {
	if _, ok := e.localKey(path); !ok {
		return nil, fmt.Errorf("key file %s is no longer a usable key in %s", path, e.sshDir())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	e.red.Add(string(b))
	return b, nil
}
