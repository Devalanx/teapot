package keychain

import (
	"os"
	"path/filepath"
	"strings"
)

// The deprecated plain-text passphrase file: <data dir>/daemon.env with a
// TEAPOT_PASSPHRASE=… line. Still read (by `teapot mcp`, and by `teapot ui` for
// the desktop app) but the console offers to move it into the keychain.

const legacyKey = "TEAPOT_PASSPHRASE="

// LegacyFile is the plain-text passphrase file's path for a data dir.
func LegacyFile(dataDir string) string { return filepath.Join(dataDir, "daemon.env") }

// ReadLegacy returns the passphrase in the legacy file, if it holds one.
func ReadLegacy(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), legacyKey); ok && v != "" {
			return v, true
		}
	}
	return "", false
}

// RemoveLegacy drops the passphrase line from the legacy file, deleting the file
// when nothing else is left in it.
func RemoveLegacy(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var keep []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), legacyKey) {
			continue
		}
		keep = append(keep, line)
	}
	rest := strings.Join(keep, "\n")
	if strings.TrimSpace(rest) == "" {
		return os.Remove(path)
	}
	return os.WriteFile(path, []byte(rest), 0o600)
}
