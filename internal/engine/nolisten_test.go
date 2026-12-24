package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// AC-22: tunnels exist only inside the Dialer. Nothing in the connector path
// opens a listening socket or asks an SSH server to forward a port to us.
func TestNoListenerInConnectorCode(t *testing.T) {
	for _, dir := range []string{".", "../sshexec", "../dbexec", "../winrmexec"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources in %s: %v", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{"net.Listen", "ListenTCP", "ListenUnix", ".Listen(", "tcpip-forward"} {
				if strings.Contains(string(b), bad) {
					t.Errorf("%s contains %s", f, bad)
				}
			}
		}
	}
}
