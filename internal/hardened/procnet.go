package hardened

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// ConsoleServedByDaemon reports whether the console port is listened on by the
// daemon's user (from /proc/net/tcp, readable by anyone). The proxy checks it
// before opening a window where the human types the passphrase, so a process that
// grabbed the port while the daemon was down can't pose as the login page.
func ConsoleServedByDaemon(c Config) bool {
	_, port, err := net.SplitHostPort(c.Console)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false
	}
	uid, ok := listenerUID(string(b), p)
	return ok && uid == c.DaemonUID
}

// listenerUID finds the uid owning the LISTEN socket on 127.0.0.1:port in a
// /proc/net/tcp table.
func listenerUID(table string, port int) (uint32, bool) {
	want := fmt.Sprintf("0100007F:%04X", port)
	for _, line := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != want || f[3] != "0A" { // 0A = LISTEN
			continue
		}
		uid, err := strconv.ParseUint(f[7], 10, 32)
		return uint32(uid), err == nil
	}
	return 0, false
}
