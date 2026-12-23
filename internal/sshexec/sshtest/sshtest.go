// Package sshtest is an in-process SSH server for tests (like net/http/httptest).
// It runs no shell. Commands:
//
//	cat      → copies stdin to stdout
//	fail     → writes "boom" to stderr, exits 3
//	sudo -k -S -p '' -- sh -c '<inner>'
//	         → reads one stdin line as the sudo password; SudoPassword → writes
//	           "root ran: <inner>\n" then copies the REST of stdin to stdout;
//	           otherwise "Sorry, try again." on stderr, exit 1
//	big      → 22000 bytes of text;  bin → bytes 0..255
//	anything → writes "ran: <command>\n" then echoes stdin, exits 0
//
// It also accepts direct-tcpip channels (it forwards to the requested address), so
// tests can use it as a jump host.
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// SudoPassword is the password the fake sudo accepts.
const SudoPassword = "sudo-pw-777"

const sudoPrefix = "sudo -k -S -p '' -- sh -c "

// Server is a running test server.
type Server struct {
	Addr    string // 127.0.0.1:port
	HostKey string // pinned key, authorized_keys form
	ln      net.Listener

	mu        sync.Mutex
	auths     int      // password or public-key attempts (credentials offered)
	forwarded []string // direct-tcpip destinations, in order
	open      int      // client connections not yet closed
}

// AuthAttempts is how many times a client offered a password or key.
func (s *Server) AuthAttempts() int { s.mu.Lock(); defer s.mu.Unlock(); return s.auths }

// Forwarded lists the addresses clients asked this server to connect to.
func (s *Server) Forwarded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.forwarded...)
}

// Open is the number of client connections still open.
func (s *Server) Open() int { s.mu.Lock(); defer s.mu.Unlock(); return s.open }

func (s *Server) count(f func()) { s.mu.Lock(); f(); s.mu.Unlock() }

// New starts a server accepting Password (if non-empty) and/or the public key
// ClientKey (if non-nil). It is closed when the test ends.
func New(t testing.TB, password string, clientKey ssh.PublicKey) *Server {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), ln: ln,
		HostKey: string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))}
	cfg := &ssh.ServerConfig{}
	if password != "" {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.count(func() { s.auths++ })
			if string(p) == password {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	if clientKey != nil {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.count(func() { s.auths++ })
			if bytes.Equal(k.Marshal(), clientKey.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	cfg.AddHostKey(hostSigner)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

// NewClientKey returns a fresh ed25519 key as PEM plus its public key.
func NewClientKey(t testing.TB) ([]byte, ssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	return pem.EncodeToMemory(blk), signer.PublicKey()
}

// readLine reads stdin up to (not including) '\n'.
func readLine(r io.Reader) string {
	var b []byte
	one := make([]byte, 1)
	for {
		if n, err := r.Read(one); n == 0 || err != nil || one[0] == '\n' {
			return string(b)
		}
		b = append(b, one[0])
	}
}

func (s *Server) serve(c net.Conn, cfg *ssh.ServerConfig) {
	s.count(func() { s.open++ })
	defer s.count(func() { s.open-- })
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go session(ch, creqs)
		case "direct-tcpip":
			go s.forward(nc)
		default:
			nc.Reject(ssh.UnknownChannelType, "")
		}
	}
}

// forward serves one direct-tcpip channel: connect to the requested address and
// copy both ways until either side closes.
func (s *Server) forward(nc ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		nc.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
	s.count(func() { s.forwarded = append(s.forwarded, addr) })
	up, err := net.Dial("tcp", addr)
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		up.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, ch); done <- struct{}{} }()
	go func() { io.Copy(ch, up); done <- struct{}{} }()
	<-done
	ch.Close()
	up.Close()
}

// session runs one exec request on a session channel.
func session(ch ssh.Channel, creqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range creqs {
		if r.Type != "exec" || len(r.Payload) < 4 {
			r.Reply(false, nil)
			continue
		}
		cmd := string(r.Payload[4:])
		r.Reply(true, nil)
		code := uint32(0)
		switch {
		case strings.HasPrefix(cmd, sudoPrefix):
			if readLine(ch) != SudoPassword {
				ch.Stderr().Write([]byte("Sorry, try again."))
				code = 1
				break
			}
			ch.Write([]byte("root ran: " + strings.TrimPrefix(cmd, sudoPrefix) + "\n"))
			io.Copy(ch, ch)
		default:
			switch cmd {
			case "cat":
				io.Copy(ch, ch) // stdin → stdout until client sends EOF
			case "fail":
				ch.Stderr().Write([]byte("boom"))
				code = 3
			case "big": // 22000 bytes of text
				ch.Write([]byte(strings.Repeat("0123456789\n", 2000)))
			case "bin": // every byte value
				b := make([]byte, 256)
				for i := range b {
					b[i] = byte(i)
				}
				ch.Write(b)
			default:
				ch.Write([]byte("ran: " + cmd + "\n"))
				io.Copy(ch, ch) // then echo stdin, so tests can see what was sent
			}
		}
		st := make([]byte, 4)
		binary.BigEndian.PutUint32(st, code)
		ch.SendRequest("exit-status", false, st)
		return
	}
}
