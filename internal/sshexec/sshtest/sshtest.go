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
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"strings"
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
}

// New starts a server accepting Password (if non-empty) and/or the public key
// ClientKey (if non-nil). It is closed when the test ends.
func New(t testing.TB, password string, clientKey ssh.PublicKey) *Server {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{}
	if password != "" {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if string(p) == password {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	if clientKey != nil {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), clientKey.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), ln: ln,
		HostKey: string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c, cfg)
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

func serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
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
		}()
	}
}
