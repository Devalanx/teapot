package sshtest

import (
	"io"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The fake server accepts direct-tcpip, so it can act as a jump host (AC-19 tests).
func TestDirectTCPIP(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()

	s := New(t, "pw", nil)
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	cl, err := ssh.Dial("tcp", s.Addr, &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("pw")}, HostKeyCallback: ssh.FixedHostKey(pk)})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	c, err := cl.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("got %q, %v", buf, err)
	}
	c.Close()
	if got := s.Forwarded(); len(got) != 1 || got[0] != echo.Addr().String() {
		t.Fatalf("Forwarded = %v", got)
	}
	if s.AuthAttempts() == 0 {
		t.Fatal("AuthAttempts should count the password login")
	}
}
