package winrmexec

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/elitesoft/teapot/internal/dbexec"
)

const (
	nsAll    = `xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"`
	shellNS  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	doneAttr = shellNS + "/CommandState/Done"
)

var (
	reAction  = regexp.MustCompile(`<(?:\w+:)?Action\b[^>]*>([^<]+)</`)
	reCommand = regexp.MustCompile(`(?s)<(?:\w+:)?Command>(.*?)</(?:\w+:)?Command>`)
	reStream  = regexp.MustCompile(`<(?:\w+:)?Stream\b[^>]*>([^<]*)</`)
)

func envelope(action, body string) string {
	return `<s:Envelope ` + nsAll + `><s:Header><a:Action>` + action + `</a:Action></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// fakeWSMan is a WinRM endpoint with one shell and one command. respond gets the
// decoded input line once input has ended.
type fakeWSMan struct {
	srv *httptest.Server

	mu                   sync.Mutex
	requests             int
	actions, auths       []string
	command              string
	sends                [][]byte
	stdinEnd             bool
	signaled, deleted    bool
	status               int  // answer every request with this HTTP status
	hang                 bool // never finish until signalled
	ntlm                 bool // require NTLM
	authed               map[string]bool
	ntlmUser, ntlmDomain string
	respond              func(line string) (stdout, stderr string, exit int)
}

func (f *fakeWSMan) get(fn func()) { f.mu.Lock(); defer f.mu.Unlock(); fn() }

func (f *fakeWSMan) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var status int
	f.get(func() { f.requests++; f.auths = append(f.auths, r.Header.Get("Authorization")); status = f.status })
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if f.ntlm && !f.ntlmAuth(w, r) {
		return
	}
	m := reAction.FindSubmatch(body)
	if m == nil {
		http.Error(w, "no action", http.StatusBadRequest)
		return
	}
	act := path.Base(string(m[1]))
	f.get(func() { f.actions = append(f.actions, act) })
	reply := func(code int, action, b string) {
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, envelope(action, b))
	}
	switch act {
	case "Create":
		reply(200, "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse", `<rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell>`)
	case "Command":
		if c := reCommand.FindSubmatch(body); c != nil {
			cmd := html.UnescapeString(string(c[1]))
			cmd = strings.TrimSuffix(strings.TrimPrefix(cmd, "<![CDATA["), "]]>")
			f.get(func() { f.command = cmd })
		}
		reply(200, shellNS+"/CommandResponse", `<rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse>`)
	case "Send":
		f.get(func() {
			for _, s := range reStream.FindAllSubmatch(body, -1) {
				d, _ := base64.StdEncoding.DecodeString(string(s[1]))
				if len(d) > 0 {
					f.sends = append(f.sends, d)
				}
			}
			f.stdinEnd = f.stdinEnd || bytes.Contains(body, []byte(`End="true"`))
		})
		reply(200, shellNS+"/SendResponse", `<rsp:SendResponse/>`)
	case "Receive":
		var ready, sig bool
		var line string
		f.get(func() { ready, sig, line = f.stdinEnd && !f.hang, f.signaled, string(bytes.Join(f.sends, nil)) })
		switch {
		case sig:
			reply(200, shellNS+"/ReceiveResponse", `<rsp:ReceiveResponse><rsp:CommandState CommandId="CMD-1" State="`+doneAttr+`"><rsp:ExitCode>-1</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
		case !ready:
			time.Sleep(50 * time.Millisecond)
			reply(500, "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", `<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="en-US">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason></s:Fault>`)
		default:
			out, errs, code := "", "", 0
			if f.respond != nil {
				out, errs, code = f.respond(line)
			}
			reply(200, shellNS+"/ReceiveResponse", `<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">`+b64(out)+
				`</rsp:Stream><rsp:Stream Name="stderr" CommandId="CMD-1">`+b64(errs)+`</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="`+
				doneAttr+`"><rsp:ExitCode>`+strconv.Itoa(code)+`</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
		}
	case "Signal":
		f.get(func() { f.signaled = true })
		reply(200, shellNS+"/SignalResponse", `<rsp:SignalResponse/>`)
	case "Delete":
		f.get(func() { f.deleted = true })
		reply(200, "http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse", "")
	default:
		http.Error(w, "unknown action "+act, http.StatusBadRequest)
	}
}

// ntlmAuth is the server side of the NTLM handshake on one connection. It
// records the AUTHENTICATE message's domain and user and reports whether the
// request may go on.
func (f *fakeWSMan) ntlmAuth(w http.ResponseWriter, r *http.Request) bool {
	var done bool
	f.get(func() { done = f.authed[r.RemoteAddr] })
	h := r.Header.Get("Authorization")
	if done && h == "" {
		return true
	}
	tok, ok := strings.CutPrefix(h, "Negotiate ")
	if !ok {
		tok, ok = strings.CutPrefix(h, "NTLM ")
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	msg, err := base64.StdEncoding.DecodeString(tok)
	if err != nil || len(msg) < 12 || string(msg[:8]) != "NTLMSSP\x00" {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	switch msg[8] {
	case 1:
		w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(ntlmChallenge()))
		w.WriteHeader(http.StatusUnauthorized)
		return false
	case 3:
		if len(msg) < 52 {
			w.WriteHeader(http.StatusBadRequest)
			return false
		}
		f.get(func() {
			f.ntlmDomain, f.ntlmUser, f.authed[r.RemoteAddr] = ntlmField(msg, 28), ntlmField(msg, 36), true
		})
		return true
	}
	w.WriteHeader(http.StatusBadRequest)
	return false
}

// ntlmChallenge is a minimal CHALLENGE message: Unicode, NTLM, extended
// session security, an empty target name and an AV list with only MsvAvEOL.
func ntlmChallenge() []byte {
	b := make([]byte, 52)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 2)
	binary.LittleEndian.PutUint32(b[16:], 48) // TargetName: empty, at 48
	binary.LittleEndian.PutUint32(b[20:], 0x00888201)
	copy(b[24:32], "12345678")
	binary.LittleEndian.PutUint16(b[40:], 4) // TargetInfo: 4 bytes at 48 (MsvAvEOL)
	binary.LittleEndian.PutUint16(b[42:], 4)
	binary.LittleEndian.PutUint32(b[44:], 48)
	return b
}

// ntlmField reads a UTF-16LE field (len, maxlen, offset) of an NTLM message.
func ntlmField(m []byte, at int) string {
	l, off := int(binary.LittleEndian.Uint16(m[at:])), int(binary.LittleEndian.Uint32(m[at+4:]))
	if l%2 != 0 || off+l > len(m) {
		return ""
	}
	u := make([]uint16, l/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(m[off+2*i:])
	}
	return string(utf16.Decode(u))
}

// newFake starts a TLS fake. The dialer connects to it whatever address it is
// given, and records the addresses asked for.
func newFake(t *testing.T) (*fakeWSMan, Target, DialFunc, func() []string) {
	t.Helper()
	f := &fakeWSMan{authed: map[string]bool{}, respond: func(string) (string, string, int) { return "hello\r\n", "", 0 }}
	f.srv = httptest.NewTLSServer(f)
	t.Cleanup(f.srv.Close)
	var mu sync.Mutex
	var asked []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		asked = append(asked, addr)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, "tcp", f.srv.Listener.Addr().String())
	}
	tg := Target{Addr: "winbox.test:5986", User: "admin", Pin: dbexec.CertPin(f.srv.Certificate())}
	return f, tg, dial, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), asked...) }
}
