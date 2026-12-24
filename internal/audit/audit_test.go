package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type memHead struct {
	mu sync.Mutex
	m  map[string]string
}

func (h *memHead) Meta(n string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.m[n]
	return v, ok
}

func (h *memHead) SetMeta(n, v string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m[n] = v
	return nil
}

func TestNoKeyWhileLocked(t *testing.T) {
	var key []byte // the hardened daemon before the first login
	path := filepath.Join(t.TempDir(), "audit.log")
	l := OpenFunc(path, func() []byte { return key }, &memHead{m: map[string]string{}})
	if err := l.Append(Record{Kind: "call", Actor: Agent}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("append while locked: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("wrote an unsigned record")
	}
	key = []byte("k")
	if err := l.Append(Record{Kind: "call", Actor: Agent}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.Verify(); n != 1 || err != nil {
		t.Fatalf("verify: %d %v", n, err)
	}
}

func newLog(t *testing.T, n int) (*Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l := Open(path, []byte("k"), &memHead{m: map[string]string{}})
	for i := range n {
		if err := l.Append(Record{Kind: "call", Actor: Agent, Summary: fmt.Sprintf("GET /%d", i), Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	return l, path
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func write(t *testing.T, path string, ls []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantBad(t *testing.T, l *Log, seq int64) {
	t.Helper()
	_, err := l.Verify()
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("Verify = %v, want an *Error", err)
	}
	if ae.Seq != seq {
		t.Fatalf("first bad seq = %d (%v), want %d", ae.Seq, err, seq)
	}
}

func TestChainVerifies(t *testing.T) {
	l, _ := newLog(t, 5)
	n, err := l.Verify()
	if err != nil || n != 5 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	var buf bytes.Buffer
	if err := l.Export(&buf); err != nil || strings.Count(buf.String(), "\n") != 5 {
		t.Fatalf("Export: %v %q", err, buf.String())
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	l, _ := newLog(t, 0)
	if n, err := l.Verify(); err != nil || n != 0 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
}

func TestEditDetected(t *testing.T) {
	l, path := newLog(t, 5)
	ls := lines(t, path)
	ls[2] = strings.Replace(ls[2], `"decision":"allow"`, `"decision":"deny"`, 1)
	write(t, path, ls)
	wantBad(t, l, 3)
}

func TestDeleteDetected(t *testing.T) {
	l, path := newLog(t, 5)
	ls := lines(t, path)
	write(t, path, append(ls[:1:1], ls[2:]...))
	wantBad(t, l, 2)
}

func TestReorderDetected(t *testing.T) {
	l, path := newLog(t, 5)
	ls := lines(t, path)
	ls[1], ls[2] = ls[2], ls[1]
	write(t, path, ls)
	wantBad(t, l, 2)
}

func TestTruncationDetected(t *testing.T) {
	l, path := newLog(t, 5)
	write(t, path, lines(t, path)[:3])
	wantBad(t, l, 4)

	// New records after the cut don't hide it: they go on from the vault's head.
	if err := l.Append(Record{Kind: "call", Actor: Agent}); err != nil {
		t.Fatal(err)
	}
	wantBad(t, l, 4)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	wantBad(t, l, 1)
}

func TestForgedLineDetected(t *testing.T) {
	l, path := newLog(t, 3)
	ls := lines(t, path)
	var last Record
	if err := json.Unmarshal([]byte(ls[2]), &last); err != nil {
		t.Fatal(err)
	}
	forger := []byte("guess")
	r := Record{Seq: 4, At: last.At, Kind: "call", Actor: Agent, Summary: "nothing happened", Prev: last.Mac}
	r.Mac = sign(forger, r)
	b, _ := json.Marshal(r)
	write(t, path, append(ls, string(b)))
	wantBad(t, l, 4)
}

func TestConcurrentAppends(t *testing.T) {
	l, _ := newLog(t, 0)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Append(Record{Kind: "call", Actor: Agent, Summary: fmt.Sprint(i)}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n, err := l.Verify(); err != nil || n != 40 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
}

func TestLongSummaryCapped(t *testing.T) {
	l, path := newLog(t, 0)
	if err := l.Append(Record{Kind: "call", Actor: Agent, Summary: strings.Repeat("é", 2000)}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.Verify(); err != nil || n != 1 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	if len(lines(t, path)[0]) > 2*maxSummary {
		t.Fatal("summary not capped")
	}
}

// A forged line appended to the file can't capture the chain: the next real
// record still chains from the head kept in the vault.
func TestForgedTailDoesNotCaptureChain(t *testing.T) {
	l, path := newLog(t, 3)
	_, headMac, _ := l.headValue()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":999999,"mac":"x"}` + "\n")
	f.Close()
	if err := l.Append(Record{Kind: "k", Actor: Human, Summary: "after"}); err != nil {
		t.Fatal(err)
	}
	r, _ := l.tail()
	if r == nil || r.Seq != 4 || r.Prev != headMac {
		t.Fatalf("new record must chain from the vault head: %+v (head %s)", r, headMac)
	}
	if _, err := l.Verify(); err == nil {
		t.Fatal("the forged line must still be reported")
	}
}
