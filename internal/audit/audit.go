// Package audit is Teapot's tamper-evident audit log: an append-only JSONL file
// where every record carries an HMAC over the previous record's MAC and its own
// canonical JSON. The key is derived from the vault, so an agent (same OS user,
// no passphrase) can read the file but cannot forge, edit, reorder or drop a
// record without Verify noticing. The head (last seq + MAC) is also kept in the
// vault, so cutting records off the end is detected too.
//
// Limit: in normal mode the agent can copy the vault file and the log and later
// put both back, rolling the log back to that moment without breaking the chain.
// Hardened mode (vault owned by another OS user) closes that.
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/elitesoft/teapot/internal/flock"
)

// Actors.
const (
	Agent = "agent"
	Human = "human"
)

// maxSummary caps a record's summary (bytes) so every line stays small.
const maxSummary = 1024

// tailSize is how much of the file's end Append reads to find the last record.
const tailSize = 64 << 10

// headName is the vault meta value holding "seq:mac" of the newest record.
const headName = "audit_head"

// Record is one audit entry. Summary is already masked by the caller.
type Record struct {
	Seq      int64     `json:"seq"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Service  string    `json:"service,omitempty"`
	Env      string    `json:"env,omitempty"`
	Actor    string    `json:"actor"`
	Summary  string    `json:"summary,omitempty"`
	Decision string    `json:"decision,omitempty"`
	Prev     string    `json:"prev"`
	Mac      string    `json:"mac,omitempty"`
}

// HeadStore keeps the chain head where the agent can't rewrite it (the vault).
type HeadStore interface {
	Meta(name string) (string, bool)
	SetMeta(name, value string) error
}

// Log is an audit log file. Safe for concurrent use, also across processes
// (appends hold a file lock next to the log).
type Log struct {
	path string
	key  func() []byte // nil result: no key (the vault is locked)
	head HeadStore
	mu   sync.Mutex
}

// Open returns the log at path, signed with key, its head kept in head. The file
// is created on the first Append.
func Open(path string, key []byte, head HeadStore) *Log {
	return OpenFunc(path, func() []byte { return key }, head)
}

// OpenFunc is Open with the key asked for on each use (the hardened daemon starts
// locked, so the key exists only after the human unlocks). A nil key makes Append
// and Verify fail with ErrNoKey.
func OpenFunc(path string, key func() []byte, head HeadStore) *Log {
	return &Log{path: path, key: key, head: head}
}

// ErrNoKey: the log can't be signed or checked while the vault is locked.
var ErrNoKey = errors.New("audit log: vault locked")

// Error is a verification failure: the first record (by seq) that doesn't check out.
type Error struct {
	Seq    int64
	Reason string
}

func (e *Error) Error() string { return fmt.Sprintf("audit log: seq %d: %s", e.Seq, e.Reason) }

func (l *Log) lock() (func(), error) {
	l.mu.Lock()
	unlock, err := flock.Lock(l.path + ".lock")
	if err != nil {
		l.mu.Unlock()
		return nil, err
	}
	return func() { unlock(); l.mu.Unlock() }, nil
}

// Append signs r as the next record and writes it. Seq, Prev and Mac are set here.
func (l *Log) Append(r Record) error {
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	key := l.key()
	if key == nil {
		return ErrNoKey
	}
	seq, prev, err := l.last(key)
	if err != nil {
		return err
	}
	if r.At.IsZero() {
		r.At = time.Now()
	}
	r.At = r.At.UTC()
	if len(r.Summary) > maxSummary {
		cut := maxSummary
		for cut > 0 && !utf8.RuneStart(r.Summary[cut]) {
			cut--
		}
		r.Summary = r.Summary[:cut] + "…"
	}
	r.Seq, r.Prev, r.Mac = seq+1, prev, ""
	r.Mac = sign(key, r)
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return l.head.SetMeta(headName, strconv.FormatInt(r.Seq, 10)+":"+r.Mac)
}

// last is the record the next one chains from. The head kept in the vault is
// authoritative: whatever the file's end says (cut short, or an appended forged
// line), new records chain from the real head, so damage stays visible to Verify
// and a forged line can't capture the chain. Without a head (a fresh vault), the
// file's last line is used only if its MAC checks out.
func (l *Log) last(key []byte) (int64, string, error) {
	if hs, hm, ok := l.headValue(); ok {
		return hs, hm, nil
	}
	r, err := l.tail()
	if err != nil || r == nil || !hmac.Equal([]byte(sign(key, *r)), []byte(r.Mac)) {
		return 0, "", err
	}
	return r.Seq, r.Mac, nil
}

// tail reads the file's last record (nil when there is none or it's unreadable).
func (l *Log) tail() (*Record, error) {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := max(st.Size()-tailSize, 0)
	buf := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, err
	}
	buf = bytes.TrimRight(buf, "\n")
	if len(buf) == 0 {
		return nil, nil
	}
	var r Record
	if json.Unmarshal(buf[bytes.LastIndexByte(buf, '\n')+1:], &r) != nil {
		return nil, nil
	}
	return &r, nil
}

func (l *Log) headValue() (int64, string, bool) {
	v, ok := l.head.Meta(headName)
	if !ok {
		return 0, "", false
	}
	s, mac, _ := strings.Cut(v, ":")
	seq, err := strconv.ParseInt(s, 10, 64)
	return seq, mac, err == nil
}

// sign is HMAC-SHA256(key, prev || canonical JSON of r without its mac), hex.
func sign(key []byte, r Record) string {
	r.Mac = ""
	b, _ := json.Marshal(r)
	h := hmac.New(sha256.New, key)
	h.Write([]byte(r.Prev))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// Verify checks every record's MAC, the chain and the sequence, then that the
// file reaches the head kept in the vault. It returns how many records checked
// out, and an *Error for the first bad seq or a truncation.
func (l *Log) Verify() (int64, error) {
	unlock, err := l.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	key := l.key()
	if key == nil {
		return 0, ErrNoKey
	}
	headSeq, headMac, hasHead := l.headValue()
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		if hasHead && headSeq > 0 {
			return 0, &Error{Seq: 1, Reason: fmt.Sprintf("the log file is gone but the vault says it had %d records", headSeq)}
		}
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var seq int64
	prev, macAtHead := "", ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return seq, &Error{Seq: seq + 1, Reason: "unreadable line"}
		}
		switch {
		case r.Seq != seq+1:
			return seq, &Error{Seq: seq + 1, Reason: fmt.Sprintf("found seq %d where %d belongs (a record was removed or moved)", r.Seq, seq+1)}
		case r.Prev != prev:
			return seq, &Error{Seq: r.Seq, Reason: "does not chain to the record before it"}
		case !hmac.Equal([]byte(r.Mac), []byte(sign(key, r))):
			return seq, &Error{Seq: r.Seq, Reason: "MAC does not match (edited or forged)"}
		}
		seq, prev = r.Seq, r.Mac
		if seq == headSeq {
			macAtHead = r.Mac
		}
	}
	if err := sc.Err(); err != nil {
		return seq, err
	}
	switch {
	case !hasHead && seq > 0:
		return seq, &Error{Seq: 1, Reason: "the vault holds no audit head for this log"}
	case seq < headSeq:
		return seq, &Error{Seq: seq + 1, Reason: fmt.Sprintf("truncated: the vault says the log reaches seq %d", headSeq)}
	case hasHead && headSeq > 0 && macAtHead != headMac:
		return seq, &Error{Seq: headSeq, Reason: "does not match the head kept in the vault (the log was rewritten)"}
	}
	return seq, nil
}

// Export copies the log file to w (nothing when it doesn't exist yet).
func (l *Log) Export(w io.Writer) error {
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}
