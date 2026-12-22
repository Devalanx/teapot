package flock

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// AC-2: a second process blocks until the first releases.
func TestLockBlocksOtherProcess(t *testing.T) {
	if p := os.Getenv("FLOCK_HELPER"); p != "" {
		unlock, err := Lock(p)
		if err != nil {
			os.Exit(2)
		}
		os.Stdout.WriteString("locked\n")
		unlock()
		os.Exit(0)
	}
	p := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockBlocksOtherProcess$")
	cmd.Env = append(os.Environ(), "FLOCK_HELPER="+p)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "locked" {
				close(got)
				return
			}
		}
	}()
	select {
	case <-got:
		t.Fatal("helper took the lock while this process held it")
	case <-time.After(700 * time.Millisecond):
	}
	unlock()
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("helper never got the lock after release")
	}
	_ = cmd.Wait()
}

func TestLockUnlockRelock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := Lock(p)
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	unlock()
	unlock2, err := Lock(p) // released: can be taken again
	if err != nil {
		t.Fatalf("relock: %v", err)
	}
	unlock2()
}
