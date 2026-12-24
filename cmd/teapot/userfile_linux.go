package main

import (
	"fmt"
	"os"
	"syscall"
)

// openUserFile opens a file in a user's home for root to copy: never through a
// symlink at the last component (O_NOFOLLOW), and only a regular file owned by
// owner — so a planted link or a file of someone else (root's, /etc/shadow) is
// refused rather than copied into the daemon's data dir.
func openUserFile(path string, owner uint32) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w (symlinks are not copied)", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Uid != owner {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file owned by uid %d — not copied", path, owner)
	}
	return f, nil
}
