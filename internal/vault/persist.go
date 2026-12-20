package vault

import (
	"os"
	"syscall"
)

// MemPersister keeps the blob in memory. For tests and ephemeral use.
type MemPersister struct{ blob []byte }

func (m *MemPersister) Load() ([]byte, error) { return m.blob, nil }
func (m *MemPersister) Save(b []byte) error {
	m.blob = append([]byte(nil), b...)
	return nil
}

// FilePersister stores the encrypted blob at Path (0600).
type FilePersister struct{ Path string }

func (f FilePersister) Load() ([]byte, error) {
	b, err := os.ReadFile(f.Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

// Save writes atomically (temp file + rename) so a reader never sees half a vault.
func (f FilePersister) Save(b []byte) error {
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}

// Lock takes an exclusive cross-process lock (flock) for a read-modify-write.
func (f FilePersister) Lock() (func(), error) {
	lf, err := os.OpenFile(f.Path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		lf.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN); lf.Close() }, nil
}
