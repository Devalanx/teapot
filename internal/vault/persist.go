package vault

import "os"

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

func (f FilePersister) Save(b []byte) error {
	return os.WriteFile(f.Path, b, 0o600)
}
