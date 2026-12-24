package main

import (
	"fmt"
	"os"
)

// cmdAudit: `teapot audit verify` and `teapot audit export [--out file]`. Both need
// the passphrase typed at a terminal: the audit key is derived from the vault.
func cmdAudit(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: teapot audit verify | audit export [--out file]")
	}
	switch args[0] {
	case "verify":
		e, err := openEngine()
		if err != nil {
			return err
		}
		n, err := e.AuditVerify()
		if err != nil {
			return fmt.Errorf("%w (%d records before it check out)", err, n)
		}
		fmt.Printf("audit log OK: %d records\n", n)
	case "export":
		fs := newFlags("audit export")
		outFile := fs.String("out", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		e, err := openEngine()
		if err != nil {
			return err
		}
		if *outFile == "" {
			return e.AuditExport(os.Stdout)
		}
		f, err := os.OpenFile(*outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := e.AuditExport(f); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *outFile)
	default:
		return fmt.Errorf("unknown audit command %q (verify|export)", args[0])
	}
	return nil
}
