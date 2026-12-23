package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec"
)

func cmdSSH(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: teapot ssh add|key|password|run <service> <env> <args>")
	}
	sub, service, env, rest := args[0], args[1], args[2], args[3:]
	switch sub {
	case "add":
		return sshAdd(service, env, rest)
	case "key":
		return sshKey(service, env, rest)
	case "password":
		return sshPassword(service, env)
	case "run":
		return sshRun(service, env, rest)
	default:
		return fmt.Errorf("unknown ssh command %q (add|key|password|run)", sub)
	}
}

// sshAdd pins the host key only after the human checks the fingerprint (compare
// with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server).
func sshAdd(service, env string, rest []string) error {
	if len(rest) < 1 {
		return fmt.Errorf("usage: teapot ssh add <service> <env> user@host[:port] [access]")
	}
	user, addr, ok := strings.Cut(rest[0], "@")
	if !ok || user == "" || addr == "" {
		return fmt.Errorf("want user@host[:port], got %q", rest[0])
	}
	e, err := openEngine()
	if err != nil {
		return err
	}
	if v := e.SSHVia(service, env); v != nil {
		return fmt.Errorf("%s/%s is reached through %s: change it in the Teapot window (the CLI reads host keys directly)", service, env, v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	key, err := sshexec.FetchHostKey(ctx, addr)
	if err != nil {
		return fmt.Errorf("could not read host key from %s: %w", addr, err)
	}
	fmt.Printf("Host %s presents %s key\n  %s\n", addr, key.Type(), ssh.FingerprintSHA256(key))
	fmt.Print("Trust this host key? [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return fmt.Errorf("not trusted — nothing saved")
	}
	if err := e.SetSSH(service, env, addr, user, sshexec.AuthorizedKey(key)); err != nil {
		return err
	}
	if len(rest) >= 2 {
		a, ok := policy.ParseAccess(rest[1])
		if !ok {
			return fmt.Errorf("unknown access %q (full|open|guarded|ask|locked)", rest[1])
		}
		if err := e.SetAccess(service, env, a); err != nil {
			return err
		}
	}
	fmt.Printf("%s/%s is now an SSH target (%s@%s). Add a credential: teapot ssh key|password %s %s\n", service, env, user, addr, service, env)
	return nil
}

func sshKey(service, env string, rest []string) error {
	if len(rest) < 1 {
		return fmt.Errorf("usage: teapot ssh key <service> <env> <keyfile>")
	}
	pem, err := os.ReadFile(rest[0])
	if err != nil {
		return err
	}
	var pass string
	if sshexec.NeedsPassphrase(pem) {
		if pass, err = readHidden("Key passphrase: "); err != nil {
			return err
		}
	}
	if err := sshexec.ValidateKey(pem, pass); err != nil {
		return fmt.Errorf("not a usable private key: %w", err)
	}
	e, err := openEngine()
	if err != nil {
		return err
	}
	if err := e.SetSecret(service, env, engine.SSHKeyName, string(pem)); err != nil {
		return err
	}
	if pass != "" {
		if err := e.SetSecret(service, env, engine.SSHKeyPassName, pass); err != nil {
			return err
		}
	}
	fmt.Printf("stored SSH key for %s/%s (value withheld)\n", service, env)
	return nil
}

func sshPassword(service, env string) error {
	e, err := openEngine()
	if err != nil {
		return err
	}
	pw, err := readHidden(fmt.Sprintf("SSH password for %s/%s: ", service, env))
	if err != nil {
		return err
	}
	if err := e.SetSecret(service, env, engine.SSHPasswordName, pw); err != nil {
		return err
	}
	fmt.Printf("stored SSH password for %s/%s (value withheld)\n", service, env)
	return nil
}

func sshRun(service, env string, rest []string) error {
	if len(rest) == 0 {
		return fmt.Errorf("usage: teapot ssh run <service> <env> <command...>")
	}
	var stdin string
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice == 0 {
		b, _ := io.ReadAll(os.Stdin)
		stdin = string(b)
	}
	e, err := openEngine()
	if err != nil {
		return err
	}
	res, err := e.SSHExec(context.Background(), engine.SSHRequest{
		Service: service, Env: env, Command: strings.Join(rest, " "), Stdin: stdin,
	})
	if err != nil {
		return err
	}
	fmt.Printf("decision: %s", res.Decision)
	if res.ExitCode != nil {
		fmt.Printf("  exit: %d", *res.ExitCode)
	}
	fmt.Printf("  activity: %d\n", res.ActivityID)
	if res.Message != "" {
		fmt.Println(res.Message)
	}
	fmt.Print(res.Stdout)
	if res.Stderr != "" {
		fmt.Fprint(os.Stderr, res.Stderr)
	}
	return nil
}
