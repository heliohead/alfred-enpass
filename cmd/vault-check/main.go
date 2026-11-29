package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/v-braun/alfred-enpass/internal/vaultstore"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: vault-check <disposable test vault folder>")
		os.Exit(2)
	}
	if err := check(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check(source string) error {
	copyDir, err := os.MkdirTemp("", "alfred-enpass-vault-check-")
	if err != nil {
		return errors.New("could not make a private temporary folder")
	}
	defer os.RemoveAll(copyDir)

	if err := copyVault(source, copyDir); err != nil {
		return err
	}
	password, err := promptPassword()
	if err != nil {
		return err
	}
	defer clear(password)

	vault, err := vaultstore.Open(copyDir, password)
	if err != nil {
		return err
	}
	defer vault.Close()

	items, err := vault.Count(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("Test vault copy opened (SQLCipher %d): %d total, %d active, %d trashed, %d deleted, %d unknown status. No fields read.\n",
		vault.Profile, items.Total, items.Active, items.Trashed, items.Deleted, items.Unknown)
	return nil
}

func copyVault(source, target string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(filepath.Join(source, "vault.enpassdb"+suffix)); !os.IsNotExist(err) {
			return errors.New("quit Enpass before copying the test vault")
		}
	}
	for _, name := range []string{"vault.json", "vault.enpassdb"} {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			return fmt.Errorf("could not read test vault file %s", name)
		}
		if err := os.WriteFile(filepath.Join(target, name), data, 0600); err != nil {
			return fmt.Errorf("could not copy test vault file %s", name)
		}
	}
	return nil
}

func promptPassword() ([]byte, error) {
	const script = `text returned of (display dialog "Enter this test vault's own password, not your main Enpass app password." with title "Alfred Enpass Compatibility Check" default answer "" with hidden answer buttons {"Cancel", "Check"} default button "Check" cancel button "Cancel")`
	result, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
	if err != nil {
		return nil, errors.New("password prompt canceled or unavailable")
	}
	return bytes.TrimSuffix(result, []byte("\n")), nil
}
