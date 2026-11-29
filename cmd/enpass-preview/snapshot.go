package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

var vaultFiles = [...]string{"vault.json", "vault.enpassdb"}
var errInUse = errors.New("Quit Enpass with Command-Q before unlocking the workflow")
var errVaultChanged = errors.New("The vault changed; unlock again for a fresh copy")

type sourceStamp [len(vaultFiles)]os.FileInfo

func enpassClosed() bool {
	err := exec.Command("/usr/bin/pgrep", "-x", "Enpass").Run()
	var status *exec.ExitError
	return errors.As(err, &status) && status.ExitCode() == 1
}

func snapshot(source, target string) (sourceStamp, error) {
	if !enpassClosed() {
		return sourceStamp{}, errInUse
	}
	before, err := stamp(source)
	if err != nil {
		return sourceStamp{}, err
	}
	for i, name := range vaultFiles {
		if err := copyFile(filepath.Join(source, name), filepath.Join(target, name), before[i]); err != nil {
			return sourceStamp{}, err
		}
	}
	if !enpassClosed() || !before.matches(source) {
		return sourceStamp{}, errVaultChanged
	}
	return before, nil
}

func stamp(source string) (sourceStamp, error) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(filepath.Join(source, "vault.enpassdb"+suffix)); !os.IsNotExist(err) {
			return sourceStamp{}, errInUse
		}
	}
	var result sourceStamp
	for i, name := range vaultFiles {
		info, err := os.Lstat(filepath.Join(source, name))
		if err != nil || !info.Mode().IsRegular() {
			return sourceStamp{}, errors.New("The configured folder does not contain both vault files")
		}
		result[i] = info
	}
	return result, nil
}

func (s sourceStamp) matches(source string) bool {
	current, err := stamp(source)
	if err != nil {
		return false
	}
	for i := range s {
		if !sameFileState(s[i], current[i]) {
			return false
		}
	}
	return true
}

func sameFileState(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func copyFile(source, target string, expected os.FileInfo) error {
	failure := errors.New("Could not make a private copy of the vault")
	in, err := os.Open(source)
	if err != nil {
		return failure
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil || !sameFileState(expected, info) {
		return errVaultChanged
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return failure
	}
	size, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || size != expected.Size() {
		return failure
	}
	return nil
}
