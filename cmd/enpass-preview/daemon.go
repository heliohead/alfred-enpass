package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/v-braun/alfred-enpass/internal/vaultstore"
)

const lifetime = 3 * time.Minute
const requestTimeout = 4 * time.Second

var errLocked = errors.New("Enpass preview is locked")
var errPrivate = errors.New("Could not open a private Enpass session directory")

func runtimeDir() (string, error) {
	path := filepath.Join("/tmp", "alfred-enpass-preview-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return "", errPrivate
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", errPrivate
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) {
		return "", errPrivate
	}
	return path, nil
}

func unlock() error {
	program, err := os.Executable()
	if err != nil {
		return errors.New("Could not start the Enpass preview session")
	}
	read, write, err := os.Pipe()
	if err != nil {
		return errors.New("Could not start the Enpass preview session")
	}
	defer read.Close()

	cmd := exec.Command(program, "serve")
	cmd.Stdout = write
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	write.Close()
	if err != nil {
		return errors.New("Could not start the Enpass preview session")
	}
	defer cmd.Process.Release()

	var response reply
	if err := json.NewDecoder(io.LimitReader(read, 4096)).Decode(&response); err != nil {
		return errors.New("The Enpass preview session did not start")
	}
	if response.Error != "" {
		return errors.New(response.Error)
	}
	return nil
}

func serve(source string, ready *os.File) {
	err := serveSession(source, ready)
	if err != nil {
		json.NewEncoder(ready).Encode(reply{Error: err.Error()})
	}
	ready.Close()
}

func serveSession(source string, ready *os.File) error {
	if source == "" {
		return errConfigure
	}
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	lock, err := lockSession(dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	copyDir := filepath.Join(dir, "snapshot")
	if err := os.RemoveAll(copyDir); err != nil || os.Mkdir(copyDir, 0700) != nil {
		return errPrivate
	}
	defer os.RemoveAll(copyDir)

	before, err := snapshot(source, copyDir)
	if err != nil {
		return err
	}
	vault, err := unlockSnapshot(copyDir)
	if err != nil {
		return err
	}
	defer vault.Close()
	if !before.matches(source) {
		return errVaultChanged
	}

	listener, err := listen(dir)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := json.NewEncoder(ready).Encode(reply{}); err != nil {
		return nil
	}
	ready.Close()
	return runSession(listener, source, before, newSession(vault, putClipboard), time.Now().Add(lifetime))
}

func lockSession(dir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "session.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errPrivate
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("Enpass preview is already open or unlocking")
	}
	return lock, nil
}

func listen(dir string) (*net.UnixListener, error) {
	path := filepath.Join(dir, "socket")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, errPrivate
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errPrivate
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, errPrivate
	}
	return listener, nil
}

func unlockSnapshot(copyDir string) (*vaultstore.Vault, error) {
	const script = `text returned of (display dialog "Enter the password for the vault configured in Enpass Preview." with title "Unlock Enpass Preview" default answer "" with hidden answer buttons {"Cancel", "Unlock"} default button "Unlock" cancel button "Cancel" giving up after 90)`
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	result, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Output()
	if err != nil {
		return nil, errors.New("Unlock canceled or password dialog unavailable")
	}
	defer clear(result)
	return vaultstore.Open(copyDir, bytes.TrimSuffix(result, []byte("\n")))
}

func runSession(listener *net.UnixListener, source string, before sourceStamp, s *session, expires time.Time) error {
	listener.SetDeadline(expires)
	for time.Now().Before(expires) {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return nil
		}
		stop := serveRequest(conn, source, before, s, expires)
		conn.Close()
		if stop {
			return nil
		}
	}
	return nil
}

func serveRequest(conn net.Conn, source string, before sourceStamp, s *session, expires time.Time) bool {
	deadline := minTime(expires, time.Now().Add(requestTimeout))
	conn.SetDeadline(deadline)
	var req request
	if err := json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&req); err != nil {
		return false
	}
	if !time.Now().Before(expires) {
		return true
	}
	if req.Action != "lock" && (req.Vault != source || !before.matches(source)) {
		json.NewEncoder(conn).Encode(reply{Error: errVaultChanged.Error()})
		return true
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	response, stop := s.handle(ctx, req)
	json.NewEncoder(conn).Encode(response)
	return stop
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func send(req request) (reply, error) {
	dir, err := runtimeDir()
	if err != nil {
		return reply{}, err
	}
	return sendTo(filepath.Join(dir, "socket"), req)
}

func sendTo(socket string, req request) (reply, error) {
	conn, err := net.DialTimeout("unix", socket, requestTimeout)
	if err != nil {
		return reply{}, errLocked
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(requestTimeout + time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return reply{}, errLocked
	}
	var response reply
	if err := json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&response); err != nil {
		return reply{}, errLocked
	}
	return response, nil
}
