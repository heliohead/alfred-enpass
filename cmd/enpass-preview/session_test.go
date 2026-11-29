package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/v-braun/alfred-enpass/internal/vaultstore"
)

const fakeValue = "fake test clipboard secret"
const fakeEntry = "raw-entry-identifier"

type fakeStore struct {
	reads int
}

func (s *fakeStore) Search(context.Context, string) ([]vaultstore.Entry, error) {
	return []vaultstore.Entry{{ID: fakeEntry, Title: "Example Login"}}, nil
}

func (s *fakeStore) Fields(_ context.Context, entry string) ([]vaultstore.Field, error) {
	if entry != fakeEntry {
		return nil, errors.New("wrong entry")
	}
	return []vaultstore.Field{{ID: 12, Kind: "password", Label: "Password"}}, nil
}

func (s *fakeStore) ReadField(_ context.Context, entry string, field int64) ([]byte, error) {
	s.reads++
	if entry != fakeEntry || field != 12 {
		return nil, errors.New("wrong field")
	}
	return []byte(fakeValue), nil
}

func TestSessionCopiesOnlySelectedValue(t *testing.T) {
	store := &fakeStore{}
	var clipboard string
	s := newSession(store, func(_ context.Context, data []byte) error {
		clipboard = string(data)
		return nil
	})
	ctx := context.Background()
	searched, _ := s.handle(ctx, request{Action: "search", Input: "Example"})
	entry := singleItem(t, searched)
	found, _ := s.handle(ctx, request{Action: "fields", Input: entry.Variables["enpass_entry"]})
	field := singleItem(t, found)
	if clipboard != "" || store.reads != 0 {
		t.Fatal("a field value was read before a copy request")
	}
	ref := strings.TrimPrefix(field.Arg, "copy:")
	foreign := newSession(store, s.paste)
	denied, _ := foreign.handle(ctx, request{Action: "copy", Input: ref})
	if denied.Error == "" || store.reads != 0 {
		t.Fatal("accepted a field selection from another session")
	}
	copied, _ := s.handle(ctx, request{Action: "copy", Input: ref})
	if copied.Error != "" || clipboard != fakeValue || store.reads != 1 {
		t.Fatal("copy did not write exactly the selected field")
	}
	assertNoSecrets(t, copied)
}

func TestSessionExplicitLock(t *testing.T) {
	path, _, done := startTestSession(t, time.Second)
	if _, err := sendTo(path, request{Action: "lock"}); err != nil {
		t.Fatal(err)
	}
	waitForSession(t, done)
	if _, err := sendTo(path, request{Action: "search"}); !errors.Is(err, errLocked) {
		t.Fatalf("locked session accepted a request: %v", err)
	}
}

func TestSessionExpiry(t *testing.T) {
	path, _, done := startTestSession(t, 40*time.Millisecond)
	waitForSession(t, done)
	if _, err := sendTo(path, request{Action: "search"}); !errors.Is(err, errLocked) {
		t.Fatalf("expired session accepted a request: %v", err)
	}
}

func TestSourceChangesInvalidateSelection(t *testing.T) {
	path, source, done := startTestSession(t, time.Second)
	searched, err := sendTo(path, request{Action: "search", Input: "Example", Vault: source})
	if err != nil {
		t.Fatal(err)
	}
	entry := singleItem(t, searched)
	fields, err := sendTo(path, request{Action: "fields", Input: entry.Arg, Vault: source})
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.TrimPrefix(singleItem(t, fields).Arg, "copy:")
	if err := os.WriteFile(filepath.Join(source, "vault.enpassdb-wal"), []byte("synthetic WAL"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := sendTo(path, request{Action: "copy", Input: ref, Vault: source})
	if err != nil || got.Error != errVaultChanged.Error() {
		t.Fatalf("copy with changed vault got %+v, %v", got, err)
	}
	waitForSession(t, done)
}

func TestPublishedFixtureSession(t *testing.T) {
	fixture := os.Getenv("ENPASS_UPSTREAM_TEST_FIXTURE")
	if fixture == "" {
		t.Skip("set ENPASS_UPSTREAM_TEST_FIXTURE to run against the published upstream fixture")
	}
	vault, err := vaultstore.Open(fixture, []byte("mymasterpassword"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	path, source, listener, before := makeTestListener(t)
	clipboard := make(chan string, 1)
	s := newSession(vault, func(_ context.Context, value []byte) error {
		clipboard <- string(value)
		return nil
	})
	done := startSession(listener, source, before, s, 2*time.Second)
	search, err := sendTo(path, request{Action: "search", Vault: source})
	if err != nil || search.Error != "" || len(search.Items) != 2 || search.Items[0].Arg != "lock" {
		t.Fatalf("fixture search failed: %v", err)
	}
	details, err := sendTo(path, request{Action: "fields", Input: search.Items[1].Arg, Vault: source})
	if err != nil || details.Error != "" || len(details.Items) < 2 {
		t.Fatalf("fixture field picker failed: %v", err)
	}
	var selected string
	for _, field := range details.Items {
		if strings.EqualFold(field.Title, "password") {
			selected = strings.TrimPrefix(field.Arg, "copy:")
		}
	}
	if selected == "" || len(clipboard) != 0 {
		t.Fatal("password field was missing, or clipboard was changed before selection")
	}
	copied, err := sendTo(path, request{Action: "copy", Input: selected, Vault: source})
	if err != nil || copied.Error != "" || len(clipboard) != 1 {
		t.Fatalf("fixture copy failed: %v", err)
	}
	const expected = "mypassword"
	if value := <-clipboard; value != expected {
		t.Fatal("fixture copied the wrong field value")
	}
	for _, response := range []reply{search, details, copied} {
		data, err := json.Marshal(response)
		if err != nil || bytes.Contains(data, []byte(expected)) {
			t.Fatal("fixture returned the selected field value to Alfred")
		}
	}
	if _, err := sendTo(path, request{Action: "lock"}); err != nil {
		t.Fatal(err)
	}
	waitForSession(t, done)
}

func TestStampRejectsSymlinkedVaultFile(t *testing.T) {
	folder := t.TempDir()
	target := filepath.Join(folder, "other")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(folder, "vault.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := stamp(folder); err == nil {
		t.Fatal("accepted a symlinked vault file")
	}
}

func singleItem(t *testing.T, response reply) item {
	t.Helper()
	assertNoSecrets(t, response)
	if response.Error != "" || len(response.Items) != 1 {
		t.Fatalf("unexpected response: %+v", response)
	}
	return response.Items[0]
}

func assertNoSecrets(t *testing.T, response reply) {
	t.Helper()
	data, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(fakeValue)) || bytes.Contains(data, []byte(fakeEntry)) {
		t.Fatal("workflow reply contained a field value or raw identifier")
	}
}

func startTestSession(t *testing.T, ttl time.Duration) (string, string, <-chan struct{}) {
	t.Helper()
	path, folder, listener, before := makeTestListener(t)
	s := newSession(&fakeStore{}, func(context.Context, []byte) error { return errors.New("clipboard should not be reached") })
	return path, folder, startSession(listener, folder, before, s, ttl)
}

func makeTestListener(t *testing.T) (string, string, *net.UnixListener, sourceStamp) {
	t.Helper()
	folder, err := os.MkdirTemp("/tmp", "enpass-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	for _, filename := range vaultFiles {
		if err := os.WriteFile(filepath.Join(folder, filename), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := stamp(folder)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := listen(folder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	path := filepath.Join(folder, "socket")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket is not private: %v", err)
	}
	return path, folder, listener, before
}

func startSession(listener *net.UnixListener, folder string, before sourceStamp, s *session, ttl time.Duration) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer listener.Close()
		runSession(listener, folder, before, s, time.Now().Add(ttl))
	}()
	return done
}

func waitForSession(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("session did not close")
	}
}
