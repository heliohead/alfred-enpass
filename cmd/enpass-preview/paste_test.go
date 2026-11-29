package main

import (
	"errors"
	"testing"
)

func TestCopyForPasteSignalsAfterSuccessfulCopy(t *testing.T) {
	want := request{Action: "copy", Input: "opaque-ref", Vault: "/demo"}
	copied := false
	signal, err := copyForPaste("copy:opaque-ref", "/demo", func(req request) error {
		if req != want {
			t.Fatalf("got request %+v; want %+v", req, want)
		}
		copied = true
		return nil
	})
	if !copied || err != nil || signal != "paste-ready" {
		t.Fatalf("got signal %q, err %v, copied %v", signal, err, copied)
	}
}

func TestCopyForPasteDoesNotSignalAfterFailure(t *testing.T) {
	for _, failure := range []error{errLocked, errVaultChanged, errors.New("could not copy the selected field")} {
		signal, err := copyForPaste("copy:opaque-ref", "/demo", func(request) error { return failure })
		if !errors.Is(err, failure) || signal != "" {
			t.Fatalf("got signal %q, err %v; want no signal and %v", signal, err, failure)
		}
	}
}

func TestCopyForPasteRejectsControlActions(t *testing.T) {
	for _, action := range []string{"unlock", "lock", "copy:"} {
		signal, err := copyForPaste(action, "/demo", func(request) error {
			t.Fatal("unexpected clipboard write")
			return nil
		})
		if err == nil || signal != "" {
			t.Fatalf("action %q: got signal %q, err %v", action, signal, err)
		}
	}
}
