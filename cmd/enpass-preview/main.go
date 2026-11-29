package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var errConfigure = errors.New("Set Vault Folder in Alfred’s Configure Workflow window")

func main() {
	if len(os.Args) < 2 {
		return
	}
	source := vaultPath()
	input := ""
	if len(os.Args) == 3 {
		input = os.Args[2]
	}
	switch os.Args[1] {
	case "serve":
		serve(source, os.Stdout)
	case "search":
		feedback(list("search", strings.TrimSpace(input), source))
	case "fields":
		feedback(list("fields", os.Getenv("enpass_entry"), source))
	case "act":
		if err := act(input, source); err != nil {
			showError(err.Error())
		}
	case "copy":
		signal, err := copyForPaste(input, source, doAction)
		if err != nil {
			showError(err.Error())
			return
		}
		fmt.Print(signal)
	}
}

func vaultPath() string {
	path := strings.TrimSpace(os.Getenv("enpass_vault"))
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		path = filepath.Join(home, path[2:])
	}
	if !filepath.IsAbs(path) {
		return ""
	}
	return filepath.Clean(path)
}

func list(action, input, source string) []item {
	if source == "" {
		return []item{{Title: "Configure Enpass Preview", Subtitle: errConfigure.Error()}}
	}
	response, err := send(request{Action: action, Input: input, Vault: source})
	if errors.Is(err, errLocked) && action == "search" {
		return []item{{Title: "Unlock Enpass preview", Subtitle: "Quit Enpass first, then enter the vault password in the macOS dialog", Arg: "unlock", Valid: true, Variables: map[string]string{"enpass_entry": ""}}}
	}
	if err != nil {
		return []item{{Title: err.Error()}}
	}
	if response.Error != "" {
		return []item{{Title: response.Error}}
	}
	if len(response.Items) == 0 {
		return []item{{Title: "No matching items"}}
	}
	return response.Items
}

func feedback(items []item) {
	json.NewEncoder(os.Stdout).Encode(struct {
		Items []item `json:"items"`
	}{Items: items})
}

func act(input, source string) error {
	if source == "" && input != "lock" {
		return errConfigure
	}
	if input == "unlock" {
		return unlock()
	}
	if input == "lock" {
		return doAction(request{Action: "lock"})
	}
	return errors.New("Unsupported workflow action")
}

func copyForPaste(input, source string, copyField func(request) error) (string, error) {
	if source == "" {
		return "", errConfigure
	}
	ref, ok := strings.CutPrefix(input, "copy:")
	if !ok || ref == "" {
		return "", errors.New("Unsupported workflow action")
	}
	if err := copyField(request{Action: "copy", Input: ref, Vault: source}); err != nil {
		return "", err
	}
	return "paste-ready", nil
}

func doAction(req request) error {
	response, err := send(req)
	if err != nil {
		return err
	}
	if response.Error != "" {
		return errors.New(response.Error)
	}
	return nil
}

func putClipboard(ctx context.Context, value []byte) error {
	program, err := os.Executable()
	if err != nil {
		return errors.New("Could not copy the selected field")
	}
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(program), "enpass-clipboard"))
	cmd.Stdin = bytes.NewReader(value)
	if err := cmd.Run(); err != nil {
		return errors.New("Could not copy the selected field")
	}
	return nil
}

func showError(message string) {
	const script = `on run argv
		display alert "Enpass Preview" message (item 1 of argv) as warning buttons {"OK"} giving up after 15
	end run`
	exec.Command("/usr/bin/osascript", "-e", script, message).Run()
}
