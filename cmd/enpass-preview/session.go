package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/v-braun/alfred-enpass/internal/vaultstore"
)

type request struct {
	Action string
	Input  string
	Vault  string
}

type reply struct {
	Items []item `json:",omitempty"`
	Error string `json:",omitempty"`
}

type item struct {
	Title     string            `json:"title"`
	Subtitle  string            `json:"subtitle,omitempty"`
	Arg       string            `json:"arg,omitempty"`
	Valid     bool              `json:"valid"`
	Variables map[string]string `json:"variables,omitempty"`
}

type selection struct {
	entry string
	field int64
}

type fieldStore interface {
	Search(context.Context, string) ([]vaultstore.Entry, error)
	Fields(context.Context, string) ([]vaultstore.Field, error)
	ReadField(context.Context, string, int64) ([]byte, error)
}

type session struct {
	vault   fieldStore
	seed    [32]byte
	entries map[string]string
	fields  map[string]selection
	paste   func(context.Context, []byte) error
}

func newSession(vault fieldStore, paste func(context.Context, []byte) error) *session {
	s := &session{vault: vault, entries: make(map[string]string), fields: make(map[string]selection), paste: paste}
	rand.Read(s.seed[:])
	return s
}

func (s *session) handle(ctx context.Context, req request) (reply, bool) {
	switch req.Action {
	case "search":
		return makeReply(s.search(ctx, req.Input)), false
	case "fields":
		return makeReply(s.listFields(ctx, req.Input)), false
	case "copy":
		return makeReply(nil, s.copy(ctx, req.Input)), false
	case "lock":
		return reply{}, true
	default:
		return reply{Error: "Unsupported workflow action"}, false
	}
}

func makeReply(items []item, err error) reply {
	if err != nil {
		return reply{Error: err.Error()}
	}
	return reply{Items: items}
}

func (s *session) search(ctx context.Context, query string) ([]item, error) {
	entries, err := s.vault.Search(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]item, 0, len(entries)+1)
	if query == "" {
		items = append(items, item{Title: "Lock Enpass preview", Arg: "lock", Valid: true, Variables: map[string]string{"enpass_entry": ""}})
	}
	for _, entry := range entries {
		ref := s.ref("entry/" + entry.ID)
		s.entries[ref] = entry.ID
		items = append(items, item{Title: entry.Title, Subtitle: "Choose a field to copy", Arg: ref, Valid: true, Variables: map[string]string{"enpass_entry": ref}})
	}
	return items, nil
}

func (s *session) listFields(ctx context.Context, ref string) ([]item, error) {
	entry, ok := s.entries[ref]
	if !ok {
		return nil, errors.New("That selection has expired; search again")
	}
	fields, err := s.vault.Fields(ctx, entry)
	if err != nil {
		return nil, err
	}
	items := make([]item, 0, len(fields))
	for _, field := range fields {
		ref := s.ref("field/" + entry + "/" + strconv.FormatInt(field.ID, 10))
		s.fields[ref] = selection{entry: entry, field: field.ID}
		title := field.Label
		if title == "" {
			title = field.Kind
		}
		items = append(items, item{Title: title, Subtitle: "Copy to clipboard", Arg: "copy:" + ref, Valid: true})
	}
	return items, nil
}

func (s *session) copy(ctx context.Context, ref string) error {
	chosen, ok := s.fields[ref]
	if !ok {
		return errors.New("That selection has expired; search again")
	}
	value, err := s.vault.ReadField(ctx, chosen.entry, chosen.field)
	if err != nil {
		return err
	}
	defer clear(value)
	if ctx.Err() != nil {
		return errors.New("The session expired before copying")
	}
	return s.paste(ctx, value)
}

func (s *session) ref(value string) string {
	mac := hmac.New(sha256.New, s.seed[:])
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}
