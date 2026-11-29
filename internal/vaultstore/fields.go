package vaultstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

type Entry struct {
	ID    string
	Title string
}

type Field struct {
	ID    int64
	Kind  string
	Label string
}

const visibleEntries = `i.deleted = 0 AND i.trashed = 0 AND COALESCE(i.archived, 0) = 0`
const visibleFields = `f.deleted = 0 AND length(f.value) > 0 AND f.type <> 'section'`

var (
	errEntries   = errors.New("could not list vault entries")
	errFields    = errors.New("could not list entry fields")
	errSelection = errors.New("the selected field is unavailable")
	errDecrypt   = errors.New("could not decrypt the selected field")
)

func (v *Vault) Search(ctx context.Context, query string) ([]Entry, error) {
	const statement = `SELECT i.uuid, i.title FROM item AS i WHERE ` + visibleEntries + ` AND i.title IS NOT NULL ORDER BY i.title COLLATE NOCASE, i.uuid`
	rows, err := v.conn.QueryContext(ctx, statement)
	if err != nil {
		return nil, errEntries
	}
	defer rows.Close()

	entries := make([]Entry, 0, 50)
	words := strings.Fields(strings.ToLower(query))
	for rows.Next() && len(entries) < 50 {
		var entry Entry
		if err := rows.Scan(&entry.ID, &entry.Title); err != nil {
			return nil, errEntries
		}
		if matches(entry.Title, words) {
			entries = append(entries, entry)
		}
	}
	if rows.Err() != nil {
		return nil, errEntries
	}
	return entries, nil
}

func matches(title string, words []string) bool {
	title = strings.ToLower(title)
	for _, word := range words {
		if !strings.Contains(title, word) {
			return false
		}
	}
	return true
}

func (v *Vault) Fields(ctx context.Context, entryID string) ([]Field, error) {
	const statement = `SELECT f.id, f.type, COALESCE(f.label, '') FROM itemfield AS f JOIN item AS i ON i.uuid = f.item_uuid WHERE i.uuid = ? AND ` + visibleEntries + ` AND ` + visibleFields + ` ORDER BY f.orde, f.id`
	rows, err := v.conn.QueryContext(ctx, statement, entryID)
	if err != nil {
		return nil, errFields
	}
	defer rows.Close()

	fields := make([]Field, 0)
	for rows.Next() {
		var field Field
		if err := rows.Scan(&field.ID, &field.Kind, &field.Label); err != nil {
			return nil, errFields
		}
		fields = append(fields, field)
	}
	if rows.Err() != nil {
		return nil, errFields
	}
	return fields, nil
}

func (v *Vault) ReadField(ctx context.Context, entryID string, fieldID int64) ([]byte, error) {
	const statement = `SELECT f.type, COALESCE(f.sensitive, 0), f.value, i.key FROM itemfield AS f JOIN item AS i ON i.uuid = f.item_uuid WHERE i.uuid = ? AND f.id = ? AND ` + visibleEntries + ` AND ` + visibleFields
	var kind string
	var sensitive bool
	var value, key []byte
	err := v.conn.QueryRowContext(ctx, statement, entryID, fieldID).Scan(&kind, &sensitive, &value, &key)
	defer clear(key)
	if err != nil {
		return nil, errSelection
	}
	return decodeValue(kind, sensitive, entryID, value, key)
}

func decodeValue(kind string, sensitive bool, entryID string, value, key []byte) ([]byte, error) {
	if sensitive || kind == "password" {
		decrypted, err := decryptField(entryID, value, key)
		clear(value)
		if err != nil {
			return nil, err
		}
		value = decrypted
	}
	if kind != "totp" {
		return value, nil
	}
	defer clear(value)
	code, err := totp.GenerateCode(strings.Join(strings.Fields(string(value)), ""), time.Now())
	if err != nil {
		return nil, errors.New("could not generate a code for the selected field")
	}
	return []byte(code), nil
}

func decryptField(entryID string, value, key []byte) ([]byte, error) {
	if len(key) != 44 {
		return nil, errDecrypt
	}
	aad, err := hex.DecodeString(strings.ReplaceAll(entryID, "-", ""))
	if err != nil || len(aad) != 16 {
		return nil, errDecrypt
	}
	ciphertext := make([]byte, hex.DecodedLen(len(value)))
	if _, err := hex.Decode(ciphertext, value); err != nil {
		return nil, errDecrypt
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, errDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errDecrypt
	}
	plaintext, err := gcm.Open(nil, key[32:], ciphertext, aad)
	if err != nil {
		return nil, errDecrypt
	}
	return plaintext, nil
}
