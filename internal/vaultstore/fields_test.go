package vaultstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

const fakeID = "00112233-4455-6677-8899-aabbccddeeff"
const fakeSecret = "synthetic clipboard password"

func TestSearchListAndReadField(t *testing.T) {
	for _, profile := range []int{3, 4} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			vault, err := Open(fieldFixture(t, profile), []byte(fixturePassword))
			if err != nil {
				t.Fatal(err)
			}
			defer vault.Close()

			ctx := context.Background()
			entries, err := vault.Search(ctx, "EXAMPLE login")
			if err != nil || len(entries) != 1 || entries[0].ID != fakeID {
				t.Fatalf("unexpected search result: %+v, %v", entries, err)
			}
			fields, err := vault.Fields(ctx, fakeID)
			if err != nil || len(fields) != 3 || fields[0].Kind != "username" || fields[1].Kind != "password" {
				t.Fatalf("unexpected field list: %+v, %v", fields, err)
			}
			assertField(t, vault, 1, "fake-user")
			assertField(t, vault, 2, fakeSecret)
			for _, id := range []int64{3, 4, 5, 6} {
				if _, err := vault.ReadField(ctx, fakeID, id); err == nil {
					t.Fatalf("returned malformed or hidden field %d", id)
				}
			}
		})
	}
}

func TestMalformedFieldKey(t *testing.T) {
	if _, err := decryptField(fakeID, []byte("0011"), []byte("short")); err == nil {
		t.Fatal("accepted a malformed key")
	}
}

func assertField(t *testing.T, vault *Vault, fieldID int64, want string) {
	t.Helper()
	value, err := vault.ReadField(context.Background(), fakeID, fieldID)
	if err != nil || string(value) != want {
		t.Fatalf("field %d did not return the expected fixture value: %v", fieldID, err)
	}
}

func fieldFixture(t *testing.T, profile int) string {
	t.Helper()
	folder := t.TempDir()
	writeFixtureMetadata(t, folder)
	salt := []byte("fixed test salt!")
	rawKey := pbkdf2.Key([]byte(fixturePassword), salt, 3200, 32, sha512.New)
	uri := url.URL{Scheme: "file", Path: filepath.Join(folder, "vault.enpassdb")}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	key := []byte("12345678901234567890123456789012nonce-fixtur")
	execFixture(t, conn, fmt.Sprintf(`PRAGMA key = "x'%s'"`, hex.EncodeToString(append(rawKey, salt...))))
	execFixture(t, conn, fmt.Sprintf("PRAGMA cipher_compatibility = %d", profile))
	execFixture(t, conn, "CREATE TABLE item (uuid TEXT, title TEXT, deleted INTEGER, trashed INTEGER, archived INTEGER, key BLOB)")
	execFixture(t, conn, "CREATE TABLE itemfield (id INTEGER, item_uuid TEXT, type TEXT, label TEXT, value TEXT, deleted INTEGER, historical INTEGER, sensitive INTEGER, orde INTEGER)")
	execFixture(t, conn, "INSERT INTO item VALUES (?, 'Example Login', 0, 0, 0, ?), ('other', 'Example Login', 0, 1, 0, NULL), ('archived', 'Example Login', 0, 0, 1, NULL)", fakeID, key)
	const field = "INSERT INTO itemfield VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
	execFixture(t, conn, field, 1, fakeID, "username", "Username", "fake-user", 0, 1, 0, 1)
	execFixture(t, conn, field, 2, fakeID, "password", "Password", fixtureCiphertext(t, key), 0, 1, 1, 2)
	execFixture(t, conn, field, 3, fakeID, "password", "Malformed", "0011", 0, 0, 1, 3)
	execFixture(t, conn, field, 4, fakeID, "text", "Deleted", "deleted", 1, 0, 0, 4)
	execFixture(t, conn, field, 5, fakeID, "section", "Section", "section", 0, 1, 0, 5)
	execFixture(t, conn, field, 6, "other", "text", "Other entry", "other", 0, 0, 0, 6)
	return folder
}

func fixtureCiphertext(t *testing.T, key []byte) string {
	t.Helper()
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := hex.DecodeString("00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(gcm.Seal(nil, key[32:], []byte(fakeSecret), aad))
}

func execFixture(t *testing.T, conn *sql.Conn, statement string, args ...any) {
	t.Helper()
	if _, err := conn.ExecContext(context.Background(), statement, args...); err != nil {
		t.Fatal(err)
	}
}

func TestUpstreamFixture(t *testing.T) {
	folder := os.Getenv("ENPASS_UPSTREAM_TEST_FIXTURE")
	if folder == "" {
		t.Skip("set ENPASS_UPSTREAM_TEST_FIXTURE to run against the published upstream fixture")
	}
	vault, err := Open(folder, []byte("mymasterpassword"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()

	ctx := context.Background()
	entries, err := vault.Search(ctx, "")
	if err != nil || len(entries) != 1 {
		t.Fatalf("fixture search returned %d entries: %v", len(entries), err)
	}
	fields, err := vault.Fields(ctx, entries[0].ID)
	if err != nil || len(fields) == 0 {
		t.Fatalf("fixture returned %d fields: %v", len(fields), err)
	}
	for _, field := range fields {
		if field.Kind != "password" {
			continue
		}
		value, err := vault.ReadField(ctx, entries[0].ID, field.ID)
		if err != nil || len(value) == 0 {
			t.Fatalf("fixture password could not be read: %v", err)
		}
		return
	}
	t.Fatal("fixture did not list a password field")
}
