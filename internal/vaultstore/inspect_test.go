package vaultstore

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

const fixturePassword = "fake vault fixture password"
const fixtureMetadata = `{"encryption_algo":"aes-256-cbc","kdf_algo":"pbkdf2","kdf_iter":3200,"have_keyfile":0}`

func TestInspectVault(t *testing.T) {
	cases := []struct {
		profile int
		pragmas []string
	}{
		{3, []string{"cipher_page_size = 1024", "kdf_iter = 64000", "cipher_hmac_algorithm = HMAC_SHA1", "cipher_kdf_algorithm = PBKDF2_HMAC_SHA1"}},
		{4, []string{"cipher_page_size = 4096", "kdf_iter = 256000", "cipher_hmac_algorithm = HMAC_SHA512", "cipher_kdf_algorithm = PBKDF2_HMAC_SHA512"}},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.profile), func(t *testing.T) {
			folder := makeFixture(t, tc.pragmas)
			dbPath := filepath.Join(folder, "vault.enpassdb")
			before := fileHash(t, dbPath)

			vault, err := Open(folder, []byte(fixturePassword))
			if err != nil {
				t.Fatal(err)
			}
			got, err := vault.Count(context.Background())
			vault.Close()
			want := ItemCounts{Total: 4, Active: 1, Trashed: 1, Deleted: 1, Unknown: 1}
			if err != nil || vault.Profile != tc.profile || got != want {
				t.Fatalf("got profile %d, %+v, %v; want profile %d, %+v", vault.Profile, got, err, tc.profile, want)
			}
			if _, err := Open(folder, []byte("wrong fixture password")); !errors.Is(err, ErrUnlock) {
				t.Fatalf("wrong password: got %v, want unlock failure", err)
			}
			if after := fileHash(t, dbPath); after != before {
				t.Fatal("inspection modified the database")
			}
			files, err := os.ReadDir(folder)
			if err != nil || len(files) != 2 {
				t.Fatalf("inspection left unexpected files: %v, %v", files, err)
			}
		})
	}
}

func TestInspectVaultMissingDatabase(t *testing.T) {
	folder := t.TempDir()
	writeFixtureMetadata(t, folder)
	_, err := Open(folder, []byte(fixturePassword))
	if err == nil || err.Error() != "could not read the vault copy's database header" {
		t.Fatalf("unexpected missing database error: %v", err)
	}
}

func TestDatabaseRejectsWrites(t *testing.T) {
	folder := makeFixture(t, nil)
	path := filepath.Join(folder, "vault.enpassdb")
	salt, err := readSalt(path)
	if err != nil {
		t.Fatal(err)
	}
	key := pbkdf2.Key([]byte(fixturePassword), salt[:], 3200, 32, sha512.New)
	db, err := sql.Open("sqlite3", readOnlyURI(path, key))
	if err != nil {
		t.Fatal("could not configure read-only connection")
	}
	defer db.Close()

	var entries int
	if err := db.QueryRow("SELECT count(*) FROM item").Scan(&entries); err != nil || entries != 4 {
		t.Fatalf("fixture must be readable first: %d, %v", entries, err)
	}
	if _, err := db.Exec("PRAGMA query_only = OFF"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM item"); err == nil {
		t.Fatal("read-only connection accepted a write")
	}
}

func makeFixture(t *testing.T, pragmas []string) string {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "fake #vault?")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixtureMetadata(t, folder)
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

	salt := []byte("fixed test salt!")
	key := pbkdf2.Key([]byte(fixturePassword), salt, 3200, 32, sha512.New)
	statements := []string{fmt.Sprintf(`PRAGMA key = "x'%s'"`, hex.EncodeToString(append(key, salt...)))}
	for _, pragma := range pragmas {
		statements = append(statements, "PRAGMA "+pragma)
	}
	statements = append(statements,
		"CREATE TABLE item (deleted INTEGER, trashed INTEGER)",
		"INSERT INTO item VALUES (0, 0), (1, 0), (0, 1), (NULL, NULL)",
	)
	for i, statement := range statements {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatalf("fixture statement %d failed: %v", i, err)
		}
	}
	return folder
}

func writeFixtureMetadata(t *testing.T, folder string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(folder, "vault.json"), []byte(fixtureMetadata), 0600); err != nil {
		t.Fatal(err)
	}
}

func fileHash(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(data)
}
