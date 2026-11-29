package vaultstore

import (
	"context"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	_ "github.com/mutecomm/go-sqlcipher/v4"
	"golang.org/x/crypto/pbkdf2"
)

type vaultMetadata struct {
	Encryption string `json:"encryption_algo"`
	KDF        string `json:"kdf_algo"`
	Iterations int    `json:"kdf_iter"`
	HasKeyFile int    `json:"have_keyfile"`
}

type Vault struct {
	db      *sql.DB
	conn    *sql.Conn
	Profile int
}

type ItemCounts struct {
	Total   int
	Active  int
	Trashed int
	Deleted int
	Unknown int
}

var (
	ErrUnlock      = errors.New("could not unlock the vault copy with SQLCipher v4 or v3")
	cipherDefaults sync.Mutex
)

func Open(folder string, password []byte) (*Vault, error) {
	if len(password) == 0 {
		return nil, errors.New("enter the vault's password")
	}
	metadata, err := readMetadata(filepath.Join(folder, "vault.json"))
	if err != nil {
		return nil, err
	}
	path := filepath.Join(folder, "vault.enpassdb")
	salt, err := readSalt(path)
	if err != nil {
		return nil, errors.New("could not read the vault copy's database header")
	}
	key := pbkdf2.Key(password, salt[:], metadata.Iterations, 32, sha512.New)
	defer clear(key)

	for _, profile := range []int{4, 3} {
		if vault := openProfile(path, key, profile); vault != nil {
			return vault, nil
		}
	}
	return nil, ErrUnlock
}

func (v *Vault) Close() {
	v.conn.Close()
	v.db.Close()
}

func (v *Vault) Count(ctx context.Context) (ItemCounts, error) {
	const query = `SELECT count(*),
		count(CASE WHEN deleted = 0 AND trashed = 0 THEN 1 END),
		count(CASE WHEN deleted = 0 AND trashed <> 0 THEN 1 END),
		count(CASE WHEN deleted <> 0 THEN 1 END)
		FROM item`
	var items ItemCounts
	err := v.conn.QueryRowContext(ctx, query).Scan(&items.Total, &items.Active, &items.Trashed, &items.Deleted)
	if err != nil {
		return items, errors.New("the checker unlocked the copy but did not recognize its item table")
	}
	items.Unknown = items.Total - items.Active - items.Trashed - items.Deleted
	return items, nil
}

func readMetadata(path string) (vaultMetadata, error) {
	var metadata vaultMetadata
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &metadata) != nil {
		return metadata, errors.New("could not read the vault copy's metadata")
	}
	if metadata.HasKeyFile != 0 {
		return metadata, errors.New("this vault requires a key file; only password-only vaults are supported")
	}
	if metadata.Encryption != "aes-256-cbc" || metadata.KDF != "pbkdf2" || metadata.Iterations < 1 || metadata.Iterations > 2_000_000 {
		return metadata, errors.New("unsupported encryption settings in the vault copy")
	}
	return metadata, nil
}

func readSalt(path string) ([16]byte, error) {
	var salt [16]byte
	file, err := os.Open(path)
	if err != nil {
		return salt, err
	}
	defer file.Close()

	_, err = io.ReadFull(file, salt[:])
	return salt, err
}

func openProfile(path string, key []byte, profile int) *Vault {
	cipherDefaults.Lock()
	defer cipherDefaults.Unlock()

	settings, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil
	}
	defer settings.Close()
	defer setCipherDefault(settings, 4)
	if err := setCipherDefault(settings, profile); err != nil {
		return nil
	}

	db, err := sql.Open("sqlite3", readOnlyURI(path, key))
	if err != nil {
		return nil
	}
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil
	}
	vault := &Vault{db: db, conn: conn, Profile: profile}
	var tables int
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&tables); err != nil {
		vault.Close()
		return nil
	}
	return vault
}

func readOnlyURI(path string, key []byte) string {
	params := url.Values{
		"mode":        {"ro"},
		"immutable":   {"1"},
		"_query_only": {"1"},
		"_pragma_key": {"x'" + hex.EncodeToString(key) + "'"},
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: params.Encode()}
	return uri.String()
}

func setCipherDefault(db *sql.DB, profile int) error {
	_, err := db.Exec(fmt.Sprintf("PRAGMA cipher_default_compatibility = %d", profile))
	return err
}
