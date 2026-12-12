package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/tobischo/gokeepasslib/v3"
)

// openKeePass returns a database with protected entries unlocked for copying.
// Callers must relock the entries after preparing login jobs.
func openKeePass(ctx context.Context, path string, password []byte) (*gokeepasslib.Database, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	database := gokeepasslib.NewDatabase()
	// DBCredentials expects the SHA-256 hash, as produced by
	// NewPasswordCredentials. Hash bytes directly to avoid a master-password string.
	passwordHash := sha256.Sum256(password)
	database.Credentials = &gokeepasslib.DBCredentials{Passphrase: passwordHash[:]}
	defer clearDatabaseCredentials(database)
	defer func() {
		if database.Content != nil {
			// Parsed entries own their data; discard the duplicate decrypted payload.
			clear(database.Content.RawData)
			database.Content.RawData = nil
		}
	}()

	file, err := openRegularFile(path)
	if err != nil {
		return nil, fmt.Errorf("open KeePass database %q: %w", path, err)
	}
	// Decode is synchronous. Close the file before exposing unlocked entries.
	decodeErr := gokeepasslib.NewDecoder(file).Decode(database)
	if err := errors.Join(decodeErr, file.Close()); err != nil {
		return nil, fmt.Errorf("read KeePass database %q: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := unlockEntries(database); err != nil {
		return nil, err
	}
	return database, nil
}

func unlockEntries(database *gokeepasslib.Database) error {
	// The decoder permits missing XML elements. UnlockProtectedEntries assumes Root exists.
	if database.Content == nil || database.Content.Root == nil || len(database.Content.Root.Groups) == 0 {
		return errors.New("KeePass database has no root group")
	}
	if err := database.UnlockProtectedEntries(); err != nil {
		return fmt.Errorf("unlock protected KeePass entries: %w", err)
	}
	return nil
}

func clearDatabaseCredentials(database *gokeepasslib.Database) {
	if database == nil || database.Credentials == nil {
		return
	}
	clear(database.Credentials.Passphrase)
	clear(database.Credentials.Key)
	clear(database.Credentials.Windows)
	database.Credentials = nil
}
