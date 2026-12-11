package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/argon2"
)

// lockKeys locks the passkey list and brings it up to date with the file, so removing an entry
// there revokes it without a restart. The caller must unlock pm.mu even after an error. On error
// the list is empty and must not be saved.
func (pm *passkeyManager) lockKeys() error {
	pm.mu.Lock()
	return pm.syncLocked()
}

func (pm *passkeyManager) syncLocked() error {
	info, err := os.Stat(pm.storePath)
	if err == nil && sameVersion(pm.seen, info) {
		return nil
	}
	pm.keys, pm.seen = nil, nil // nothing is trusted unless the file can be read
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var keys []storedPasskey
	if err == nil {
		keys, err = loadPasskeyStore(pm.storePath)
	}
	if err != nil {
		slog.Error("aegis-ui cannot read the passkey store; passkeys are off until it is fixed", "error", err)
		return err
	}
	kept, changed := bindPasswords(keys, pm.users)
	pm.keys, pm.seen = kept, info
	if changed {
		if err := pm.saveLocked(); err != nil {
			slog.Warn("aegis-ui cannot update the passkey store", "error", err)
		}
	}
	return nil
}

func sameVersion(a, b os.FileInfo) bool {
	return a != nil && os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

// bindPasswords drops passkeys added under a password that has since changed, and records the
// current one on passkeys saved before Aegis tracked it.
func bindPasswords(keys []storedPasskey, users []userAccount) (kept []storedPasskey, changed bool) {
	for _, k := range keys {
		i := slices.IndexFunc(users, func(u userAccount) bool { return strings.EqualFold(u.username, k.User) })
		if i >= 0 {
			tag := passwordTag(users[i], k.Credential.ID)
			if k.PasswordTag == "" {
				k.PasswordTag, changed = tag, true
			}
			if k.PasswordTag != tag {
				slog.Warn("aegis-ui removed a passkey because its account's password changed", "user", k.User, "label", k.Label)
				changed = true
				continue
			}
		}
		kept = append(kept, k)
	}
	return kept, changed
}

// passwordTag identifies the password an account has now.
func passwordTag(u userAccount, credentialID []byte) string {
	if u.passwordHash != "" {
		sum := sha256.Sum256([]byte("aegis-ui-passkey:" + u.passwordHash))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	// A password from the environment is not hashed, so make the stored tag costly to guess from.
	return base64.RawURLEncoding.EncodeToString(argon2.IDKey([]byte(u.rawPassword), credentialID, 1, 64*1024, 4, 32))
}
