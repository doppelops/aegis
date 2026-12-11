package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

var onlyAlice = []struct{ name, role string }{{"alice", roleAdmin}}

func enrollAlice(t *testing.T, srv *server) *softPasskey {
	t.Helper()
	key := newSoftPasskey(t, 7, userWebAuthnID("alice"))
	if rec := beginAndFinishRegister(t, srv, loginPasskeyTestUser(t, srv, "alice"), key, "laptop", 1); rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body.String())
	}
	return key
}

func TestAddingAPasskeyNeedsThePasswordAgain(t *testing.T) {
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, filepath.Join(t.TempDir(), "passkeys.json"), onlyAlice))
	sess := loginPasskeyTestUser(t, srv, "alice")
	for body, want := range map[string]int{
		`{}`:                         http.StatusForbidden,
		`{"password":"wrong"}`:       http.StatusForbidden,
		`not json`:                   http.StatusBadRequest,
		`{"password":"test-pass-1"}`: http.StatusOK,
	} {
		if rec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/begin", []byte(body), sess); rec.Code != want {
			t.Errorf("register/begin %s = %d, want %d", body, rec.Code, want)
		}
	}
}

func TestRemovingAPasskeyFromTheFileRevokesIt(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, onlyAlice))
	key := enrollAlice(t, srv)
	rec, _ := assertPasskeyLogin(t, srv, key, testWebAuthnOrigin, 2, 0x05)
	if rec.Code != http.StatusOK {
		t.Fatalf("login before removal = %d %s", rec.Code, rec.Body.String())
	}
	sess := findCookie(rec, cookieSecureName)

	if err := os.WriteFile(storePath, []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := doPasskeyReq(srv, http.MethodGet, "/auth/passkeys", nil, sess); rec.Code != http.StatusUnauthorized {
		t.Errorf("session of a removed passkey = %d, want 401", rec.Code)
	}
	if rec, _ := assertPasskeyLogin(t, srv, key, testWebAuthnOrigin, 3, 0x05); rec.Code != http.StatusUnauthorized {
		t.Errorf("login with a removed passkey = %d, want 401", rec.Code)
	}
	if raw, err := os.ReadFile(filepath.Clean(storePath)); err != nil || string(raw) != "[]\n" {
		t.Errorf("the removed passkey was written back: %q %v", raw, err)
	}
}

func TestChangingThePasswordRemovesItsPasskeys(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	before := buildPasskeyUsersYAML(t, storePath, onlyAlice)
	key := enrollAlice(t, setupPasskeyServer(t, before))

	if rec, _ := assertPasskeyLogin(t, setupPasskeyServer(t, before), key, testWebAuthnOrigin, 2, 0x05); rec.Code != http.StatusOK {
		t.Fatalf("login after a restart = %d %s", rec.Code, rec.Body.String())
	}
	old, err := testPasswordHash()
	if err != nil {
		t.Fatal(err)
	}
	next, err := bcrypt.GenerateFromPassword([]byte("test-pass-2"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	changed := setupPasskeyServer(t, strings.ReplaceAll(before, string(old), string(next)))
	if rec, _ := assertPasskeyLogin(t, changed, key, testWebAuthnOrigin, 3, 0x05); rec.Code != http.StatusUnauthorized {
		t.Errorf("login after the password changed = %d, want 401", rec.Code)
	}
}

func TestOneAccountCannotTakeEveryEventStream(t *testing.T) {
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, filepath.Join(t.TempDir(), "passkeys.json"), onlyAlice))
	for i := range maxStreamsPerAccount {
		if _, ok := srv.registerSSEStream("pw:alice", "s1", "", func() {}); !ok {
			t.Fatalf("stream %d refused", i+1)
		}
	}
	if _, ok := srv.registerSSEStream("pw:alice", "s2", "", func() {}); ok {
		t.Error("one account got more streams than the limit")
	}
	if _, ok := srv.registerSSEStream("pw:bob", "s3", "", func() {}); !ok {
		t.Error("another account was refused")
	}
}
