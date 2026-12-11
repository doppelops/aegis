package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	webauthnCookiePlain   = "aegis_ui_webauthn"
	webauthnCookieSecure  = "__Host-aegis_ui_webauthn"
	passkeyCeremonyTTL    = 5 * time.Minute
	maxPasskeyBodyBytes   = 32 << 10
	maxPasskeyStoreBytes  = 2 << 20
	maxPasskeyPubKeyBytes = 1024
	maxPasskeysPerUser    = 16
	maxRegCeremonies      = 64
	maxPasskeyCeremonies  = 256
	maxPasskeyLabelRunes  = 64
)

type passkeyFileConfig struct {
	Enabled       bool     `yaml:"enabled"`
	RPID          string   `yaml:"rp_id"`
	RPDisplayName string   `yaml:"rp_display_name"`
	RPOrigins     []string `yaml:"rp_origins"`
	StoreFile     string   `yaml:"store_file"`
}

type storedPasskey struct {
	ID         string              `json:"id"`
	User       string              `json:"user"`
	Label      string              `json:"label"`
	CreatedAt  time.Time           `json:"created_at"`
	LastUsedAt *time.Time          `json:"last_used_at,omitempty"`
	Credential webauthn.Credential `json:"credential"`
	// PasswordTag ties the passkey to the password the account had when it was added.
	PasswordTag string `json:"password_tag,omitempty"`
}

type passkeySummary struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type ceremonyState struct {
	kind    string
	userKey string
	session webauthn.SessionData
	exp     int64
}

type passkeyManager struct {
	wa        *webauthn.WebAuthn
	storePath string
	users     []userAccount

	mu              sync.Mutex
	keys            []storedPasskey
	seen            os.FileInfo // the store file as last read or written
	regCeremonies   map[string]ceremonyState
	loginCeremonies map[string]ceremonyState
}

type passkeyUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.id }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func userWebAuthnID(username string) []byte {
	sum := sha256.Sum256([]byte("aegis-ui-user:" + strings.ToLower(username)))
	return sum[:]
}

func newPasskeyManager(cfg passkeyFileConfig, localUsers []userAccount) (*passkeyManager, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if len(localUsers) == 0 {
		return nil, errors.New("passkeys require at least one local password account")
	}
	rpID := strings.TrimSpace(cfg.RPID)
	if rpID == "" || strings.ContainsAny(rpID, "/:\\ \t") {
		return nil, errors.New("passkeys.rp_id must be a plain hostname without scheme or port")
	}
	origins, err := validatePasskeyOrigins(cfg.RPOrigins)
	if err != nil {
		return nil, err
	}
	storePath := strings.TrimSpace(cfg.StoreFile)
	if storePath == "" {
		return nil, errors.New("passkeys.store_file is required")
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: rpID, RPDisplayName: cmp.Or(strings.TrimSpace(cfg.RPDisplayName), "Aegis Console"), RPOrigins: origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init webauthn: %w", err)
	}
	if _, err := loadPasskeyStore(storePath); err != nil {
		return nil, err
	}
	pm := &passkeyManager{
		wa: wa, storePath: storePath, users: localUsers,
		regCeremonies: make(map[string]ceremonyState), loginCeremonies: make(map[string]ceremonyState),
	}
	err = pm.lockKeys()
	pm.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return pm, nil
}

func validatePasskeyOrigins(rawOrigins []string) ([]string, error) {
	if len(rawOrigins) == 0 {
		return nil, errors.New("passkeys.rp_origins must list at least one origin")
	}
	out := make([]string, 0, len(rawOrigins))
	for _, raw := range rawOrigins {
		if err := validateOIDCURL(raw, "passkeys.rp_origins"); err != nil {
			return nil, err
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("passkeys.rp_origins entry %q must be an origin without path", raw)
		}
		out = append(out, u.Scheme+"://"+u.Host)
	}
	return out, nil
}

func loadPasskeyStore(path string) ([]storedPasskey, error) {
	raw, err := readRegularFile(path, maxPasskeyStoreBytes)
	if err == nil {
		if len(strings.TrimSpace(string(raw))) == 0 {
			return nil, nil
		}
		var keys []storedPasskey
		if decErr := json.Unmarshal(raw, &keys); decErr != nil {
			return nil, fmt.Errorf("parse passkeys store: %w", decErr)
		}
		for _, k := range keys {
			if len(k.Credential.PublicKey) > maxPasskeyPubKeyBytes {
				return nil, fmt.Errorf("parse passkeys store: credential %q public key exceeds %d-byte limit", k.ID, maxPasskeyPubKeyBytes)
			}
		}
		return keys, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read passkeys store: %w", err)
	}
	info, statErr := os.Stat(filepath.Dir(path))
	if statErr != nil || !info.IsDir() {
		return nil, fmt.Errorf("passkeys.store_file directory %q is not accessible", filepath.Dir(path))
	}
	return nil, nil
}

func (pm *passkeyManager) saveLocked() error {
	raw, err := json.MarshalIndent(pm.keys, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if int64(len(raw)) > maxPasskeyStoreBytes {
		return errors.New("passkey store exceeds size limit")
	}
	tmp, err := os.CreateTemp(filepath.Dir(pm.storePath), ".passkeys-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, pm.storePath); err != nil {
		return err
	}
	pm.seen, _ = os.Stat(pm.storePath) // nil makes the next use read it again
	return nil
}

func (pm *passkeyManager) credentialsFor(userKey string) []webauthn.Credential {
	_ = pm.lockKeys()
	defer pm.mu.Unlock()
	var out []webauthn.Credential
	for _, k := range pm.keys {
		if k.User == userKey {
			out = append(out, k.Credential)
		}
	}
	return out
}

func (pm *passkeyManager) findByCredID(rawID []byte) (storedPasskey, bool) {
	idB64 := base64.RawURLEncoding.EncodeToString(rawID)
	_ = pm.lockKeys()
	defer pm.mu.Unlock()
	for _, k := range pm.keys {
		if k.ID == idB64 || bytesEqual(k.Credential.ID, rawID) {
			return k, true
		}
	}
	return storedPasskey{}, false
}

func (pm *passkeyManager) hasID(userKey, id string) bool {
	_ = pm.lockKeys()
	defer pm.mu.Unlock()
	return slices.ContainsFunc(pm.keys, func(k storedPasskey) bool { return k.User == userKey && k.ID == id })
}

func bytesEqual(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

func (s *server) findLocalUser(username string) (userAccount, bool) {
	for _, u := range s.auth.users {
		if strings.EqualFold(u.username, username) {
			return u, true
		}
	}
	return userAccount{}, false
}

func isLocalPasskeySession(c sessionClaims) bool {
	return (c.Via == "password" || c.Via == "passkey") && strings.HasPrefix(c.Subject, "pw:")
}

func (s *server) handlePasskeyRoute(w http.ResponseWriter, r *http.Request) {
	if s.auth.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.URL.Path == "/auth/passkeys" && r.Method == http.MethodGet:
		s.handlePasskeyList(w, r)
	case r.URL.Path == "/auth/passkeys" && r.Method == http.MethodDelete:
		s.handlePasskeyDelete(w, r)
	case r.URL.Path == "/auth/passkey/register/begin" && r.Method == http.MethodPost:
		s.handlePasskeyRegisterBegin(w, r)
	case r.URL.Path == "/auth/passkey/register/finish" && r.Method == http.MethodPost:
		s.handlePasskeyRegisterFinish(w, r)
	case r.URL.Path == "/auth/passkey/login/begin" && r.Method == http.MethodPost:
		s.handlePasskeyLoginBegin(w, r)
	case r.URL.Path == "/auth/passkey/login/finish" && r.Method == http.MethodPost:
		s.handlePasskeyLoginFinish(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (pm *passkeyManager) ceremonyMap(kind string) map[string]ceremonyState {
	if kind == "reg" {
		return pm.regCeremonies
	}
	return pm.loginCeremonies
}

func (s *server) passkeyCookieName() string {
	if s.cookieSecure {
		return webauthnCookieSecure
	}
	return webauthnCookiePlain
}

func (s *server) setPasskeyCookie(w http.ResponseWriter, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure mirrors session cookie setting
		Name: s.passkeyCookieName(), Value: val, Path: "/", HttpOnly: true, Secure: s.cookieSecure,
		SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

func (s *server) storeCeremony(w http.ResponseWriter, st ceremonyState) bool {
	buf := make([]byte, 24)
	_, _ = rand.Read(buf)
	id := base64.RawURLEncoding.EncodeToString(buf)
	now := s.currentTime().Unix()
	pm := s.auth.passkeys
	pm.mu.Lock()
	bucket := pm.ceremonyMap(st.kind)
	maps.DeleteFunc(bucket, func(_ string, v ceremonyState) bool { return v.exp < now })
	if st.kind == "reg" {
		// One pending registration per account, so one account cannot take every slot.
		maps.DeleteFunc(bucket, func(_ string, v ceremonyState) bool { return v.userKey == st.userKey })
		if len(bucket) >= maxRegCeremonies {
			pm.mu.Unlock()
			return false
		}
	} else if len(bucket) >= maxPasskeyCeremonies {
		var oldest string
		for k, v := range bucket {
			if oldest == "" || v.exp < bucket[oldest].exp {
				oldest = k
			}
		}
		delete(bucket, oldest)
	}
	st.exp = now + int64(passkeyCeremonyTTL.Seconds())
	bucket[id] = st
	pm.mu.Unlock()
	s.setPasskeyCookie(w, id+"."+s.signTokenPayload(id), int(passkeyCeremonyTTL.Seconds()))
	return true
}

func (s *server) takeCeremony(w http.ResponseWriter, r *http.Request, kind string) (ceremonyState, bool) {
	s.setPasskeyCookie(w, "", -1)
	c, err := r.Cookie(s.passkeyCookieName())
	if err != nil {
		return ceremonyState{}, false
	}
	id, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !s.verifyTokenPayload(id, sig) {
		return ceremonyState{}, false
	}
	pm := s.auth.passkeys
	pm.mu.Lock()
	bucket := pm.ceremonyMap(kind)
	st, exists := bucket[id]
	delete(bucket, id)
	pm.mu.Unlock()
	if !exists || st.kind != kind || s.currentTime().Unix() > st.exp {
		return ceremonyState{}, false
	}
	return st, true
}

func (s *server) requireLocalUser(w http.ResponseWriter, r *http.Request) (userAccount, bool) {
	claims, ok := s.authenticate(r)
	if !ok {
		writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return userAccount{}, false
	}
	if !isLocalPasskeySession(claims) {
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "passkey management is only available for local accounts"})
		return userAccount{}, false
	}
	acct, found := s.findLocalUser(strings.TrimPrefix(claims.Subject, "pw:"))
	if !found {
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "local account no longer exists"})
		return userAccount{}, false
	}
	return acct, true
}

// confirmPassword asks for the account's password again before a passkey is added, because the
// passkey keeps working long after the session that added it. It counts as a login attempt.
func (s *server) confirmPassword(w http.ResponseWriter, r *http.Request, acct userAccount) bool {
	_ = http.NewResponseController(w).SetReadDeadline(s.currentTime().Add(5 * time.Second))
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)).Decode(&req); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed JSON"})
		return false
	}
	ip := s.clientIPKey(r)
	if !s.admitLoginAttempt(ip) {
		writeNoStoreJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed logins; retry later"})
		return false
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		s.refundLoginAttempt(ip)
		writeNoStoreJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many concurrent logins; retry shortly"})
		return false
	}
	if !matchAccountSecret(acct, req.Password) {
		s.logger.Warn("aegis-ui wrong password when adding a passkey", "user", acct.username)
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "password is incorrect"})
		return false
	}
	s.refundLoginAttempt(ip)
	return true
}

func (s *server) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.requireLocalUser(w, r)
	if !ok {
		return
	}
	userKey := strings.ToLower(acct.username)
	pm := s.auth.passkeys
	_ = pm.lockKeys()
	out := make([]passkeySummary, 0)
	for _, k := range pm.keys {
		if k.User == userKey {
			out = append(out, passkeySummary{ID: k.ID, Label: k.Label, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt})
		}
	}
	pm.mu.Unlock()
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

func (s *server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.requireLocalUser(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "missing passkey id"})
		return
	}
	userKey := strings.ToLower(acct.username)
	pm := s.auth.passkeys
	if err := pm.lockKeys(); err != nil {
		pm.mu.Unlock()
		writeNoStoreJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read passkeys"})
		return
	}
	idx := slices.IndexFunc(pm.keys, func(k storedPasskey) bool { return k.User == userKey && k.ID == id })
	if idx < 0 {
		pm.mu.Unlock()
		writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "passkey not found"})
		return
	}
	prev := slices.Clone(pm.keys)
	pm.keys = slices.Delete(pm.keys, idx, idx+1)
	if err := pm.saveLocked(); err != nil {
		pm.keys = prev
		pm.mu.Unlock()
		writeNoStoreJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist passkeys"})
		return
	}
	pm.mu.Unlock()
	s.cancelSSE(func(e sseStreamEntry) bool { return e.passkeyID == id })
	s.logger.Info("aegis-ui passkey deleted", "user", acct.username)
	w.Header().Set("Cache-Control", "no-store, private")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.requireLocalUser(w, r)
	if !ok || !s.confirmPassword(w, r, acct) {
		return
	}
	userKey := strings.ToLower(acct.username)
	pm := s.auth.passkeys
	creds := pm.credentialsFor(userKey)
	if len(creds) >= maxPasskeysPerUser {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "maximum passkeys per account reached"})
		return
	}
	excl := make([]protocol.CredentialDescriptor, 0, len(creds))
	for _, c := range creds {
		excl = append(excl, c.Descriptor())
	}
	u := passkeyUser{id: userWebAuthnID(acct.username), name: acct.username, creds: creds}
	opts, sess, err := pm.wa.BeginRegistration(u,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(excl),
	)
	if err != nil {
		writeNoStoreJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to start passkey registration"})
		return
	}
	if !s.storeCeremony(w, ceremonyState{kind: "reg", userKey: userKey, session: *sess}) {
		writeNoStoreJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many active passkey ceremonies"})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, opts)
}

func sanitizePasskeyLabel(raw string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	runes := []rune(clean)
	if len(runes) > maxPasskeyLabelRunes {
		clean = string(runes[:maxPasskeyLabelRunes])
	}
	return cmp.Or(clean, "Passkey")
}

func sanitizeStoredCredential(cred *webauthn.Credential) webauthn.Credential {
	clean := webauthn.Credential{
		ID: bytes.Clone(cred.ID), PublicKey: bytes.Clone(cred.PublicKey),
		AttestationType: cred.AttestationType, Flags: cred.Flags, Authenticator: cred.Authenticator,
	}
	for _, t := range cred.Transport {
		switch t {
		case protocol.USB, protocol.NFC, protocol.BLE, protocol.SmartCard, protocol.Hybrid, protocol.Internal:
			if !slices.Contains(clean.Transport, t) {
				clean.Transport = append(clean.Transport, t)
			}
		}
	}
	return clean
}

func (s *server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.requireLocalUser(w, r)
	if !ok {
		return
	}
	st, ok := s.takeCeremony(w, r, "reg")
	userKey := strings.ToLower(acct.username)
	if !ok || st.userKey != userKey {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration session invalid or expired"})
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(s.currentTime().Add(5 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyBodyBytes)
	pm := s.auth.passkeys
	u := passkeyUser{id: userWebAuthnID(acct.username), name: acct.username, creds: pm.credentialsFor(userKey)}
	cred, err := pm.wa.FinishRegistration(u, st.session, r)
	if err != nil {
		s.logger.Warn("aegis-ui passkey registration failed", "error", err)
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey verification failed"})
		return
	}
	if len(cred.PublicKey) == 0 || len(cred.PublicKey) > maxPasskeyPubKeyBytes {
		s.logger.Warn("aegis-ui rejected oversized passkey public key", "bytes", len(cred.PublicKey))
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey public key exceeds size limit"})
		return
	}
	rec := storedPasskey{
		ID: base64.RawURLEncoding.EncodeToString(cred.ID), User: userKey,
		Label: sanitizePasskeyLabel(r.URL.Query().Get("label")), CreatedAt: s.currentTime().UTC(),
		Credential: sanitizeStoredCredential(cred), PasswordTag: passwordTag(acct, cred.ID),
	}
	if err := pm.lockKeys(); err != nil {
		pm.mu.Unlock()
		writeNoStoreJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read passkeys"})
		return
	}
	var count int
	for _, k := range pm.keys {
		if k.ID == rec.ID || bytesEqual(k.Credential.ID, cred.ID) {
			pm.mu.Unlock()
			writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "passkey is already registered"})
			return
		}
		if k.User == userKey {
			count++
		}
	}
	if count >= maxPasskeysPerUser {
		pm.mu.Unlock()
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "maximum passkeys per account reached"})
		return
	}
	pm.keys = append(pm.keys, rec)
	if err := pm.saveLocked(); err != nil {
		pm.keys = pm.keys[:len(pm.keys)-1]
		pm.mu.Unlock()
		writeNoStoreJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save passkey"})
		return
	}
	pm.mu.Unlock()
	s.logger.Info("aegis-ui passkey registered", "user", acct.username, "label", rec.Label)
	writeNoStoreJSON(w, http.StatusCreated, passkeySummary{ID: rec.ID, Label: rec.Label, CreatedAt: rec.CreatedAt})
}

func (s *server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyBeginLimiter.admit(s.clientIPKey(r), s.currentTime()) {
		writeNoStoreJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many passkey sign-in attempts; retry later"})
		return
	}
	opts, sess, err := s.auth.passkeys.wa.BeginDiscoverableLogin()
	if err != nil {
		writeNoStoreJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to start passkey sign-in"})
		return
	}
	if !s.storeCeremony(w, ceremonyState{kind: "login", session: *sess}) {
		writeNoStoreJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many active passkey ceremonies"})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, opts)
}

func (s *server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	st, ok := s.takeCeremony(w, r, "login")
	if !ok {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey login session invalid or expired"})
		return
	}
	ip := s.clientIPKey(r)
	if !s.admitLoginAttempt(ip) {
		writeNoStoreJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed logins; retry later"})
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(s.currentTime().Add(5 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyBodyBytes)
	acct, cred, err := s.verifyPasskeyAssertion(r, st)
	if err != nil || cred == nil || cred.Authenticator.CloneWarning {
		if cred != nil && cred.Authenticator.CloneWarning {
			s.logger.Warn("aegis-ui rejected cloned passkey counter", "user", acct.username)
		} else {
			s.logger.Warn("aegis-ui passkey login rejected", "error", err)
		}
		writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "passkey authentication failed"})
		return
	}
	s.refundLoginAttempt(ip)
	s.auth.passkeys.recordPasskeyUse(cred, s.currentTime().UTC())
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	s.mintSessionCookieWithPasskey(w, "pw:"+strings.ToLower(acct.username), acct.username, acct.role, "passkey", credID)
	writeNoStoreJSON(w, http.StatusOK, s.authMePayload(sessionClaims{User: acct.username, Role: acct.role, Via: "passkey"}, true))
}

func (s *server) verifyPasskeyAssertion(r *http.Request, st ceremonyState) (userAccount, *webauthn.Credential, error) {
	pm := s.auth.passkeys
	var resolved userAccount
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		rec, ok := pm.findByCredID(rawID)
		if !ok {
			return nil, errors.New("unknown credential")
		}
		acct, found := s.findLocalUser(rec.User)
		if !found || !bytesEqual(userWebAuthnID(acct.username), userHandle) {
			return nil, errors.New("unknown or removed local account")
		}
		resolved = acct
		return passkeyUser{id: userWebAuthnID(acct.username), name: acct.username, creds: pm.credentialsFor(rec.User)}, nil
	}
	_, cred, err := pm.wa.FinishPasskeyLogin(handler, st.session, r)
	return resolved, cred, err
}

func (pm *passkeyManager) recordPasskeyUse(updated *webauthn.Credential, at time.Time) {
	idB64 := base64.RawURLEncoding.EncodeToString(updated.ID)
	err := pm.lockKeys()
	defer pm.mu.Unlock()
	if err != nil {
		return
	}
	idx := slices.IndexFunc(pm.keys, func(k storedPasskey) bool {
		return k.ID == idB64 || bytesEqual(k.Credential.ID, updated.ID)
	})
	if idx < 0 {
		return
	}
	pm.keys[idx].Credential.Flags = updated.Flags
	pm.keys[idx].Credential.Authenticator = updated.Authenticator
	pm.keys[idx].LastUsedAt = &at
	_ = pm.saveLocked()
}
