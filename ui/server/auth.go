package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

const (
	roleAdmin    = "admin"
	roleReadOnly = "read-only"

	maxAuthConfigBytes    = 256 << 10
	maxRevokedPerUser     = 64
	maxTrackedRevokeUsers = 1024
	maxConcurrentLogins   = 4

	maxArgon2MemKiB  = 262144
	maxArgon2Time    = 10
	maxArgon2Threads = 8
	defArgon2MemKiB  = 65536
	defArgon2Time    = 3
	defArgon2Threads = 1
	defArgon2SaltLen = 16
	defArgon2KeyLen  = 32

	// Dummy Argon2id PHC matching defaults to equalize timing on unknown usernames.
	dummyArgon2idHash = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type ctxRoleKey struct{}

type userAccount struct {
	username     string
	role         string
	rawPassword  string
	passwordHash string
}

type authFileConfig struct {
	Users    []authUserYAML    `yaml:"users"`
	OIDC     oidcFileConfig    `yaml:"oidc"`
	Passkeys passkeyFileConfig `yaml:"passkeys"`
}

type authUserYAML struct {
	Username         string `yaml:"username"`
	Role             string `yaml:"role"`
	PasswordHash     string `yaml:"password_hash"`
	PasswordHashEnv  string `yaml:"password_hash_env"`
	PasswordHashFile string `yaml:"password_hash_file"`
}

type sessionClaims struct {
	ID        string `json:"id"`
	Subject   string `json:"sub"`
	Epoch     uint64 `json:"epoch"`
	UserEpoch uint64 `json:"ue,omitempty"`
	Exp       int64  `json:"exp"`
	User      string `json:"user"`
	Role      string `json:"role"`
	Via       string `json:"via"`
	PasskeyID string `json:"pk,omitempty"`
}

type authMethods struct {
	Password         bool   `json:"password"`
	UsernameRequired bool   `json:"username_required"`
	OIDC             bool   `json:"oidc"`
	OIDCLabel        string `json:"oidc_label,omitempty"`
	Passkey          bool   `json:"passkey"`
}

type authMeResponse struct {
	AuthRequired  bool        `json:"auth_required"`
	Authenticated bool        `json:"authenticated"`
	User          string      `json:"user,omitempty"`
	Role          string      `json:"role,omitempty"`
	Via           string      `json:"via,omitempty"`
	Methods       authMethods `json:"methods"`
	InstanceName  string      `json:"instance_name,omitempty"`
	InstanceEnv   string      `json:"instance_env,omitempty"`
}

type sseStreamEntry struct {
	subject   string
	sessionID string
	passkeyID string
	cancel    context.CancelFunc
}

type authState struct {
	required         bool
	usernameRequired bool
	users            []userAccount
	oidc             *oidcProvider
	passkeys         *passkeyManager

	revokedMu  sync.Mutex
	revoked    map[string]map[string]int64
	userEpochs map[string]uint64

	sseMu      sync.Mutex
	sseSeq     atomic.Uint64
	sseStreams map[uint64]sseStreamEntry
}

func runHashPassword(in io.Reader, out, errOut io.Writer) int {
	pw, err := readPasswordPrompt(in, errOut)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "read password: %v\n", err)
		return 1
	}
	if pw == "" {
		_, _ = fmt.Fprintln(errOut, "password must not be empty")
		return 1
	}
	hash, err := hashPasswordArgon2id(pw)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "hash password: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(out, hash)
	return 0
}

func readPasswordPrompt(in io.Reader, errOut io.Writer) (string, error) {
	if f, ok := in.(*os.File); ok {
		fd := f.Fd()
		if fd <= uintptr(int(^uint(0)>>1)) && term.IsTerminal(int(fd)) {
			_, _ = fmt.Fprint(errOut, "Password: ")
			raw, err := term.ReadPassword(int(fd))
			_, _ = fmt.Fprintln(errOut)
			if err != nil {
				return "", err
			}
			return string(raw), nil
		}
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func hashPasswordArgon2id(password string) (string, error) {
	salt := make([]byte, defArgon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, defArgon2Time, defArgon2MemKiB, defArgon2Threads, defArgon2KeyLen)
	return fmt.Sprintf(
		"$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		defArgon2MemKiB, defArgon2Time, defArgon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	), nil
}

func parseArgon2idParams(spec string) (mv, tv uint32, pv uint8, ok bool) {
	var pRaw uint32
	n, err := fmt.Sscanf(spec, "m=%d,t=%d,p=%d", &mv, &tv, &pRaw)
	if err != nil || n != 3 || fmt.Sprintf("m=%d,t=%d,p=%d", mv, tv, pRaw) != spec {
		return 0, 0, 0, false
	}
	if mv < 1024 || mv > maxArgon2MemKiB || tv < 1 || tv > maxArgon2Time || pRaw < 1 || pRaw > maxArgon2Threads {
		return 0, 0, 0, false
	}
	return mv, tv, uint8(pRaw), true
}

func parseArgon2idPHC(encoded string) (m uint32, t uint32, p uint8, salt, hash []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return 0, 0, 0, nil, nil, false
	}
	mv, tv, pv, ok := parseArgon2idParams(parts[3])
	if !ok {
		return 0, 0, 0, nil, nil, false
	}
	s, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	h, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(s) < 8 || len(h) < 16 || len(h) > 64 {
		return 0, 0, 0, nil, nil, false
	}
	return mv, tv, pv, s, h, true
}

func isValidPasswordHash(encoded string) bool {
	if strings.HasPrefix(encoded, "$argon2id$") {
		_, _, _, _, _, ok := parseArgon2idPHC(encoded)
		return ok
	}
	if strings.HasPrefix(encoded, "$2") {
		_, err := bcrypt.Cost([]byte(encoded))
		return err == nil
	}
	return false
}

func verifyPasswordHash(encoded, candidate string) bool {
	if strings.HasPrefix(encoded, "$argon2id$") {
		m, t, p, salt, want, ok := parseArgon2idPHC(encoded)
		if !ok {
			return false
		}
		got := argon2.IDKey([]byte(candidate), salt, t, m, p, uint32(len(want))) //nolint:gosec // key length checked in parseArgon2idPHC
		return subtle.ConstantTimeCompare(got, want) == 1
	}
	if strings.HasPrefix(encoded, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(encoded), []byte(candidate)) == nil
	}
	return false
}

func loadAuthState(cfg config) (*authState, error) {
	pwAdmin, err := resolveOptionalSecret(cfg.password, cfg.passwordFile, false)
	if err != nil {
		return nil, fmt.Errorf("ui password: %w", err)
	}
	pwRO, err := resolveOptionalSecret(cfg.roPassword, cfg.roPasswordFile, false)
	if err != nil {
		return nil, fmt.Errorf("ui read-only password: %w", err)
	}
	if pwAdmin != "" && pwRO != "" && subtle.ConstantTimeCompare([]byte(pwAdmin), []byte(pwRO)) == 1 {
		return nil, errors.New("admin and read-only passwords must differ")
	}

	var fileCfg authFileConfig
	if cfg.authConfig != "" {
		raw, err := readRegularFile(cfg.authConfig, maxAuthConfigBytes)
		if err != nil {
			return nil, fmt.Errorf("read auth config: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&fileCfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse auth config: %w", err)
		}
	}

	users, usernameRequired, err := buildUserAccounts(fileCfg.Users, pwAdmin, pwRO)
	if err != nil {
		return nil, err
	}
	oidcProv, err := newOIDCProvider(fileCfg.OIDC, cfg.oidcHTTP)
	if err != nil {
		return nil, err
	}
	if cfg.authConfig != "" && len(fileCfg.Users) == 0 && oidcProv == nil {
		return nil, errors.New("auth config defines no users or enabled OIDC provider")
	}
	passkeys, err := newPasskeyManager(fileCfg.Passkeys, users)
	if err != nil {
		return nil, err
	}
	return &authState{
		required:         len(users) > 0 || oidcProv != nil,
		usernameRequired: usernameRequired,
		users:            users,
		oidc:             oidcProv,
		passkeys:         passkeys,
		revoked:          make(map[string]map[string]int64),
		userEpochs:       make(map[string]uint64),
		sseStreams:       make(map[uint64]sseStreamEntry),
	}, nil
}

func buildUserAccounts(yamlUsers []authUserYAML, pwAdmin, pwRO string) ([]userAccount, bool, error) {
	var users []userAccount
	seen := make(map[string]struct{})
	for _, u := range yamlUsers {
		acct, err := parseYAMLUser(u)
		if err != nil {
			return nil, false, err
		}
		key := strings.ToLower(acct.username)
		if _, dup := seen[key]; dup {
			return nil, false, fmt.Errorf("duplicate user %q in auth config", acct.username)
		}
		seen[key] = struct{}{}
		users = append(users, acct)
	}
	usernameRequired := len(users) > 0
	if pwAdmin != "" {
		if _, dup := seen["admin"]; dup {
			return nil, false, errors.New("duplicate user \"admin\" from both auth config and AEGIS_UI_PASSWORD")
		}
		users = append(users, userAccount{username: "admin", role: roleAdmin, rawPassword: pwAdmin})
	}
	if pwRO != "" {
		if _, dup := seen["viewer"]; dup {
			return nil, false, errors.New("duplicate user \"viewer\" from both auth config and AEGIS_UI_READONLY_PASSWORD")
		}
		users = append(users, userAccount{username: "viewer", role: roleReadOnly, rawPassword: pwRO})
	}
	return users, usernameRequired, nil
}

func parseYAMLUser(u authUserYAML) (userAccount, error) {
	name := strings.TrimSpace(u.Username)
	if name == "" {
		return userAccount{}, errors.New("auth config user missing username")
	}
	if u.Role != roleAdmin && u.Role != roleReadOnly {
		return userAccount{}, fmt.Errorf("auth config user %q has invalid role %q", name, u.Role)
	}
	hash, err := resolveTripleSecret(u.PasswordHash, u.PasswordHashEnv, u.PasswordHashFile, "user "+name+" password_hash")
	if err != nil {
		return userAccount{}, err
	}
	if !isValidPasswordHash(hash) {
		return userAccount{}, fmt.Errorf("auth config user %q must use an $argon2id$ or bcrypt password_hash", name)
	}
	return userAccount{username: name, role: u.Role, passwordHash: hash}, nil
}

func resolveTripleSecret(inline, envName, filePath, label string) (string, error) {
	sources := 0
	for _, s := range []string{inline, envName, filePath} {
		if s != "" {
			sources++
		}
	}
	if sources > 1 {
		return "", fmt.Errorf("%s: specify at most one of inline, *_env, or *_file", label)
	}
	var val string
	switch {
	case envName != "":
		val = strings.TrimSpace(os.Getenv(envName))
	case filePath != "":
		var err error
		if val, err = resolveOptionalSecret("", filePath, true); err != nil {
			return "", fmt.Errorf("%s: %w", label, err)
		}
	default:
		val = strings.TrimSpace(inline)
	}
	if val == "" {
		return "", fmt.Errorf("%s is empty", label)
	}
	return val, nil
}

func (s *server) verifyPasswordLogin(username, password string) (userAccount, bool) {
	uName := strings.TrimSpace(username)
	if s.auth.usernameRequired && uName == "" {
		return userAccount{}, false
	}
	var matched userAccount
	var found, hashed bool
	for _, u := range s.auth.users {
		if uName != "" && !strings.EqualFold(uName, u.username) {
			continue
		}
		hashed = hashed || u.passwordHash != ""
		if !found && matchAccountSecret(u, password) {
			matched, found = u, true
		}
	}
	if s.auth.usernameRequired && !found && !hashed {
		_ = verifyPasswordHash(dummyArgon2idHash, password)
	}
	return matched, found
}

func matchAccountSecret(u userAccount, candidate string) bool {
	if u.passwordHash != "" {
		return verifyPasswordHash(u.passwordHash, candidate)
	}
	// Constant-time compare prevents length-based timing side channels on legacy env passwords.
	hGot := sha256.Sum256([]byte(candidate))
	hWant := sha256.Sum256([]byte(u.rawPassword))
	return subtle.ConstantTimeCompare(hGot[:], hWant[:]) == 1
}

func (s *server) mintSessionCookie(w http.ResponseWriter, subject, user, role, via string) {
	s.mintSessionCookieWithPasskey(w, subject, user, role, via, "")
}

func (s *server) mintSessionCookieWithPasskey(w http.ResponseWriter, subject, user, role, via, passkeyID string) {
	idBuf := make([]byte, 16)
	_, _ = rand.Read(idBuf)
	claims := sessionClaims{
		ID:        base64.RawURLEncoding.EncodeToString(idBuf),
		Subject:   subject,
		Epoch:     s.sessionEpoch.Load(),
		UserEpoch: s.currentUserEpoch(subject),
		Exp:       s.currentTime().Add(sessionTTL).Unix(),
		User:      user,
		Role:      role,
		Via:       via,
		PasskeyID: passkeyID,
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is controlled by cookieSecure so LAN HTTP setups work
		Name:     s.cookieName(),
		Value:    s.signSessionClaims(claims),
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *server) signSessionClaims(c sessionClaims) string {
	raw, _ := json.Marshal(c)
	payload := "v2." + base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + s.signTokenPayload(payload)
}

func (s *server) signTokenPayload(payload string) string {
	mac := hmac.New(sha256.New, s.hmacKey[:])
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) verifyTokenPayload(payload, sigB64 string) bool {
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey[:])
	_, _ = mac.Write([]byte(payload))
	return hmac.Equal(sig, mac.Sum(nil))
}

func (s *server) authenticate(r *http.Request) (sessionClaims, bool) {
	if !s.auth.required {
		return sessionClaims{Subject: "anonymous", User: "anonymous", Role: roleAdmin, Via: "none"}, true
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return sessionClaims{}, false
	}
	// v2 format starts with "v2."; Split LastIndex on "." so payload ("v2.<b64>") and sig cleanly separate.
	dot := strings.LastIndexByte(c.Value, '.')
	if dot <= 0 || !strings.HasPrefix(c.Value, "v2.") {
		return sessionClaims{}, false
	}
	payload, sigB64 := c.Value[:dot], c.Value[dot+1:]
	if !s.verifyTokenPayload(payload, sigB64) {
		return sessionClaims{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(payload, "v2."))
	if err != nil {
		return sessionClaims{}, false
	}
	var claims sessionClaims
	if json.Unmarshal(raw, &claims) != nil || claims.ID == "" || claims.Subject == "" {
		return sessionClaims{}, false
	}
	now := s.currentTime().Unix()
	if claims.Epoch != s.sessionEpoch.Load() || now > claims.Exp || (claims.Role != roleAdmin && claims.Role != roleReadOnly) {
		return sessionClaims{}, false
	}
	if !s.isSessionActive(claims, now) {
		return sessionClaims{}, false
	}
	if claims.Via == "passkey" && claims.PasskeyID != "" {
		userKey := strings.TrimPrefix(claims.Subject, "pw:")
		if s.auth.passkeys == nil || !s.auth.passkeys.hasID(userKey, claims.PasskeyID) {
			return sessionClaims{}, false
		}
	}
	return claims, true
}

func (s *server) currentUserEpoch(subject string) uint64 {
	s.auth.revokedMu.Lock()
	defer s.auth.revokedMu.Unlock()
	return s.auth.userEpochs[subject]
}

func (s *server) isSessionActive(c sessionClaims, nowUnix int64) bool {
	s.auth.revokedMu.Lock()
	defer s.auth.revokedMu.Unlock()
	if c.UserEpoch != s.auth.userEpochs[c.Subject] {
		return false
	}
	exp, revoked := s.auth.revoked[c.Subject][c.ID]
	return !revoked || exp < nowUnix
}

func (s *server) revokeSession(subject, id string, expUnix, nowUnix int64) {
	s.auth.revokedMu.Lock()
	um := s.auth.revoked[subject]
	if um != nil {
		maps.DeleteFunc(um, func(_ string, exp int64) bool { return exp < nowUnix })
	}
	if len(um) >= maxRevokedPerUser {
		delete(s.auth.revoked, subject)
		s.auth.userEpochs[subject]++
		s.auth.revokedMu.Unlock()
		s.cancelSSE(func(e sseStreamEntry) bool { return e.subject == subject })
		return
	}
	if um == nil {
		maps.DeleteFunc(s.auth.revoked, func(_ string, m map[string]int64) bool {
			maps.DeleteFunc(m, func(_ string, exp int64) bool { return exp < nowUnix })
			return len(m) == 0
		})
		if len(s.auth.revoked) >= maxTrackedRevokeUsers {
			clear(s.auth.revoked)
			clear(s.auth.userEpochs)
			s.sessionEpoch.Add(1)
			s.auth.revokedMu.Unlock()
			s.cancelSSE(func(sseStreamEntry) bool { return true })
			return
		}
		um = make(map[string]int64)
		s.auth.revoked[subject] = um
	}
	um[id] = expUnix
	s.auth.revokedMu.Unlock()
	s.cancelSSE(func(e sseStreamEntry) bool { return e.sessionID == id })
}

// maxStreamsPerAccount keeps one account from taking all of Aegis's live event stream slots.
const maxStreamsPerAccount = 6

// registerSSEStream records a live stream; ok is false when the account already has too many.
func (s *server) registerSSEStream(subject, sid, passkeyID string, cancel context.CancelFunc) (seq uint64, ok bool) {
	s.auth.sseMu.Lock()
	defer s.auth.sseMu.Unlock()
	open := 0
	for _, e := range s.auth.sseStreams {
		if e.subject == subject {
			open++
		}
	}
	if open >= maxStreamsPerAccount {
		return 0, false
	}
	seq = s.auth.sseSeq.Add(1)
	s.auth.sseStreams[seq] = sseStreamEntry{subject: subject, sessionID: sid, passkeyID: passkeyID, cancel: cancel}
	return seq, true
}

func (s *server) unregisterSSEStream(seq uint64) {
	s.auth.sseMu.Lock()
	delete(s.auth.sseStreams, seq)
	s.auth.sseMu.Unlock()
}

func (s *server) cancelSSE(match func(sseStreamEntry) bool) {
	s.auth.sseMu.Lock()
	var toCancel []context.CancelFunc
	for seq, e := range s.auth.sseStreams {
		if match(e) {
			toCancel = append(toCancel, e.cancel)
			delete(s.auth.sseStreams, seq)
		}
	}
	s.auth.sseMu.Unlock()
	for _, fn := range toCancel {
		fn()
	}
}

func (s *server) authMethodsPayload() authMethods {
	m := authMethods{
		Password:         len(s.auth.users) > 0,
		UsernameRequired: s.auth.usernameRequired,
		Passkey:          s.auth.passkeys != nil,
	}
	if s.auth.oidc != nil {
		m.OIDC = true
		m.OIDCLabel = cmp.Or(s.auth.oidc.providerName, "SSO")
	}
	return m
}

func (s *server) authMePayload(claims sessionClaims, authed bool) authMeResponse {
	resp := authMeResponse{
		AuthRequired:  s.auth.required,
		Authenticated: authed,
		Methods:       s.authMethodsPayload(),
		InstanceName:  s.instanceName,
		InstanceEnv:   s.instanceEnv,
	}
	if authed {
		resp.User = claims.User
		resp.Role = claims.Role
		resp.Via = claims.Via
	}
	return resp
}

func roleAllowsAPI(role, method, cleanPath string) bool {
	if role == roleAdmin {
		return true
	}
	if role != roleReadOnly {
		return false
	}
	if method == http.MethodGet || method == http.MethodHead {
		return true
	}
	return method == http.MethodPost && cleanPath == "/api/v1/explain"
}

func maskReadOnlyCapabilities(resp *http.Response) error {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil //nolint:nilerr // non-JSON upstream response passes through unmodified
	}
	doc["writable"] = false
	doc["config_writable"] = false
	doc["managed_secrets"] = false
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Content-Encoding")
	return nil
}
