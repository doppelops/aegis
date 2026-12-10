package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcCookiePlain  = "aegis_ui_oidc"
	oidcCookieSecure = "__Host-aegis_ui_oidc"
	oidcStateTTL     = 5 * time.Minute
	oidcHTTPTimeout  = 10 * time.Second
)

type oidcFileConfig struct {
	Enabled          bool     `yaml:"enabled"`
	ProviderName     string   `yaml:"provider_name"`
	IssuerURL        string   `yaml:"issuer_url"`
	ClientID         string   `yaml:"client_id"`
	ClientSecret     string   `yaml:"client_secret"`
	ClientSecretEnv  string   `yaml:"client_secret_env"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	RedirectURL      string   `yaml:"redirect_url"`
	Scopes           []string `yaml:"scopes"`
	AdminEmails      []string `yaml:"admin_emails"`
	ReadOnlyEmails   []string `yaml:"read_only_emails"`
	GroupsClaim      string   `yaml:"groups_claim"`
	AdminGroups      []string `yaml:"admin_groups"`
	ReadOnlyGroups   []string `yaml:"read_only_groups"`
	DefaultRole      string   `yaml:"default_role"`
}

type oidcProvider struct {
	providerName   string
	issuerURL      string
	clientID       string
	clientSecret   string
	redirectURL    string
	scopes         []string
	adminEmails    []string
	readOnlyEmails []string
	groupsClaim    string
	adminGroups    []string
	readOnlyGroups []string
	defaultRole    string
	httpClient     *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth2   oauth2.Config
}

type oidcStateCookie struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Exp      int64  `json:"exp"`
}

func newOIDCProvider(cfg oidcFileConfig, httpClient *http.Client) (*oidcProvider, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := validateOIDCURL(cfg.IssuerURL, "oidc.issuer_url"); err != nil {
		return nil, err
	}
	if err := validateOIDCURL(cfg.RedirectURL, "oidc.redirect_url"); err != nil {
		return nil, err
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, errors.New("oidc.client_id is required")
	}
	secret, err := resolveTripleSecret(cfg.ClientSecret, cfg.ClientSecretEnv, cfg.ClientSecretFile, "oidc.client_secret")
	if err != nil {
		return nil, err
	}
	if cfg.DefaultRole != "" && cfg.DefaultRole != roleReadOnly {
		return nil, fmt.Errorf("oidc.default_role must be empty or %q, got %q", roleReadOnly, cfg.DefaultRole)
	}
	adminEmails, roEmails := normalizeList(cfg.AdminEmails, true), normalizeList(cfg.ReadOnlyEmails, true)
	adminGroups, roGroups := normalizeList(cfg.AdminGroups, false), normalizeList(cfg.ReadOnlyGroups, false)
	if len(adminEmails)+len(roEmails)+len(adminGroups)+len(roGroups) == 0 && cfg.DefaultRole == "" {
		return nil, errors.New("oidc requires at least one email/group role mapping or default_role: read-only")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: oidcHTTPTimeout}
	}
	return &oidcProvider{
		providerName:   strings.TrimSpace(cfg.ProviderName),
		issuerURL:      strings.TrimSpace(cfg.IssuerURL),
		clientID:       clientID,
		clientSecret:   secret,
		redirectURL:    strings.TrimSpace(cfg.RedirectURL),
		scopes:         mergeOIDCScopes(cfg.Scopes),
		adminEmails:    adminEmails,
		readOnlyEmails: roEmails,
		groupsClaim:    cmp.Or(strings.TrimSpace(cfg.GroupsClaim), "groups"),
		adminGroups:    adminGroups,
		readOnlyGroups: roGroups,
		defaultRole:    cfg.DefaultRole,
		httpClient:     httpClient,
	}, nil
}

func validateOIDCURL(raw, field string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s must be a valid URL without credentials or query", field)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%s requires https:// outside loopback hosts", field)
	default:
		return fmt.Errorf("%s scheme must be https", field)
	}
}

func normalizeList(in []string, lower bool) []string {
	var out []string
	for _, s := range in {
		v := strings.TrimSpace(s)
		if lower {
			v = strings.ToLower(v)
		}
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func mergeOIDCScopes(extra []string) []string {
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	for _, s := range extra {
		if v := strings.TrimSpace(s); v != "" && !slices.Contains(scopes, v) {
			scopes = append(scopes, v)
		}
	}
	return scopes
}

func (p *oidcProvider) ensureInit(ctx context.Context) (*oidc.IDTokenVerifier, oauth2.Config, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.verifier != nil {
		return p.verifier, p.oauth2, nil
	}
	prov, err := oidc.NewProvider(oidc.ClientContext(ctx, p.httpClient), p.issuerURL)
	if err != nil {
		return nil, oauth2.Config{}, err
	}
	p.provider = prov
	p.verifier = prov.Verifier(&oidc.Config{ClientID: p.clientID})
	p.oauth2 = oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.clientSecret,
		Endpoint:     prov.Endpoint(),
		RedirectURL:  p.redirectURL,
		Scopes:       p.scopes,
	}
	return p.verifier, p.oauth2, nil
}

func (s *server) oidcCookieName() string {
	if s.cookieSecure {
		return oidcCookieSecure
	}
	return oidcCookiePlain
}

func (s *server) clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure mirrors session cookie setting for loopback test/dev parity
		Name: s.oidcCookieName(), Value: "", Path: "/", HttpOnly: true, Secure: s.cookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

func randomOIDCToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (s *server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if s.auth.oidc == nil {
		http.NotFound(w, r)
		return
	}
	_, oauthCfg, err := s.auth.oidc.ensureInit(r.Context())
	if err != nil {
		s.logger.Warn("aegis-ui oidc discovery failed", "error", err)
		http.Redirect(w, r, "/?auth_error=oidc_failed", http.StatusSeeOther)
		return
	}
	state, err1 := randomOIDCToken()
	nonce, err2 := randomOIDCToken()
	if err1 != nil || err2 != nil {
		http.Redirect(w, r, "/?auth_error=oidc_failed", http.StatusSeeOther)
		return
	}
	verifier := oauth2.GenerateVerifier()
	raw, _ := json.Marshal(oidcStateCookie{
		State:    state,
		Nonce:    nonce,
		Verifier: verifier,
		Exp:      s.currentTime().Add(oidcStateTTL).Unix(),
	})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure controlled by cookieSecure
		Name:     s.oidcCookieName(),
		Value:    payload + "." + s.signTokenPayload(payload),
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oidcStateTTL.Seconds()),
	})
	authURL := oauthCfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *server) readOIDCState(r *http.Request) (oidcStateCookie, bool) {
	c, err := r.Cookie(s.oidcCookieName())
	if err != nil {
		return oidcStateCookie{}, false
	}
	payload, sigB64, ok := strings.Cut(c.Value, ".")
	if !ok || !s.verifyTokenPayload(payload, sigB64) {
		return oidcStateCookie{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return oidcStateCookie{}, false
	}
	var st oidcStateCookie
	if json.Unmarshal(raw, &st) != nil || st.State == "" || st.Nonce == "" || st.Verifier == "" {
		return oidcStateCookie{}, false
	}
	if s.currentTime().Unix() > st.Exp {
		return oidcStateCookie{}, false
	}
	return st, true
}

func (s *server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	s.clearOIDCCookie(w)
	if s.auth.oidc == nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("error") != "" {
		http.Redirect(w, r, "/?auth_error=oidc_denied", http.StatusSeeOther)
		return
	}
	st, ok := s.readOIDCState(r)
	gotState := r.URL.Query().Get("state")
	if !ok || gotState == "" || subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		http.Redirect(w, r, "/?auth_error=oidc_state", http.StatusSeeOther)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Redirect(w, r, "/?auth_error=oidc_failed", http.StatusSeeOther)
		return
	}
	claims, err := s.auth.oidc.exchangeAndVerify(r.Context(), code, st.Nonce, st.Verifier)
	if err != nil {
		s.logger.Warn("aegis-ui oidc callback failed", "error", err)
		http.Redirect(w, r, "/?auth_error=oidc_failed", http.StatusSeeOther)
		return
	}
	subject, user, role, allowed := s.auth.oidc.resolveUserRole(claims)
	if !allowed {
		s.logger.Warn("aegis-ui oidc login denied by role policy")
		http.Redirect(w, r, "/?auth_error=access_denied", http.StatusSeeOther)
		return
	}
	s.mintSessionCookie(w, subject, user, role, "oidc")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *oidcProvider) exchangeAndVerify(ctx context.Context, code, nonce, verifier string) (map[string]any, error) {
	idVerifier, oauthCfg, err := p.ensureInit(ctx)
	if err != nil {
		return nil, err
	}
	oidcCtx := oidc.ClientContext(ctx, p.httpClient)
	tok, err := oauthCfg.Exchange(oidcCtx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, err
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		return nil, errors.New("token response missing id_token")
	}
	idTok, err := idVerifier.Verify(oidcCtx, rawID)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(idTok.Nonce), []byte(nonce)) != 1 {
		return nil, errors.New("id_token nonce mismatch")
	}
	var claims map[string]any
	if err := idTok.Claims(&claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func (p *oidcProvider) resolveUserRole(claims map[string]any) (subject, user, role string, ok bool) {
	email, _ := claims["email"].(string)
	email = strings.ToLower(strings.TrimSpace(email))
	emailVerified, _ := claims["email_verified"].(bool)
	pref, _ := claims["preferred_username"].(string)
	rawSub, _ := claims["sub"].(string)
	sub := strings.TrimSpace(rawSub)
	if sub == "" {
		return "", "", "", false
	}
	subject = "oidc:" + sub
	user = cmp.Or(strings.TrimSpace(pref), email, sub, "oidc-user")
	groups := claimStringSlice(claims[p.groupsClaim])

	switch {
	case emailVerified && email != "" && slices.Contains(p.adminEmails, email):
		return subject, user, roleAdmin, true
	case anyContained(groups, p.adminGroups):
		return subject, user, roleAdmin, true
	case emailVerified && email != "" && slices.Contains(p.readOnlyEmails, email):
		return subject, user, roleReadOnly, true
	case anyContained(groups, p.readOnlyGroups):
		return subject, user, roleReadOnly, true
	case p.defaultRole == roleReadOnly:
		return subject, user, roleReadOnly, true
	default:
		return subject, user, "", false
	}
}

func claimStringSlice(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func anyContained(have, allow []string) bool {
	return slices.ContainsFunc(have, func(g string) bool { return slices.Contains(allow, g) })
}
