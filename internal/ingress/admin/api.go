package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const maxAdminBodyBytes = 8 << 10

type apiState struct {
	cfg     config.Config
	digests [][32]byte
}

func (h *Handler) registerAPI() {
	h.mux.HandleFunc("GET /api/v1/capabilities", h.wrapAPI(false, h.handleCapabilities))
	h.mux.HandleFunc("GET /api/v1/status", h.wrapAPI(false, h.handleStatus))
	h.mux.HandleFunc("GET /api/v1/decisions", h.wrapAPI(false, h.handleListDecisions))
	h.mux.HandleFunc("POST /api/v1/decisions", h.wrapAPI(true, h.handlePutDecision))
	h.mux.HandleFunc("DELETE /api/v1/decisions", h.wrapAPI(true, h.handleDeleteDecision))
	h.mux.HandleFunc("GET /api/v1/config", h.wrapAPI(false, h.handleConfig))
	h.mux.HandleFunc("PUT /api/v1/config", h.wrapAPI(true, h.handleApplyConfig))
	// Config validation is a read-only dry-run (no disk I/O or mutation), so it does not require writable: true.
	h.mux.HandleFunc("POST /api/v1/config/validate", h.wrapAPI(false, h.handleValidateConfig))
	h.mux.HandleFunc("GET /api/v1/events", h.wrapAPI(false, h.handleEvents))
	// Explain is read-only (dry-run evaluation) so it does not require writable: true.
	h.mux.HandleFunc("POST /api/v1/explain", h.wrapAPI(false, h.handleExplain))
	h.mux.HandleFunc("OPTIONS /api/v1/", h.wrapAPI(false, func(w http.ResponseWriter, _ *http.Request, _ apiState) {
		w.WriteHeader(http.StatusForbidden)
	}))
}

func (h *Handler) wrapAPI(writeOp bool, fn func(http.ResponseWriter, *http.Request, apiState)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, private")
		unix := isUnixConn(r.Context())
		verifiedMTLS := r.TLS != nil && len(r.TLS.VerifiedChains) > 0
		if !verifiedMTLS && (!unix || r.Host != "") && !isAllowedAdminHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "invalid Host header")
			return
		}
		st := h.loadState()
		if applyCORS(w, r, st.cfg.Server.Admin.CORSAllowedOrigins) {
			return
		}
		if writeOp && !st.cfg.Server.Admin.Writable {
			writeJSONError(w, http.StatusForbidden, "admin writes are disabled")
			return
		}
		if !isAuthorized(r.Header.Get("Authorization"), st.digests, writeOp, unix) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		fn(w, r, st)
	}
}

func (h *Handler) handleCapabilities(w http.ResponseWriter, _ *http.Request, st apiState) {
	writeJSON(w, http.StatusOK, map[string]any{
		"api_version":     "v1",
		"writable":        st.cfg.Server.Admin.Writable,
		"config_writable": st.cfg.Server.Admin.Writable && h.applyConfig != nil,
		"scopes":          []engine.Scope{engine.ScopeIP, engine.ScopePrefix, engine.ScopeASN, engine.ScopeJA4},
		"endpoints":       []string{"/api/v1/capabilities", "/api/v1/status", "/api/v1/decisions", "/api/v1/config", "/api/v1/config/validate", "/api/v1/events", "/api/v1/explain"},
	})
}

func (h *Handler) handleStatus(w http.ResponseWriter, _ *http.Request, st apiState) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":          h.ready.Load(),
		"mode":           st.cfg.Server.Mode,
		"enforcement":    st.cfg.Server.Enforcement,
		"routes":         len(st.cfg.Server.Proxy.Routes),
		"uptime_seconds": int64(h.clock.Now().Sub(h.startedAt).Seconds()),
	})
}

func (h *Handler) handleListDecisions(w http.ResponseWriter, r *http.Request, _ apiState) {
	if h.store == nil {
		writeJSON(w, http.StatusOK, map[string]any{"decisions": []engine.StoredDecision{}})
		return
	}
	list, err := h.store.ListDecisions(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": list})
}

type putDecisionReq struct {
	Scope  engine.Scope  `json:"scope"`
	Key    string        `json:"key"`
	Action engine.Action `json:"action"`
	Reason string        `json:"reason"`
	TTL    string        `json:"ttl"`
}

func (h *Handler) handlePutDecision(w http.ResponseWriter, r *http.Request, st apiState) {
	if h.store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "state store unavailable")
		return
	}
	var req putDecisionReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateDecisionPrefix(req.Scope, req.Key, st.cfg.Identity); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Action == "" {
		req.Action = engine.ActionDeny
	}
	now := h.clock.Now()
	d := engine.StoredDecision{Scope: req.Scope, Key: req.Key, Action: req.Action, Reason: req.Reason, CreatedAt: now}
	if req.TTL != "" {
		ttl, err := time.ParseDuration(req.TTL)
		if err != nil || ttl <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid ttl duration")
			return
		}
		d.ExpiresAt = now.Add(ttl)
	}
	if err := h.store.PutDecision(r.Context(), d); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, engine.ErrInvalidDecision) {
			code = http.StatusBadRequest
		} else if errors.Is(err, engine.ErrStoreFull) {
			code = http.StatusServiceUnavailable
		}
		writeJSONError(w, code, err.Error())
		return
	}
	if stored, ok, err := h.store.GetDecision(r.Context(), d.Scope, d.Key); err == nil && ok {
		d = stored
	}
	if h.onDecisionChanged != nil {
		h.onDecisionChanged()
	}
	writeJSON(w, http.StatusCreated, d)
}

func (h *Handler) handleDeleteDecision(w http.ResponseWriter, r *http.Request, _ apiState) {
	if h.store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "state store unavailable")
		return
	}
	scope, key := engine.Scope(r.URL.Query().Get("scope")), r.URL.Query().Get("key")
	// Drain behavior buckets BEFORE deleting from StateStore so requests arriving during bbolt fsync
	// cannot bypass store:auto, hit a still-tripped bucket, and re-enqueue the deleted ban.
	if h.onDecisionDeleted != nil {
		h.onDecisionDeleted(scope, key)
	}
	if err := h.store.DeleteDecision(r.Context(), scope, key); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, engine.ErrInvalidDecision) {
			code = http.StatusBadRequest
		}
		writeJSONError(w, code, err.Error())
		return
	}
	if h.onDecisionChanged != nil {
		h.onDecisionChanged()
	}
	w.WriteHeader(http.StatusNoContent)
}

const redactedSentinel = "[REDACTED]"

func secretPointers(cfg *config.Config) []*string {
	return []*string{
		&cfg.Server.Admin.TokenEnv, &cfg.Server.Admin.TokenFile, &cfg.Server.Admin.TLSKeyFile, &cfg.Server.Admin.TLSKeyEnv, &cfg.Server.TLS.KeyFile,
		&cfg.Identity.TrustedSecretEnv, &cfg.Identity.TrustedSecretFile, &cfg.Challenge.Token.SigningKeysFile,
		&cfg.CrowdSec.APIKeyEnv, &cfg.CrowdSec.APIKeyFile,
		&cfg.CrowdSec.PasswordEnv, &cfg.CrowdSec.PasswordFile,
		&cfg.Cloudflare.APITokenEnv, &cfg.Cloudflare.APITokenFile,
		&cfg.Store.Redis.PasswordEnv, &cfg.Store.Redis.PasswordFile, &cfg.Store.Redis.TLSKeyFile,
	}
}

func restoreRedactedSecrets(dst *config.Config, live config.Config) (bool, error) {
	dstPtrs, livePtrs := secretPointers(dst), secretPointers(&live)
	replaced := false
	for i := range dstPtrs {
		if *dstPtrs[i] != redactedSentinel {
			continue
		}
		if *livePtrs[i] == "" {
			return false, errors.New("config: cannot apply [REDACTED] placeholder for an unset secret field")
		}
		*dstPtrs[i] = *livePtrs[i]
		replaced = true
	}
	return replaced, nil
}

func (h *Handler) handleConfig(w http.ResponseWriter, _ *http.Request, st apiState) {
	redacted := st.cfg
	for _, ptr := range secretPointers(&redacted) {
		if *ptr != "" {
			*ptr = redactedSentinel
		}
	}
	writeJSON(w, http.StatusOK, redacted)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// validateDecisionPrefix rejects prefix decisions whose bit length differs from the configured
// identity grouping length, preventing operators from creating bans that never match m.Prefix.
func validateDecisionPrefix(scope engine.Scope, raw string, id config.IdentityConfig) error {
	if scope != engine.ScopePrefix {
		return nil
	}
	parsed, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid prefix %q", raw)
	}
	p, err := config.NormalizeFeedPrefix(parsed)
	if err != nil {
		return err
	}
	want := id.IPv6PrefixBits
	if p.Addr().Is4() {
		want = id.IPv4PrefixBits
	}
	if p.Bits() != want {
		return fmt.Errorf("prefix length /%d must match configured identity prefix bits (/%d)", p.Bits(), want)
	}
	return nil
}
