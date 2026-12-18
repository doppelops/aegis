package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const maxAdminBodyBytes = 8 << 10

type apiState struct {
	cfg         config.Config
	digests     [][32]byte
	readDigests [][32]byte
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
	h.mux.HandleFunc("POST /api/v1/events", h.wrapAPI(true, h.handleIngestEvent))
	h.mux.HandleFunc("GET /api/v1/events/counts", h.wrapAPI(false, h.handleEventCounts))
	h.mux.HandleFunc("GET /api/v1/events/summary", h.wrapAPI(false, h.handleEventSummary))
	h.mux.HandleFunc("GET /api/v1/events/stats", h.wrapAPI(false, h.handleEventStats))
	h.mux.HandleFunc("POST /api/v1/events/prune", h.wrapAPI(true, h.handlePruneEvents))
	h.mux.HandleFunc("GET /api/v1/domains", h.wrapAPI(false, h.handleDomains))
	h.mux.HandleFunc("GET /api/v1/agents/summary", h.wrapAPI(false, h.handleAgentsSummary))
	// Explain is read-only (dry-run evaluation) so it does not require writable: true.
	h.mux.HandleFunc("POST /api/v1/explain", h.wrapAPI(false, h.handleExplain))
	// The site check only fetches the fixed check address of hostnames already listed in a route.
	h.mux.HandleFunc("POST /api/v1/check", h.wrapAPI(false, h.handleSiteCheck))
	h.mux.HandleFunc("POST /api/v1/integrations/test", h.wrapAPI(false, h.handleIntegrationTest))
	h.mux.HandleFunc("PUT /api/v1/integrations/cloudflare/connection", h.wrapAPI(true, h.handleCloudflareConnection))
	h.mux.HandleFunc("PUT /api/v1/integrations/alerts/webhook", h.wrapAPI(true, h.handlePutWebhook))
	h.mux.HandleFunc("DELETE /api/v1/integrations/alerts/webhook/{name}", h.wrapAPI(true, h.handleDeleteWebhook))
	h.mux.HandleFunc("GET /api/v1/plugins", h.wrapAPI(false, h.handleListPlugins))
	h.mux.HandleFunc("PUT /api/v1/plugins/{id}", h.wrapAPI(true, h.handleUpdatePlugin))
	h.mux.HandleFunc("POST /api/v1/plugins/{id}/actions/{action}", h.wrapAPI(true, h.handlePluginAction))
	h.mux.HandleFunc("GET /api/v1/export/cloudflare", h.wrapAPI(false, h.handleCloudflareExport))
	h.mux.HandleFunc("OPTIONS /api/v1/", h.wrapAPI(false, func(w http.ResponseWriter, _ *http.Request, _ apiState) {
		w.WriteHeader(http.StatusForbidden)
	}))
}

func (h *Handler) wrapAPI(writeOp bool, fn func(http.ResponseWriter, *http.Request, apiState)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("X-Content-Type-Options", "nosniff")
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
		switch authorizeRequest(r.Header.Get("Authorization"), st.digests, st.readDigests, writeOp, unix) {
		case authDenied:
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		case authReadOnlyForbidden:
			writeJSONError(w, http.StatusForbidden, "read-only token cannot perform write operations")
			return
		case authAllowedReadOnly, authAllowedFull:
		}
		fn(w, r, st)
	}
}

// stillAllowed reports whether a long-running read would be let in again now: a reload can revoke
// its token or its client certificate authority.
func (h *Handler) stillAllowed(r *http.Request) bool {
	if h.mtls != nil && r.TLS != nil && !h.mtls.VerifyPeer(r.TLS, h.clock.Now()) {
		return false
	}
	st := h.loadState()
	res := authorizeRequest(r.Header.Get("Authorization"), st.digests, st.readDigests, false, isUnixConn(r.Context()))
	return res == authAllowedFull || res == authAllowedReadOnly
}

// allowedAfterReload is stillAllowed, checked only when the settings changed since *checked.
func (h *Handler) allowedAfterReload(r *http.Request, checked **apiState) bool {
	current := h.state.Load()
	if current == *checked {
		return true
	}
	*checked = current
	return h.stillAllowed(r)
}

func (h *Handler) handleCapabilities(w http.ResponseWriter, r *http.Request, st apiState) {
	readOnly := authorizeRequest(r.Header.Get("Authorization"), st.digests, st.readDigests, false, isUnixConn(r.Context())) == authAllowedReadOnly
	canWrite := st.cfg.Server.Admin.Writable && !readOnly
	writeJSON(w, http.StatusOK, map[string]any{
		"api_version":     "v1",
		"writable":        canWrite,
		"config_writable": canWrite && h.applyConfig != nil,
		"managed_secrets": canWrite && h.manageConfig != nil,
		"scopes":          engine.Scopes(),
		"code_steps":      engine.CodeSteps(), // for challenge.step_up.code
		"endpoints":       []string{"/api/v1/capabilities", "/api/v1/status", "/api/v1/decisions", "/api/v1/config", "/api/v1/config/validate", "/api/v1/events", "/api/v1/events/counts", "/api/v1/events/summary", "/api/v1/events/stats", "/api/v1/events/prune", "/api/v1/explain", "/api/v1/check", "/api/v1/integrations/test", "/api/v1/integrations/cloudflare/connection", "/api/v1/integrations/alerts/webhook", "/api/v1/export/cloudflare", "/api/v1/domains", "/api/v1/agents/summary", "/api/v1/plugins"},
	})
}

func (h *Handler) handleStatus(w http.ResponseWriter, _ *http.Request, st apiState) {
	unmatched, hosts := h.monitor.UnmatchedHosts()
	resp := map[string]any{
		"ready":          h.ready.Load(),
		"mode":           st.cfg.Server.Mode,
		"enforcement":    st.cfg.Server.Enforcement,
		"routes":         len(st.cfg.Server.Proxy.Routes),
		"uptime_seconds": int64(h.clock.Now().Sub(h.startedAt).Seconds()),
		"route_activity": h.routeStatuses(st.cfg),
		"unmatched":      map[string]any{"requests": unmatched, "hosts": hosts},
		"integrations":   h.integrationsStatus(),
	}
	if h.version != "" {
		resp["version"] = h.version
	}
	if h.commit != "" {
		resp["commit"] = h.commit
	}
	writeJSON(w, http.StatusOK, resp)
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
	Scope     engine.Scope  `json:"scope"`
	Key       string        `json:"key"`
	Action    engine.Action `json:"action"`
	Reason    string        `json:"reason"`
	TTL       string        `json:"ttl"`
	Automated bool          `json:"automated"`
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
	d := engine.StoredDecision{Scope: req.Scope, Key: req.Key, Action: req.Action, Reason: req.Reason, Automated: req.Automated, CreatedAt: now}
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
	w.WriteHeader(http.StatusNoContent)
}

const redactedSentinel = "[REDACTED]"

func secretPointers(cfg *config.Config) []*string {
	return []*string{
		&cfg.Server.Admin.TokenEnv, &cfg.Server.Admin.TokenFile, &cfg.Server.Admin.ReadTokensEnv, &cfg.Server.Admin.ReadTokensFile,
		&cfg.Server.Admin.TLSKeyFile, &cfg.Server.Admin.TLSKeyEnv, &cfg.Server.TLS.KeyFile,
		&cfg.Identity.TrustedSecretEnv, &cfg.Identity.TrustedSecretFile, &cfg.Challenge.Token.SigningKeysFile,
		&cfg.Cloudflare.APITokenEnv, &cfg.Cloudflare.APITokenFile,
		&cfg.Store.Redis.PasswordEnv, &cfg.Store.Redis.PasswordFile, &cfg.Store.Redis.TLSKeyFile,
		&cfg.Events.History.DSNEnv, &cfg.Events.History.DSNFile,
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
	okWebhooks, err := restoreRedactedWebhooks(dst.Alerts.Webhooks, live.Alerts.Webhooks)
	if err != nil {
		return false, err
	}
	return replaced || okWebhooks, nil
}

func restoreRedactedWebhooks(dst, live []config.WebhookAlertConfig) (bool, error) {
	if len(dst) == 0 {
		return false, nil
	}
	byName := make(map[string]config.WebhookAlertConfig, len(live))
	for _, w := range live {
		byName[w.Name] = w
	}
	replaced := false
	for i := range dst {
		src, found := byName[dst[i].Name]
		pairs := [][2]*string{
			{&dst[i].URL, &src.URL},
			{&dst[i].URLEnv, &src.URLEnv},
			{&dst[i].URLFile, &src.URLFile},
		}
		for _, p := range pairs {
			if *p[0] != redactedSentinel {
				continue
			}
			if !found || *p[1] == "" {
				return false, errors.New("config: cannot apply [REDACTED] placeholder for an unset webhook destination")
			}
			*p[0] = *p[1]
			replaced = true
		}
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
	if len(redacted.Alerts.Webhooks) > 0 {
		hooks := slices.Clone(redacted.Alerts.Webhooks)
		for i := range hooks {
			if hooks[i].URL != "" {
				hooks[i].URL = redactedSentinel
			}
			if hooks[i].URLEnv != "" {
				hooks[i].URLEnv = redactedSentinel
			}
			if hooks[i].URLFile != "" {
				hooks[i].URLFile = redactedSentinel
			}
		}
		redacted.Alerts.Webhooks = hooks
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
