// Package forwardauth implements Aegis's auth_request / forwardAuth IngressAdapter.
package forwardauth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const defaultAuthPath = "/_aegis/auth"

var _ engine.IngressAdapter = (*Handler)(nil)

type faConfig struct {
	authPath, challengeBaseURL, baseScheme string
}

// Options configures a forward-auth Handler.
type Options struct {
	AuthPath             string
	ChallengeBaseURL     string
	AllowedRedirectHosts []string
	Clock                engine.Clock // defaults to engine.SystemClock
	EventBus             *engine.EventBus
	Challenger           engine.Challenger
	Recorder             engine.OutcomeRecorder
}

// Handler evaluates forwarded auth_request probes from trusted reverse proxies, verifies aegis_pass
// cookies, and optionally serves signed redirect PoW/metarefresh challenges and /verify endpoints.
type Handler struct {
	eng       *engine.Engine
	extractor engine.IdentityExtractor
	metrics   *telemetry.Metrics
	logger    *slog.Logger
	clock     engine.Clock
	bus       *engine.EventBus
	chal      engine.Challenger
	rec       engine.OutcomeRecorder
	cfg       atomic.Pointer[faConfig]
}

// New constructs a forward-auth Handler from opt (AuthPath defaults to "/_aegis/auth").
func New(eng *engine.Engine, extractor engine.IdentityExtractor, metrics *telemetry.Metrics, logger *slog.Logger, opt Options) (*Handler, error) {
	if eng == nil || extractor == nil {
		return nil, errors.New("forwardauth: engine and identity extractor are required")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if opt.Clock == nil {
		opt.Clock = engine.SystemClock{}
	}
	h := &Handler{eng: eng, extractor: extractor, metrics: metrics, logger: logger, clock: opt.Clock, bus: opt.EventBus, chal: opt.Challenger, rec: opt.Recorder}
	err := h.Reload(engine.RuntimeSnapshot{
		AuthPath: opt.AuthPath, ChallengeBaseURL: opt.ChallengeBaseURL, AllowedRedirectHosts: opt.AllowedRedirectHosts,
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

// AuthPath returns the currently configured forward-auth endpoint path.
func (h *Handler) AuthPath() string { return h.cfg.Load().authPath }

// ChallengeEnabled reports whether signed redirect challenges are configured.
func (h *Handler) ChallengeEnabled() bool { return h.cfg.Load().challengeBaseURL != "" }

// PrepareReload validates snap's forward-auth fields and returns an atomic commit closure for live reloads.
func (h *Handler) PrepareReload(snap engine.RuntimeSnapshot) (func(), error) {
	p := snap.AuthPath
	if p == "" {
		p = defaultAuthPath
	}
	if err := config.ValidateAuthPath(p); err != nil {
		return nil, err
	}
	baseURL, err := config.ValidateChallengeBaseURL(snap.ChallengeBaseURL)
	if err != nil {
		return nil, err
	}
	baseScheme, _, _ := strings.Cut(baseURL, "://")
	for _, raw := range snap.AllowedRedirectHosts {
		if _, herr := config.ValidateRedirectHost(raw); herr != nil {
			return nil, herr
		}
	}
	next := &faConfig{authPath: p, challengeBaseURL: baseURL, baseScheme: baseScheme}
	return func() { h.cfg.Store(next) }, nil
}

// Reload validates and atomically applies snap, satisfying engine.IngressAdapter.
func (h *Handler) Reload(snap engine.RuntimeSnapshot) error {
	commit, err := h.PrepareReload(snap)
	if err != nil {
		return err
	}
	commit()
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	meta, err := h.extractor.Extract(r)
	if err != nil {
		h.writeErr(w, http.StatusBadRequest)
		return
	}
	// Check trust before path dispatch so untrusted peers cannot probe endpoints or forge forwarded headers.
	if len(meta.TrustedProxyChain) == 0 {
		h.writeErr(w, http.StatusForbidden)
		return
	}
	proto, err := ingress.ForwardedProto(r.Header)
	if err != nil {
		h.writeErr(w, http.StatusBadRequest)
		return
	}
	cfg := h.cfg.Load()
	meta.IsTLS = meta.IsTLS || proto == "https" || (proto == "" && cfg.baseScheme == "https")
	if h.serveChallengeOrWasm(w, r, meta, proto, cfg) {
		return
	}
	if meta.Path != cfg.authPath {
		h.writeErr(w, http.StatusNotFound)
		return
	}
	h.handleAuth(w, r, meta, proto, cfg)
}

func (h *Handler) serveChallengeOrWasm(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, proto string, cfg *faConfig) bool {
	if h.chal == nil || cfg.challengeBaseURL == "" {
		return false
	}
	if meta.Path != h.chal.ChallengePath() && meta.Path != h.chal.VerifyPath() && !ingress.IsWasmPath(meta.Path, h.chal) {
		return false
	}
	if cfg.baseScheme == "https" && proto == "http" {
		h.writeErr(w, http.StatusForbidden)
		return true
	}
	switch {
	case ingress.ServeWasmIfMatch(w, r, meta.Path, h.chal):
	case meta.Path == h.chal.ChallengePath():
		h.metrics.ObserveRequest("challenge", h.chal.ServeChallengePage(w, r, meta))
	default:
		ingress.HandleVerify(w, r, meta, h.eng.Enforcement(), h.chal, h.rec, h.bus, h.metrics)
	}
	return true
}

func (h *Handler) writeErr(w http.ResponseWriter, code int) {
	http.Error(w, http.StatusText(code), code)
	h.metrics.ObserveRequest("none", code)
}

func (h *Handler) handleAuth(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, proto string, cfg *faConfig) {
	rawHost, rawURI, err := applyForwardedAttrs(&meta, r.Header)
	if err != nil {
		h.writeErr(w, http.StatusBadRequest)
		return
	}
	meta.Route = "forward-auth"
	pass, passStatus, replayed := ingress.CheckPass(w, r, &meta, h.chal, h.rec, h.metrics)
	dec := ingress.Evaluate(r.Context(), h.eng, h.clock, h.metrics, meta)
	ingress.RecordDecision(h.metrics, h.logger, "forward-auth", "", dec)
	if passStatus == engine.TokenBindingMismatch {
		ingress.PublishEvent(h.bus, engine.EventTokenBindingMismatch, meta, dec, pass.TokenID)
	}
	if replayed {
		ingress.PublishEvent(h.bus, engine.EventTokenReplayed, meta, dec, pass.TokenID)
	}
	scheme := cfg.baseScheme
	if proto != "" {
		scheme = proto
	}
	nextURL := ""
	if cfg.baseScheme != "" {
		nextURL = scheme + "://" + rawHost + rawURI
	}
	h.writeDecision(w, r, meta, dec, nextURL, cfg.challengeBaseURL != "")
}

func (h *Handler) writeDecision(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, nextURL string, redirectEnabled bool) {
	if dec.Mode == engine.ModeShadow || dec.Action == engine.ActionAllow {
		h.finish(w, engine.EventRequestAllowed, meta, dec, http.StatusOK)
		return
	}
	if dec.Action == engine.ActionMetaRefresh || dec.Action == engine.ActionPoW {
		if h.chal != nil && redirectEnabled {
			status, issued := h.chal.RedirectChallenge(w, r, meta, dec, nextURL)
			ingress.ObserveChallengeIssuance(h.metrics, dec.Action, status, issued)
			if status == 0 {
				h.finish(w, engine.EventRequestAllowed, meta, dec, http.StatusOK)
				return
			}
			ingress.EmitChallenge(h.bus, h.rec, engine.EventChallengeIssued, meta, dec, "", issued)
			h.metrics.ObserveRequest(string(dec.Action), status)
			return
		}
		w.Header().Set("WWW-Authenticate", `Aegis realm="aegis"`)
		w.Header().Set("X-Aegis-Action", string(dec.Action))
		ingress.ObserveChallengeIssuance(h.metrics, dec.Action, http.StatusUnauthorized, false)
		h.finish(w, engine.EventChallengeIssued, meta, dec, http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Aegis-Action", string(dec.Action))
	status := http.StatusForbidden
	if secs := dec.RetryAfterSeconds(); secs > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(secs)) // the deny asked the client to wait
		status = http.StatusTooManyRequests
	}
	h.finish(w, engine.EventRequestDenied, meta, dec, status)
}

func (h *Handler) finish(w http.ResponseWriter, kind engine.EventKind, meta engine.RequestMeta, dec engine.Decision, status int) {
	ingress.PublishEvent(h.bus, kind, meta, dec, "")
	w.WriteHeader(status)
	h.metrics.ObserveRequest(string(dec.Action), status)
}

func applyForwardedAttrs(meta *engine.RequestMeta, hdr http.Header) (string, string, error) {
	host, err := singleRequiredHeader(hdr, "X-Forwarded-Host")
	if err != nil {
		return "", "", err
	}
	normHost, err := normalizeForwardedHost(host)
	if err != nil {
		return "", "", err
	}
	meta.Host, meta.Authority = normHost, normHost
	method, err := singleRequiredHeader(hdr, "X-Forwarded-Method")
	if err != nil {
		return "", "", err
	}
	if !isValidMethod(method) {
		return "", "", errors.New("invalid forwarded method")
	}
	meta.Method = strings.ToUpper(method)
	uri, err := resolveForwardedURI(hdr)
	if err != nil {
		return "", "", err
	}
	cleaned, err := CanonicalizeForwardedURI(uri)
	if err != nil {
		return "", "", err
	}
	meta.Path = cleaned
	return host, uri, nil
}

func singleRequiredHeader(hdr http.Header, name string) (string, error) {
	v, err := singleOptionalHeader(hdr, name)
	if err == nil && v == "" {
		err = errors.New("missing required header " + name)
	}
	return v, err
}

func resolveForwardedURI(hdr http.Header) (string, error) {
	xfu, err := singleOptionalHeader(hdr, "X-Forwarded-Uri")
	if err != nil {
		return "", err
	}
	xou, err := singleOptionalHeader(hdr, "X-Original-URI")
	if err != nil {
		return "", err
	}
	if xfu != "" && xou != "" && xfu != xou {
		return "", errors.New("conflicting X-Forwarded-Uri and X-Original-URI headers")
	}
	if uri := xfu; uri != "" {
		return uri, nil
	}
	if xou == "" {
		return "", errors.New("missing X-Forwarded-Uri or X-Original-URI header")
	}
	return xou, nil
}

// CanonicalizeForwardedURI strips the query and delegates path canonicalization to engine.CanonicalizePath.
// A "#" in the path is refused: browsers never send one, and cutting at it would hide the rest from rules
// while the proxy may still forward it.
func CanonicalizeForwardedURI(rawURI string) (string, error) {
	if hasControlChar(rawURI) {
		return "", engine.ErrInvalidPath
	}
	rawPath, _, _ := strings.Cut(rawURI, "?")
	if rawPath == "" || rawPath[0] != '/' || strings.Contains(rawPath, "#") {
		return "", engine.ErrInvalidPath
	}
	return engine.CanonicalizePath(rawPath)
}

func singleOptionalHeader(hdr http.Header, name string) (string, error) {
	vals := hdr.Values(name)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", errors.New("duplicate forwarded header " + name)
	}
	return strings.TrimSpace(vals[0]), nil
}

// normalizeForwardedHost spells the host the way proxy mode does, so one rule covers both.
func normalizeForwardedHost(raw string) (string, error) {
	if hasControlChar(raw) || strings.ContainsAny(raw, " \t/\\@,") {
		return "", errors.New("invalid forwarded host")
	}
	host, err := engine.NormalizeHost(raw)
	if err != nil {
		return "", fmt.Errorf("invalid forwarded host: %w", err)
	}
	if host == "" {
		return "", errors.New("empty forwarded host")
	}
	return host, nil
}

func hasControlChar(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func isValidMethod(m string) bool {
	return len(m) > 0 && len(m) <= 24 && !strings.ContainsFunc(m, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') })
}
