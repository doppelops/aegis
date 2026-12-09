// Package ingress holds shared helpers used by Aegis's HTTP IngressAdapter implementations.
package ingress

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// Evaluate runs eng.Evaluate and records its duration via metrics using clock.
func Evaluate(ctx context.Context, eng *engine.Engine, clock engine.Clock, metrics *telemetry.Metrics, meta engine.RequestMeta) engine.Decision {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	t0 := clock.Now()
	dec := eng.Evaluate(ctx, meta)
	metrics.ObserveEvalDuration(clock.Now().Sub(t0))
	return dec
}

// RecordDecision updates decision/error metrics and logs provider, policy, and shadow audit entries.
func RecordDecision(metrics *telemetry.Metrics, logger *slog.Logger, route, profile string, dec engine.Decision) {
	metrics.ObserveDecision(string(dec.Mode), string(dec.Action))
	for _, entry := range dec.Audit {
		switch entry.Reason {
		case engine.ReasonProviderError:
			metrics.IncProviderError(entry.Provider)
			logger.Debug("signal provider error; failing open", "provider", entry.Provider, "route", route, "error", entry.Err)
		case engine.ReasonPolicyError:
			metrics.IncPolicyError()
			logger.Warn("policy rule error; failing open", "rule", entry.RuleID, "route", route, "profile", profile, "error", entry.Err)
		}
	}
	if dec.Mode == engine.ModeShadow && dec.Action != engine.ActionAllow {
		logger.Info("shadow decision", "route", route, "profile", profile, "action", dec.Action, "score", dec.Score, "reason", dec.Reason)
	}
}

// PublishEvent emits a privacy-minimized lifecycle event to bus (no-op if bus is nil).
func PublishEvent(bus *engine.EventBus, kind engine.EventKind, meta engine.RequestMeta, dec engine.Decision, tokenID string) {
	bus.Publish(NewEvent(kind, meta, dec, tokenID))
}

// NewEvent builds a privacy-minimized lifecycle event from request metadata and its decision.
func NewEvent(kind engine.EventKind, meta engine.RequestMeta, dec engine.Decision, tokenID string) engine.Event {
	return engine.Event{
		Kind: kind, Timestamp: dec.EvaluatedAt, ClientIP: meta.ClientIP, Prefix: meta.Prefix, ASN: meta.ASN, Country: meta.Country,
		JA4: meta.JA4, Route: meta.Route, Action: dec.Action, Mode: dec.Mode, Score: dec.Score, Reason: dec.Reason, TokenID: tokenID,
	}
}

// CheckPass verifies an aegis_pass cookie, records binding observations for jti replay tracking,
// updates token verification metrics, and populates meta.PassTier when the token is valid and not replayed.
func CheckPass(w http.ResponseWriter, r *http.Request, meta *engine.RequestMeta, chal engine.Challenger, rec engine.OutcomeRecorder, metrics *telemetry.Metrics) (engine.TokenClaims, engine.VerifyStatus, bool) {
	if chal == nil {
		return engine.TokenClaims{}, "", false
	}
	pass, status := chal.CheckPass(w, r, *meta)
	var replayed bool
	if (status == engine.TokenValid || status == engine.TokenBindingMismatch) && rec != nil && pass.TokenID != "" {
		replayed = rec.RecordTokenBinding(*meta, pass.TokenID, pass.BindingFingerprint)
	}
	if status != "" {
		outcome := string(status)
		if replayed {
			outcome = "replayed"
		}
		metrics.ObserveToken(outcome)
	}
	if status == engine.TokenValid && !replayed {
		meta.PassTier = engine.Action(pass.ClearedTier)
	}
	return pass, status, replayed
}

// ObserveChallengeIssuance records the low-cardinality outcome of an inline or redirect challenge response.
func ObserveChallengeIssuance(metrics *telemetry.Metrics, action engine.Action, status int, issued bool) {
	outcome := "non_browser"
	switch {
	case issued:
		outcome = "issued"
	case status == 0:
		outcome = "non_browser_allow"
	case status >= http.StatusInternalServerError:
		outcome = "error"
	case status == http.StatusUnauthorized:
		outcome = "unauthorized"
	}
	metrics.ObserveChallenge(string(action), outcome)
}

// EmitChallenge records solvable challenge outcomes inline so a saturated EventBus cannot blind buckets (ADR-0001).
func EmitChallenge(bus *engine.EventBus, rec engine.OutcomeRecorder, kind engine.EventKind, meta engine.RequestMeta, dec engine.Decision, tokenID string, record bool) {
	ev := NewEvent(kind, meta, dec, tokenID)
	if record && rec != nil {
		rec.RecordEvent(ev)
	}
	bus.Publish(ev)
}

// HandleVerify enforces the /verify abuse guard, validates the solution via chal, and records outcomes.
func HandleVerify(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, mode engine.Mode, chal engine.Challenger, rec engine.OutcomeRecorder, bus *engine.EventBus, metrics *telemetry.Metrics) {
	if rec != nil && !rec.AllowVerify(meta) {
		w.Header().Set("Cache-Control", "no-store, private")
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
		metrics.ObserveChallenge("verify", "rate_limited")
		metrics.ObserveRequest("verify", http.StatusTooManyRequests)
		return
	}
	res := chal.Verify(w, r, meta)
	kind, outcome := engine.EventChallengeFailed, "failed"
	switch {
	case res.Solved:
		kind, outcome = engine.EventChallengeSolved, "solved"
	case res.Status >= http.StatusInternalServerError:
		outcome = "error"
	}
	// Never penalize client buckets or emit abuse events for server-side 5xx verify faults (e.g. nonce-cache-full).
	if res.Solved || res.Status < http.StatusInternalServerError {
		EmitChallenge(bus, rec, kind, meta, engine.Decision{Mode: mode, Reason: res.Reason, EvaluatedAt: res.At}, res.TokenID, true)
	}
	metrics.ObserveChallenge("verify", outcome)
	metrics.ObserveRequest("verify", res.Status)
}

// IsTrustedHTTPS reports whether a trusted proxy explicitly forwarded X-Forwarded-Proto: https.
func IsTrustedHTTPS(meta engine.RequestMeta, hdr http.Header) bool {
	proto, err := ForwardedProto(hdr)
	return len(meta.TrustedProxyChain) > 0 && err == nil && proto == "https"
}

// ForwardedProto parses a single optional X-Forwarded-Proto header ("http" or "https").
func ForwardedProto(hdr http.Header) (string, error) {
	vals := hdr.Values("X-Forwarded-Proto")
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", errors.New("duplicate X-Forwarded-Proto")
	}
	if lo := strings.ToLower(strings.TrimSpace(vals[0])); lo == "" || lo == "http" || lo == "https" {
		return lo, nil
	}
	return "", errors.New("invalid X-Forwarded-Proto")
}
