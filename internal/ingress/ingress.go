// Package ingress holds shared helpers used by Aegis's HTTP IngressAdapter implementations.
package ingress

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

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
	metrics.ObserveDecision(route, string(dec.Mode), string(dec.Action))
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
	class, verified := Classify(meta, dec)
	ent := ResolveEntity(meta, dec, class, verified)
	return withCanonicalFields(engine.Event{Traffic: class.String(), EntityID: ent.ID, EntityKind: ent.Kind, EntityLabel: ent.Label,
		Kind: kind, Timestamp: dec.EvaluatedAt, ClientIP: meta.ClientIP, Prefix: meta.Prefix, ASN: meta.ASN, ASNOrg: meta.ASNOrg, Country: meta.Country,
		JA4: meta.JA4, HeaderFP: eventLineN(meta.HeaderFP, engine.MaxEventHeaderFPLen), Route: meta.Route, Host: eventHost(meta.Host), Method: eventText(meta.Method, engine.MaxEventMethodLen), Path: eventPath(meta.Path), UserAgent: eventLine(meta.UserAgent), Referer: eventReferer(meta.Headers.Get("Referer")), Action: dec.Action, Mode: dec.Mode, Score: dec.Score, Reason: dec.Reason, TokenID: tokenID,
		Datacenter: slices.ContainsFunc(dec.Audit, func(a engine.AuditEntry) bool { return slices.Contains(a.Tags, datacenterTag) }),
	}, meta, dec, verified)
}

// eventHost bounds the host an event keeps, and copies it so a slice of a large header is not held in
// memory for as long as the event is.
func eventHost(host string) string {
	return strings.Clone(host[:min(len(host), engine.MaxHostLen)])
}

// eventText bounds a request detail an event keeps, cut on a character boundary, and copies it.
func eventText(s string, limit int) string {
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return strings.Clone(s)
}

// eventLine cleans text that comes from a request header for an event: control characters (line breaks,
// escapes) removed so it cannot forge a log line or a console row, and cut at the bound. Anyone can send
// any value, so it is only ever shown as text.
func eventLine(s string) string { return eventLineN(s, engine.MaxEventUserAgentLen) }

// eventLineN is eventLine with its own bound.
func eventLineN(s string, limit int) string {
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		s = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, s)
	}
	return eventText(s, limit)
}

// eventReferer keeps where a request came from without anything that could identify the visitor: the
// scheme, host and path of the Referer, never credentials, a query string or a fragment (links often
// carry tokens there). A value that is not an absolute http(s) URL is dropped.
func eventReferer(ref string) string {
	if ref == "" || len(ref) > 4*engine.MaxEventRefererLen {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return eventLine(clean.String()) // the same text clean-up and bound
}

// eventPath keeps the path of a request without any query string or fragment.
func eventPath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return eventText(path, engine.MaxEventPathLen)
}

// datacenterTag is the tag the feed provider sets for an IP on a "datacenter" feed.
const datacenterTag = "feed:datacenter"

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
	if status == engine.TokenValid && !replayed && !strings.HasPrefix(pass.ClearedTier, engine.SelfTestTierPrefix) {
		meta.PassTier, meta.PassDifficulty = engine.Action(pass.ClearedTier), pass.Difficulty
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

// Response describes what was sent back to the client, for the event that records it. Only kept
// when events.record_requests is on.
type Response struct {
	Status      int
	Latency     time.Duration
	Bytes       int64
	ContentType string
}

// WithResponse returns ev with the response details filled in, the content type cut to its base MIME type.
func WithResponse(ev engine.Event, resp Response) engine.Event {
	ev.StatusCode, ev.LatencyMs, ev.ResponseBytes = resp.Status, resp.Latency.Milliseconds(), max(resp.Bytes, 0)
	ct, _, _ := strings.Cut(resp.ContentType, ";")
	ev.ContentType = eventText(strings.ToLower(strings.TrimSpace(eventLine(ct))), engine.MaxEventContentTypeLen)
	return ev
}

// PublishEventWithResponse is PublishEvent for an event that also records the response.
func PublishEventWithResponse(bus *engine.EventBus, kind engine.EventKind, meta engine.RequestMeta, dec engine.Decision, resp Response) {
	bus.Publish(WithResponse(NewEvent(kind, meta, dec, ""), resp))
}

// EmitChallenge records solvable challenge outcomes inline so a saturated EventBus cannot blind buckets (ADR-0001).
func EmitChallenge(bus *engine.EventBus, rec engine.OutcomeRecorder, kind engine.EventKind, meta engine.RequestMeta, dec engine.Decision, tokenID string, record bool) {
	EmitChallengeEvent(bus, rec, NewEvent(kind, meta, dec, tokenID), record)
}

// EmitChallengeEvent is EmitChallenge for an event that is already built.
func EmitChallengeEvent(bus *engine.EventBus, rec engine.OutcomeRecorder, ev engine.Event, record bool) {
	if record && rec != nil {
		rec.RecordEvent(ev)
	}
	bus.Publish(ev)
}

// IsVerifyProbe reports a request to the verify address that is not a visitor solving a challenge: a
// GET or HEAD without a token (link scanners and crawlers; the challenge pages always send one), or
// anything a browser says another page sent. Without the latter, any website could get its visitors
// banned by pointing image tags at this address.
func IsVerifyProbe(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "cross-site", "same-site":
		return true
	}
	q := r.URL.Query()
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))) {
	case "", "document", "empty", "iframe", "frame":
	case "audio": // only the code page's player fetches from here, and only a recording
		if q.Get("audio") == "" {
			return true
		}
	default:
		return true
	}
	// A GET with ?token= answers a metarefresh challenge; one with ?step= opens a step of the challenge
	// ladder; one with ?audio= fetches a code step's recording.
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && q.Get("token") == "" && q.Get("step") == "" && q.Get("audio") == ""
}

// HandleVerify enforces the /verify abuse guard, validates the solution via chal, and records outcomes.
// Probes (see IsVerifyProbe) get 405 and a verify.probe event; they never count as challenge failures,
// so they cannot feed alerts or the verify rate limit.
func HandleVerify(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, mode engine.Mode, chal engine.Challenger, rec engine.OutcomeRecorder, bus *engine.EventBus, metrics *telemetry.Metrics) {
	if IsVerifyProbe(r) {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Allow", "POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		EmitChallenge(bus, rec, engine.EventVerifyProbe, meta, engine.Decision{Mode: mode, Reason: "verify-probe", EvaluatedAt: time.Now()}, "", true)
		metrics.ObserveChallenge("verify", "probe")
		metrics.ObserveRequest("verify", http.StatusMethodNotAllowed)
		return
	}
	if rec != nil && !rec.AllowVerify(meta) {
		w.Header().Set("Cache-Control", "no-store, private")
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
		metrics.ObserveChallenge("verify", "rate_limited")
		metrics.ObserveRequest("verify", http.StatusTooManyRequests)
		return
	}
	res := chal.Verify(w, r, meta)
	switch {
	case res.Page: // a step's page was served; nothing answered yet
		metrics.ObserveRequest("verify", res.Status)
		return
	case res.StepUp: // the answer was accepted, and a check sent the visitor on to the next step
		EmitChallenge(bus, rec, engine.EventChallengeIssued, meta, engine.Decision{Mode: mode, Reason: res.Reason, Audit: checkAudit(res.Tags), EvaluatedAt: res.At}, "", !res.SelfTest)
		metrics.ObserveChallenge("stepup", "issued")
		metrics.ObserveRequest("verify", res.Status)
		return
	}
	// Over challenge.pow.verify_rate_limit: counted like the guard above, with no abuse event, so many
	// visitors behind one address are slowed down but not banned.
	if res.Status == http.StatusTooManyRequests {
		metrics.ObserveChallenge("verify", "rate_limited")
		metrics.ObserveRequest("verify", res.Status)
		return
	}
	kind, outcome := engine.EventChallengeFailed, "failed"
	switch {
	case res.Solved:
		kind, outcome = engine.EventChallengeSolved, "solved"
	case res.Status >= http.StatusInternalServerError:
		outcome = "error"
	}
	// Never penalize client buckets or emit abuse events for server-side 5xx verify faults (e.g. nonce-cache-full).
	if res.Solved || res.Status < http.StatusInternalServerError {
		// A self-test solve is not recorded, like its issuance: it must not offset real challenges left unsolved.
		EmitChallenge(bus, rec, kind, meta, engine.Decision{Mode: mode, Reason: res.Reason, Audit: checkAudit(res.Tags), EvaluatedAt: res.At}, res.TokenID, !res.SelfTest)
	}
	metrics.ObserveChallenge("verify", outcome)
	metrics.ObserveRequest("verify", res.Status)
}

// checkAudit carries the tags the challenge checks reported into the answer's event, so
// GET /api/v1/events?tag= finds it like any request a provider tagged.
func checkAudit(tags []string) []engine.AuditEntry {
	if len(tags) == 0 {
		return nil
	}
	return []engine.AuditEntry{{Provider: "challenge", Tags: tags}}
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
