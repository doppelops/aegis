package proxy

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	trapScore        = 100
	trapStoreTimeout = 2 * time.Second
)

// trapSet is the compiled trap configuration.
type trapSet struct {
	patterns []string
	ban      bool
	ttl      time.Duration
	status   int
	neverBan []netip.Prefix
}

// notVisitors are IPv4 ranges netip calls global unicast but that identify no single visitor:
// "this network", carrier-grade NAT and the reserved class E.
var notVisitors = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// SetBanStore sets where trap bans are written. Call it before serving; without it traps only refuse.
func (h *Handler) SetBanStore(st engine.StateStore) {
	if h != nil {
		h.banStore = st
	}
}

// SetTraps atomically replaces the trap paths with an already validated configuration. Addresses in
// trustedProxies (identity.trusted_proxies) are never banned: banning one would block everyone behind
// it. A nil Handler (forward-auth mode) ignores the call.
func (h *Handler) SetTraps(cfg config.TrapsConfig, trustedProxies []string) {
	if h == nil {
		return
	}
	if !cfg.Enabled {
		h.traps.Store(nil)
		return
	}
	t := &trapSet{patterns: cfg.Patterns(), ban: cfg.Action == "ban", ttl: cfg.BanTTL.Duration(), status: cfg.StatusCode}
	for _, raw := range append(config.ExpandTrustedProxies(trustedProxies), cfg.NeverBan...) {
		if p, err := config.ParseAddrOrPrefix(strings.TrimSpace(raw)); err == nil {
			t.neverBan = append(t.neverBan, p)
		}
	}
	h.traps.Store(t)
}

// match returns the first pattern that covers path. "/dir/*" covers "/dir" and everything under it.
func (t *trapSet) match(path string) (string, bool) {
	for _, pat := range t.patterns {
		if matchPath([]string{pat}, path) {
			return pat, true
		}
	}
	return "", false
}

func (t *trapSet) bannable(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	covers := func(p netip.Prefix) bool { return p.Contains(ip) }
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(notVisitors, covers) && !slices.ContainsFunc(t.neverBan, covers)
}

// safelisted reports an allow from a safelist feed or a verified bot. Policy allow rules do not count:
// they often match on things any client can claim, such as a User-Agent.
func safelisted(dec engine.Decision) bool {
	return dec.Action == engine.ActionAllow && slices.ContainsFunc(dec.Audit, func(a engine.AuditEntry) bool {
		return a.Action == engine.ActionAllow && a.Provider != "policy"
	})
}

// springTrap handles a request for a trap path and reports whether it wrote the response. On a
// watch-only route the hit is recorded and the request carries on.
func (h *Handler) springTrap(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, e *accessEntry, start time.Time) bool {
	t := h.traps.Load()
	if t == nil {
		return false
	}
	pattern, ok := t.match(meta.Path)
	if !ok || safelisted(dec) {
		return false
	}
	watch := dec.ScopeShadow
	if !watch && dec.Action == engine.ActionDeny && dec.Mode != engine.ModeShadow {
		return false // already refused, for example by the ban from an earlier hit
	}
	hit := engine.Decision{Action: engine.ActionDeny, Mode: engine.ModeEnforce, Score: trapScore, Reason: "trap:" + pattern, EvaluatedAt: dec.EvaluatedAt}
	if watch {
		hit.Mode = engine.ModeShadow
	}
	if watch {
		ingress.PublishEvent(h.bus, engine.EventRequestDenied, meta, hit, "")
		h.logger.Info("shadow decision", "route", meta.Route, "profile", meta.Profile, "action", hit.Action, "score", hit.Score, "reason", hit.Reason)
		return false
	}
	if e != nil {
		e.dec = hit
	}
	if t.ban && !sentByAPage(r.Header) && t.bannable(meta.ClientIP) {
		scope, key := t.banTarget(meta)
		h.banTrapped(r.Context(), scope, key, t.ttl, hit.Reason)
	}
	out := h.localReply(w, start)
	out.Header().Set("Cache-Control", "no-store, private")
	http.Error(out, http.StatusText(t.status), t.status)
	ingress.PublishEventWithResponse(h.bus, engine.EventRequestDenied, meta, hit, out.response())
	h.metrics.ObserveRouteRequest(meta.Route, string(hit.Action), t.status)
	return true
}

// sentByAPage reports that a browser's own headers say something other than the visitor chose this
// address: another site, a link opened from outside the browser, or an image or script tag. Anyone can
// plant those, so such a request is refused without banning. Scanners and plain HTTP send none of
// these headers.
func sentByAPage(h http.Header) bool {
	switch strings.ToLower(strings.TrimSpace(h.Get("Sec-Fetch-Site"))) {
	case "":
		return false
	case "same-origin":
		dest := strings.ToLower(strings.TrimSpace(h.Get("Sec-Fetch-Dest")))
		return dest != "" && dest != "document" && dest != "empty"
	}
	return true
}

// banTarget is the visitor's whole IPv6 prefix, as for behaviour bans: one visitor holds so many
// addresses that banning them singly stops nothing and fills the ban list. A prefix that touches an
// address never to be banned falls back to the single address.
func (t *trapSet) banTarget(meta engine.RequestMeta) (engine.Scope, string) {
	ip := meta.ClientIP.Unmap().WithZone("")
	p := meta.Prefix.Masked()
	if ip.Is6() && p.IsValid() && p.Contains(ip) && !slices.ContainsFunc(t.neverBan, p.Overlaps) {
		return engine.ScopePrefix, p.String()
	}
	return engine.ScopeIP, ip.String()
}

// banTrapped stores an automated deny. A failure is logged; the request is refused regardless.
func (h *Handler) banTrapped(ctx context.Context, scope engine.Scope, key string, ttl time.Duration, reason string) {
	if h.banStore == nil {
		return
	}
	// A scanner that hangs up early is still banned.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), trapStoreTimeout)
	defer cancel()
	now := h.clock.Now()
	err := h.banStore.PutDecision(ctx, engine.StoredDecision{
		Scope: scope, Key: key, Action: engine.ActionDeny,
		Reason: reason, Automated: true, CreatedAt: now, ExpiresAt: now.Add(ttl),
	})
	if err != nil {
		h.metrics.IncStoreError()
		h.logger.Warn("trap ban could not be stored", "reason", reason, "error", err)
	}
}
