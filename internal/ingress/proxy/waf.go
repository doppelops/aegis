package proxy

import (
	"cmp"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

const wafScore = 100

// Firewall checks a request before it reaches the upstream (internal/waf, ADR-0017). A status of 0
// lets it through. An error with a non-zero status means the request cannot be forwarded; an error
// with status 0 is the firewall's own failure.
type Firewall interface {
	Inspect(r *http.Request, client netip.Addr) (status int, rules []int, err error)
}

type wafState struct {
	fw     Firewall
	mode   string
	routes map[string]string // per-route overrides of mode
}

// SetFirewall atomically replaces the web application firewall; nil turns it off. mode is waf.mode
// and routes supplies each route's waf override. A nil Handler (forward-auth mode) ignores the call.
func (h *Handler) SetFirewall(fw Firewall, mode string, routes []config.RouteConfig) {
	if h == nil {
		return
	}
	if fw == nil {
		h.firewall.Store(nil)
		return
	}
	s := &wafState{fw: fw, mode: mode, routes: make(map[string]string)}
	for _, rt := range routes {
		switch {
		case rt.WAF != "":
			s.routes[rt.Name] = rt.WAF
		case engine.ProtocolIsAgent(rt.Protocol):
			s.routes[rt.Name] = "off" // JSON-RPC and streamed bodies trip rules written for web forms
		}
	}
	h.firewall.Store(s)
}

// inspect runs the firewall on a request that is about to be forwarded and reports whether it wrote
// the response. In observe mode, and on watch-only routes, a match is recorded and the request carries
// on. If the firewall itself fails, the request is let through.
func (h *Handler) inspect(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, e *accessEntry) bool {
	s := h.firewall.Load()
	if s == nil {
		return false
	}
	mode := cmp.Or(s.routes[meta.Route], s.mode)
	if mode == "off" {
		return false
	}
	status, rules, err := s.fw.Inspect(r, meta.ClientIP)
	switch {
	case err != nil:
		h.metrics.ObserveWAF("error")
		if status == 0 {
			h.logger.Warn("web application firewall error; failing open", "route", meta.Route, "error", err)
			return false
		}
		h.logger.Debug("client request body read failed", "route", meta.Route, "error", err)
		http.Error(w, http.StatusText(http.StatusBadRequest), status)
		h.metrics.ObserveRouteRequest(meta.Route, string(engine.ActionDeny), status)
		return true
	case status == 0:
		h.metrics.ObserveWAF("pass")
		return false
	}
	hit := engine.Decision{Action: engine.ActionDeny, Mode: engine.ModeEnforce, Score: wafScore, Reason: wafReason(rules), EvaluatedAt: dec.EvaluatedAt}
	watch := mode != "enforce" || dec.ScopeShadow
	if watch {
		hit.Mode = engine.ModeShadow
	}
	ingress.PublishEvent(h.bus, engine.EventRequestDenied, meta, hit, "")
	if watch {
		h.metrics.ObserveWAF("observed")
		h.logger.Info("shadow decision", "route", meta.Route, "profile", meta.Profile, "action", hit.Action, "score", hit.Score, "reason", hit.Reason)
		return false
	}
	h.metrics.ObserveWAF("blocked")
	if e != nil {
		e.dec = hit
	}
	w.Header().Set("Cache-Control", "no-store, private")
	http.Error(w, http.StatusText(status), status)
	h.metrics.ObserveRouteRequest(meta.Route, string(hit.Action), status)
	return true
}

// wafReason names the matched rules, for example "waf:942100,942190".
func wafReason(rules []int) string {
	ids := make([]string, len(rules))
	for i, id := range rules {
		ids[i] = strconv.Itoa(id)
	}
	return "waf:" + strings.Join(ids, ",")
}
