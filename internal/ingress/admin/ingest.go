package admin

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type ingestEventReq struct {
	Kind      engine.EventKind `json:"kind"`
	ClientIP  string           `json:"client_ip"`
	Host      string           `json:"host"`
	Route     string           `json:"route"`
	Reason    string           `json:"reason"`
	Score     int              `json:"score"`
	Timestamp string           `json:"timestamp"`
}

// handleIngestEvent serves POST /api/v1/events for external sidecars (e.g. firewall syslog).
// Only firewall.drop is accepted so external callers cannot forge HTTP allow/challenge events.
func (h *Handler) handleIngestEvent(w http.ResponseWriter, r *http.Request, st apiState) {
	var req ingestEventReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ev, err := buildIngestEvent(req, st.cfg.Identity, h.clock.Now())
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.lookupIP != nil && ev.ClientIP.IsValid() {
		ev.ASN, ev.ASNOrg, ev.Country = h.lookupIP(ev.ClientIP)
	}
	ev.Datacenter = h.isDatacenter != nil && h.isDatacenter(ev.ClientIP)
	if h.publishEvent != nil {
		if !h.publishEvent(ev) {
			writeJSONError(w, http.StatusServiceUnavailable, "event bus saturated")
			return
		}
	} else if err := h.events.Handle(r.Context(), ev); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "event ring unavailable")
		return
	}
	writeJSON(w, http.StatusAccepted, ev)
}

func buildIngestEvent(req ingestEventReq, id config.IdentityConfig, now time.Time) (engine.Event, error) {
	kind := req.Kind
	if kind == "" {
		kind = engine.EventFirewallDrop
	}
	if kind != engine.EventFirewallDrop {
		return engine.Event{}, errors.New("only kind firewall.drop may be ingested")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.ClientIP))
	if err != nil {
		return engine.Event{}, errors.New("client_ip must be a valid IP address")
	}
	ip = ip.Unmap()
	ts, err := parseIngestTimestamp(req.Timestamp, now)
	if err != nil {
		return engine.Event{}, err
	}
	score := max(0, min(req.Score, 1000))
	return engine.Event{
		Kind:      kind,
		Timestamp: ts,
		ClientIP:  ip,
		Prefix:    clientPrefix(ip, id),
		Route:     cleanEventField(req.Route, 64),
		Host:      cleanEventField(req.Host, 128),
		Action:    engine.ActionDeny,
		Mode:      engine.ModeEnforce,
		Score:     score,
		Reason:    cleanEventField(req.Reason, 200),
	}, nil
}

func parseIngestTimestamp(raw string, now time.Time) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return now.UTC(), nil
	}
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, errors.New("timestamp must be RFC 3339")
	}
	if ts.After(now.Add(5*time.Minute)) || ts.Before(now.Add(-24*time.Hour)) {
		return time.Time{}, errors.New("timestamp must be within [now-24h, now+5m]")
	}
	return ts.UTC(), nil
}

func clientPrefix(ip netip.Addr, id config.IdentityConfig) netip.Prefix {
	bits := id.IPv4PrefixBits
	if ip.Is6() {
		bits = id.IPv6PrefixBits
	}
	if bits <= 0 || bits > ip.BitLen() {
		bits = ip.BitLen()
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

func cleanEventField(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}
