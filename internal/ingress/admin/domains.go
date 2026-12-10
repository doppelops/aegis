package admin

import (
	"net/http"
	"time"

	"github.com/doppelops/aegis/internal/domains"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultDomainsWindow = 7 * 24 * time.Hour
	maxDomainHostnames   = 500
)

// handleDomains answers GET /api/v1/domains: every hostname from the sites, the traffic in the window
// (event history) and the Cloudflare settings, grouped by registered domain, each with a status.
// Hostnames that reached no site come from this process's memory, so they cover the time since start.
func (h *Handler) handleDomains(w http.ResponseWriter, r *http.Request, st apiState) {
	v := r.URL.Query()
	since, err := parseTime(v.Get("since"), "since")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	until, err := parseTime(v.Get("until"), "until")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if until.IsZero() {
		until = h.clock.Now()
	}
	if since.IsZero() {
		since = until.Add(-defaultDomainsWindow)
	}
	if !since.Before(until) || until.Sub(since) > maxCountsWindow {
		writeJSONError(w, http.StatusBadRequest, "since must be before until, at most 31 days apart")
		return
	}
	counts, err := h.history.QueryCounts(r.Context(), since, until)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	in := domains.Input{Traffic: trafficByHost(counts, until), Unmatched: map[string]domains.Traffic{}, MaxHostnames: maxDomainHostnames}
	for _, rt := range st.cfg.Server.Proxy.Routes {
		in.Sites = append(in.Sites, domains.Site{Name: rt.Name, Hosts: rt.Hosts, WatchOnly: st.cfg.RouteMode(rt.Name) == "shadow"})
	}
	_, unmatched := h.monitor.UnmatchedHosts()
	for _, u := range unmatched {
		in.Unmatched[u.Host] = domains.Traffic{Requests: int64(min(u.Requests, 1<<62)), LastSeen: u.LastRequestAt}
	}
	if cf := st.cfg.Cloudflare; cf.Enabled {
		for _, z := range cf.Zones {
			in.CloudflareZones = append(in.CloudflareZones, z.Name)
			in.CloudflareHosts = append(in.CloudflareHosts, z.Hosts...)
		}
	}
	rep := domains.Build(in)
	writeJSON(w, http.StatusOK, map[string]any{
		"since": since.UTC(), "until": until.UTC(), "catch_all": rep.CatchAll, "domains": rep.Domains, "truncated": rep.Truncated,
	})
}

// trafficByHost folds per-minute event counts into visits per hostname: each visit ends as allowed,
// blocked, or challenged.
func trafficByHost(counts []engine.EventCount, until time.Time) map[string]domains.Traffic {
	out := map[string]domains.Traffic{}
	for _, c := range counts {
		var t domains.Traffic
		switch c.Kind {
		case engine.EventRequestAllowed:
			t.Requests = c.Count
		case engine.EventRequestDenied:
			t.Requests, t.Blocked = c.Count, c.Count
		case engine.EventChallengeIssued:
			t.Requests, t.Challenged = c.Count, c.Count
		case engine.EventChallengeSolved, engine.EventChallengeFailed, engine.EventTokenBindingMismatch,
			engine.EventTokenReplayed, engine.EventVerifyProbe, engine.EventFirewallDrop:
			continue // the same visit was already counted when it was allowed, blocked or challenged (or is non-HTTP)
		default:
			continue
		}
		t.LastSeen = c.Minute.Add(time.Minute)
		if t.LastSeen.After(until) { // the current minute ends after now
			t.LastSeen = until
		}
		if host := domains.Normalize(c.Host); host != "" {
			out[host] = out[host].Add(t)
		}
	}
	return out
}
