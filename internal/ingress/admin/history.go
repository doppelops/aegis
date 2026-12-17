package admin

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultHistoryLimit = 1000
	maxHistoryLimit     = 10_000
	defaultCountsWindow = time.Hour
	maxCountsWindow     = 31 * 24 * time.Hour
)

// queryEvents serves GET /api/v1/events with since, until, kind, host, datacenter, outcome, tag, ip, header_fp, entity or path (ADR-0011).
func (h *Handler) queryEvents(w http.ResponseWriter, r *http.Request) {
	q, err := parseEventQuery(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	events, err := h.history.QueryEvents(r.Context(), q)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	if events == nil {
		events = []engine.Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func parseEventQuery(r *http.Request) (engine.EventQuery, error) {
	v := r.URL.Query()
	q := engine.EventQuery{Host: strings.TrimSpace(v.Get("host")), Limit: defaultHistoryLimit}
	var err error
	if q.Since, err = parseTime(v.Get("since"), "since"); err != nil {
		return q, err
	}
	if q.Until, err = parseTime(v.Get("until"), "until"); err != nil {
		return q, err
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return q, errors.New("since must be before until")
	}
	if q.Limit, err = parseHistoryLimit(v.Get("limit")); err != nil {
		return q, err
	}
	if q.Kinds, err = parseKinds(v.Get("kind")); err != nil {
		return q, err
	}
	if q.Datacenter, err = parseDatacenter(v.Get("datacenter")); err != nil {
		return q, err
	}
	if q.Outcome, err = parseOutcome(v.Get("outcome")); err != nil {
		return q, err
	}
	if q.Tag, err = parseTag(v.Get("tag")); err != nil {
		return q, err
	}
	if q.ClientIP, err = parseIPFilter(v.Get("ip")); err != nil {
		return q, err
	}
	if q.HeaderFP, err = parseHeaderFP(v.Get("header_fp")); err != nil {
		return q, err
	}
	if q.EntityID, err = parseEntity(v.Get("entity")); err != nil {
		return q, err
	}
	if q.Path, err = parsePathFilter(v.Get("path")); err != nil {
		return q, err
	}
	return q, nil
}

func parseHistoryLimit(raw string) (int, error) {
	if raw == "" {
		return defaultHistoryLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > maxHistoryLimit {
		return 0, errors.New("limit must be between 0 and 10000 (0: the default, 1000)")
	}
	if n == 0 {
		return defaultHistoryLimit, nil
	}
	return n, nil
}

func parseOutcome(raw string) (engine.Outcome, error) {
	o := engine.Outcome(strings.TrimSpace(raw))
	if o != "" && o.Kinds() == nil {
		return "", errors.New("outcome must be one of stopped, challenged, blocked, dropped, watched, allowed")
	}
	return o, nil
}

func parseTag(raw string) (string, error) {
	tag := strings.TrimSpace(raw)
	if len(tag) > engine.MaxEventTagLen {
		return "", errors.New("tag is too long")
	}
	return tag, nil
}

func parseHeaderFP(raw string) (string, error) {
	fp := strings.TrimSpace(raw)
	if len(fp) > engine.MaxEventHeaderFPLen {
		return "", errors.New("header_fp is too long")
	}
	return fp, nil
}

// parseEntity checks an ?entity= value: "<kind>:<name>" as Event.EntityID has it.
func parseEntity(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", nil
	}
	kind, name, ok := strings.Cut(id, ":")
	if !ok || name == "" || !engine.EntityKind(kind).Valid() || len(id) > engine.MaxEventEntityIDLen {
		return "", errors.New("entity must be <kind>:<name> with kind crawler, agent, cluster or visitor")
	}
	return id, nil
}

func parsePathFilter(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if len(p) > engine.MaxEventPathLen {
		return "", errors.New("path is too long")
	}
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("path must start with /")
	}
	return p, nil
}

func parseIPFilter(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, errors.New("ip must be a valid IP address or CIDR prefix")
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, errors.New("ip must be a valid IP address or CIDR prefix")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Prefix{}, errors.New("ip must be a valid IP address or CIDR prefix")
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// parseDatacenter reads datacenter=true (only datacenter addresses); empty or false means every address.
func parseDatacenter(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, errors.New("datacenter must be true or false")
}

// parseKinds reads a comma-separated kind filter; empty means every kind.
func parseKinds(raw string) ([]engine.EventKind, error) {
	if raw == "" {
		return nil, nil
	}
	var kinds []engine.EventKind
	for k := range strings.SplitSeq(raw, ",") {
		kind := engine.EventKind(strings.TrimSpace(k))
		if !isEventKind(kind) {
			return nil, errors.New("unknown kind: " + string(kind))
		}
		kinds = append(kinds, kind)
	}
	return kinds, nil
}

// filterCounts keeps the counts for the given kinds (all when empty) and host (all when empty).
func filterCounts(counts []engine.EventCount, kinds []engine.EventKind, host string) []engine.EventCount {
	out := make([]engine.EventCount, 0, len(counts))
	for _, c := range counts {
		if (len(kinds) == 0 || slices.Contains(kinds, c.Kind)) && (host == "" || strings.EqualFold(c.Host, host)) {
			out = append(out, c)
		}
	}
	return out
}

// handleEventCounts serves GET /api/v1/events/counts: per-minute counts by kind and domain.
func (h *Handler) handleEventCounts(w http.ResponseWriter, r *http.Request, _ apiState) {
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
		since = until.Add(-defaultCountsWindow)
	}
	if !since.Before(until) || until.Sub(since) > maxCountsWindow {
		writeJSONError(w, http.StatusBadRequest, "since must be before until, at most 31 days apart")
		return
	}
	kinds, err := parseKinds(v.Get("kind"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	counts, err := h.history.QueryCounts(r.Context(), since, until)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	counts = filterCounts(counts, kinds, strings.TrimSpace(v.Get("host")))
	writeJSON(w, http.StatusOK, map[string]any{"since": since.UTC(), "until": until.UTC(), "counts": counts})
}

func parseTime(raw, name string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errors.New(name + " must be an RFC 3339 time, e.g. 2026-12-09T15:04:05Z")
	}
	return t, nil
}

func isEventKind(k engine.EventKind) bool {
	return slices.Contains(engine.AllEventKinds(), k)
}
