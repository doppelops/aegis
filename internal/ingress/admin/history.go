package admin

import (
	"errors"
	"net/http"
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

// queryEvents serves GET /api/v1/events with since, until, kind, host, datacenter or outcome (ADR-0011).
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
	if raw := v.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > maxHistoryLimit {
			return q, errors.New("limit must be between 0 and 10000 (0: the default, 1000)")
		}
		if n > 0 {
			q.Limit = n
		}
	}
	if q.Kinds, err = parseKinds(v.Get("kind")); err != nil {
		return q, err
	}
	if q.Datacenter, err = parseDatacenter(v.Get("datacenter")); err != nil {
		return q, err
	}
	if o := engine.Outcome(strings.TrimSpace(v.Get("outcome"))); o != "" {
		if o.Kinds() == nil {
			return q, errors.New("outcome must be one of stopped, challenged, blocked, dropped, allowed")
		}
		q.Outcome = o
	}
	return q, nil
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
	for _, known := range engine.AllEventKinds() {
		if k == known {
			return true
		}
	}
	return false
}
