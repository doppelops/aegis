package admin

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

type pruneEventsReq struct {
	Scope         string `json:"scope"`      // ingested or all
	OlderThan     string `json:"older_than"` // a duration such as 24h; empty: everything
	IncludeCounts bool   `json:"include_counts"`
	Compact       bool   `json:"compact"`
}

// handleEventStats serves GET /api/v1/events/stats: how much history is stored.
func (h *Handler) handleEventStats(w http.ResponseWriter, r *http.Request, _ apiState) {
	history, ok := h.history.(engine.ManagedHistory)
	if !ok {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	stats, err := history.Stats(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// handlePruneEvents serves POST /api/v1/events/prune: delete stored events now.
func (h *Handler) handlePruneEvents(w http.ResponseWriter, r *http.Request, _ apiState) {
	var body pruneEventsReq
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	req, err := parsePrune(body, h.clock.Now())
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	history, ok := h.history.(engine.ManagedHistory)
	if !ok {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	// Not cancelled with the request: a closed browser tab must not leave the job half done.
	res, err := history.Prune(context.WithoutCancel(r.Context()), req)
	switch {
	case errors.Is(err, engine.ErrPruneUnsupported):
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeJSONError(w, http.StatusServiceUnavailable, "pruning failed: "+err.Error())
		return
	}
	// The console's recent list is a copy in memory: clear it too, unless it is the history itself.
	if ring, isRing := history.(*EventRing); !isRing || ring != h.events {
		h.events.Remove(req)
	}
	writeJSON(w, http.StatusOK, res)
}

// parsePrune checks a prune request. scope has no default, so nothing is deleted by omission.
func parsePrune(body pruneEventsReq, now time.Time) (engine.PruneRequest, error) {
	req := engine.PruneRequest{IncludeCounts: body.IncludeCounts, Compact: body.Compact}
	switch body.Scope {
	case "ingested":
		req.IngestedOnly = true
	case "all":
	default:
		return req, errors.New(`scope must be "ingested" or "all"`)
	}
	if body.OlderThan != "" {
		d, err := time.ParseDuration(body.OlderThan)
		if err != nil || d <= 0 {
			return req, errors.New("older_than must be a positive duration, e.g. 24h")
		}
		req.Before = now.Add(-d)
	}
	return req, nil
}
