package engine

import (
	"context"
	"slices"
	"strings"
	"time"
)

// EventQuery selects past events. Zero Since/Until leave that end open; Limit <= 0 means the backend
// default. Results are the newest matching events, returned oldest first.
type EventQuery struct {
	Since time.Time
	Until time.Time
	Kinds []EventKind // empty = every kind
	Host  string      // exact domain, case-insensitive; empty = every domain
	Limit int
}

// Matches reports whether ev falls inside q's time range and filters.
func (q EventQuery) Matches(ev Event) bool {
	if !q.Since.IsZero() && ev.Timestamp.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && !ev.Timestamp.Before(q.Until) {
		return false
	}
	if len(q.Kinds) > 0 && !slices.Contains(q.Kinds, ev.Kind) {
		return false
	}
	return q.Host == "" || strings.EqualFold(q.Host, ev.Host)
}

// EventCount is the number of events of one kind for one domain within one UTC minute.
type EventCount struct {
	Minute time.Time `json:"minute"`
	Kind   EventKind `json:"kind"`
	Host   string    `json:"host,omitempty"`
	Count  int64     `json:"count"`
}

// EventHistory answers questions about past events. Backends: the in-memory ring and the embedded
// file database today (ADR-0011); SQL and other stores can implement it later.
type EventHistory interface {
	QueryEvents(ctx context.Context, q EventQuery) ([]Event, error)
	// QueryCounts returns per-minute counts in [since, until), oldest first.
	QueryCounts(ctx context.Context, since, until time.Time) ([]EventCount, error)
}

// IngestedIPCounter is an optional EventHistory fast path that counts distinct client IPs among
// ingested events in [since, until) without decoding full Event structs into memory.
type IngestedIPCounter interface {
	CountIngestedIPs(ctx context.Context, since, until time.Time, limit int) (unique int, truncated bool, err error)
}

// CountEvents folds events into per-minute counts, oldest minute first (kind, then host, within a minute).
func CountEvents(events []Event, since, until time.Time) []EventCount {
	type key struct {
		minute int64
		kind   EventKind
		host   string
	}
	totals := make(map[key]int64)
	q := EventQuery{Since: since, Until: until}
	for _, ev := range events {
		if q.Matches(ev) {
			totals[key{ev.Timestamp.UTC().Truncate(time.Minute).Unix(), ev.Kind, strings.ToLower(ev.Host)}]++
		}
	}
	out := make([]EventCount, 0, len(totals))
	for k, n := range totals {
		out = append(out, EventCount{Minute: time.Unix(k.minute, 0).UTC(), Kind: k.kind, Host: k.host, Count: n})
	}
	SortEventCounts(out)
	return out
}

// SortEventCounts orders counts by minute, then kind, then host.
func SortEventCounts(c []EventCount) {
	slices.SortFunc(c, func(a, b EventCount) int {
		if d := a.Minute.Compare(b.Minute); d != 0 {
			return d
		}
		if d := strings.Compare(string(a.Kind), string(b.Kind)); d != 0 {
			return d
		}
		return strings.Compare(a.Host, b.Host)
	})
}

// AllEventKinds lists every canonical event kind.
func AllEventKinds() []EventKind {
	return []EventKind{
		EventRequestAllowed, EventRequestDenied, EventChallengeIssued, EventChallengeSolved,
		EventChallengeFailed, EventTokenBindingMismatch, EventTokenReplayed, EventVerifyProbe,
		EventFirewallDrop,
	}
}
