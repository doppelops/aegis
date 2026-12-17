package engine

import (
	"context"
	"net/netip"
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
	// Datacenter keeps only events whose address a datacenter feed lists (false: all).
	Datacenter bool
	// Outcome keeps only events with that outcome, counted as the console counts them (empty: all).
	Outcome Outcome
	// Tag keeps only events carrying a signal tag with this prefix (case-insensitive; empty = all).
	// Pass "foo:" to match every tag from one detector, or "foo:bar" for a specific signal tag.
	Tag string
	// ClientIP keeps only events whose client IP falls within this address or CIDR prefix (zero = all).
	// Single IPs are stored as /32 or /128 prefixes (IsSingleIP == true) so exact and CIDR queries share one type.
	ClientIP netip.Prefix
	// HeaderFP keeps only events whose HTTP header-shape fingerprint starts with this prefix
	// (case-insensitive; empty = all).
	HeaderFP string
	// EntityID keeps only events from this entity (exact, Event.EntityID; empty = all).
	EntityID string
	// Path keeps only events whose request path matches this path or prefix (empty = all).
	// "/" matches only the root path; a trailing "*" (e.g. "/fare-trends/*") or "/" matches any
	// path under that prefix; otherwise "/foo" matches "/foo" and "/foo/...".
	Path  string
	Limit int
}

// Outcome groups event kinds by what happened to the visitor.
type Outcome string

// The outcomes EventQuery can filter on. They add up the way the Overview page does, so a count there
// and the list behind it agree.
const (
	OutcomeStopped    Outcome = "stopped"    // blocked or challenged: the Overview's web threats stopped
	OutcomeChallenged Outcome = "challenged" // a challenge was issued
	OutcomeBlocked    Outcome = "blocked"    // request.denied that was enforced
	OutcomeDropped    Outcome = "dropped"    // firewall.drop ingested from a router or firewall
	OutcomeWatched    Outcome = "watched"    // observed in watch/shadow mode without enforcing
	OutcomeAllowed    Outcome = "allowed"    // request.allowed
)

// Kinds returns the event kinds that can have this outcome (nil for an unknown outcome).
func (o Outcome) Kinds() []EventKind {
	switch o {
	case OutcomeStopped:
		return []EventKind{EventRequestDenied, EventChallengeIssued}
	case OutcomeChallenged:
		return []EventKind{EventChallengeIssued}
	case OutcomeBlocked:
		return []EventKind{EventRequestDenied}
	case OutcomeDropped:
		return []EventKind{EventFirewallDrop}
	case OutcomeWatched:
		return []EventKind{EventRequestDenied, EventRequestAllowed, EventChallengeSolved, EventChallengeFailed}
	case OutcomeAllowed:
		return []EventKind{EventRequestAllowed}
	}
	return nil
}

// IsWatchedEvent reports whether ev records a watch-only observation: a shadow deny, an observed
// browser check ("-observed:"), or an allowed visit evaluated in shadow mode or carrying a notable
// detector signal tag.
func IsWatchedEvent(ev Event) bool {
	if ev.Kind == EventRequestDenied && ev.Mode == ModeShadow {
		return true
	}
	if (ev.Kind == EventChallengeSolved || ev.Kind == EventChallengeFailed) && strings.Contains(ev.Reason, "-observed:") {
		return true
	}
	return ev.Kind == EventRequestAllowed && (ev.Mode == ModeShadow || slices.ContainsFunc(ev.Tags, isNotableAllowedTag))
}

// ExcludesWatched reports whether a deny recorded in watch-only mode does not count: it was let
// through, so it is not blocked.
func (o Outcome) ExcludesWatched() bool { return o == OutcomeStopped || o == OutcomeBlocked }

// matches reports whether ev has this outcome.
func (o Outcome) matches(ev Event) bool {
	if !slices.Contains(o.Kinds(), ev.Kind) {
		return false
	}
	if o == OutcomeWatched {
		return IsWatchedEvent(ev)
	}
	return !o.ExcludesWatched() || ev.Kind != EventRequestDenied || ev.Mode != ModeShadow
}

// eventHasTagPrefix reports whether any tag on an event begins with prefix (case-insensitive).
func eventHasTagPrefix(tags []string, prefix string) bool {
	n := len(prefix)
	return slices.ContainsFunc(tags, func(t string) bool {
		return len(t) >= n && strings.EqualFold(t[:n], prefix)
	})
}

// KindFilter returns the kinds an event may have to match q: q.Kinds narrowed to q.Outcome's kinds.
// none is true when no kind can match (both are set and share none).
func (q EventQuery) KindFilter() (kinds []EventKind, none bool) {
	if q.Outcome == "" {
		return q.Kinds, false
	}
	want := q.Outcome.Kinds()
	if len(q.Kinds) == 0 {
		return want, len(want) == 0
	}
	kinds = slices.DeleteFunc(slices.Clone(q.Kinds), func(k EventKind) bool { return !slices.Contains(want, k) })
	return kinds, len(kinds) == 0
}

// Matches reports whether ev falls inside q's time range and filters.
func (q EventQuery) Matches(ev Event) bool {
	if !q.inTimeRange(ev.Timestamp) || !q.matchesClient(ev) {
		return false
	}
	if len(q.Kinds) > 0 && !slices.Contains(q.Kinds, ev.Kind) {
		return false
	}
	if q.Outcome != "" && !q.Outcome.matches(ev) {
		return false
	}
	if q.Tag != "" && !eventHasTagPrefix(ev.Tags, q.Tag) {
		return false
	}
	if q.Path != "" && !eventMatchesPath(ev.Path, q.Path) {
		return false
	}
	return q.Host == "" || strings.EqualFold(q.Host, ev.Host)
}

func eventMatchesPath(evPath, filter string) bool {
	if evPath == "" {
		return false
	}
	if filter == "/" {
		return evPath == "/"
	}
	if prefix, ok := strings.CutSuffix(filter, "*"); ok {
		if prefix == "/" {
			return strings.HasPrefix(evPath, "/")
		}
		if base, slash := strings.CutSuffix(prefix, "/"); slash {
			return evPath == base || strings.HasPrefix(evPath, prefix)
		}
		return strings.HasPrefix(evPath, prefix)
	}
	if strings.HasSuffix(filter, "/") {
		return strings.HasPrefix(evPath, filter)
	}
	return evPath == filter || strings.HasPrefix(evPath, filter+"/")
}

func (q EventQuery) matchesClient(ev Event) bool {
	if q.EntityID != "" && ev.EntityID != q.EntityID {
		return false
	}
	if q.Datacenter && !ev.Datacenter {
		return false
	}
	if q.ClientIP.IsValid() && (!ev.ClientIP.IsValid() || !q.ClientIP.Contains(ev.ClientIP.Unmap())) {
		return false
	}
	return q.HeaderFP == "" || hasPrefixFold(ev.HeaderFP, q.HeaderFP)
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (q EventQuery) inTimeRange(ts time.Time) bool {
	return (q.Since.IsZero() || !ts.Before(q.Since)) && (q.Until.IsZero() || ts.Before(q.Until))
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
