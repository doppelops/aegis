package engine

import (
	"context"
	"errors"
	"time"
)

// IngestedEventKinds lists the kinds that arrive from outside through POST /api/v1/events (router and
// firewall logs). Their history can be limited or switched off on its own.
func IngestedEventKinds() []EventKind { return []EventKind{EventFirewallDrop} }

// IsIngestedEventKind reports whether k is one of IngestedEventKinds.
func IsIngestedEventKind(k EventKind) bool { return k == EventFirewallDrop }

// IngestedPolicy is how history treats ingested events. A zero Keep or MaxEvents means they share
// that limit with every other event.
type IngestedPolicy struct {
	Save      *bool // nil: saved if their kind is one history records
	Keep      time.Duration
	MaxEvents int
}

// Saves reports whether ingested events are saved; listed says history records their kind.
func (p IngestedPolicy) Saves(listed bool) bool {
	if p.Save != nil {
		return *p.Save
	}
	return listed
}

// HistoryStats says how much history is stored. Zero limits, sizes and times are left out.
type HistoryStats struct {
	Backend           string     `json:"backend"`
	DiskBytes         int64      `json:"disk_bytes,omitempty"`
	WebEvents         int        `json:"web_events"`
	WebMaxEvents      int        `json:"web_max_events,omitempty"` // shared with ingested events unless they have their own
	IngestedEvents    int        `json:"ingested_events"`
	IngestedMaxEvents int        `json:"ingested_max_events,omitempty"`
	IngestedEnabled   bool       `json:"ingested_enabled"`
	OldestWeb         *time.Time `json:"oldest_web,omitempty"`
	OldestIngested    *time.Time `json:"oldest_ingested,omitempty"`
}

// PruneRequest says what to delete from history now.
type PruneRequest struct {
	IngestedOnly  bool      // only ingested events; false: every event
	Before        time.Time // only what is older; zero: all of it
	IncludeCounts bool      // also the per-minute counts behind the charts
	Compact       bool      // give the freed space back to the disk, where the backend can
}

// PruneResult says what a prune did. A failed compaction is reported here, not as an error: the
// deletes have already happened.
type PruneResult struct {
	Backend       string `json:"backend"`
	DeletedEvents int    `json:"deleted_events"`
	DeletedCounts int    `json:"deleted_counts"`
	BytesBefore   int64  `json:"bytes_before"`
	BytesAfter    int64  `json:"bytes_after"`
	Compacted     bool   `json:"compacted"`
	CompactError  string `json:"compact_error"`
}

// ErrPruneUnsupported means the backend cannot delete on demand.
var ErrPruneUnsupported = errors.New("this history backend cannot delete on demand; set a retention rule in the database")

// ManagedHistory is an EventHistory that can report its size and delete on demand.
type ManagedHistory interface {
	EventHistory
	Stats(ctx context.Context) (HistoryStats, error)
	Prune(ctx context.Context, req PruneRequest) (PruneResult, error)
}
