package sqlhistory

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// everything is added to now to get a cutoff newer than any stored event.
const everything = 24 * time.Hour

// Stats reports how much is stored.
func (h *History) Stats(ctx context.Context) (engine.HistoryStats, error) {
	if err := h.ensure(ctx); err != nil {
		return engine.HistoryStats{}, err
	}
	h.wmu.Lock()
	policy := h.policy
	h.wmu.Unlock()
	st := engine.HistoryStats{
		Backend: h.d.Name, DiskBytes: h.diskBytes(),
		WebMaxEvents: h.o.MaxEvents, IngestedMaxEvents: policy.MaxEvents,
		IngestedEnabled: policy.Saves(h.keep[engine.EventFirewallDrop] || h.d.eventsOnly),
	}
	total, ingested, err := h.countRows(ctx)
	if err != nil {
		return st, fmt.Errorf("sqlhistory: stats: %w", err)
	}
	st.WebEvents, st.IngestedEvents = total-ingested, ingested
	if st.WebEvents > 0 {
		if st.OldestWeb, err = h.queryTime(ctx, h.q.oldestWeb); err != nil {
			return st, fmt.Errorf("sqlhistory: stats: %w", err)
		}
	}
	if st.IngestedEvents > 0 {
		if st.OldestIngested, err = h.queryTime(ctx, h.q.oldestIngested); err != nil {
			return st, fmt.Errorf("sqlhistory: stats: %w", err)
		}
	}
	return st, nil
}

func (h *History) countRows(ctx context.Context) (total, ingested int, err error) {
	if err := h.db.QueryRowContext(ctx, h.q.countEvents).Scan(&total); err != nil {
		return 0, 0, err
	}
	err = h.db.QueryRowContext(ctx, h.q.countIngested).Scan(&ingested)
	return total, ingested, err
}

func (h *History) queryTime(ctx context.Context, query string) (*time.Time, error) {
	var raw any
	if err := h.db.QueryRowContext(ctx, query).Scan(&raw); err != nil || raw == nil {
		return nil, err
	}
	t, err := h.d.ParseTime(raw)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// diskBytes is the size of a SQLite database with its write-ahead log; 0 for a server database.
func (h *History) diskBytes() int64 {
	if h.d.Name != SQLite.Name {
		return 0
	}
	var total int64
	for _, p := range []string{h.o.DSN, h.o.DSN + "-wal"} {
		if info, err := os.Stat(p); err == nil {
			total += info.Size()
		}
	}
	return total
}

// Prune deletes what req asks for now. Only SQLite gives space back on request; server databases
// reclaim it on their own schedule.
func (h *History) Prune(ctx context.Context, req engine.PruneRequest) (engine.PruneResult, error) {
	res := engine.PruneResult{Backend: h.d.Name}
	if h.d.eventsOnly {
		return res, engine.ErrPruneUnsupported
	}
	if err := h.ensure(ctx); err != nil {
		return res, err
	}
	res.BytesBefore = h.diskBytes()
	cut := req.Before
	if cut.IsZero() {
		cut = h.o.Clock.Now().Add(everything)
	}
	events, counts := h.q.deleteOldEvents, h.q.deleteOldCounts
	if req.IngestedOnly {
		events, counts = h.q.deleteOldIngested, h.q.deleteOldIngestedCounts
	}
	var err error
	res.DeletedEvents, err = h.deleteAll(ctx, events, h.d.TimeArg(cut.UTC()))
	if err == nil && req.IncludeCounts {
		res.DeletedCounts, err = h.deleteAll(ctx, counts, h.d.TimeArg(minute(cut)))
	}
	h.recount(ctx)
	if err != nil {
		return res, fmt.Errorf("sqlhistory: prune: %w", err)
	}
	if req.Compact && h.d.Name == SQLite.Name {
		if err := h.vacuum(ctx); err != nil {
			res.CompactError = err.Error()
		} else {
			res.Compacted = true
		}
	}
	res.BytesAfter = h.diskBytes()
	return res, nil
}

// deleteAll runs a batched delete until nothing more matches.
func (h *History) deleteAll(ctx context.Context, stmt string, arg any) (total int, err error) {
	for {
		n, err := h.deleteOnce(ctx, stmt, arg)
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
	}
}

// recount refreshes the stored count max_events works from. On failure the old count stays; the
// next prune corrects it.
func (h *History) recount(ctx context.Context) {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	var n int
	if h.db.QueryRowContext(ctx, h.q.countEvents).Scan(&n) == nil {
		h.stored = n
	}
}

func (h *History) vacuum(ctx context.Context) error {
	if _, err := h.db.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	if _, err := h.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("shrink write-ahead log: %w", err)
	}
	return nil
}
