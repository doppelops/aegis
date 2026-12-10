package bolthistory

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	backendName    = "file"
	compactTxBytes = 4 << 20 // bytes copied per transaction while compacting
)

// Stats reports how much is stored.
func (h *History) Stats(context.Context) (engine.HistoryStats, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := engine.HistoryStats{
		Backend: backendName, DiskBytes: fileSize(h.opts.Path),
		WebEvents: h.web, WebMaxEvents: h.opts.MaxEvents,
		IngestedEvents: h.ingested, IngestedMaxEvents: h.policy.MaxEvents,
		IngestedEnabled: h.policy.Saves(h.keep[engine.EventFirewallDrop]),
	}
	err := h.view(func(tx *bolt.Tx) error {
		st.OldestWeb, st.OldestIngested = firstTime(tx.Bucket(eventsBucket)), firstTime(tx.Bucket(ingestedBucket))
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("bolthistory: stats: %w", err)
	}
	return st, nil
}

func firstTime(b *bolt.Bucket) *time.Time {
	k, _ := b.Cursor().First()
	if len(k) < 8 {
		return nil
	}
	t := time.Unix(0, int64(binary.BigEndian.Uint64(k[:8]))).UTC() //nolint:gosec // G115: written from a non-negative int64
	return &t
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// Prune deletes what req asks for now, then compacts the file if asked.
func (h *History) Prune(_ context.Context, req engine.PruneRequest) (engine.PruneResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	res := engine.PruneResult{Backend: backendName, BytesBefore: fileSize(h.opts.Path)}
	match := func([]byte, int) bool { return true }
	if !req.Before.IsZero() {
		match = before(eventKey(req.Before, 0))
	}
	n, err := h.trim(ingestedBucket, match)
	h.ingested -= n
	res.DeletedEvents = n
	if err == nil && !req.IngestedOnly {
		n, err = h.trim(eventsBucket, match)
		h.web -= n
		res.DeletedEvents += n
	}
	if err == nil && req.IncludeCounts {
		res.DeletedCounts, err = h.pruneCounts(req.Before, req.IngestedOnly)
	}
	if err != nil {
		return res, fmt.Errorf("bolthistory: prune: %w", err)
	}
	if req.Compact {
		if err := h.compact(); err != nil {
			res.CompactError = err.Error()
		} else {
			res.Compacted = true
		}
	}
	res.BytesAfter = fileSize(h.opts.Path)
	return res, nil
}

// pruneCounts deletes per-minute counts before the minute holding cut (zero: all).
func (h *History) pruneCounts(cut time.Time, ingestedOnly bool) (int, error) {
	var keys [][]byte
	err := h.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(countsBucket)
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			ec, ok := parseCount(k, v)
			if !cut.IsZero() && (!ok || !ec.Minute.Before(cut.UTC().Truncate(time.Minute))) {
				break
			}
			if !ingestedOnly || engine.IsIngestedEventKind(ec.Kind) {
				keys = append(keys, append([]byte(nil), k...))
			}
		}
		return deleteKeys(b, keys)
	})
	if err != nil {
		return 0, err
	}
	return len(keys), nil
}

// compact rewrites the database into a new file, so deleted space goes back to the disk. bbolt never
// shrinks a file by itself. The old file stays in use unless every step succeeds (a full disk, for
// one). The caller holds mu, so nothing writes meanwhile.
func (h *History) compact() error {
	tmp := h.opts.Path + ".compact"
	_ = os.Remove(tmp) // left over from an interrupted run
	dst, err := bolt.Open(tmp, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return fmt.Errorf("create compacted copy: %w", err)
	}
	err = bolt.Compact(dst, h.db, compactTxBytes)
	if err == nil {
		err = os.Rename(tmp, h.opts.Path)
	}
	if err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("compact: %w", err)
	}
	h.swap.Lock()
	old := h.db
	h.db = dst
	h.swap.Unlock()
	return old.Close()
}
