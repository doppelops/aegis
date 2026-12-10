package events_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/pkg/engine"
)

type memWriter struct {
	mu      sync.Mutex
	batches [][]engine.Event
	block   chan struct{} // when non-nil, WriteBatch waits on it
	fail    bool
	closed  bool
}

func (m *memWriter) WriteBatch(_ context.Context, b []engine.Event) error {
	if m.block != nil {
		<-m.block
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches = append(m.batches, append([]engine.Event(nil), b...))
	if m.fail {
		return errors.New("disk full")
	}
	return nil
}

func (m *memWriter) Close() error { m.closed = true; return nil }

func (m *memWriter) total() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, b := range m.batches {
		n += len(b)
	}
	return n
}

func TestSinkBatchesAndFlushesOnClose(t *testing.T) {
	w := &memWriter{}
	s := events.NewSink(w, events.Options{Name: "t", MaxBatch: 3, FlushInterval: time.Hour})
	for i := range 7 {
		_ = s.Handle(context.Background(), engine.Event{Score: i})
	}
	if err := s.Close(); err != nil || !w.closed {
		t.Fatalf("Close = %v, writer closed = %v", err, w.closed)
	}
	if w.total() != 7 || len(w.batches[0]) != 3 {
		t.Fatalf("batches = %v, want 7 events in batches of at most 3", w.batches)
	}
	if s.Name() != "t" {
		t.Fatalf("Name = %q", s.Name())
	}
}

func TestSinkNeverBlocksAndCountsDropsAndErrors(t *testing.T) {
	w := &memWriter{block: make(chan struct{}), fail: true}
	var drops, errs atomic.Int32
	s := events.NewSink(w, events.Options{QueueSize: 2, MaxBatch: 1, OnDrop: func() { drops.Add(1) }, OnError: func(error) { errs.Add(1) }})
	done := make(chan struct{})
	go func() {
		for range 20 {
			_ = s.Handle(context.Background(), engine.Event{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle blocked behind a stalled writer")
	}
	if drops.Load() < 15 {
		t.Fatalf("drops = %d, want most of the 20 events dropped", drops.Load())
	}
	close(w.block)
	_ = s.Close()
	_ = s.Handle(context.Background(), engine.Event{})
	if errs.Load() == 0 || drops.Load() < 16 {
		t.Fatalf("errors = %d drops = %d, want write errors counted and post-close events dropped", errs.Load(), drops.Load())
	}
}

func TestStreamWriterWritesJSONLines(t *testing.T) {
	var buf bytes.Buffer
	w := events.NewStreamWriter(&buf)
	if err := w.WriteBatch(context.Background(), []engine.Event{{Kind: engine.EventRequestDenied, Score: 7}, {Kind: engine.EventChallengeIssued}}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var ev engine.Event
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &ev) != nil || ev.Score != 7 {
		t.Fatalf("output = %q", buf.String())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// rotated lists the old files next to path (Timberjack names them events-<time>-<reason>.jsonl[.gz]).
func rotated(t *testing.T, path string) []string {
	t.Helper()
	matches, err := filepath.Glob(strings.TrimSuffix(path, ".jsonl") + "-*")
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// readLines reads every JSON line in the current file and the uncompressed old files.
func readLines(t *testing.T, files ...string) int {
	t.Helper()
	n := 0
	for _, p := range files {
		b, err := os.ReadFile(p) //nolint:gosec // G304: files the test just wrote in its temp dir
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if line == "" {
				continue
			}
			var ev engine.Event
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("%s: a line is not whole JSON (split by rotation?): %v", p, err)
			}
			n++
		}
	}
	return n
}

func TestFileWriterRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := events.OpenFileWriter(events.FileOptions{Path: path, MaxSizeMB: 1, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	big := engine.Event{Kind: engine.EventRequestDenied, Reason: strings.Repeat("x", 300_000)}
	for range 8 {
		if err := w.WriteBatch(context.Background(), []engine.Event{big}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond) // Timberjack counts old files by timestamp: keep rotations apart
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	old := rotated(t, path)
	if len(old) != 2 {
		t.Fatalf("max_files=2 should keep 2 old files, got %v", old)
	}
	for _, p := range append(old, path) {
		if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
			t.Fatalf("%s: %v (size limit 1 MiB)", p, err)
		}
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, want 0600", p, st.Mode().Perm())
		}
	}
	readLines(t, append(old, path)...)
}

func TestFileWriterKeepsLinesWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := events.OpenFileWriter(events.FileOptions{Path: path, MaxSizeMB: 1, MaxFiles: 100})
	if err != nil {
		t.Fatal(err)
	}
	batch := make([]engine.Event, 500)
	for i := range batch {
		batch[i] = engine.Event{Kind: engine.EventRequestDenied, Reason: strings.Repeat("r", 1000+i)}
	}
	for range 6 {
		if err := w.WriteBatch(context.Background(), batch); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	old := rotated(t, path)
	if len(old) == 0 {
		t.Fatal("expected at least one rotation")
	}
	if got := readLines(t, append(old, path)...); got != 6*len(batch) {
		t.Fatalf("read %d events, wrote %d", got, 6*len(batch))
	}
}

func TestFileWriterDefaultsToFiveBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := events.OpenFileWriter(events.FileOptions{Path: path, MaxSizeMB: 1}) // max_files omitted in the config
	if err != nil {
		t.Fatal(err)
	}
	big := engine.Event{Reason: strings.Repeat("y", 600_000)}
	for range 8 {
		if err := w.WriteBatch(context.Background(), []engine.Event{big}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond) // Timberjack counts old files by timestamp: keep rotations apart
	}
	_ = w.Close()
	if old := rotated(t, path); len(old) != 5 {
		t.Fatalf("omitted max_files should keep 5 old files, got %d: %v", len(old), old)
	}
	if _, err := events.OpenFileWriter(events.FileOptions{Path: filepath.Join(path, "nope")}); err == nil {
		t.Fatal("opening a path under a file should fail")
	}
}

func TestFileWriterCompresses(t *testing.T) {
	for algo, suffix := range map[string]string{"gzip": ".gz", "zstd": ".zst"} {
		t.Run(algo, func(t *testing.T) { checkCompressed(t, algo, suffix) })
	}
}

func checkCompressed(t *testing.T, algo, suffix string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := events.OpenFileWriter(events.FileOptions{Path: path, MaxSizeMB: 1, MaxFiles: 3, Compression: algo})
	if err != nil {
		t.Fatal(err)
	}
	big := engine.Event{Reason: strings.Repeat("c", 600_000)}
	for range 4 {
		if err := w.WriteBatch(context.Background(), []engine.Event{big}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond) // Timberjack counts old files by timestamp: keep rotations apart
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	old := rotated(t, path)
	if len(old) == 0 {
		t.Fatal("expected rotated files")
	}
	for _, p := range old {
		if !strings.HasSuffix(p, suffix) {
			t.Fatalf("%s: want a %s file", p, suffix)
		}
	}
}

func TestFileWriterRecoversAfterFailedRotation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	w, err := events.OpenFileWriter(events.FileOptions{Path: path, MaxSizeMB: 1, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	big := []engine.Event{{Reason: strings.Repeat("z", 700_000)}}
	if err := w.WriteBatch(context.Background(), big); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a directory needs x; read-only makes the rotation rename fail
		t.Fatal(err)
	}
	if err := w.WriteBatch(context.Background(), big); err == nil {
		t.Fatal("rotation in a read-only directory should fail")
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: restore the temp directory
		t.Fatal(err)
	}
	for range 2 {
		if err := w.WriteBatch(context.Background(), big); err != nil {
			t.Fatalf("output did not recover once the directory was writable again: %v", err)
		}
	}
	if len(rotated(t, path)) == 0 {
		t.Fatal("no rotation after recovery")
	}
}
