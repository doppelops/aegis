//go:build unix

package feeds_test

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
)

func TestFileFeedRejectsFIFO(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "feed.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := feeds.New([]config.FeedConfig{{Name: "fifo", Type: "file", Kind: "blocklist", Path: fifoPath}}); err == nil {
		t.Fatal("file feed FIFO succeeded, want error")
	}
}
