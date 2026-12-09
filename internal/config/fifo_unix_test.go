//go:build unix

package config_test

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestReadBoundedRegularFileRejectsFIFO(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "mtls.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := config.ReadBoundedRegularFile(fifoPath, 1<<20); err == nil {
		t.Fatal("ReadBoundedRegularFile on FIFO succeeded, want error")
	}
}
