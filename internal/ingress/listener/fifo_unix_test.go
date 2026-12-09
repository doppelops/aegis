//go:build unix

package listener_test

import (
	"net"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/listener"
)

func TestTLSListenerRejectsFIFO(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestKeyPair(t, dir, "v1", 1)
	fifoPath := filepath.Join(dir, "tls.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn, err := listener.NewTLSListener(baseLn, certPath, keyPath)
	if err != nil {
		_ = baseLn.Close()
		t.Fatalf("NewTLSListener: %v", err)
	}
	defer func() { _ = tlsLn.Close() }()

	if _, err := tlsLn.PrepareReload(fifoPath, keyPath); err == nil {
		t.Fatal("PrepareReload with FIFO cert succeeded, want error")
	}
	if _, err := tlsLn.PrepareReload(certPath, fifoPath); err == nil {
		t.Fatal("PrepareReload with FIFO key succeeded, want error")
	}
}
