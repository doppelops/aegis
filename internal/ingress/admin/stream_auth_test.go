package admin_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestEventStreamEndsWhenItsTokenIsRevoked(t *testing.T) {
	ring := admin.NewEventRing(8)
	h := admin.New(telemetry.NewMetrics(), admin.Options{Config: config.Default(), Events: ring, BearerDigests: [][32]byte{sha256.Sum256([]byte("old-token"))}})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Cleanup(ring.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events?stream=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer old-token")
	stream, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer func() { _ = stream.Body.Close() }()
	body := bufio.NewReader(stream.Body)
	if line, err := body.ReadString('\n'); err != nil || line != ": connected\n" {
		t.Fatalf("first line = %q (status %d, err %v)", line, stream.StatusCode, err)
	}

	h.UpdateState(config.Default(), [][32]byte{sha256.Sum256([]byte("new-token"))})
	_ = ring.Handle(ctx, engine.Event{Kind: engine.EventRequestDenied, Score: 95})
	rest, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("stream stayed open after the token was revoked: %v", err)
	}
	if strings.Contains(string(rest), "request.denied") {
		t.Fatalf("event sent to a revoked token: %q", rest)
	}
}
