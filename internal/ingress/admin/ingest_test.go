package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const ingestTok = "aegis_adm_cccccccccccccccccccccccccccccccc"

func TestIngestEvent(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)

	var published []engine.Event
	ring := NewEventRing(32)
	h := New(nil, Options{
		Config:        cfg,
		BearerDigests: [][32]byte{sha256.Sum256([]byte(ingestTok))},
		Clock:         fixedClock(now),
		Events:        ring,
		PublishEvent: func(ev engine.Event) bool {
			published = append(published, ev)
			return true
		},
		LookupIP: func(ip netip.Addr) (uint32, string, string) {
			if ip == netip.MustParseAddr("198.51.100.42") {
				return 213412, "Example Hosting", "FR"
			}
			return 0, "", ""
		},
		IsDatacenter: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("198.51.100.42") },
	})

	body := `{"kind":"firewall.drop","client_ip":"198.51.100.42","host":"openwrt","route":"wan","reason":"drop wan tcp/22","score":50}`

	// Unauthenticated request must be rejected.
	unauthReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/events", bytes.NewBufferString(body))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d want 401", unauthRec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/events", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+ingestTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(published) != 1 || published[0].Kind != engine.EventFirewallDrop || published[0].ClientIP.String() != "198.51.100.42" {
		t.Fatalf("unexpected published events: %+v", published)
	}
	if published[0].Prefix.String() != "198.51.100.0/24" {
		t.Fatalf("prefix=%s want 198.51.100.0/24", published[0].Prefix)
	}
	if published[0].ASN != 213412 || published[0].Country != "FR" {
		t.Fatalf("enriched ASN/Country = (%d, %q), want (213412, FR)", published[0].ASN, published[0].Country)
	}

	if published[0].ASNOrg != "Example Hosting" || !published[0].Datacenter {
		t.Fatalf("asn_org=%q datacenter=%v, want Example Hosting and true", published[0].ASNOrg, published[0].Datacenter)
	}

	var got engine.Event
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Reason != "drop wan tcp/22" || got.Host != "openwrt" {
		t.Fatalf("unexpected response event: %+v", got)
	}
}

func TestIngestEventRejectsForgedKindAndInvalidIP(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	h := New(nil, Options{
		Config:        cfg,
		BearerDigests: [][32]byte{sha256.Sum256([]byte(ingestTok))},
		Clock:         fixedClock(time.Now()),
	})

	for _, body := range []string{
		`{"kind":"request.allowed","client_ip":"198.51.100.42"}`,
		`{"kind":"firewall.drop","client_ip":"not-an-ip"}`,
		`{"kind":"firewall.drop","client_ip":"198.51.100.42","timestamp":"not-a-time"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/events", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+ingestTok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body=%s: status=%d want 400", body, rec.Code)
		}
	}
}

type fixedClock time.Time

func (f fixedClock) Now() time.Time { return time.Time(f) }
