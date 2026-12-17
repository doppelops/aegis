package acceptance_test

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// Events say who each request came from, and GET /api/v1/events?entity= returns one entity's
// requests: a visitor by address, or a crawler named by its User-Agent kept apart from that visitor.
func TestEventsFilterByEntity(t *testing.T) {
	s := newSlice7bStack(t)
	req, _ := http.NewRequest(http.MethodGet, s.admin.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	visit := func(ip, ua string) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodGet, s.public.URL+"/hello", nil)
		r.Header.Set("X-Forwarded-For", ip)
		r.Header.Set("User-Agent", ua)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("GET as %s: %v", ip, err)
		}
		_ = res.Body.Close()
	}
	visit("198.51.100.9", browserUA)
	visit("198.51.100.9", applebotUA)
	visit("198.51.100.10", browserUA)
	sse := bufio.NewScanner(resp.Body)
	for range 3 { // the ring holds an event before the stream sends it
		readSSEFrame(sse)
	}

	type ev struct {
		ClientIP    string `json:"client_ip"`
		EntityID    string `json:"entity_id"`
		EntityKind  string `json:"entity_kind"`
		EntityLabel string `json:"entity_label"`
	}
	query := func(entity string) []ev {
		t.Helper()
		raw := doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/events?entity="+url.QueryEscape(entity), slice7bTok, "", "", http.StatusOK)
		var out struct{ Events []ev }
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		return out.Events
	}
	if got := query("visitor:198.51.100.9"); len(got) != 1 || got[0].ClientIP != "198.51.100.9" || got[0].EntityKind != "visitor" || got[0].EntityLabel != "198.51.100.9" {
		t.Fatalf("visitor:198.51.100.9 = %+v, want its one browser request", got)
	}
	if got := query("crawler:applebot:unverified"); len(got) != 1 || got[0].ClientIP != "198.51.100.9" || got[0].EntityLabel != "Applebot (not verified)" {
		t.Fatalf("crawler:applebot:unverified = %+v, want the Applebot request", got)
	}
	if got := query("visitor:198.51.100.77"); len(got) != 0 {
		t.Fatalf("unknown visitor = %+v, want none", got)
	}
	for _, bad := range []string{"applebot", "robot:applebot", "visitor:"} {
		doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/events?entity="+url.QueryEscape(bad), slice7bTok, "", "", http.StatusBadRequest)
	}
}
