package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/pkg/engine"
)

var t0 = time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)

func seedRing(r *admin.EventRing) {
	r.Seed([]engine.Event{
		{Kind: engine.EventChallengeIssued, Timestamp: t0, Host: "a.example", Score: 1},
		{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(30 * time.Second), Host: "a.example", Score: 2},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(90 * time.Second), Host: "B.example", Score: 3},
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(150 * time.Second), Host: "a.example", Score: 4},
	})
}

func TestEventRingSeedAndQuery(t *testing.T) {
	r := admin.NewEventRing(10)
	seedRing(r)
	cases := []struct {
		name string
		q    engine.EventQuery
		want []int
	}{
		{"all", engine.EventQuery{}, []int{1, 2, 3, 4}},
		{"since", engine.EventQuery{Since: t0.Add(time.Minute)}, []int{3, 4}},
		{"until is exclusive", engine.EventQuery{Until: t0.Add(90 * time.Second)}, []int{1, 2}},
		{"kind", engine.EventQuery{Kinds: []engine.EventKind{engine.EventRequestDenied}}, []int{3, 4}},
		{"host ignores case", engine.EventQuery{Host: "b.EXAMPLE"}, []int{3}},
		{"limit keeps newest", engine.EventQuery{Limit: 2}, []int{3, 4}},
	}
	for _, tc := range cases {
		got, err := r.QueryEvents(context.Background(), tc.q)
		if err != nil || !equalInts(ringScores(got), tc.want) {
			t.Fatalf("%s: got %v %v, want %v", tc.name, ringScores(got), err, tc.want)
		}
	}
	counts, _ := r.QueryCounts(context.Background(), t0, t0.Add(time.Hour))
	if len(counts) != 4 || counts[0].Minute != t0 || counts[0].Kind != engine.EventChallengeIssued || counts[2].Host != "b.example" {
		t.Fatalf("counts = %+v", counts)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestEventsEndpointTimeRangeAndFilters(t *testing.T) {
	ring, srv := newEventsServer(t)
	seedRing(ring)
	code, body := getStatusBody(t, srv.URL+"/api/v1/events?since=2026-12-09T15:01:00Z&kind=request.denied&host=a.example")
	var resp struct{ Events []engine.Event }
	if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || len(resp.Events) != 1 || resp.Events[0].Score != 4 {
		t.Fatalf("filtered events = %d %s", code, body)
	}
	if code, body := getStatusBody(t, srv.URL+"/api/v1/events?host=none.example"); code != http.StatusOK || !strings.Contains(body, `"events":[]`) {
		t.Fatalf("no match = %d %s, want an empty list", code, body)
	}
	for _, q := range []string{"since=yesterday", "until=2026-13-01T00:00:00Z", "kind=nope", "since=2026-12-09T16:00:00Z&until=2026-12-09T15:00:00Z", "kind=request.denied&limit=-1", "host=x&limit=10001"} {
		if code, _ := getStatusBody(t, srv.URL+"/api/v1/events?"+q); code != http.StatusBadRequest {
			t.Fatalf("GET events?%s = %d, want 400", q, code)
		}
	}
}

func TestEventCountsEndpoint(t *testing.T) {
	ring, srv := newEventsServer(t)
	seedRing(ring)
	code, body := getStatusBody(t, srv.URL+"/api/v1/events/counts?since=2026-12-09T15:00:00Z&until=2026-12-09T15:02:00Z")
	var resp struct{ Counts []engine.EventCount }
	if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || len(resp.Counts) != 3 {
		t.Fatalf("counts = %d %s, want the 3 kind/host groups in the first two minutes", code, body)
	}
	for q, want := range map[string]int{"&kind=request.denied": 1, "&host=b.EXAMPLE": 1, "&kind=request.denied&host=nope.example": 0} {
		code, body := getStatusBody(t, srv.URL+"/api/v1/events/counts?since=2026-12-09T15:00:00Z&until=2026-12-09T15:02:00Z"+q)
		if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || len(resp.Counts) != want {
			t.Fatalf("counts%s = %d %s, want %d groups", q, code, body, want)
		}
	}
	if code, _ := getStatusBody(t, srv.URL+"/api/v1/events?since=2026-12-09T15:00:00Z&limit=0"); code != http.StatusOK {
		t.Fatalf("limit=0 with a time range = %d, want 200 (the default limit)", code)
	}
	for _, q := range []string{"since=bad", "kind=request.maybe", "since=2026-12-09T15:00:00Z&until=2026-12-09T14:00:00Z", "since=2026-10-01T00:00:00Z&until=2026-12-09T00:00:00Z"} {
		if code, _ := getStatusBody(t, srv.URL+"/api/v1/events/counts?"+q); code != http.StatusBadRequest {
			t.Fatalf("GET counts?%s = %d, want 400", q, code)
		}
	}
}

func TestEventsEndpointDatacenterAndOutcomeFilters(t *testing.T) {
	ring, srv := newEventsServer(t)
	at := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	for _, ev := range []engine.Event{
		{Kind: engine.EventRequestAllowed, Timestamp: at, Score: 1, ClientIP: netip.MustParseAddr("198.51.100.10"), Path: "/"},
		{Kind: engine.EventChallengeIssued, Timestamp: at.Add(time.Second), Score: 2, Datacenter: true, Tags: []string{"detector:alpha", "detector:beta"}, ClientIP: netip.MustParseAddr("2600:6c67:80:5:c218::1"), HeaderFP: "ge20nn12enus_abcdef012345", Path: "/sign-in"},
		{Kind: engine.EventRequestDenied, Timestamp: at.Add(2 * time.Second), Score: 3, Mode: engine.ModeEnforce, UserAgent: "Scrapy/2.11", ClientIP: netip.MustParseAddr("2600:6c67:80:5:dc29::2"), HeaderFP: "ge20nn12enus_abcdef012345", Path: "/sign-in/sso-callback"},
		{Kind: engine.EventRequestDenied, Timestamp: at.Add(3 * time.Second), Score: 4, Mode: engine.ModeShadow, ClientIP: netip.MustParseAddr("2600:6c67:80:9::3"), HeaderFP: "po11cn060000_998877665544", Path: "/fare-trends/nyc-lax"},
		{Kind: engine.EventRequestAllowed, Timestamp: at.Add(4 * time.Second), Score: 5, Tags: []string{"detector:gamma"}, ClientIP: netip.MustParseAddr("198.51.100.99"), Path: "/fare-trends"},
		{Kind: engine.EventChallengeSolved, Timestamp: at.Add(5 * time.Second), Score: 6, Reason: "automation-observed:webdriver", Path: "/sign-in-help"},
	} {
		if err := ring.Handle(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	scores := func(query string) string {
		t.Helper()
		code, body := getStatusBody(t, srv.URL+"/api/v1/events?"+query)
		var resp struct{ Events []engine.Event }
		if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil {
			t.Fatalf("GET events?%s = %d %s", query, code, body)
		}
		var out []string
		for _, ev := range resp.Events {
			out = append(out, strconv.Itoa(ev.Score))
		}
		return strings.Join(out, ",")
	}
	for query, want := range map[string]string{
		"datacenter=true":                      "2",
		"datacenter=false":                     "1,2,3,4,5,6",
		"outcome=stopped":                      "2,3",
		"outcome=blocked":                      "3",
		"outcome=challenged":                   "2",
		"outcome=watched":                      "4,5,6",
		"outcome=allowed":                      "1,5",
		"tag=detector:":                        "2,5",
		"tag=DETECTOR:BETA":                    "2",
		"tag=detector:&outcome=watched":        "5",
		"datacenter=true&outcome=stopped":      "2",
		"outcome=stopped&kind=request.denied":  "3",
		"outcome=blocked&kind=request.allowed": "",
		"ip=198.51.100.10":                     "1",
		"ip=198.51.100.0/24":                   "1,5",
		"ip=2600:6c67:80:5:c218::1":            "2",
		"ip=2600:6c67:80:5::/64":               "2,3",
		"ip=2600:6c67:80::/56":                 "2,3,4",
		"ip=2600:6c67:80::/56&outcome=blocked": "3",
		"header_fp=ge20nn12enus_abcdef012345":  "2,3",
		"header_fp=PO11CN":                     "4",
		"path=/":                               "1",
		"path=/sign-in":                        "2,3",
		"path=/sign-in/":                       "3",
		"path=/fare-trends/*":                  "4,5",
		"path=/sign-in&outcome=challenged":     "2",
	} {
		if got := scores(query); got != want {
			t.Errorf("events?%s = scores [%s], want [%s]", query, got, want)
		}
	}
	for _, q := range []string{"outcome=bogus", "datacenter=maybe", "tag=" + strings.Repeat("x", engine.MaxEventTagLen+1), "header_fp=" + strings.Repeat("x", engine.MaxEventHeaderFPLen+1), "path=no-leading-slash", "path=/" + strings.Repeat("x", engine.MaxEventPathLen), "ip=not-an-ip", "ip=198.51.100.0/99", "ip=fe80::1%25eth0"} {
		if code, _ := getStatusBody(t, srv.URL+"/api/v1/events?"+q); code != http.StatusBadRequest {
			t.Errorf("GET events?%s = %d, want 400", q, code)
		}
	}
	if _, body := getStatusBody(t, srv.URL+"/api/v1/events?outcome=blocked"); !strings.Contains(body, `"user_agent":"Scrapy/2.11"`) {
		t.Errorf("the events API leaves out the user agent: %s", body)
	}
}
