package ingress_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

const testNonce = "abcdefghijklmnop0123"

func TestSiteMonitorRecordsOnlyRegisteredNonces(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	mon := ingress.NewSiteMonitor(clk)
	mon.ObserveCheck(testNonce, ingress.CheckRecord{Route: "a"})
	if _, ok := mon.TakeCheck(testNonce); ok {
		t.Fatal("an unregistered nonce was recorded")
	}
	if !mon.ExpectCheck(testNonce) {
		t.Fatal("ExpectCheck refused a valid nonce")
	}
	mon.ObserveCheck(testNonce, ingress.CheckRecord{Route: "a"})
	mon.ObserveCheck(testNonce, ingress.CheckRecord{Route: "second"})
	rec, ok := mon.TakeCheck(testNonce)
	if !ok || rec.Route != "a" || !rec.At.Equal(clk.now) {
		t.Fatalf("TakeCheck = %+v, %t; want the first record at %v", rec, ok, clk.now)
	}
	if _, ok := mon.TakeCheck(testNonce); ok {
		t.Fatal("a record was returned twice")
	}
}

func TestSiteMonitorCheckExpiryAndCap(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	mon := ingress.NewSiteMonitor(clk)
	if mon.ExpectCheck("short") {
		t.Fatal("ExpectCheck accepted an invalid nonce")
	}
	mon.ExpectCheck(testNonce)
	clk.now = clk.now.Add(3 * time.Minute)
	mon.ObserveCheck(testNonce, ingress.CheckRecord{Route: "late"})
	if _, ok := mon.TakeCheck(testNonce); ok {
		t.Fatal("an expired nonce was recorded")
	}
	accepted := 0
	for i := range 100 {
		if mon.ExpectCheck(fmt.Sprintf("nonce-%016d", i)) {
			accepted++
		}
	}
	if accepted != 32 {
		t.Fatalf("pending checks accepted = %d, want the cap of 32", accepted)
	}
}

func TestSiteMonitorRouteActivityAndUnmatched(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	mon := ingress.NewSiteMonitor(clk)
	mon.Route("a").Hit(clk.now)
	mon.Route("a").Hit(clk.now.Add(time.Second))
	act := mon.RouteActivity([]string{"a", "b"})
	if act["a"].Requests != 2 || !act["a"].LastRequestAt.Equal(clk.now.Add(time.Second)) || act["b"].Requests != 0 {
		t.Fatalf("RouteActivity = %+v", act)
	}
	for i := range 20 {
		clk.now = clk.now.Add(time.Second)
		mon.Unmatched(fmt.Sprintf("h%02d.example", i))
	}
	mon.Unmatched("h19.example")
	total, hosts := mon.UnmatchedHosts()
	if total != 21 || len(hosts) != 16 || hosts[0].Host != "h19.example" || hosts[0].Requests != 2 {
		t.Fatalf("UnmatchedHosts = %d, %+v", total, hosts)
	}
	for _, h := range hosts {
		if h.Host == "h00.example" {
			t.Fatal("the oldest unmatched host was not evicted")
		}
	}
	var nilMon *ingress.SiteMonitor
	nilMon.Route("x").Hit(clk.now)
	nilMon.Unmatched("x")
}

func TestServeCheckAnswersAndRecords(t *testing.T) {
	mon := ingress.NewSiteMonitor(nil)
	mon.ExpectCheck(testNonce)
	req := httptest.NewRequest(http.MethodGet, "http://a.example/.well-known/aegis/check?n="+testNonce, nil)
	req.RemoteAddr = "10.0.0.7:4000"
	meta := engine.RequestMeta{Host: "a.example", ClientIP: netip.MustParseAddr("203.0.113.9"), TrustedProxyChain: []netip.Addr{netip.MustParseAddr("10.0.0.7")}}
	rec := httptest.NewRecorder()
	ingress.ServeCheck(rec, req, meta, "site-a", "default", mon, nil)
	var body ingress.CheckResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || !body.Aegis || body.Nonce != testNonce {
		t.Fatalf("check answer = %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	got, ok := mon.TakeCheck(testNonce)
	if !ok || got.Route != "site-a" || !got.TrustedPeer || got.Peer.String() != "10.0.0.7" || got.ClientIP.String() != "203.0.113.9" {
		t.Fatalf("recorded = %+v, %t", got, ok)
	}
	post := httptest.NewRecorder()
	ingress.ServeCheck(post, httptest.NewRequest(http.MethodPost, "http://a.example/.well-known/aegis/check", nil), meta, "", "", mon, nil)
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST check status = %d, want 405", post.Code)
	}
}
