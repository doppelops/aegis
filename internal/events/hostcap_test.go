package events_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestHostLimiter(t *testing.T) {
	var l events.HostLimiter
	at := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	for i := range events.MaxHostsPerMinute {
		host := fmt.Sprintf("h%d.example", i)
		if got := l.Host(at, engine.EventRequestAllowed, host); got != host {
			t.Fatalf("host %d = %q, want it counted", i, got)
		}
	}
	if got := l.Host(at, engine.EventRequestAllowed, "one-too-many.example"); got != "" {
		t.Fatalf("over the limit = %q, want the unnamed bucket", got)
	}
	if got := l.Host(at.Add(30*time.Second), engine.EventRequestAllowed, "h0.example"); got != "h0.example" {
		t.Fatalf("a host already counted this minute = %q", got)
	}
	if got := l.Host(at.Add(time.Minute), engine.EventRequestAllowed, "one-too-many.example"); got != "one-too-many.example" {
		t.Fatalf("a new minute = %q, want it counted again", got)
	}
}

// Made-up hosts must not push the operator's own sites, or the router, out of the split.
func TestHostLimiterKeepsOwnHostsAndIngested(t *testing.T) {
	var l events.HostLimiter
	l.SetSiteHosts([]string{"Shop.example.com"})
	at := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	for i := range events.MaxHostsPerMinute + 50 {
		l.Host(at, engine.EventRequestAllowed, fmt.Sprintf("junk%d.example", i))
	}
	for host, want := range map[string]string{
		"shop.example.com":      "shop.example.com",
		"shop.example.com:8443": "shop.example.com",
		"unlisted.example.com":  "",
	} {
		if got := l.Host(at, engine.EventRequestAllowed, host); got != want {
			t.Errorf("Host(%q) = %q, want %q", host, got, want)
		}
	}
	if got := l.Host(at, engine.EventFirewallDrop, "router"); got != "router" {
		t.Errorf("ingested host = %q, want it counted", got)
	}
}

func TestCountRowsStaysBoundedAndKeepsTotals(t *testing.T) {
	var c events.CountRows
	at := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	const extra = 500
	for i := range events.MaxHostRows + extra {
		c.Add(engine.EventCount{Minute: at, Kind: engine.EventRequestAllowed, Host: fmt.Sprintf("h%d", i), Count: 1})
	}
	rows := c.Sorted()
	if len(rows) != events.MaxHostRows+1 {
		t.Fatalf("%d rows, want %d host rows and one unnamed row", len(rows), events.MaxHostRows)
	}
	var total int64
	for _, r := range rows {
		total += r.Count
	}
	if total != events.MaxHostRows+extra {
		t.Fatalf("total = %d, want %d", total, events.MaxHostRows+extra)
	}
}
