package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseNetfilterDrop(t *testing.T) {
	openwrt := `<4>Dec  9 21:30:01 OpenWrt kernel: [12345.678901] drop wan in: IN=eth0.2 OUT= MAC=00:11:22 SRC=198.51.100.42 DST=192.0.2.10 LEN=60 PROTO=TCP SPT=54321 DPT=22 WINDOW=64240 SYN URGP=0`
	ev, ok := parseNetfilterDrop(openwrt)
	if !ok {
		t.Fatal("expected OpenWrt drop line to parse")
	}
	if ev.Src.String() != "198.51.100.42" || ev.InIf != "eth0.2" || ev.Proto != "tcp" || ev.Dpt != "22" {
		t.Fatalf("unexpected drop: %+v", ev)
	}

	// Private RFC1918 source IP must be ignored.
	privateLine := `<4>Dec  9 21:30:01 OpenWrt kernel: drop lan in: IN=br-lan OUT= SRC=192.168.1.50 DST=192.168.1.1 PROTO=UDP DPT=53`
	if _, ok := parseNetfilterDrop(privateLine); ok {
		t.Fatal("expected private SRC to be ignored")
	}

	// Non-firewall chatter must be ignored.
	if _, ok := parseNetfilterDrop(`<30>Dec  9 21:30:01 OpenWrt dnsmasq[1234]: DHCPACK(br-lan) 192.168.1.50`); ok {
		t.Fatal("expected non-firewall syslog line to be ignored")
	}
}

func TestTrackerThresholdAndNeverBan(t *testing.T) {
	env := map[string]string{
		"SYSLOG_BAN_THRESHOLD":   "3",
		"SYSLOG_WINDOW":          "5m",
		"SYSLOG_BAN_TTL":         "1h",
		"SYSLOG_NEVER_BAN":       "203.0.113.5/32",
		"SYSLOG_ALLOWED_SENDERS": "192.168.1.1/32",
	}
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	trk := newTracker(cfg)
	if !trk.senderAllowed(netip.MustParseAddr("192.168.1.1")) || trk.senderAllowed(netip.MustParseAddr("192.168.1.2")) {
		t.Fatal("senderAllowed mismatch")
	}

	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	ev := dropEvent{Src: netip.MustParseAddr("198.51.100.42"), InIf: "eth0.2", Proto: "tcp", Dpt: "22"}
	if it := trk.record(ev, now); it.ban {
		t.Fatal("hit 1 should not ban")
	}
	if it := trk.record(ev, now.Add(time.Second)); it.ban {
		t.Fatal("hit 2 should not ban")
	}
	if it := trk.record(ev, now.Add(2*time.Second)); !it.ban || it.banCount != 3 || it.score != 100 {
		t.Fatalf("hit 3 should ban, got %+v", it)
	}
	// Repeat hit while already banned should not re-trigger ban.
	if it := trk.record(ev, now.Add(3*time.Second)); it.ban {
		t.Fatal("hit 4 while already banned should not re-ban")
	}

	// Never-ban IP records events but never bans.
	safe := dropEvent{Src: netip.MustParseAddr("203.0.113.5"), InIf: "eth0.2", Proto: "tcp", Dpt: "443"}
	for i := range 5 {
		if it := trk.record(safe, now.Add(time.Duration(i)*time.Second)); it.ban {
			t.Fatal("never_ban IP must never ban")
		}
	}
}

func TestForwarderPostsEventAndDecision(t *testing.T) {
	var mu sync.Mutex
	var events, decisions []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var m map[string]any
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/events":
			events = append(events, m)
			w.WriteHeader(http.StatusAccepted)
		case "/api/v1/decisions":
			decisions = append(decisions, m)
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tokPath := filepath.Join(t.TempDir(), "admin.token")
	if err := os.WriteFile(tokPath, []byte("test-token-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{
		adminURL: srv.URL, tokenFile: tokPath, sourceHost: "router", sourceRoute: "router-wan",
		banThreshold: 3, window: 5 * time.Minute, banTTL: "24h", banTTLDuration: 24 * time.Hour,
	}
	fwd := newForwarder(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	item := workItem{
		ip: "198.51.100.42", reason: "firewall drop tcp/22 (in=eth0.2)", score: 100,
		at: time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC), ban: true, banCount: 3,
	}
	if err := fwd.postEvent(context.Background(), item); err != nil {
		t.Fatalf("postEvent: %v", err)
	}
	if err := fwd.postDecision(context.Background(), item); err != nil {
		t.Fatalf("postDecision: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0]["kind"] != "firewall.drop" || events[0]["client_ip"] != "198.51.100.42" {
		t.Fatalf("unexpected events: %+v", events)
	}
	if len(decisions) != 1 || decisions[0]["key"] != "198.51.100.42" || decisions[0]["action"] != "deny" || decisions[0]["automated"] != true {
		t.Fatalf("unexpected decisions: %+v", decisions)
	}
}

func TestForgedDropLinesFromOtherProgramsAreIgnored(t *testing.T) {
	fake := "IN=wan OUT= SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP"
	for _, line := range []string{
		"<38>Dec  9 21:30:01 OpenWrt sshd[812]: Invalid user " + fake + " from 203.0.113.9",
		"<38>Dec  9 21:30:01 OpenWrt dropbear[9]: Bad user x " + fake,
		"kernel: x IN=wan SRC=198.51.100.42 PROTO=TCP",
	} {
		if _, ok := parseNetfilterDrop(line); ok {
			t.Errorf("accepted %q", line)
		}
	}
	for _, line := range []string{"kernel: [1.5] " + fake, "ulogd[44]: drop " + fake, fake} {
		if _, ok := parseNetfilterDrop(line); !ok {
			t.Errorf("rejected %q", line)
		}
	}
}

func TestNoisyAddressKeepsOnlyWhatABanNeeds(t *testing.T) {
	trk, _, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "5"})
	ev, ok := parseNetfilterDrop(testDrop)
	if !ok {
		t.Fatal("test line must parse")
	}
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	for i := range 1000 {
		trk.record(ev, now.Add(time.Duration(i)*time.Millisecond))
	}
	if n := len(trk.hits[ev.Src.String()]); n != 5 {
		t.Fatalf("kept %d times, want 5", n)
	}
}

const testDrop = `kernel: reject wan in: IN=wan OUT= SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP DPT=22`

func testReceiver(t *testing.T, env map[string]string) (*tracker, *forwarder, *bytes.Buffer) {
	t.Helper()
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	var out bytes.Buffer
	return newTracker(cfg), newForwarder(cfg, slog.New(slog.NewTextHandler(&out, nil))), &out
}

func drain(f *forwarder) (items []workItem) {
	for {
		select {
		case it := <-f.queue:
			items = append(items, it)
		default:
			return items
		}
	}
}

func TestRejectedSenderWarningIsRateLimited(t *testing.T) {
	trk, fwd, out := testReceiver(t, map[string]string{"SYSLOG_ALLOWED_SENDERS": "192.168.1.1"})
	from := &net.UDPAddr{IP: net.ParseIP("10.213.77.1"), Port: 40000}
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)

	for i := range 50 {
		handlePacket([]byte(testDrop), from, trk, fwd, now.Add(time.Duration(i)*time.Second))
	}
	if got := strings.Count(out.String(), "packet rejected"); got != 1 {
		t.Fatalf("want 1 warning in the first minute, got %d: %s", got, out.String())
	}
	if !strings.Contains(out.String(), "sender=10.213.77.1") {
		t.Fatalf("warning must name the sender: %s", out.String())
	}
	handlePacket([]byte(testDrop), from, trk, fwd, now.Add(time.Minute))
	if !strings.Contains(out.String(), "rejected_since_last_warning=49") {
		t.Fatalf("next warning must report what was suppressed: %s", out.String())
	}
	if items := drain(fwd); len(items) != 0 {
		t.Fatalf("rejected packets must not be forwarded: %+v", items)
	}
}

func TestEventCapStillCountsTowardBan(t *testing.T) {
	trk, fwd, out := testReceiver(t, map[string]string{
		"SYSLOG_MAX_EVENTS_PER_MIN": "2",
		"SYSLOG_BAN_THRESHOLD":      "5",
	})
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 514}
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)

	for i := range 8 {
		handlePacket([]byte(testDrop), from, trk, fwd, now.Add(time.Duration(i)*time.Second))
	}
	items := drain(fwd)
	// Two events under the cap, plus the fifth drop because it triggers the ban.
	if len(items) != 3 || items[0].ban || items[1].ban || !items[2].ban || items[2].banCount != 5 {
		t.Fatalf("unexpected items: %+v", items)
	}
	handlePacket([]byte(testDrop), from, trk, fwd, now.Add(time.Minute))
	if items = drain(fwd); len(items) != 1 {
		t.Fatalf("a new minute must record again, got %+v", items)
	}
	if !strings.Contains(out.String(), "not_recorded=6") {
		t.Fatalf("cap must be reported: %s", out.String())
	}
}

func TestEventCapOffByDefault(t *testing.T) {
	trk, fwd, _ := testReceiver(t, nil)
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 514}
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	for range 100 {
		handlePacket([]byte(testDrop), from, trk, fwd, now)
	}
	if got := len(drain(fwd)); got != 100 {
		t.Fatalf("no cap by default, want 100 items, got %d", got)
	}
	if _, err := loadConfig(func(k string) string {
		return map[string]string{"SYSLOG_MAX_EVENTS_PER_MIN": "-1"}[k]
	}); err == nil {
		t.Fatal("negative cap must be rejected")
	}
}

func TestQueueFullClearsBanForRetry(t *testing.T) {
	trk, fwd, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "5"})
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 514}
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)

	// First 4 drops stay below the threshold.
	for i := range 4 {
		handlePacket([]byte(testDrop), from, trk, fwd, now.Add(time.Duration(i)*time.Second))
	}
	drain(fwd)

	// Fill the queue so the 5th drop (which triggers the ban) cannot be enqueued.
	for range eventQueueSize {
		fwd.enqueue(workItem{ip: "198.51.100.99", at: now})
	}
	handlePacket([]byte(testDrop), from, trk, fwd, now.Add(4*time.Second))

	// Clear the queue and send one more drop: ban must be retried and enqueued.
	drain(fwd)
	handlePacket([]byte(testDrop), from, trk, fwd, now.Add(5*time.Second))
	items := drain(fwd)
	if len(items) != 1 || !items[0].ban || items[0].ip != "198.51.100.42" {
		t.Fatalf("expected ban retry after queue drained, got %+v", items)
	}
}

func TestReturnPacketsICMPAndPublicDNSNeverBan(t *testing.T) {
	trk, _, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "2"})
	now := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)

	nonBannable := []string{
		// Late TCP ACK/FIN/RST/SYN-ACK return packets (even to a low port, or ephemeral port)
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=198.51.100.10 DST=192.0.2.10 PROTO=TCP SPT=443 DPT=49770 ACK FIN`,
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=198.51.100.11 DST=192.0.2.10 PROTO=TCP SPT=443 DPT=443 ACK RST`,
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=198.51.100.12 DST=192.0.2.10 PROTO=TCP SPT=80 DPT=80 SYN ACK`,
		// Ephemeral UDP return traffic (Tailscale / QUIC / DNS)
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=147.224.151.22 DST=192.0.2.10 PROTO=UDP SPT=41641 DPT=35874`,
		// ICMP / ICMPv6 chatter
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=2604:a880:4:100::1 DST=2001:db8::1 PROTO=ICMPv6 TYPE=128`,
		// Well-known public DNS resolvers (even if sending TCP SYN to a low port)
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=94.140.14.14 DST=192.0.2.10 PROTO=TCP SPT=54321 DPT=53 SYN`,
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=9.9.9.10 DST=192.0.2.10 PROTO=TCP SPT=54321 DPT=53 SYN`,
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=2606:4700:4700::1111 DST=2001:db8::1 PROTO=TCP SPT=54321 DPT=53 SYN`,
	}
	for _, line := range nonBannable {
		ev, ok := parseNetfilterDrop(line)
		if !ok {
			t.Fatalf("expected line to parse for event logging: %s", line)
		}
		for i := range 5 {
			if it := trk.record(ev, now.Add(time.Duration(i)*time.Second)); it.ban {
				t.Fatalf("line must never trigger auto-ban: %s -> %+v", line, it)
			}
		}
	}

	// Real inbound scanners (bare TCP SYN to low port, UDP to low port) still ban at threshold.
	bannable := []string{
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=198.51.100.77 DST=192.0.2.10 PROTO=TCP SPT=54321 DPT=22 SYN`,
		`<4>Dec 17 19:30:01 OpenWrt kernel: drop wan in: IN=eth0.2 OUT= SRC=198.51.100.78 DST=192.0.2.10 PROTO=UDP SPT=50000 DPT=5060`,
	}
	for _, line := range bannable {
		ev, ok := parseNetfilterDrop(line)
		if !ok {
			t.Fatalf("expected scanner line to parse: %s", line)
		}
		var banned bool
		for i := range 2 {
			if it := trk.record(ev, now.Add(time.Duration(i)*time.Second)); it.ban {
				banned = true
			}
		}
		if !banned {
			t.Fatalf("real scanner line should have banned: %s", line)
		}
	}
}
