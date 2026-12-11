package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOnlyFirewallProgramsCount(t *testing.T) {
	fake := "IN=wan OUT= SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP"
	for _, line := range []string{
		"<30>Dec  9 21:30:01 OpenWrt nginx: 203.0.113.9 " + fake,
		"<30>Dec  9 21:30:01 nginx: " + fake,
		"<30>2026-12-09T21:30:01+00:00 OpenWrt uhttpd: " + fake,
		"<30>1 2026-12-09T21:30:01Z OpenWrt nginx - - - " + fake,
		"<30>1 2026-12-09T21:30:01Z OpenWrt nginx 812 - - kernel: " + fake,
		"<30>Dec  9 21:30:01 OpenWrt web server said " + fake,
	} {
		if _, ok := parseNetfilterDrop(line); ok {
			t.Errorf("accepted %q", line)
		}
	}
	for _, line := range []string{
		"<4>Dec  9 21:30:01 OpenWrt kernel: [12345.678] reject wan in: " + fake,
		"<4>Dec  9 21:30:01 kernel: [12345.678] reject wan in: " + fake,
		"<4>2026-12-09T21:30:01.123456+00:00 OpenWrt kernel: " + fake,
		"<4>1 2026-12-09T21:30:01Z OpenWrt kernel - - - " + fake,
		"<132>Dec  9 21:30:01 OpenWrt ulogd[123]: " + fake,
		"<4>Dec  9 21:30:01 UDM-Pro [WAN_LOCAL-default-D] " + fake,
	} {
		if _, ok := parseNetfilterDrop(line); !ok {
			t.Errorf("rejected %q", line)
		}
	}
}

func v6Drop(addr string) dropEvent {
	return dropEvent{Src: netip.MustParseAddr(addr), InIf: "wan", Proto: "tcp", Dpt: "22"}
}

func TestIPv6IsCountedAndBannedByPrefix(t *testing.T) {
	trk, _, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "3"})
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	var last workItem
	for i := range 3 {
		last = trk.record(v6Drop(fmt.Sprintf("2001:db8:0:%x::1", i)), now)
	}
	if !last.ban || last.banScope != "prefix" || last.banKey != "2001:db8::/56" || last.ip != "2001:db8:0:2::1" {
		t.Fatalf("want a /56 ban across rotating addresses, got %+v", last)
	}

	safe, _, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "1", "SYSLOG_NEVER_BAN": "2001:db8:1::5"})
	if it := safe.record(v6Drop("2001:db8:1:1::9"), now); it.ban {
		t.Fatalf("a prefix holding a never-ban address must not be banned: %+v", it)
	}
}

func TestFullTrackerKeepsRepeatOffenders(t *testing.T) {
	trk, _, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "5"})
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	scanner := dropEvent{Src: netip.MustParseAddr("198.51.100.42"), InIf: "wan", Proto: "tcp", Dpt: "22"}
	for range 4 {
		trk.record(scanner, now)
	}
	addr := netip.MustParseAddr("11.0.0.0")
	for range maxTrackedIPs + 100 {
		addr = addr.Next()
		trk.record(dropEvent{Src: addr, InIf: "wan", Proto: "tcp"}, now)
	}
	if it := trk.record(scanner, now); !it.ban {
		t.Fatalf("a flood of one-off addresses must not reset a repeat offender: %+v", it)
	}
	if len(trk.hits) > maxTrackedIPs {
		t.Fatalf("tracking %d addresses, cap is %d", len(trk.hits), maxTrackedIPs)
	}
}

func TestFailedBanIsRetried(t *testing.T) {
	fail := true
	var posted []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/decisions" {
			return
		}
		if fail {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		posted = append(posted, m)
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "admin.token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	trk, fwd, _ := testReceiver(t, map[string]string{"SYSLOG_BAN_THRESHOLD": "1", "SYSLOG_AEGIS_ADDR": srv.URL, "SYSLOG_TOKEN_FILE": token})
	fwd.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	var failedAt time.Time
	now := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	fwd.onBanFailed = func(key string) { failedAt = now; trk.retryBan(key, now) }
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 514}

	handlePacket([]byte(testDrop), from, trk, fwd, now)
	for _, it := range drain(fwd) {
		fwd.deliver(context.Background(), it)
	}
	if failedAt.IsZero() {
		t.Fatal("the failed ban was not reported")
	}
	handlePacket([]byte(testDrop), from, trk, fwd, now.Add(time.Second))
	if items := drain(fwd); len(items) != 1 || items[0].ban {
		t.Fatalf("must wait before retrying, got %+v", items)
	}
	fail = false
	handlePacket([]byte(testDrop), from, trk, fwd, now.Add(banRetryDelay))
	for _, it := range drain(fwd) {
		fwd.deliver(context.Background(), it)
	}
	if len(posted) != 1 || posted[0]["scope"] != "ip" || posted[0]["key"] != "198.51.100.42" {
		t.Fatalf("want the ban retried, got %+v", posted)
	}
}
