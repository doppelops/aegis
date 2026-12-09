package feeds_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestTableLookupGuardrailsAndImmutability(t *testing.T) {
	var b feeds.Builder
	entries := []struct {
		cidr string
		kind feeds.KindMask
	}{
		{"10.0.0.0/8", feeds.KindDatacenter},
		{"203.0.113.99/24", feeds.KindBlocklist}, // non-canonical host bits masked
		{"203.0.113.42/32", feeds.KindSafelist},
		{"203.0.114.0/24", feeds.KindBlocklist}, // adjacent to 203.0.113.0/24 (merged)
		{"::ffff:198.51.100.0/120", feeds.KindChallengelist}, // v4-in-v6 canonicalized to v4 /24
		{"255.255.255.0/24", feeds.KindBlocklist},            // top of IPv4 space (no wrap into IPv6)
		{"::/16", feeds.KindDatacenter},                      // bottom of IPv6 space (must not match IPv4)
		{"2001:db8::/32", feeds.KindDatacenter},
		{"2001:db8:1::/48", feeds.KindBlocklist},
		{"2001:db8:1::1/128", feeds.KindSafelist},
		{"2001::/16", feeds.KindChallengelist},
		{"ffff:ffff::/32", feeds.KindBlocklist}, // top of IPv6 space
	}
	for _, e := range entries {
		if err := b.Insert(netip.MustParsePrefix(e.cidr), e.kind); err != nil {
			t.Fatalf("Insert(%s): %v", e.cidr, err)
		}
	}
	tbl := b.Build()

	// Reusing Builder after Build() must never mutate an already-published Table.
	if err := b.Insert(netip.MustParsePrefix("192.0.2.0/24"), feeds.KindBlocklist); err != nil {
		t.Fatalf("post-Build Insert: %v", err)
	}
	tbl2 := b.Build()
	if got := tbl.Lookup(netip.MustParseAddr("192.0.2.1")); got != 0 {
		t.Fatalf("original Table mutated after Builder reuse: %04b", got)
	}
	if got := tbl2.Lookup(netip.MustParseAddr("192.0.2.1")); got != feeds.KindBlocklist {
		t.Fatalf("second Table lookup = %04b, want KindBlocklist", got)
	}

	tests := []struct {
		ip   string
		want feeds.KindMask
	}{
		{"10.1.2.3", feeds.KindDatacenter},
		{"203.0.113.1", feeds.KindBlocklist},
		{"203.0.114.200", feeds.KindBlocklist},
		{"203.0.113.42", feeds.KindBlocklist | feeds.KindSafelist},
		{"::ffff:203.0.113.1", feeds.KindBlocklist},
		{"198.51.100.7", feeds.KindChallengelist},
		{"::ffff:198.51.100.7", feeds.KindChallengelist},
		{"255.255.255.255", feeds.KindBlocklist},
		{"0.0.0.1", 0}, // must NOT match ::/16
		{"::1", feeds.KindDatacenter},
		{"2001:db8:2::1", feeds.KindChallengelist | feeds.KindDatacenter},
		{"2001:db8:1::9", feeds.KindChallengelist | feeds.KindDatacenter | feeds.KindBlocklist},
		{"2001:db8:1::1", feeds.KindChallengelist | feeds.KindDatacenter | feeds.KindBlocklist | feeds.KindSafelist},
		{"ffff:ffff::1", feeds.KindBlocklist},
		{"192.0.2.1", 0},
		{"2606:4700::1", 0},
	}
	for _, tc := range tests {
		if got := tbl.Lookup(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("Lookup(%s) = %04b, want %04b", tc.ip, got, tc.want)
		}
	}
	if got := tbl.Lookup(netip.Addr{}); got != 0 {
		t.Errorf("Lookup(invalid) = %d, want 0", got)
	}
	var nilTbl *feeds.Table
	if got := nilTbl.Lookup(netip.MustParseAddr("203.0.113.1")); got != 0 {
		t.Errorf("nilTbl.Lookup = %d, want 0", got)
	}

	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "2001::/15", "::ffff:0:0/103", "::ffff:0:0/80"} {
		err := b.Insert(netip.MustParsePrefix(bad), feeds.KindBlocklist)
		if !errors.Is(err, config.ErrBroadPrefix) {
			t.Errorf("Insert(%s) err = %v, want config.ErrBroadPrefix", bad, err)
		}
	}
	if err := b.Insert(netip.Prefix{}, feeds.KindBlocklist); err == nil {
		t.Error("expected error for invalid prefix")
	}
}

func TestLargeHostFeedsScale(t *testing.T) {
	// Realistic large feed: 100k scattered IPv4 /32s + 10k IPv6 /128s must load cleanly well below cap.
	var b feeds.Builder
	var buf4 [4]byte
	for i := range 100_000 {
		binary.BigEndian.PutUint32(buf4[:], 0x0b000000+uint32(i)*7)
		if err := b.Insert(netip.PrefixFrom(netip.AddrFrom4(buf4), 32), feeds.KindBlocklist); err != nil {
			t.Fatalf("insert v4 #%d: %v", i, err)
		}
	}
	var buf6 [16]byte
	buf6[0], buf6[1] = 0x20, 0x01
	for i := range 10_000 {
		binary.BigEndian.PutUint64(buf6[8:], uint64(i)*13+1)
		if err := b.Insert(netip.PrefixFrom(netip.AddrFrom16(buf6), 128), feeds.KindChallengelist); err != nil {
			t.Fatalf("insert v6 #%d: %v", i, err)
		}
	}
	tbl := b.Build()

	binary.BigEndian.PutUint32(buf4[:], 0x0b000000+uint32(54321)*7)
	if got := tbl.Lookup(netip.AddrFrom4(buf4)); got != feeds.KindBlocklist {
		t.Fatalf("v4 hit = %04b, want KindBlocklist", got)
	}
	binary.BigEndian.PutUint32(buf4[:], 0x0b000000+uint32(54321)*7+1)
	if got := tbl.Lookup(netip.AddrFrom4(buf4)); got != 0 {
		t.Fatalf("v4 miss = %04b, want 0", got)
	}
	binary.BigEndian.PutUint64(buf6[8:], uint64(7777)*13+1)
	if got := tbl.Lookup(netip.AddrFrom16(buf6)); got != feeds.KindChallengelist {
		t.Fatalf("v6 hit = %04b, want KindChallengelist", got)
	}
}

func TestStoreEvaluateAllCombinationsAndErrors(t *testing.T) {
	store, err := feeds.New([]config.FeedConfig{
		{Name: "safe", Type: "inline", Kind: "safelist", CIDRs: config.StringList{"192.0.2.1"}},
		{Name: "block", Type: "inline", Kind: "blocklist", CIDRs: config.StringList{"192.0.2.0/24"}},
		{Name: "chal", Type: "inline", Kind: "challengelist", CIDRs: config.StringList{"192.0.2.0/25", "198.51.100.0/24"}},
		{Name: "dc", Type: "inline", Kind: "datacenter", CIDRs: config.StringList{"192.0.2.0/26", "198.51.100.0/25", "203.0.113.0/24"}},
	})
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	if store.Name() != "feeds" {
		t.Fatalf("Name = %q, want feeds", store.Name())
	}

	cases := []struct {
		ip        string
		wantTags  []string
		wantDelta int
		wantSC    engine.Action
	}{
		{"192.0.2.1", []string{"feed:safelist", "feed:blocklist", "feed:challengelist", "feed:datacenter"}, 0, engine.ActionAllow},
		{"192.0.2.2", []string{"feed:blocklist", "feed:challengelist", "feed:datacenter"}, 145, engine.ActionDeny},
		{"192.0.2.70", []string{"feed:blocklist", "feed:challengelist"}, 130, engine.ActionDeny},
		{"192.0.2.200", []string{"feed:blocklist"}, 90, engine.ActionDeny},
		{"198.51.100.5", []string{"feed:challengelist", "feed:datacenter"}, 55, ""},
		{"198.51.100.200", []string{"feed:challengelist"}, 40, ""},
		{"203.0.113.5", []string{"feed:datacenter"}, 15, ""},
		{"198.18.0.1", nil, 0, ""},
	}
	for _, tc := range cases {
		res, err := store.Evaluate(context.Background(), &engine.EvalSnapshot{
			Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr(tc.ip)},
		})
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", tc.ip, err)
		}
		if !slices.Equal(res.Tags, tc.wantTags) || res.ScoreDelta != tc.wantDelta || res.ShortCircuit != tc.wantSC {
			t.Errorf("Evaluate(%s) = %+v, want tags=%v delta=%d sc=%q", tc.ip, res, tc.wantTags, tc.wantDelta, tc.wantSC)
		}
	}

	if _, err := feeds.New([]config.FeedConfig{{Name: "badkind", Type: "inline", Kind: "bogus"}}); err == nil {
		t.Error("expected invalid kind to fail")
	}
	if _, err := feeds.New([]config.FeedConfig{{Name: "badtype", Type: "ftp", Kind: "blocklist"}}); err == nil {
		t.Error("expected unsupported type to fail")
	}
	if _, err := feeds.New([]config.FeedConfig{{Name: "nourl", Type: "http", Kind: "blocklist"}}); err == nil {
		t.Error("expected http feed without url to fail")
	}
	if _, err := feeds.New([]config.FeedConfig{{Name: "broad", Type: "inline", Kind: "blocklist", CIDRs: config.StringList{"0.0.0.0/0"}}}); err == nil {
		t.Error("expected broad inline CIDR to fail")
	}
}

func TestBuilderInvalidKindMask(t *testing.T) {
	var b feeds.Builder
	p := netip.MustParsePrefix("203.0.113.0/24")
	for _, mask := range []feeds.KindMask{0, 1 << 4, 0xff} {
		if err := b.Insert(p, mask); err == nil {
			t.Errorf("Insert with invalid kind mask %d succeeded, want error", mask)
		}
	}
}

func TestParseCIDRListAndFileErrors(t *testing.T) {
	input := "\xef\xbb\xbf# leading comment\n\n  203.0.113.0/24 ; trailing comment\n198.51.100.7 # bare v4\n2001:db8::/32\n2001:db8::1 ; bare v6\n"
	got, err := feeds.ParseCIDRList(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseCIDRList valid: %v", err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseCIDRList = %v, want %v", got, want)
	}

	if _, err := feeds.ParseCIDRList(strings.NewReader("203.0.113.0/24\ns3cr3t-token-line\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("malformed line err = %v, want line 2 error", err)
	} else if strings.Contains(err.Error(), "s3cr3t-token-line") {
		t.Fatalf("malformed line error leaked raw line contents: %v", err)
	}
	if _, err := feeds.ParseCIDRList(strings.NewReader("10.0.0.0/7\n")); !errors.Is(err, config.ErrBroadPrefix) {
		t.Fatalf("broad prefix err = %v, want ErrBroadPrefix", err)
	}

	// Verify both comment-padded and mid-line-truncated oversized inputs report the size limit error.
	oversized := bytes.Repeat([]byte("# comment line padding\n"), (16<<20)/23+2)
	if _, err := feeds.ParseCIDRList(bytes.NewReader(oversized)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized list err = %v, want size limit error", err)
	}
	truncatedOversized := bytes.Repeat([]byte("203.0.113.1/32\n"), (16<<20)/15+2)
	if _, err := feeds.ParseCIDRList(bytes.NewReader(truncatedOversized)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("truncated oversized list err = %v, want size limit error", err)
	}

	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "missing", path: filepath.Join(dir, "missing.txt")},
		{name: "directory", path: dir},
	} {
		if _, err := feeds.New([]config.FeedConfig{{Name: tc.name, Type: "file", Kind: "blocklist", Path: tc.path}}); err == nil {
			t.Errorf("file feed %s (%s) succeeded, want error", tc.name, tc.path)
		}
	}
}

func assertCanonicalFeedPrefix(t *testing.T, p netip.Prefix) {
	t.Helper()
	if !p.IsValid() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
		t.Fatalf("non-canonical prefix %v", p)
	}
	minBits := 16
	if p.Addr().Is4() {
		minBits = 8
	}
	if p.Bits() < minBits {
		t.Fatalf("broad prefix leaked through parser: %v", p)
	}
	if !p.Contains(p.Addr()) {
		t.Fatalf("prefix %v does not contain its own base addr", p)
	}
}

func FuzzParseCIDRList(f *testing.F) {
	f.Add("\xef\xbb\xbf203.0.113.0/24 # ok\n198.51.100.1 ; bare\n2001:db8::/32\n")
	f.Add("0.0.0.0/0\n::/0\nfe80::1%eth0\n")
	f.Add("; only comments\n\n# empty\n")
	f.Fuzz(func(t *testing.T, raw string) {
		prefixes, err := feeds.ParseCIDRList(strings.NewReader(raw))
		if err != nil {
			return
		}
		for _, p := range prefixes {
			assertCanonicalFeedPrefix(t, p)
		}
	})
}

type fuzzEntry struct {
	p    netip.Prefix
	kind feeds.KindMask
}

func decodeFuzzFeedCase(data []byte) ([]fuzzEntry, []netip.Addr) {
	var ref []fuzzEntry
	var probes []netip.Addr
	for len(data) > 0 && len(ref) < 32 {
		tag := data[0] & 3
		data = data[1:]
		next, e, ip, ok := nextFuzzItem(tag, data)
		if !ok {
			break
		}
		data = next
		if e.kind != 0 {
			ref = append(ref, e)
			probes = append(probes, e.p.Addr())
		}
		if ip.IsValid() {
			probes = append(probes, ip)
		}
	}
	return ref, probes
}

func nextFuzzItem(tag byte, data []byte) ([]byte, fuzzEntry, netip.Addr, bool) {
	switch tag {
	case 0:
		if len(data) < 6 {
			return nil, fuzzEntry{}, netip.Addr{}, false
		}
		ip := netip.AddrFrom4([4]byte(data[:4]))
		p := netip.PrefixFrom(ip, 8+int(data[4]%25)).Masked()
		return data[6:], fuzzEntry{p: p, kind: feeds.KindMask((data[5] & 0x0f) | 1)}, ip, true
	case 1:
		if len(data) < 18 {
			return nil, fuzzEntry{}, netip.Addr{}, false
		}
		ip := netip.AddrFrom16([16]byte(data[:16]))
		p, err := config.NormalizeFeedPrefix(netip.PrefixFrom(ip, 16+int(data[16]%113)))
		if err != nil {
			return data[18:], fuzzEntry{}, ip, true
		}
		return data[18:], fuzzEntry{p: p, kind: feeds.KindMask((data[17] & 0x0f) | 1)}, ip, true
	case 2:
		if len(data) < 4 {
			return nil, fuzzEntry{}, netip.Addr{}, false
		}
		return data[4:], fuzzEntry{}, netip.AddrFrom4([4]byte(data[:4])), true
	default:
		if len(data) < 16 {
			return nil, fuzzEntry{}, netip.Addr{}, false
		}
		return data[16:], fuzzEntry{}, netip.AddrFrom16([16]byte(data[:16])), true
	}
}

func expectedKindMask(ref []fuzzEntry, ip netip.Addr) (want feeds.KindMask) {
	u := ip.Unmap()
	for _, e := range ref {
		if e.p.Contains(u) {
			want |= e.kind
		}
	}
	return want
}

func FuzzBuilderLookup(f *testing.F) {
	f.Add([]byte{0, 203, 0, 113, 0, 24, 1, 0, 203, 0, 113, 42, 32, 2, 2, 203, 0, 113, 42})
	f.Add([]byte{1, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 48, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		ref, probes := decodeFuzzFeedCase(data)
		var b feeds.Builder
		for _, e := range ref {
			if err := b.Insert(e.p, e.kind); err != nil {
				t.Fatalf("Insert(%v, %d): %v", e.p, e.kind, err)
			}
		}
		tbl := b.Build()
		for _, ip := range probes {
			if got, want := tbl.Lookup(ip), expectedKindMask(ref, ip); got != want {
				t.Fatalf("Lookup(%v) = %04b, want %04b", ip, got, want)
			}
		}
	})
}

func TestTableAndStoreZeroAllocs(t *testing.T) {
	store := buildBenchStore(t)
	ips := []netip.Addr{
		netip.MustParseAddr("198.18.0.1"),
		netip.MustParseAddr("203.0.113.5"),
		netip.MustParseAddr("2001:db8:42::1"),
	}
	for _, ip := range ips {
		snap := engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: ip}}
		allocs := testing.AllocsPerRun(100, func() {
			_, _ = store.Evaluate(context.Background(), &snap)
		})
		if allocs != 0 {
			t.Errorf("Store.Evaluate(%s) allocs = %.1f, want 0", ip, allocs)
		}
	}
}

func buildBenchStore(tb testing.TB) *feeds.Store {
	tb.Helper()
	cidrs := make(config.StringList, 0, 4096)
	for i := range 2048 {
		cidrs = append(cidrs, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	for i := range 2048 {
		cidrs = append(cidrs, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	cidrs = append(cidrs, "203.0.113.0/24")
	store, err := feeds.New([]config.FeedConfig{
		{Name: "bench", Type: "inline", Kind: "blocklist", CIDRs: cidrs},
	})
	if err != nil {
		tb.Fatalf("feeds.New: %v", err)
	}
	return store
}

func BenchmarkTableLookup(b *testing.B) {
	var builder feeds.Builder
	for i := range 2048 {
		_ = builder.Insert(netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)), feeds.KindBlocklist)
		_ = builder.Insert(netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", i)), feeds.KindDatacenter)
	}
	tbl := builder.Build()
	v4Hit := netip.MustParseAddr("10.5.42.9")
	v6Hit := netip.MustParseAddr("2001:db8:555::1")
	miss := netip.MustParseAddr("198.18.0.1")

	b.Run("ipv4_hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = tbl.Lookup(v4Hit)
		}
	})
	b.Run("ipv6_hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = tbl.Lookup(v6Hit)
		}
	})
	b.Run("miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = tbl.Lookup(miss)
		}
	})
}

func BenchmarkStoreEvaluate(b *testing.B) {
	store := buildBenchStore(b)
	snap := engine.EvalSnapshot{Meta: engine.RequestMeta{ClientIP: netip.MustParseAddr("10.5.42.9")}}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = store.Evaluate(context.Background(), &snap)
	}
}
