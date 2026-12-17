package reputation

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

var t0 = time.Date(2026, 12, 17, 6, 0, 0, 0, time.UTC)

func newLedger(t *testing.T, mut ...func(*config.ReputationConfig)) (*Ledger, *clock) {
	t.Helper()
	cfg := config.Default().Reputation
	for _, m := range mut {
		m(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	clk := &clock{now: t0}
	return New(cfg, []string{"173.245.48.0/20", "5.5.5.5"}, clk), clk
}

func ev(ip string, at time.Time, kind engine.EventKind, reason string, tags ...string) engine.Event {
	return engine.Event{Kind: kind, Timestamp: at, ClientIP: netip.MustParseAddr(ip), ASN: 64500, ASNOrg: "Example Hosting", Country: "US",
		Mode: engine.ModeEnforce, Reason: reason, Tags: tags}
}

func trap(ip string, at time.Time) engine.Event {
	return ev(ip, at, engine.EventRequestDenied, "trap:/.env")
}

func write(t *testing.T, l *Ledger, evs ...engine.Event) {
	t.Helper()
	if err := l.WriteBatch(t.Context(), evs); err != nil {
		t.Fatal(err)
	}
}

func entry(l *Ledger, ip string) *ipEntry {
	k, _ := keyOf(netip.MustParseAddr(ip))
	return l.ips[k]
}

func TestClassify(t *testing.T) {
	shadow := trap("8.8.8.8", t0)
	shadow.Mode = engine.ModeShadow
	verified := ev("8.8.8.8", t0, engine.EventRequestDenied, "waf:942100")
	verified.Verified = true
	for name, tc := range map[string]struct {
		ev  engine.Event
		cat category
		ok  bool
	}{
		"trap":            {trap("8.8.8.8", t0), catTrap, true},
		"honeypot":        {ev("8.8.8.8", t0, engine.EventRequestDenied, "honeypot:x"), catTrap, true},
		"waf":             {ev("8.8.8.8", t0, engine.EventRequestDenied, "waf:942100"), catWAF, true},
		"fake crawler":    {ev("8.8.8.8", t0, engine.EventRequestDenied, "crawler_impersonation:googlebot"), catImpersonation, true},
		"proven refusal":  {ev("8.8.8.8", t0, engine.EventChallengeFailed, "digits-decoy:proven"), catProven, true},
		"proven deny":     {ev("8.8.8.8", t0, engine.EventRequestDenied, "x:proven"), catProven, true},
		"automated ban":   {ev("8.8.8.8", t0, engine.EventRequestDenied, "some-plugin:rule", "store:auto-deny"), catBan, true},
		"router drop":     {ev("8.8.8.8", t0, engine.EventFirewallDrop, ""), catRouterDrop, true},
		"manual ban":      {ev("8.8.8.8", t0, engine.EventRequestDenied, "manual-deny", "store:deny"), 0, false},
		"failed":          {ev("8.8.8.8", t0, engine.EventChallengeFailed, "bad-solution"), 0, false},
		"policy rule":     {ev("8.8.8.8", t0, engine.EventRequestDenied, "policy:block-admin"), 0, false},
		"allowed":         {ev("8.8.8.8", t0, engine.EventRequestAllowed, ""), 0, false},
		"watch only":      {shadow, 0, false},
		"verified":        {verified, 0, false},
		"safelisted":      {ev("8.8.8.8", t0, engine.EventRequestDenied, "waf:1", "feed:safelist"), 0, false},
		"crawler checked": {ev("8.8.8.8", t0, engine.EventRequestDenied, "waf:1", "crawler_verified:googlebot"), 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			if cat, ok := classify(&tc.ev); ok != tc.ok || ok && cat != tc.cat {
				t.Fatalf("classify = %v %v, want %v %v", cat, ok, tc.cat, tc.ok)
			}
		})
	}
}

func TestNotesOnlyOnePublicClient(t *testing.T) {
	l, _ := newLedger(t, func(r *config.ReputationConfig) { r.NeverReport = []string{"9.9.9.0/24"} })
	write(t, l,
		trap("10.1.2.3", t0), trap("100.64.0.9", t0), trap("127.0.0.1", t0), trap("1.1.1.1", t0), // private, CGNAT, loopback, resolver
		trap("173.245.48.7", t0), trap("5.5.5.5", t0), trap("9.9.9.9", t0), // Cloudflare / trusted proxy, never_report
		trap("8.8.8.8", t0), trap("::ffff:8.8.4.4", t0),
		trap("2a00:1450:4001:801::1", t0), trap("2a00:1450:4001:8ff::2", t0)) // one /56
	got := slices.Sorted(func(yield func(string) bool) {
		for k := range l.ips {
			if !yield(k.String()) {
				return
			}
		}
	})
	if want := []string{"2a00:1450:4001:800::/56", "8.8.4.4/32", "8.8.8.8/32"}; !slices.Equal(got, want) {
		t.Fatalf("noted %v, want %v", got, want)
	}
}

func TestKnockingCountsOnceAMinute(t *testing.T) {
	l, _ := newLedger(t)
	var evs []engine.Event
	for i := range 1000 {
		evs = append(evs, trap("8.8.8.8", t0.Add(time.Duration(i)*time.Millisecond)))
	}
	evs = append(evs, trap("8.8.8.8", t0.Add(time.Minute)), ev("8.8.8.8", t0.Add(time.Minute), engine.EventRequestDenied, "waf:1"))
	write(t, l, evs...)
	v := entry(l, "8.8.8.8").view()
	if v.Hits != 3 || v.Score != 40+15+3 || v.Country != "US" || !slices.Equal(v.Evidence, []string{"trap", "waf"}) || l.asns[64500].hits != 3 {
		t.Fatalf("view %+v, ASN %+v", v, l.asns[64500])
	}
}

func TestShareable(t *testing.T) {
	l, _ := newLedger(t)
	waf := func(ip string, at time.Time) engine.Event { return ev(ip, at, engine.EventRequestDenied, "waf:942100") }
	write(t, l,
		ev("8.8.8.1", t0, engine.EventFirewallDrop, ""),
		waf("8.8.8.2", t0),
		waf("8.8.8.3", t0), waf("8.8.8.3", t0.Add(time.Minute)),
		trap("8.8.8.4", t0),
		ev("8.8.8.5", t0, engine.EventRequestDenied, "x:nonsolver", "store:auto-deny"))
	for ip, want := range map[string]bool{"8.8.8.1": false, "8.8.8.2": false, "8.8.8.3": true, "8.8.8.4": true, "8.8.8.5": false} {
		if got := entry(l, ip).shareable(); got != want {
			t.Errorf("%s shareable = %v, want %v", ip, got, want)
		}
	}
}

// A sender asks for what changed since it last sent, a page at a time, and sees only shareable
// clients and hub-relevant evidence: a router drop neither counts in a network nor resends a client.
func TestChanges(t *testing.T) {
	l, _ := newLedger(t)
	write(t, l, trap("8.8.8.1", t0), ev("8.8.8.2", t0, engine.EventFirewallDrop, ""), trap("8.8.8.3", t0), trap("8.8.8.4", t0))
	ips, asns, next := l.Changes(0, 2)
	if len(ips) != 2 || ips[0].Prefix.String() != "8.8.8.1/32" || ips[1].Prefix.String() != "8.8.8.3/32" ||
		len(asns) != 1 || asns[0].BadIPs != 3 || asns[0].Hits != 3 {
		t.Fatalf("first page %v %+v", ips, asns)
	}
	ips, _, next = l.Changes(next, 2)
	if len(ips) != 1 || ips[0].Prefix.String() != "8.8.8.4/32" {
		t.Fatalf("second page %v", ips)
	}
	write(t, l, ev("8.8.8.1", t0.Add(time.Minute), engine.EventFirewallDrop, ""),
		ev("8.8.8.3", t0.Add(time.Minute), engine.EventRequestDenied, "x", "store:auto-deny"))
	if ips, _, _ = l.Changes(next, 2); len(ips) != 0 {
		t.Fatalf("a drop or a ban resent %v", ips)
	}
	write(t, l, trap("8.8.8.1", t0.Add(time.Minute)))
	if ips, _, _ = l.Changes(next, 2); len(ips) != 1 || ips[0].Hits != 2 || !slices.Equal(ips[0].Evidence, []string{"trap"}) {
		t.Fatalf("a new trap hit is a change, drops left out: %+v", ips)
	}
}

func TestChangesNeedsAPage(t *testing.T) {
	l, _ := newLedger(t)
	write(t, l, trap("8.8.8.1", t0))
	if ips, asns, next := l.Changes(7, 0); ips != nil || asns != nil || next != 7 {
		t.Fatalf("limit 0: %v %v %d", ips, asns, next)
	}
}

// An event without GeoIP or ASN data, such as an ingested router drop, keeps what was known.
func TestEnrichmentKept(t *testing.T) {
	l, _ := newLedger(t)
	first := trap("8.8.8.8", t0)
	first.Country, first.Datacenter = "DE", true
	drop := engine.Event{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(time.Minute), ClientIP: netip.MustParseAddr("8.8.8.8")}
	write(t, l, first, drop)
	if v := entry(l, "8.8.8.8").view(); v.Country != "DE" || v.ASN != 64500 || v.ASNOrg != "Example Hosting" || !v.Datacenter {
		t.Fatalf("lost what was known: %+v", v)
	}
}

// traffic writes n events at at: share percent from 5.6.7.8 with solves challenges solved, the
// rest from many, then a trap hit from each of trapIPs.
func traffic(t *testing.T, l *Ledger, at time.Time, n, share, solves int, trapIPs ...string) {
	const from = "5.6.7.8"
	t.Helper()
	var evs []engine.Event
	for i := range n {
		e := ev("8.8.4."+strconv.Itoa(1+i%200), at, engine.EventRequestAllowed, "")
		if i < n*share/100 {
			e.ClientIP = netip.MustParseAddr(from)
			if i < solves {
				e.Kind = engine.EventChallengeSolved
			}
		}
		evs = append(evs, e)
	}
	for _, ip := range trapIPs {
		evs = append(evs, trap(ip, at))
	}
	write(t, l, evs...)
}

func TestMisreadClientIPIsSetAside(t *testing.T) {
	l, clk := newLedger(t)
	traffic(t, l, t0, 200, 40, 3, "5.6.7.8", "8.8.8.8")
	if len(l.ips) != 2 {
		t.Fatalf("noted %d, want 2 before the period is judged", len(l.ips))
	}
	clk.now = t0.Add(period)
	write(t, l, trap("5.6.7.9", clk.now), trap("8.8.8.9", clk.now)) // the next period judges the last
	if entry(l, "5.6.7.8") != nil || entry(l, "5.6.7.9") != nil || entry(l, "8.8.8.8") == nil || entry(l, "8.8.8.9") == nil {
		t.Fatalf("noted %v", l.ips)
	}
	s := l.ReputationSnapshot()
	if len(s.SetAside) != 1 || s.SetAside[0].Network.String() != "5.6.7.0/24" || s.SetAside[0].SharePercent != 40 || s.SetAside[0].Solves != 3 {
		t.Fatalf("set aside %+v", s.SetAside)
	}
	clk.now = t0.Add(period + 24*time.Hour)
	write(t, l, trap("5.6.7.8", clk.now))
	if entry(l, "5.6.7.8") == nil {
		t.Fatal("still set aside after the window")
	}
}

func TestBusyScannerIsNotAProxy(t *testing.T) {
	l, _ := newLedger(t)
	traffic(t, l, t0, 200, 60, 0, "5.6.7.8")  // most of the traffic, but it solves nothing
	traffic(t, l, t0.Add(period), 50, 90, 50) // solves, but too little traffic to judge
	traffic(t, l, t0.Add(2*period), 10, 0, 0)
	if entry(l, "5.6.7.8") == nil || len(l.aside) != 0 {
		t.Fatalf("a busy scanner was taken for a proxy: %v", l.aside)
	}
}

func TestBoundsAndWindow(t *testing.T) {
	l, clk := newLedger(t, func(r *config.ReputationConfig) { r.MaxIPs, r.MaxASNs = 100, 16 })
	for i := range 300 {
		e := trap(netip.AddrFrom4([4]byte{8, 8, byte(i / 250), byte(1 + i%250)}).String(), t0.Add(time.Duration(i)*time.Second))
		e.ASN = uint32(64500 + i%20)
		write(t, l, e)
	}
	if len(l.ips) > 100 || len(l.asns) > 16 {
		t.Fatalf("%d clients, %d ASNs: over the bounds", len(l.ips), len(l.asns))
	}
	l2, _ := newLedger(t)
	for i := range 100 {
		write(t, l2, trap(netip.AddrFrom4([4]byte{8, 8, 9, byte(1 + i)}).String(), t0))
	}
	if a := l2.ReputationSnapshot().ASNs; len(a) != 1 || a[0].BadIPs != maxIPsPerASN || !a[0].More || a[0].Score != 100 {
		t.Fatalf("ASN %+v, want %d+ addresses", a, maxIPsPerASN)
	}
	clk.now = t0.Add(24*time.Hour + 301*time.Second)
	if s := l.ReputationSnapshot(); len(s.IPs) != 0 || len(s.ASNs) != 0 {
		t.Fatalf("%d clients, %d ASNs left after the window", len(s.IPs), len(s.ASNs))
	}
}
