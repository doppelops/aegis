package cloudflare_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/integrations/cloudflare"
	"github.com/doppelops/aegis/pkg/engine"
)

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func ban(scope engine.Scope, key string, automated bool) engine.StoredDecision {
	return engine.StoredDecision{Scope: scope, Key: key, Action: engine.ActionDeny, Automated: automated, CreatedAt: now.Add(-time.Hour)}
}

func TestBuildExportItemsRulesAndSkips(t *testing.T) {
	expired := ban(engine.ScopeIP, "198.51.100.9", false)
	expired.ExpiresAt = now.Add(-time.Minute)
	withReason := ban(engine.ScopeIP, "203.0.113.5", false)
	withReason.Reason, withReason.ExpiresAt = "scraper, \"bad\"\nbot", now.Add(24*time.Hour)
	challenge := ban(engine.ScopeIP, "198.51.100.10", false)
	challenge.Action = engine.ActionPoW
	ex := cloudflare.BuildExport([]engine.StoredDecision{
		withReason,
		ban(engine.ScopeIP, "203.0.113.5", true), // duplicate
		ban(engine.ScopeIP, "::ffff:198.51.100.7", true),
		ban(engine.ScopePrefix, "2001:db8:1:2::/56", true),
		ban(engine.ScopeASN, "AS64512", false),
		ban(engine.ScopeASN, "64513", true),
		ban(engine.ScopeJA4, "t13d1516h2_8daaf6152771_02713d6af862", false),
		ban(engine.ScopeIP, "10.1.2.3", false),
		ban(engine.ScopeIP, "100.64.1.1", false),
		ban(engine.ScopePrefix, "198.51.0.0/16", false),
		ban(engine.ScopePrefix, "2001:db8::/32", false),
		ban(engine.ScopeIP, "173.245.48.10", false), // Cloudflare
		ban(engine.ScopeIP, "192.0.2.50", false),    // trusted proxy
		ban(engine.ScopePrefix, "::ffff:10.0.0.0/120", false),
		ban(engine.ScopePrefix, "::ffff:173.245.48.0/120", false),
		ban(engine.ScopeIP, "240.1.2.3", false),
		ban(engine.ScopeIP, "0.1.2.3", false),
		ban(engine.ScopeASN, "AS13335", false),
		expired, challenge,
	}, now, cloudflare.ExportOptions{Never: []string{"173.245.48.0/20", "192.0.2.50"}})

	var ips []string
	for _, it := range ex.Items {
		ips = append(ips, it.IP)
	}
	if got := strings.Join(ips, " "); got != "198.51.100.7 2001:db8:1::/56 203.0.113.5" {
		t.Fatalf("items = %q", got)
	}
	if c := ex.Items[2].Comment; c != "aegis manual: scraper bad bot; until 2026-12-10T12:00Z" {
		t.Fatalf("comment = %q", c)
	}
	if len(ex.ASNs) != 2 || ex.Rules[1].Expression != "ip.src.asnum in {64512 64513}" {
		t.Fatalf("asns = %v, rules = %+v", ex.ASNs, ex.Rules)
	}
	if ex.Rules[0].Expression != "ip.src in $aegis_blocklist" || ex.Rules[0].Action != "managed_challenge" {
		t.Fatalf("list rule = %+v", ex.Rules[0])
	}
	reasons := map[string]string{}
	for _, s := range ex.Skipped {
		reasons[s.Key] = s.Reason
	}
	for key, want := range map[string]string{
		"t13d1516h2_8daaf6152771_02713d6af862": "cannot match a ja4 ban",
		"10.1.2.3":                             "private",
		"100.64.1.1":                           "private",
		"198.51.0.0/16":                        "broader than /24",
		"2001:db8::/32":                        "broader than /48",
		"173.245.48.10":                        "Cloudflare's own",
		"192.0.2.50":                           "trusted proxy",
		"::ffff:10.0.0.0/120":                  "private",
		"::ffff:173.245.48.0/120":              "Cloudflare's own",
		"240.1.2.3":                            "private or special",
		"0.1.2.3":                              "private or special",
		"AS13335":                              "Cloudflare's own network",
	} {
		if !strings.Contains(reasons[key], want) {
			t.Errorf("skip %s = %q, want %q", key, reasons[key], want)
		}
	}
	if len(ex.Skipped) != 12 {
		t.Errorf("skipped = %+v (expired and challenge bans must be left out silently)", ex.Skipped)
	}
	if csv := string(ex.CSV()); csv != "198.51.100.7,aegis auto\n2001:db8:1::/56,aegis auto\n203.0.113.5,aegis manual: scraper bad bot; until 2026-12-10T12:00Z\n" {
		t.Fatalf("csv = %q", csv)
	}
}

func TestBuildExportManualOnlyLimitAndListName(t *testing.T) {
	old := ban(engine.ScopeIP, "203.0.113.1", true)
	old.CreatedAt = now.Add(-48 * time.Hour)
	decisions := []engine.StoredDecision{old, ban(engine.ScopeIP, "203.0.113.2", true), ban(engine.ScopeIP, "203.0.113.3", false)}

	ex := cloudflare.BuildExport(decisions, now, cloudflare.ExportOptions{MaxItems: 2, ListName: "honeypot_bans"})
	if ex.Truncated != 1 || len(ex.Items) != 2 || ex.Items[0].IP != "203.0.113.2" || ex.Items[1].IP != "203.0.113.3" {
		t.Fatalf("limit must keep manual first, then newest: %+v truncated=%d", ex.Items, ex.Truncated)
	}
	if ex.ListName != "honeypot_bans" || ex.Rules[0].Expression != "ip.src in $honeypot_bans" {
		t.Fatalf("list name = %q, rule = %q", ex.ListName, ex.Rules[0].Expression)
	}

	manual := cloudflare.BuildExport(decisions, now, cloudflare.ExportOptions{ManualOnly: true, ListName: "Bad-Name"})
	if len(manual.Items) != 1 || manual.Items[0].IP != "203.0.113.3" || manual.ListName != cloudflare.DefaultListName {
		t.Fatalf("manual only = %+v, list %q", manual.Items, manual.ListName)
	}
	if empty := cloudflare.BuildExport(nil, now, cloudflare.ExportOptions{}); empty.Items == nil || len(empty.Rules) != 1 {
		t.Fatalf("empty export = %+v", empty)
	}
}

func TestBuildExportManualWinsOverAutomaticForTheSameAddress(t *testing.T) {
	manual := ban(engine.ScopePrefix, "203.0.113.5/32", false)
	manual.Reason = "operator"
	ex := cloudflare.BuildExport([]engine.StoredDecision{ban(engine.ScopeIP, "203.0.113.5", true), manual}, now, cloudflare.ExportOptions{MaxItems: 1})
	if len(ex.Items) != 1 || ex.Items[0].Comment != "aegis manual: operator" || ex.Truncated != 0 {
		t.Fatalf("items = %+v truncated=%d, want the manual ban once", ex.Items, ex.Truncated)
	}
}
