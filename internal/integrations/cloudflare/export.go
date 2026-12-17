package cloudflare

import (
	"bytes"
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Export limits and defaults, from Cloudflare's custom list rules (Free plan: one list, 10,000 items).
const (
	DefaultListName  = "aegis_blocklist"
	maxExportItems   = 10_000
	minIPv4Bits      = 24 // never export a range broader than /24 (Cloudflare allows /8)
	minIPv6Bits      = 48 // or broader than /48 (Cloudflare allows /12)
	maxCommentLength = 100
	suggestedAction  = "managed_challenge"
)

var listNameRE = regexp.MustCompile(`^[a-z0-9_]{1,50}$`)

// ValidListName reports whether name is a valid Cloudflare list name.
func ValidListName(name string) bool { return listNameRE.MatchString(name) }

// ExportOptions shapes an export of Aegis bans for Cloudflare.
type ExportOptions struct {
	ListName   string   // Cloudflare list name used in the suggested rule (default aegis_blocklist)
	ManualOnly bool     // only operator bans, not Aegis's automatic ones
	Never      []string // CIDRs never exported (trusted proxies, Cloudflare's own ranges)
	MaxItems   int      // default 10,000
}

// ExportItem is one Cloudflare IP list item, in the shape of Cloudflare's list items API.
type ExportItem struct {
	IP      string `json:"ip"`
	Comment string `json:"comment,omitempty"`
}

// ExportRule is a Cloudflare custom rule the operator may add.
type ExportRule struct {
	Description string `json:"description"`
	Expression  string `json:"expression"`
	Action      string `json:"action"`
}

// ExportSkip is a ban left out of the export, and why.
type ExportSkip struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

// Export is a set of Aegis bans prepared for the operator to apply to Cloudflare themselves.
// Aegis never applies it.
type Export struct {
	GeneratedAt time.Time    `json:"generated_at"`
	ListName    string       `json:"list_name"`
	Items       []ExportItem `json:"items"`
	ASNs        []uint32     `json:"asns,omitempty"`
	Rules       []ExportRule `json:"rules"`
	Skipped     []ExportSkip `json:"skipped,omitempty"`
	Truncated   int          `json:"truncated"`
}

type candidate struct {
	item    ExportItem
	manual  bool
	created time.Time
}

// BuildExport turns stored decisions into an Export: active deny bans on IPs and ranges become list
// items, ASN bans become a rule, and everything unsafe or unusable at Cloudflare is skipped with a reason.
func BuildExport(decisions []engine.StoredDecision, now time.Time, opts ExportOptions) Export {
	opts = exportDefaults(opts)
	never := parsePrefixes(opts.Never)
	ex := Export{GeneratedAt: now.UTC(), ListName: opts.ListName, Items: []ExportItem{}}
	var cands []candidate
	for _, d := range decisions {
		if !wanted(d, now, opts) {
			continue
		}
		if d.Scope == engine.ScopeASN {
			ex.addASN(d.Key)
			continue
		}
		entry, reason := exportEntry(d, never)
		if reason != "" {
			ex.Skipped = append(ex.Skipped, ExportSkip{Key: d.Key, Reason: reason})
			continue
		}
		cands = append(cands, candidate{item: ExportItem{IP: entry, Comment: comment(d)}, manual: !d.Automated, created: d.CreatedAt})
	}
	ex.Items, ex.Truncated = pickItems(cands, opts.MaxItems)
	slices.Sort(ex.ASNs)
	ex.Rules = exportRules(ex)
	return ex
}

func exportDefaults(o ExportOptions) ExportOptions {
	if !ValidListName(o.ListName) {
		o.ListName = DefaultListName
	}
	if o.MaxItems <= 0 || o.MaxItems > maxExportItems {
		o.MaxItems = maxExportItems
	}
	return o
}

// wanted reports whether d is an active deny ban the operator asked for.
func wanted(d engine.StoredDecision, now time.Time, o ExportOptions) bool {
	active := d.ExpiresAt.IsZero() || d.ExpiresAt.After(now)
	return active && d.Action == engine.ActionDeny && (!o.ManualOnly || !d.Automated)
}

// exportEntry returns the Cloudflare list entry for an ip or prefix ban, or why it cannot be exported.
func exportEntry(d engine.StoredDecision, never []netip.Prefix) (string, string) {
	var pfx netip.Prefix
	switch d.Scope {
	case engine.ScopeIP:
		addr, err := netip.ParseAddr(d.Key)
		if err != nil || addr.Zone() != "" {
			return "", "not an IP address"
		}
		addr = addr.Unmap()
		pfx = netip.PrefixFrom(addr, addr.BitLen())
	case engine.ScopePrefix:
		p, err := netip.ParsePrefix(d.Key)
		if err != nil {
			return "", "not an IP range"
		}
		if p.Addr().Is4In6() { // ::ffff:a.b.c.d/n is the IPv4 range a.b.c.d/(n-96)
			if p.Bits() < 96 {
				return "", "IPv4-mapped range broader than all of IPv4"
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		pfx = p.Masked()
	case engine.ScopeASN, engine.ScopeJA4, engine.ScopeHeaderFP, engine.ScopeUA, engine.ScopeCountry:
		return "", "Cloudflare IP lists cannot match a " + string(d.Scope) + " ban"
	default:
		return "", "unknown ban scope " + string(d.Scope)
	}
	if reason := unsafeRange(pfx, never); reason != "" {
		return "", reason
	}
	if pfx.IsSingleIP() {
		return pfx.Addr().String(), ""
	}
	return pfx.String(), ""
}

func unsafeRange(p netip.Prefix, never []netip.Prefix) string {
	a := p.Addr()
	switch {
	case !a.IsGlobalUnicast() || a.IsPrivate() || inSpecial(a):
		return "private or special address: Cloudflare never sees it"
	case a.Is4() && p.Bits() < minIPv4Bits:
		return "range broader than /24: too wide to block at the edge"
	case a.Is6() && p.Bits() < minIPv6Bits:
		return "range broader than /48: too wide to block at the edge"
	}
	for _, n := range never {
		if n.Overlaps(p) {
			return "overlaps a trusted proxy or Cloudflare's own addresses (" + n.String() + ")"
		}
	}
	return ""
}

// specialRanges are IPv4 ranges netip still calls global unicast but no visitor comes from:
// "this network", carrier-grade NAT and the reserved class E.
var specialRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func inSpecial(a netip.Addr) bool {
	return slices.ContainsFunc(specialRanges, func(p netip.Prefix) bool { return p.Contains(a) })
}

func parsePrefixes(raw []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range raw {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	return out
}

func parseASN(key string) (uint32, bool) {
	s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(key)), "AS")
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil && n > 0
}

// cloudflareASN is Cloudflare's own network: banning it would challenge Cloudflare itself.
const cloudflareASN = 13335

func (ex *Export) addASN(key string) {
	asn, ok := parseASN(key)
	switch {
	case !ok:
		ex.Skipped = append(ex.Skipped, ExportSkip{Key: key, Reason: "not an AS number"})
	case asn == cloudflareASN:
		ex.Skipped = append(ex.Skipped, ExportSkip{Key: key, Reason: "Cloudflare's own network (AS13335)"})
	case !slices.Contains(ex.ASNs, asn):
		ex.ASNs = append(ex.ASNs, asn)
	}
}

// pickItems keeps manual bans first, then the newest, drops duplicates (keeping the first, so a
// manual ban wins over an automatic one for the same address), cuts at limit, and sorts by IP.
func pickItems(cands []candidate, limit int) ([]ExportItem, int) {
	slices.SortStableFunc(cands, func(a, b candidate) int {
		if a.manual != b.manual {
			if a.manual {
				return -1
			}
			return 1
		}
		return b.created.Compare(a.created)
	})
	seen := make(map[string]bool, len(cands))
	items := make([]ExportItem, 0, min(len(cands), limit))
	truncated := 0
	for _, c := range cands {
		switch {
		case seen[c.item.IP]:
		case len(items) == limit:
			truncated++
		default:
			items = append(items, c.item)
		}
		seen[c.item.IP] = true
	}
	slices.SortFunc(items, func(a, b ExportItem) int { return cmp.Compare(a.IP, b.IP) })
	return items, truncated
}

// comment describes a ban for the Cloudflare dashboard: who set it, why, and until when.
func comment(d engine.StoredDecision) string {
	who := "aegis manual"
	if d.Automated {
		who = "aegis auto"
	}
	c := who
	if r := strings.TrimSpace(d.Reason); r != "" {
		c += ": " + r
	}
	if !d.ExpiresAt.IsZero() {
		c += "; until " + d.ExpiresAt.UTC().Format("2006-01-02T15:04Z")
	}
	// The CSV upload format has no quoting: keep the comment to printable text without commas.
	c = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r == ',' || r == '"' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, c)), " ")
	if len(c) > maxCommentLength {
		c = strings.ToValidUTF8(c[:maxCommentLength], "")
	}
	return c
}

func exportRules(ex Export) []ExportRule {
	rules := []ExportRule{{
		Description: "Aegis bans (IP list " + ex.ListName + ")",
		Expression:  "ip.src in $" + ex.ListName,
		Action:      suggestedAction,
	}}
	if len(ex.ASNs) > 0 {
		nums := make([]string, len(ex.ASNs))
		for i, a := range ex.ASNs {
			nums[i] = strconv.FormatUint(uint64(a), 10)
		}
		rules = append(rules, ExportRule{
			Description: "Aegis network bans (ASN)",
			Expression:  "ip.src.asnum in {" + strings.Join(nums, " ") + "}",
			Action:      suggestedAction,
		})
	}
	return rules
}

// CSV renders the items in Cloudflare's IP list upload format: "<ip>,<comment>" per line, no header.
func (ex Export) CSV() []byte {
	var b bytes.Buffer
	for _, it := range ex.Items {
		b.WriteString(it.IP)
		if it.Comment != "" {
			b.WriteString("," + it.Comment)
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}
