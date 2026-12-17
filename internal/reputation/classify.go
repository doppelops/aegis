// Package reputation notes the clients that prove themselves bad here, from Aegis's events: trap
// hits, bots a challenge proved (":proven"), WAF and fake-crawler blocks, automated bans and router
// drops. It keeps a bounded, in-memory ledger of addresses (IPv4, or IPv6 /56) and networks (ASNs)
// only: never URLs, headers, user agents or cookies. Plugins read it through engine.ReputationReader.
package reputation

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/doppelops/aegis/pkg/engine"
)

// category is the kind of evidence a sighting is.
type category uint8

// The categories, as engine.Evidence* names them.
const (
	catTrap category = iota
	catProven
	catImpersonation
	catWAF
	catBan
	catRouterDrop
	nCategories
)

var categories = [nCategories]struct {
	name   string
	weight int // in an address's score
}{
	{engine.EvidenceTrap, 40}, {engine.EvidenceProven, 50}, {engine.EvidenceImpersonation, 30},
	{engine.EvidenceWAF, 15}, {engine.EvidenceBan, 20}, {engine.EvidenceRouterDrop, 5},
}

// independent is the evidence that may be shared on its own. A WAF block needs a second hit (rules
// misfire on real people); a ban may follow from reputation itself; a router drop can be forged.
const independent = 1<<catTrap | 1<<catProven | 1<<catImpersonation

// hubCats is the evidence a hub may ever see: the independent kinds and WAF blocks.
const hubCats = independent | 1<<catWAF

// autoBanTag marks a request refused by an automated ban (internal/store).
const autoBanTag = "store:auto-deny"

// classify says what ev is evidence of; ok is false when it is none. Watch-only, verified and
// safelisted traffic never is, nor are operator policy rules and manual bans: they say what one site
// wants, not what a client is.
func classify(ev *engine.Event) (c category, ok bool) {
	if ev.Verified || ev.Mode == engine.ModeShadow || slices.ContainsFunc(ev.Tags, vouched) {
		return 0, false
	}
	switch ev.Kind {
	case engine.EventFirewallDrop:
		return catRouterDrop, true
	case engine.EventChallengeFailed:
		return catProven, strings.HasSuffix(ev.Reason, ":proven")
	case engine.EventRequestDenied:
		return denied(ev)
	case engine.EventRequestAllowed, engine.EventChallengeIssued, engine.EventChallengeSolved, engine.EventTokenBindingMismatch,
		engine.EventTokenReplayed, engine.EventVerifyProbe: // no proof on their own
	}
	return 0, false
}

func denied(ev *engine.Event) (category, bool) {
	r := ev.Reason
	switch {
	case strings.HasPrefix(r, "trap:"), strings.HasPrefix(r, "honeypot:"):
		return catTrap, true // a trap hit, or a later request under the ban it caused
	case strings.Contains(r, "crawler_impersonation:"):
		return catImpersonation, true
	case strings.HasPrefix(r, "waf:"):
		return catWAF, true
	case strings.HasSuffix(r, ":proven"):
		return catProven, true
	case slices.Contains(ev.Tags, autoBanTag):
		return catBan, true
	}
	return 0, false
}

func vouched(tag string) bool {
	return tag == "feed:safelist" || strings.HasPrefix(tag, engine.CrawlerVerifiedTagPrefix)
}

// keyOf is the client an entry stands for: the IPv4 address, or the IPv6 /56 (one home or device,
// however often it rotates its address).
func keyOf(a netip.Addr) (netip.Prefix, bool) {
	a = a.Unmap().WithZone("")
	bits := 32
	if a.Is6() {
		bits = 56
	}
	p, err := a.Prefix(bits)
	return p, err == nil
}

// groupOf is the network the proxy check counts by: the IPv4 /24, or the IPv6 /56.
func groupOf(key netip.Prefix) netip.Prefix {
	if key.Addr().Is4() {
		p, _ := key.Addr().Prefix(24)
		return p
	}
	return key
}
