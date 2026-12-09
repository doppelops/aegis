package feeds

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type crawlerRule struct {
	preset string
	ua     string // lowercase ASCII User-Agent token
	ranges []ipRange
	score  int
	reason string
	tags   []string // precomputed 1-element static slice for 0-alloc SignalResult
}

func newCrawlerRule(preset, uaToken string, prefixes []netip.Prefix, score int) crawlerRule {
	rs := make([]ipRange, len(prefixes))
	for i, p := range prefixes {
		rs[i] = prefixRange(p)
	}
	reason := "crawler_impersonation:" + preset
	return crawlerRule{
		preset: preset,
		ua:     uaToken,
		ranges: mergeRanges(rs),
		score:  score,
		reason: reason,
		tags:   []string{reason},
	}
}

func (c crawlerRule) result() engine.SignalResult {
	return engine.SignalResult{
		Tags:       c.tags,
		ScoreDelta: c.score,
		Reason:     c.reason,
	}
}

func containsIP(rs []ipRange, ip netip.Addr) bool {
	if len(rs) == 0 || !ip.IsValid() {
		return false
	}
	idx, _ := slices.BinarySearchFunc(rs, ip, func(r ipRange, v netip.Addr) int { return r.hi.Compare(v) })
	return idx < len(rs) && rs[idx].lo.Compare(ip) <= 0
}

// checkImpersonation returns the highest-scoring loaded crawler rule whose User-Agent token is claimed
// by ua when ip is not in that crawler's loaded IP ranges.
func (t *Table) checkImpersonation(ip netip.Addr, ua string) (crawlerRule, bool) {
	if len(t.crawlers) == 0 || ua == "" || !ip.IsValid() {
		return crawlerRule{}, false
	}
	u := ip.Unmap()
	var best crawlerRule
	var found bool
	for i := range t.crawlers {
		c := &t.crawlers[i]
		if !containsFoldASCII(ua, c.ua) || containsIP(c.ranges, u) {
			continue
		}
		if !found || c.score > best.score {
			best, found = *c, true
		}
	}
	return best, found
}

func mergeImpersonation(base engine.SignalResult, imp crawlerRule) engine.SignalResult {
	if len(base.Tags) == 0 && base.ScoreDelta == 0 && base.ShortCircuit == "" {
		return imp.result()
	}
	tags := make([]string, 0, len(base.Tags)+1)
	tags = append(tags, base.Tags...)
	tags = append(tags, imp.reason)
	reason := imp.reason
	if base.ShortCircuit != "" {
		reason = base.Reason
	}
	return engine.SignalResult{
		Tags:         tags,
		ScoreDelta:   base.ScoreDelta + imp.score,
		ShortCircuit: base.ShortCircuit,
		Reason:       reason,
	}
}

func buildCrawlerRules(remotes map[string]*remoteFeed) []crawlerRule {
	var rules []crawlerRule
	for _, rf := range remotes {
		if rf.preset == "" || rf.cfg.ImpersonationCheck != "score" || rf.cfg.ImpersonationScore <= 0 || len(rf.prefixes) == 0 {
			continue
		}
		uaMatch, ok := config.FeedPresetUAMatch(rf.preset)
		if !ok {
			continue
		}
		rules = append(rules, newCrawlerRule(rf.preset, uaMatch, rf.prefixes, rf.cfg.ImpersonationScore))
	}
	slices.SortFunc(rules, func(a, b crawlerRule) int { return cmp.Compare(a.preset, b.preset) })
	return rules
}

// containsFoldASCII reports whether s contains lowerSubstr (lowercase ASCII) using
// ASCII case-insensitive matching with zero heap allocations.
func containsFoldASCII(s, lowerSubstr string) bool {
	n := len(lowerSubstr)
	if n == 0 || len(s) < n {
		return false
	}
	first := lowerSubstr[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	for i := 0; i <= len(s)-n; i++ {
		if s[i] != first && s[i] != firstUpper {
			continue
		}
		if matchFoldSuffixASCII(s[i+1:i+n], lowerSubstr[1:]) {
			return true
		}
	}
	return false
}

func matchFoldSuffixASCII(s, lowerSubstr string) bool {
	for i := range len(lowerSubstr) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerSubstr[i] {
			return false
		}
	}
	return true
}
