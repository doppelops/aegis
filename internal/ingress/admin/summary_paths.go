package admin

import (
	"cmp"
	"math"
	"slices"
	"strings"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	// maxChildrenPerPathPrefix is how many distinct static two-segment paths (like /out/fare) a
	// first segment keeps before collapsing all subpaths under /prefix/*.
	maxChildrenPerPathPrefix = 3
	// maxStaticSegmentLen treats longer second path segments (UUIDs, long slugs) as dynamic.
	maxStaticSegmentLen = 24
	// softChallengeScoreMax caps challenge scores considered "soft" when combined with browser
	// navigation signals; higher scores reflect stronger multi-signal or hard-mismatch evidence.
	softChallengeScoreMax = 60
)

type pathSummary struct {
	Path          string `json:"path"`
	Allowed       int64  `json:"allowed"`
	Challenged    int64  `json:"challenged"`
	Blocked       int64  `json:"blocked"`
	TopReason     string `json:"top_reason,omitempty"`
	HumanRiskHits int64  `json:"human_risk_hits,omitzero"`
}

type pathTraffic struct {
	allowed       float64
	challenged    int64
	blocked       int64
	humanRiskHits int64
	reasons       map[string]int64
}

func (p *pathTraffic) addReason(reason string) {
	if reason == "" {
		return
	}
	if p.reasons == nil {
		p.reasons = map[string]int64{}
	}
	p.reasons[reason]++
}

func (p *pathTraffic) mergeFrom(other *pathTraffic) {
	p.allowed += other.allowed
	p.challenged += other.challenged
	p.blocked += other.blocked
	p.humanRiskHits += other.humanRiskHits
	for reason, count := range other.reasons {
		if p.reasons == nil {
			p.reasons = map[string]int64{}
		}
		p.reasons[reason] += count
	}
}

func (p *pathTraffic) topReason() string {
	var best string
	var bestN int64
	for reason, n := range p.reasons {
		if n > bestN || (n == bestN && (best == "" || reason < best)) {
			best, bestN = reason, n
		}
	}
	return best
}

// pathTracker aggregates visit counts by path prefix, rolling high-cardinality or deep URLs into
// /segment/* automatically so no per-site configuration is required.
type pathTracker struct {
	buckets   map[string]*pathTraffic
	children  map[string][]string
	collapsed map[string]bool
}

func newPathTracker() *pathTracker {
	return &pathTracker{
		buckets:   map[string]*pathTraffic{},
		children:  map[string][]string{},
		collapsed: map[string]bool{},
	}
}

func (t *pathTracker) add(ev engine.Event, weight float64, blocked, challenged int64) {
	key, parent, wildcard := classifySummaryPath(ev.Path)
	if key == "" {
		return
	}
	key = t.resolveKey(key, parent, wildcard)
	pt := t.bucket(key)
	if ev.Kind == engine.EventRequestAllowed {
		pt.allowed += weight
		return
	}
	pt.blocked += blocked
	pt.challenged += challenged
	pt.addReason(summaryStopReason(ev))
	if isHumanRiskHit(ev) {
		pt.humanRiskHits++
	}
}

func (t *pathTracker) resolveKey(key, parent string, wildcard bool) string {
	if parent == "" {
		return key
	}
	if t.collapsed[parent] {
		return parent + "/*"
	}
	if wildcard {
		return t.collapse(parent)
	}
	if t.buckets[key] != nil {
		return key
	}
	if len(t.children[parent]) >= maxChildrenPerPathPrefix {
		return t.collapse(parent)
	}
	t.children[parent] = append(t.children[parent], key)
	return key
}

func (t *pathTracker) collapse(parent string) string {
	wild := parent + "/*"
	dst := t.bucket(wild)
	for _, child := range t.children[parent] {
		if existing := t.buckets[child]; existing != nil {
			dst.mergeFrom(existing)
			delete(t.buckets, child)
		}
	}
	delete(t.children, parent)
	t.collapsed[parent] = true
	return wild
}

func (t *pathTracker) bucket(key string) *pathTraffic {
	pt := t.buckets[key]
	if pt == nil {
		pt = &pathTraffic{}
		t.buckets[key] = pt
	}
	return pt
}

func (t *pathTracker) top() []pathSummary {
	rows := make([]pathSummary, 0, len(t.buckets))
	for path, pt := range t.buckets {
		if pt.blocked+pt.challenged == 0 {
			continue
		}
		rows = append(rows, pathSummary{
			Path:          path,
			Allowed:       int64(math.Round(pt.allowed)),
			Challenged:    pt.challenged,
			Blocked:       pt.blocked,
			TopReason:     pt.topReason(),
			HumanRiskHits: pt.humanRiskHits,
		})
	}
	slices.SortFunc(rows, func(x, y pathSummary) int {
		xRisk := x.HumanRiskHits > 0
		yRisk := y.HumanRiskHits > 0
		if xRisk != yRisk {
			if xRisk {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(y.HumanRiskHits, x.HumanRiskHits),
			cmp.Compare(y.Blocked+y.Challenged, x.Blocked+x.Challenged),
			cmp.Compare(y.Allowed, x.Allowed),
			strings.Compare(x.Path, y.Path),
		)
	})
	return rows[:min(len(rows), maxSummaryRows)]
}

func classifySummaryPath(raw string) (key, parent string, wildcard bool) {
	path, _, _ := strings.Cut(strings.TrimSpace(raw), "?")
	if path == "" {
		return "", "", false
	}
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return "/", "", false
	}
	seg0, rest, hasRest := strings.Cut(trimmed, "/")
	if !hasRest {
		return "/" + seg0, "", false
	}
	parent = "/" + seg0
	seg1, _, hasThird := strings.Cut(rest, "/")
	if hasThird || looksDynamicSegment(seg1) {
		return parent + "/*", parent, true
	}
	return parent + "/" + seg1, parent, false
}

func looksDynamicSegment(seg string) bool {
	if seg == "" || len(seg) > maxStaticSegmentLen {
		return true
	}
	for i := range len(seg) {
		c := seg[i]
		if (c >= '0' && c <= '9') || c == '%' || c == '=' || c == '@' {
			return true
		}
	}
	return false
}

// summaryStopReason picks the most informative trigger for a stopped event: specific reasons stay
// as-is, while generic score-threshold reasons prefer the first signal tag that fired.
func summaryStopReason(ev engine.Event) string {
	switch ev.Reason {
	case "", "score-pow", "score-metarefresh", "score-deny":
		for _, tag := range ev.Tags {
			if !isInformationalTag(tag) {
				return tag
			}
		}
	}
	return ev.Reason
}

func isInformationalTag(tag string) bool {
	return strings.HasPrefix(tag, "feed:safelist") || strings.HasPrefix(tag, "crawler_verified:")
}

// isHumanRiskHit flags site-agnostic false-positive candidates: enforced stops of non-datacenter,
// browser-like visits without hard bot proof where the request was state-changing, carried a
// session/pass, or was a browser navigation hit by a soft/burst trigger.
func isHumanRiskHit(ev engine.Event) bool {
	if ev.Datacenter || ev.EntityKind == engine.EntityCluster {
		return false
	}
	if ev.Traffic != "" && ev.Traffic != "browser" {
		return false
	}
	if hasHardBotProof(ev) {
		return false
	}
	if isStateChangingMethod(ev.Method) || ev.PassTier != "" || hasCookieHeaderFP(ev.HeaderFP) {
		return true
	}
	return isBrowserNav(ev) && isSoftOrBurstStop(ev)
}

func hasHardBotProof(ev engine.Event) bool {
	if matchesHardBotToken(ev.Reason) {
		return true
	}
	return slices.ContainsFunc(ev.Tags, matchesHardBotToken)
}

// matchesHardBotToken reports whether a reason or signal tag carries deterministic bot proof
// (built-in hard checks, explicit operator decisions, or any detector following the generic
// ":proven" suffix convention). Operator policy rules ("policy:<id>") are intentionally NOT
// excluded here so a misconfigured rule blocking real browsers still surfaces as human risk.
func matchesHardBotToken(s string) bool {
	if s == "" {
		return false
	}
	for _, prefix := range []string{
		"waf:", "trap:", "honeypot:", "robots:", "crawler_impersonation:",
		"feed:blocklist", "feed:challengelist", "decision:", "console:", "replay",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return strings.Contains(s, "impersonation") || strings.HasSuffix(s, ":proven")
}

func isStateChangingMethod(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func hasCookieHeaderFP(fp string) bool {
	return len(fp) >= 5 && (fp[4] == 'c' || fp[4] == 'C')
}

func isBrowserNav(ev engine.Event) bool {
	return ev.SecFetchMode == "navigate" || ev.SecFetchSite == "same-origin" || ev.SecFetchSite == "cross-site"
}

func isSoftOrBurstStop(ev engine.Event) bool {
	if ev.Action == engine.ActionMetaRefresh {
		return true
	}
	if strings.HasPrefix(ev.Reason, "behavior:") || slices.ContainsFunc(ev.Tags, func(t string) bool {
		return strings.HasPrefix(t, "behavior:")
	}) {
		return true
	}
	return ev.Kind == engine.EventChallengeIssued && ev.Score > 0 && ev.Score < softChallengeScoreMax
}
