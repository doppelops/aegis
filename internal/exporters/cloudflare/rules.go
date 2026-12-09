package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultMaxASNs           = 50
	defaultASNAction         = "managed_challenge"
	defaultUAEnableThreshold = 200
	defaultUAWindow          = time.Minute
	defaultUAMinHold         = 15 * time.Minute
	defaultUABaselineLevel   = "high"
	uaRingBuckets            = 60
)

type slidingCounter struct {
	buckets  [uaRingBuckets]int
	base     time.Time
	lastSlot int64
	span     time.Duration
	init     bool
}

func (c *slidingCounter) advance(now time.Time, window time.Duration) (int64, int) {
	span := max(window/uaRingBuckets, time.Second)
	active := min(max(int(window/span), 1), uaRingBuckets)
	// Anchor to base so time.Sub uses Go's monotonic clock (immune to NTP wall-clock jumps and negative slots).
	if !c.init || c.span != span || now.Sub(c.base) < 0 {
		c.buckets = [uaRingBuckets]int{}
		c.base, c.lastSlot, c.span, c.init = now, 0, span, true
		return 0, active
	}
	slot := int64(now.Sub(c.base) / span)
	if delta := slot - c.lastSlot; delta > 0 {
		clearN := min(delta, int64(uaRingBuckets))
		for i := int64(1); i <= clearN; i++ {
			c.buckets[(c.lastSlot+i)%uaRingBuckets] = 0
		}
		c.lastSlot = slot
	}
	return c.lastSlot, active
}

func (c *slidingCounter) add(now time.Time, window time.Duration) int {
	slot, active := c.advance(now, window)
	c.buckets[slot%uaRingBuckets]++
	return c.sum(slot, active)
}

func (c *slidingCounter) count(now time.Time, window time.Duration) int {
	slot, active := c.advance(now, window)
	return c.sum(slot, active)
}

func (c *slidingCounter) sum(slot int64, active int) int {
	total := 0
	for i := range active {
		if slot < int64(i) {
			break
		}
		total += c.buckets[(slot-int64(i))%uaRingBuckets]
	}
	return total
}

func sameASNTarget(a, b config.CloudflareConfig) bool {
	return a.Enabled == b.Enabled && a.APIBaseURL == b.APIBaseURL && a.DryRun == b.DryRun &&
		a.WriterEnabled == b.WriterEnabled && a.ASNRule.Enabled == b.ASNRule.Enabled &&
		a.ASNRule.ZoneID == b.ASNRule.ZoneID && a.ASNRule.RulesetID == b.ASNRule.RulesetID &&
		a.ASNRule.RuleID == b.ASNRule.RuleID
}

func sameUATarget(a, b config.CloudflareConfig) bool {
	return a.Enabled == b.Enabled && a.APIBaseURL == b.APIBaseURL && a.DryRun == b.DryRun &&
		a.WriterEnabled == b.WriterEnabled && a.UnderAttack.Enabled == b.UnderAttack.Enabled &&
		a.UnderAttack.ZoneID == b.UnderAttack.ZoneID
}

func (e *Exporter) recordAbuseSpike(now time.Time) {
	e.mu.Lock()
	if !e.cfg.Enabled || !e.cfg.UnderAttack.Enabled {
		e.mu.Unlock()
		return
	}
	win, enableAt := effectiveUAWindow(e.cfg.UnderAttack.Window), effectiveUAEnable(e.cfg.UnderAttack.EnableThreshold)
	count := e.uaCounter.add(now, win)
	shouldWake := e.cfg.WriterEnabled && !e.uaActive && count >= enableAt && (e.cfg.DryRun || !now.Before(e.uaRetry.until))
	e.mu.Unlock()
	if shouldWake {
		e.TriggerSync()
	}
}

func (e *Exporter) syncASNRule(ctx context.Context, snap syncedSnapshot, decisions []engine.StoredDecision) {
	now := e.clock.Now()
	if !snap.dryRun && e.inBackoff(&e.asnRetry, now) {
		return
	}
	action := snap.asnRule.Action
	if action == "" {
		action = defaultASNAction
	}
	asns := buildDesiredASNs(decisions, effectiveMaxASNs(snap.asnRule.MaxASNs), now)
	e.mu.Lock()
	needs := (!e.asnSyncedOnce && len(asns) > 0) ||
		(e.asnSyncedOnce && (!slices.Equal(e.lastSyncedASN, asns) || (len(asns) > 0 && e.lastASNAction != action)))
	e.mu.Unlock()
	if !needs {
		return
	}
	mode := "live"
	if snap.dryRun {
		mode = "dry_run"
	} else {
		payload := map[string]any{
			"action":      action,
			"enabled":     len(asns) > 0,
			"description": "Aegis managed ASN rule",
			"expression":  formatASNExpression(asns),
		}
		endpoint := fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s", snap.baseURL, snap.asnRule.ZoneID, snap.asnRule.RulesetID, snap.asnRule.RuleID)
		// Ruleset PATCH responses include the full parent ruleset JSON, so allow up to 2 MiB bounded read.
		if err := e.doJSONRequest(ctx, http.MethodPatch, endpoint, snap.token, "ASN rule sync", payload, maxRulesetRespBytes); err != nil {
			e.handleWriteErr(ctx, snap.gen, &e.asnRetry, err)
			return
		}
	}
	e.mu.Lock()
	if e.gen == snap.gen {
		e.lastSyncedASN, e.lastASNAction, e.asnSyncedOnce = slices.Clone(asns), action, true
		e.asnRetry.reset()
	}
	e.mu.Unlock()
	if e.onAction != nil {
		e.onAction(ActionASNRuleSync, mode)
	}
}

func buildDesiredASNs(decisions []engine.StoredDecision, maxASNs int, now time.Time) []uint32 {
	seen := make(map[uint32]struct{}, min(maxASNs, 16))
	out := make([]uint32, 0, min(maxASNs, 16))
	for _, d := range decisions {
		asn, ok := parseManualASN(d, now)
		if !ok {
			continue
		}
		if _, dup := seen[asn]; !dup {
			seen[asn] = struct{}{}
			out = append(out, asn)
		}
	}
	slices.Sort(out)
	if len(out) > maxASNs {
		out = out[:maxASNs]
	}
	return out
}

func parseManualASN(d engine.StoredDecision, now time.Time) (uint32, bool) {
	if d.Automated || d.Action != engine.ActionDeny || d.Scope != engine.ScopeASN {
		return 0, false
	}
	if !d.ExpiresAt.IsZero() && !now.Before(d.ExpiresAt) {
		return 0, false
	}
	raw := strings.TrimSpace(d.Key)
	if len(raw) > 2 && strings.EqualFold(raw[:2], "AS") {
		raw = raw[2:]
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint32(v), true
}

func formatASNExpression(asns []uint32) string {
	if len(asns) == 0 {
		return "(ip.src.asnum in {0})"
	}
	var sb strings.Builder
	sb.WriteString("(ip.src.asnum in {")
	for i, asn := range asns {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(strconv.FormatUint(uint64(asn), 10))
	}
	sb.WriteString("})")
	return sb.String()
}

func (e *Exporter) syncUnderAttack(ctx context.Context, snap syncedSnapshot) {
	now := e.clock.Now()
	if !snap.dryRun && e.inBackoff(&e.uaRetry, now) {
		return
	}
	ua := snap.underAttack
	win, enableAt := effectiveUAWindow(ua.Window), effectiveUAEnable(ua.EnableThreshold)
	disableAt, minHold := effectiveUADisable(ua.DisableThreshold, enableAt), effectiveUAMinHold(ua.MinHold)
	baseline := ua.BaselineSecurityLevel
	if baseline == "" {
		baseline = defaultUABaselineLevel
	}

	e.mu.Lock()
	count := e.uaCounter.count(now, win)
	active, activatedAt := e.uaActive, e.uaActivatedAt
	e.mu.Unlock()

	var targetLevel, actionLabel string
	var nextActive bool
	switch {
	case !active && count >= enableAt:
		targetLevel, actionLabel, nextActive = "under_attack", ActionUnderAttackOn, true
	case active && !now.Before(activatedAt.Add(minHold)) && count <= disableAt:
		targetLevel, actionLabel, nextActive = baseline, ActionUnderAttackOff, false
	default:
		return
	}

	mode := "live"
	if snap.dryRun {
		mode = "dry_run"
	} else {
		endpoint := fmt.Sprintf("%s/zones/%s/settings/security_level", snap.baseURL, ua.ZoneID)
		if err := e.doJSONRequest(ctx, http.MethodPatch, endpoint, snap.token, "under_attack update", map[string]string{"value": targetLevel}, maxAPIRespBytes); err != nil {
			e.handleWriteErr(ctx, snap.gen, &e.uaRetry, err)
			return
		}
	}
	e.mu.Lock()
	if e.gen == snap.gen {
		e.uaActive = nextActive
		e.uaRetry.reset()
		if nextActive {
			e.uaActivatedAt = now
		} else {
			e.uaActivatedAt = time.Time{}
		}
	}
	e.mu.Unlock()
	if e.onAction != nil {
		e.onAction(actionLabel, mode)
	}
}

func effectiveMaxASNs(n int) int {
	if n > 0 {
		return n
	}
	return defaultMaxASNs
}

func effectiveUAWindow(d config.Duration) time.Duration {
	if d > 0 {
		return d.Duration()
	}
	return defaultUAWindow
}

func effectiveUAEnable(n int) int {
	if n > 0 {
		return n
	}
	return defaultUAEnableThreshold
}

// effectiveUADisable treats 0 as a literal zero-event disable threshold (YAML defaults come from config.Default).
func effectiveUADisable(n, enableAt int) int {
	if n >= 0 && n < enableAt {
		return n
	}
	return max(enableAt-1, 0)
}

func effectiveUAMinHold(d config.Duration) time.Duration {
	if d > 0 {
		return d.Duration()
	}
	return defaultUAMinHold
}
