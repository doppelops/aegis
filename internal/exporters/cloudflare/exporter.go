// Package cloudflare exports high-confidence Aegis bans to Cloudflare edge Custom IP Lists off the hot path (ADR-0009).
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	// ActionIPListSync is the bounded metric action label for Custom IP List reconciliations.
	ActionIPListSync = "ip_list_sync"
	// ActionASNRuleSync is the bounded metric action label for Aegis-owned ASN WAF rule updates.
	ActionASNRuleSync = "asn_rule_sync"
	// ActionUnderAttackOn is the bounded metric action label when Under Attack is enabled.
	ActionUnderAttackOn = "under_attack_on"
	// ActionUnderAttackOff is the bounded metric action label when baseline security_level is restored.
	ActionUnderAttackOff = "under_attack_off"

	defaultAPIBaseURL        = "https://api.cloudflare.com/client/v4"
	defaultMaxItems          = 1000
	defaultItemTTL           = time.Hour
	defaultReconcileInterval = 30 * time.Second
	defaultHTTPTimeout       = 15 * time.Second
	baseRetryBackoff         = 5 * time.Second
	maxRetryBackoff          = 5 * time.Minute
	maxAPIRespBytes          = 64 << 10
	maxRulesetRespBytes      = 2 << 20
	exporterUserAgent        = "aegis/0.3"
)

var _ engine.EventSink = (*Exporter)(nil)

// Options configures clock injection, HTTP client, store reader, and observability callbacks for Exporter.
type Options struct {
	Clock      engine.Clock
	HTTPClient *http.Client
	Store      engine.StateStore
	OnAction   func(action, mode string)
	OnError    func(err error)
}

type syncedSnapshot struct {
	gen                               uint64
	enabled, dryRun, writer           bool
	baseURL, accountID, listID, token string
	maxItems                          int
	asnRule                           config.CloudflareASNRuleConfig
	underAttack                       config.CloudflareUnderAttackConfig
}

type retryState struct {
	streak int
	until  time.Time
}

func (r *retryState) reset() { r.streak, r.until = 0, time.Time{} }

func (r *retryState) fail(now time.Time) {
	r.streak++
	r.until = now.Add(min(baseRetryBackoff<<min(r.streak-1, 6), maxRetryBackoff))
}

// Exporter consumes high-confidence EventBus events without blocking and reconciles a Cloudflare Custom IP List.
type Exporter struct {
	clock    engine.Clock
	client   *http.Client
	onAction func(action, mode string)
	onError  func(err error)

	mu            sync.Mutex
	gen           uint64
	cfg           config.CloudflareConfig
	token         string
	store         engine.StateStore
	auto          map[string]time.Time
	lastPrune     time.Time
	lastSynced    []string
	syncedOnce    bool
	lastSyncedASN []uint32
	lastASNAction string
	asnSyncedOnce bool
	uaCounter     slidingCounter
	uaActive      bool
	uaActivatedAt time.Time
	ipRetry       retryState
	asnRetry      retryState
	uaRetry       retryState
	wakeCh        chan struct{}
	loopCancel    context.CancelFunc
	stopped       atomic.Bool
	startOnce     sync.Once
	stopOnce      sync.Once
	wg            sync.WaitGroup
}

// New constructs a Cloudflare Exporter, validating cfg and resolving API token secrets without network I/O.
func New(cfg config.CloudflareConfig, opts Options) (*Exporter, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	e := &Exporter{
		clock: opts.Clock, client: newHTTPClient(opts.HTTPClient), store: opts.Store,
		onAction: opts.OnAction, onError: opts.OnError,
		auto: make(map[string]time.Time), wakeCh: make(chan struct{}, 1),
	}
	commit, err := e.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return e, nil
}

// Name returns the EventSink identifier.
func (*Exporter) Name() string { return "cloudflare" }

// SetStore attaches the active StateStore so reconciliation includes explicit manual bans.
func (e *Exporter) SetStore(store engine.StateStore) {
	e.mu.Lock()
	e.store = store
	e.mu.Unlock()
}

// TriggerSync requests an asynchronous reconciliation pass without blocking.
func (e *Exporter) TriggerSync() {
	if e == nil || e.stopped.Load() {
		return
	}
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

// ClearKey removes an unbanned IP or prefix from the automated token.replayed ledger immediately.
func (e *Exporter) ClearKey(scope engine.Scope, key string) {
	entry, ok := normalizeScopeEntry(scope, key)
	if !ok {
		return
	}
	e.mu.Lock()
	delete(e.auto, entry)
	e.mu.Unlock()
}

// PrepareReload validates cfg and resolves the Cloudflare API token off-thread, returning an atomic commit hook.
func (e *Exporter) PrepareReload(cfg config.CloudflareConfig) (func(), error) {
	if err := config.ValidateCloudflare(cfg); err != nil {
		return nil, err
	}
	var token string
	if cfg.Enabled && !cfg.DryRun && cfg.WriterEnabled {
		var err error
		if token, err = loadToken(cfg.APITokenEnv, cfg.APITokenFile); err != nil {
			return nil, err
		}
	}
	return func() { e.commitReload(cfg, token) }, nil
}

func (e *Exporter) commitReload(cfg config.CloudflareConfig, token string) {
	e.mu.Lock()
	targetChanged, tokenChanged := !sameTarget(e.cfg, cfg), e.token != token
	asnChanged, uaChanged := !sameASNTarget(e.cfg, cfg), !sameUATarget(e.cfg, cfg)
	e.cfg, e.token = cfg, token
	if targetChanged {
		e.lastSynced, e.syncedOnce = nil, false
		e.ipRetry.reset()
	}
	if asnChanged {
		e.lastSyncedASN, e.lastASNAction, e.asnSyncedOnce = nil, "", false
		e.asnRetry.reset()
	}
	if uaChanged {
		e.uaCounter, e.uaActive, e.uaActivatedAt = slidingCounter{}, false, time.Time{}
		e.uaRetry.reset()
	}
	if targetChanged || asnChanged || uaChanged || tokenChanged {
		e.gen++
		if tokenChanged {
			e.ipRetry.reset()
			e.asnRetry.reset()
			e.uaRetry.reset()
		}
	}
	if !cfg.Enabled {
		clear(e.auto)
	}
	e.mu.Unlock()
	if cfg.Enabled {
		e.TriggerSync()
	}
}

func sameTarget(a, b config.CloudflareConfig) bool {
	return a.Enabled == b.Enabled && a.APIBaseURL == b.APIBaseURL && a.AccountID == b.AccountID &&
		a.ListID == b.ListID && a.DryRun == b.DryRun && a.WriterEnabled == b.WriterEnabled
}

// Handle consumes high-confidence ModeEnforce events in O(1) without network I/O (ADR-0009).
func (e *Exporter) Handle(_ context.Context, ev engine.Event) error {
	if e.stopped.Load() || ev.Mode != engine.ModeEnforce {
		return nil
	}
	now := e.clock.Now()
	if ev.Kind == engine.EventChallengeFailed {
		if ev.Reason != "nonce-cache-full" && ev.Reason != "issue-error" {
			e.recordAbuseSpike(now)
		}
		return nil
	}
	if ev.Kind != engine.EventTokenReplayed {
		return nil
	}
	e.recordAbuseSpike(now)
	if entry, ok := normalizeEventTarget(ev.ClientIP, ev.Prefix); ok {
		e.recordAutoEntry(entry, now)
	}
	return nil
}

func (e *Exporter) recordAutoEntry(entry string, now time.Time) {
	e.mu.Lock()
	if !e.cfg.Enabled {
		e.mu.Unlock()
		return
	}
	maxItems, ttl := effectiveMaxItems(e.cfg.MaxItems), effectiveItemTTL(e.cfg.ItemTTL)
	oldExp, exists := e.auto[entry]
	if !exists && len(e.auto) >= maxItems {
		if now.Sub(e.lastPrune) >= time.Second {
			e.lastPrune = now
			pruneExpiredLocked(e.auto, now)
		}
		if len(e.auto) >= maxItems {
			e.mu.Unlock()
			return
		}
	}
	e.auto[entry] = now.Add(ttl)
	e.mu.Unlock()
	if !exists || !now.Before(oldExp) {
		e.TriggerSync()
	}
}

// Start launches the background Cloudflare reconciliation worker and returns Stop, canceling in-flight HTTP calls.
func (e *Exporter) Start(ctx context.Context) func() {
	e.startOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		e.loopCancel = cancel
		e.wg.Go(func() { e.runLoop(loopCtx) })
	})
	return func() {
		e.stopOnce.Do(func() {
			e.stopped.Store(true)
			if e.loopCancel != nil {
				e.loopCancel()
			}
		})
		e.wg.Wait()
	}
}

func (e *Exporter) runLoop(ctx context.Context) {
	e.Reconcile(ctx)
	for {
		interval := e.reconcileInterval()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			e.Reconcile(ctx)
		case <-e.wakeCh:
			timer.Stop()
			e.Reconcile(ctx)
		}
	}
}

func (e *Exporter) reconcileInterval() time.Duration {
	e.mu.Lock()
	d := e.cfg.ReconcileInterval.Duration()
	e.mu.Unlock()
	if d <= 0 {
		return defaultReconcileInterval
	}
	return d
}

// Reconcile performs one bounded pass syncing Custom IP List, optional ASN WAF rule, and Under Attack hysteresis independently.
func (e *Exporter) Reconcile(ctx context.Context) {
	snap, store := e.snapshot()
	if !snap.enabled || !snap.writer || ctx.Err() != nil {
		return
	}
	// Under Attack hysteresis does not depend on StateStore or IP/ASN list writes; evaluate independently.
	if snap.underAttack.Enabled {
		e.syncUnderAttack(ctx, snap)
	}
	if ctx.Err() != nil {
		return
	}
	decisions, err := listDecisions(ctx, store)
	if err != nil {
		if ctx.Err() == nil && e.onError != nil {
			e.onError(err)
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	e.syncIPList(ctx, snap, decisions)
	if snap.asnRule.Enabled && ctx.Err() == nil {
		e.syncASNRule(ctx, snap, decisions)
	}
}

func (e *Exporter) syncIPList(ctx context.Context, snap syncedSnapshot, decisions []engine.StoredDecision) {
	now := e.clock.Now()
	if !snap.dryRun && e.inBackoff(&e.ipRetry, now) {
		return
	}
	desired := e.buildDesiredList(decisions, snap.maxItems, now)
	if !e.needsSync(desired) {
		return
	}
	mode := "live"
	if snap.dryRun {
		mode = "dry_run"
	} else if err := e.putIPList(ctx, snap, desired); err != nil {
		e.handleWriteErr(ctx, snap.gen, &e.ipRetry, err)
		return
	}
	e.markSynced(snap.gen, desired)
	if e.onAction != nil {
		e.onAction(ActionIPListSync, mode)
	}
}

func (e *Exporter) inBackoff(r *retryState, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return now.Before(r.until)
}

func listDecisions(ctx context.Context, store engine.StateStore) ([]engine.StoredDecision, error) {
	if store == nil {
		return nil, nil
	}
	decisions, err := store.ListDecisions(ctx)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: list decisions: %w", err)
	}
	return decisions, nil
}

func (e *Exporter) needsSync(desired []string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return (!e.syncedOnce && len(desired) > 0) || (e.syncedOnce && !slices.Equal(e.lastSynced, desired))
}

func (e *Exporter) handleWriteErr(ctx context.Context, gen uint64, r *retryState, err error) {
	if ctx.Err() == nil {
		now := e.clock.Now()
		e.mu.Lock()
		if e.gen == gen {
			r.fail(now)
		}
		e.mu.Unlock()
		if e.onError != nil {
			e.onError(err)
		}
	}
}

func (e *Exporter) snapshot() (syncedSnapshot, engine.StateStore) {
	e.mu.Lock()
	defer e.mu.Unlock()
	baseURL := e.cfg.APIBaseURL
	if baseURL == "" {
		baseURL = defaultAPIBaseURL
	}
	return syncedSnapshot{
		gen: e.gen, enabled: e.cfg.Enabled, dryRun: e.cfg.DryRun, writer: e.cfg.WriterEnabled,
		baseURL: strings.TrimRight(baseURL, "/"), accountID: e.cfg.AccountID, listID: e.cfg.ListID,
		token: e.token, maxItems: effectiveMaxItems(e.cfg.MaxItems),
		asnRule: e.cfg.ASNRule, underAttack: e.cfg.UnderAttack,
	}, e.store
}

func (e *Exporter) buildDesiredList(decisions []engine.StoredDecision, maxItems int, now time.Time) []string {
	seen := make(map[string]struct{}, min(maxItems, 64))
	desired := make([]string, 0, min(maxItems, 64))
	// 1. Explicit manual operator bans take priority over automated entries.
	for _, d := range decisions {
		if entry, ok := manualDecisionEntry(d, now); ok {
			desired = appendUnique(desired, seen, entry, maxItems)
		}
	}
	// 2. Non-expired automated token.replayed entries fill remaining capacity.
	e.mu.Lock()
	pruneExpiredLocked(e.auto, now)
	autoKeys := slices.Sorted(maps.Keys(e.auto))
	e.mu.Unlock()
	for _, k := range autoKeys {
		desired = appendUnique(desired, seen, k, maxItems)
	}
	slices.Sort(desired)
	return desired
}

func appendUnique(dst []string, seen map[string]struct{}, entry string, maxItems int) []string {
	if len(dst) >= maxItems {
		return dst
	}
	if _, dup := seen[entry]; dup {
		return dst
	}
	seen[entry] = struct{}{}
	return append(dst, entry)
}

func (e *Exporter) markSynced(gen uint64, desired []string) {
	e.mu.Lock()
	if e.gen == gen {
		e.lastSynced, e.syncedOnce = slices.Clone(desired), true
		e.ipRetry.reset()
	}
	e.mu.Unlock()
}

func (e *Exporter) putIPList(ctx context.Context, snap syncedSnapshot, items []string) error {
	payload := make([]map[string]string, len(items))
	for i, ip := range items {
		payload[i] = map[string]string{"ip": ip, "comment": "aegis"}
	}
	endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items", snap.baseURL, snap.accountID, snap.listID)
	return e.doJSONRequest(ctx, http.MethodPut, endpoint, snap.token, "IP list sync", payload, maxAPIRespBytes)
}

func (e *Exporter) doJSONRequest(ctx context.Context, method, endpoint, token, op string, payload any, maxResp int64) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("cloudflare: marshal %s failed", op)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("cloudflare: build %s request failed", op)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", exporterUserAgent)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := e.client.Do(req)
	if err != nil {
		return redactURLErr(op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("cloudflare: %s returned HTTP %d", op, resp.StatusCode)
	}
	return parseAPIResponseLimit(resp.Body, maxResp)
}

// ParseAPIResponse validates a bounded (64 KiB) Cloudflare API v4 JSON response envelope (requiring success: true).
func ParseAPIResponse(r io.Reader) error {
	return parseAPIResponseLimit(r, maxAPIRespBytes)
}

func parseAPIResponseLimit(r io.Reader, limit int64) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return errors.New("cloudflare: invalid API response size")
	}
	var env struct {
		Success bool `json:"success"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&env); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("cloudflare: malformed API response")
	}
	if !env.Success {
		return errors.New("cloudflare: API reported success=false")
	}
	return nil
}

func manualDecisionEntry(d engine.StoredDecision, now time.Time) (string, bool) {
	if d.Automated || d.Action != engine.ActionDeny || (!d.ExpiresAt.IsZero() && !now.Before(d.ExpiresAt)) {
		return "", false
	}
	return normalizeScopeEntry(d.Scope, d.Key)
}

func normalizeScopeEntry(scope engine.Scope, key string) (string, bool) {
	switch scope {
	case engine.ScopeIP:
		if ip, err := netip.ParseAddr(key); err == nil {
			return normalizeEventTarget(ip, netip.Prefix{})
		}
	case engine.ScopePrefix:
		if pfx, err := netip.ParsePrefix(key); err == nil {
			return normalizePrefix(pfx)
		}
	case engine.ScopeASN, engine.ScopeJA4:
	}
	return "", false
}

func normalizeEventTarget(ip netip.Addr, pfx netip.Prefix) (string, bool) {
	if !ip.IsValid() || ip.Zone() != "" {
		return "", false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String(), true
	}
	if pfx.IsValid() && pfx.Addr().Is6() && !pfx.Addr().Is4In6() && pfx.Addr().Zone() == "" && pfx.Bits() >= 16 && pfx.Bits() <= 64 && pfx.Contains(ip) {
		return pfx.Masked().String(), true
	}
	return netip.PrefixFrom(ip, 64).Masked().String(), true
}

func normalizePrefix(pfx netip.Prefix) (string, bool) {
	if !pfx.IsValid() || pfx.Addr().Zone() != "" {
		return "", false
	}
	addr, bits := pfx.Addr().Unmap(), pfx.Bits()
	if addr.Is4() {
		if pfx.Addr().Is4In6() {
			bits -= 96
		}
		if bits < 8 || bits > 32 {
			return "", false
		}
		if bits == 32 {
			return addr.String(), true
		}
		return netip.PrefixFrom(addr, bits).Masked().String(), true
	}
	if bits < 16 || bits > 128 {
		return "", false
	}
	// Cloudflare IP Lists accept IPv6 CIDRs /64 or broader; clamp /65..128 to /64 (also matches THREAT_MODEL).
	return netip.PrefixFrom(addr, min(bits, 64)).Masked().String(), true
}

func pruneExpiredLocked(m map[string]time.Time, now time.Time) {
	maps.DeleteFunc(m, func(_ string, exp time.Time) bool { return !now.Before(exp) })
}

func effectiveMaxItems(n int) int {
	if n > 0 {
		return n
	}
	return defaultMaxItems
}

func effectiveItemTTL(d config.Duration) time.Duration {
	if d > 0 {
		return d.Duration()
	}
	return defaultItemTTL
}

func loadToken(envName, filePath string) (string, error) {
	raw, err := config.ResolveSecret(envName, filePath)
	if err != nil {
		return "", fmt.Errorf("cloudflare: %w", err)
	}
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return "", errors.New("cloudflare: API token must be non-empty printable ASCII without spaces")
	}
	return s, nil
}

func redactURLErr(op string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("cloudflare: %s: %w", op, ue.Err)
	}
	return fmt.Errorf("cloudflare: %s failed", op)
}

func newHTTPClient(base *http.Client) *http.Client {
	c := &http.Client{
		Timeout: defaultHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never forward Cloudflare API Bearer tokens across HTTP redirects.
			return errors.New("cloudflare: redirects are not allowed")
		},
	}
	if base != nil {
		c.Transport = base.Transport
		if base.Timeout > 0 {
			c.Timeout = base.Timeout
		}
	}
	return c
}
