// Package crowdsec exports high-confidence Aegis challenge-abuse alerts to CrowdSec LAPI off the hot path.
package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// Bounded CrowdSec alert scenario names emitted by Aegis.
const (
	ScenarioChallengeFailed = "aegis/challenge-failed"
	ScenarioTokenReplayed   = "aegis/token-replayed" //nolint:gosec // CrowdSec scenario identifier, not a credential
)

const (
	defaultAlertThreshold = 5
	defaultAlertWindow    = 5 * time.Minute
	defaultDecisionTTL    = time.Hour
	defaultHTTPTimeout    = 15 * time.Second
	alertQueueCap         = 256
	maxTrackedIPs         = 4096
	evictProbeLimit       = 16
	maxLoginRespBytes     = 64 << 10
	tokenRefreshMargin    = time.Minute
	exporterUserAgent     = "aegis/0.3"
)

// ErrQueueFull is reported when the outbound alert queue is saturated under flood.
var ErrQueueFull = errors.New("crowdsec: outbound alert queue full")

var _ engine.EventSink = (*Exporter)(nil)

// Options configures clock injection, HTTP client, and observability callbacks for Exporter.
type Options struct {
	Clock    engine.Clock
	HTTPClient *http.Client
	OnPushed func(scenario string)
	OnError  func(err error)
}

type ipTracker struct {
	count      int
	windowEnd  time.Time
	cooldownTo time.Time
}

type alertItem struct {
	prefix   netip.Prefix
	scenario string
	count    int
	at       time.Time
}

// Exporter consumes EventBus challenge-abuse events without blocking and pushes alerts to CrowdSec LAPI.
type Exporter struct {
	clock    engine.Clock
	client   *http.Client
	onPushed func(string)
	onError  func(error)

	mu         sync.Mutex
	cfg        config.CrowdSecConfig
	password   string
	token      string
	tokenExp   time.Time
	tracked    map[netip.Prefix]*ipTracker
	queue      chan alertItem
	loopCancel context.CancelFunc
	stopped    atomic.Bool
	startOnce  sync.Once
	stopOnce   sync.Once
	wg         sync.WaitGroup
}

// New constructs a CrowdSec alert Exporter, validating cfg and resolving watcher password secrets without network I/O.
func New(cfg config.CrowdSecConfig, opts Options) (*Exporter, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	e := &Exporter{
		clock: opts.Clock, client: newHTTPClient(opts.HTTPClient), onPushed: opts.OnPushed, onError: opts.OnError,
		tracked: make(map[netip.Prefix]*ipTracker), queue: make(chan alertItem, alertQueueCap),
	}
	commit, err := e.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return e, nil
}

// Name returns the EventSink identifier.
func (*Exporter) Name() string { return "crowdsec" }

// PrepareReload validates cfg and resolves the CrowdSec watcher password off-thread, returning an atomic commit hook.
func (e *Exporter) PrepareReload(cfg config.CrowdSecConfig) (func(), error) {
	if err := config.ValidateCrowdSec(cfg); err != nil {
		return nil, err
	}
	var password string
	if cfg.PushAlerts {
		var err error
		if password, err = loadSecret(cfg.PasswordEnv, cfg.PasswordFile); err != nil {
			return nil, err
		}
	}
	return func() {
		e.mu.Lock()
		credChanged := !cfg.PushAlerts || e.cfg.LAPIURL != cfg.LAPIURL || e.cfg.MachineID != cfg.MachineID || e.password != password
		e.cfg, e.password = cfg, password
		if credChanged {
			e.token, e.tokenExp = "", time.Time{}
		}
		if !cfg.PushAlerts {
			clear(e.tracked)
		}
		e.mu.Unlock()
	}, nil
}

// Handle evaluates ev in O(1) without network I/O and enqueues high-confidence abuse alerts asynchronously.
func (e *Exporter) Handle(_ context.Context, ev engine.Event) error {
	if e.stopped.Load() || ev.Mode != engine.ModeEnforce {
		return nil
	}
	if ev.Kind != engine.EventChallengeFailed && ev.Kind != engine.EventTokenReplayed {
		return nil
	}
	if ev.Reason == "nonce-cache-full" || ev.Reason == "issue-error" {
		return nil
	}
	pfx, ok := alertTarget(ev)
	if !ok {
		return nil
	}
	item, ok := e.recordEvent(ev.Kind, pfx)
	if !ok {
		return nil
	}
	select {
	case e.queue <- item:
	default:
		if e.onError != nil {
			e.onError(ErrQueueFull)
		}
	}
	return nil
}

func alertTarget(ev engine.Event) (netip.Prefix, bool) {
	if !ev.ClientIP.IsValid() || ev.ClientIP.Zone() != "" {
		return netip.Prefix{}, false
	}
	ip := ev.ClientIP.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32), true
	}
	// Aggregate IPv6 abuse at /56 (or /64 fallback), never /128 (docs/THREAT_MODEL.md).
	if ev.Prefix.IsValid() && ev.Prefix.Addr().Is6() && ev.Prefix.Addr().Zone() == "" && ev.Prefix.Bits() > 0 && ev.Prefix.Bits() <= 64 {
		return ev.Prefix.Masked(), true
	}
	return netip.PrefixFrom(ip, 64).Masked(), true
}

func (e *Exporter) recordEvent(kind engine.EventKind, pfx netip.Prefix) (alertItem, bool) {
	now := e.clock.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.PushAlerts {
		return alertItem{}, false
	}
	window := e.cfg.AlertWindow.Duration()
	if window <= 0 {
		window = defaultAlertWindow
	}
	threshold := e.cfg.AlertThreshold
	if threshold <= 0 {
		threshold = defaultAlertThreshold
	}
	tr := e.getOrInsertTrackerLocked(pfx, now)
	if now.Before(tr.cooldownTo) {
		return alertItem{}, false
	}
	if kind == engine.EventTokenReplayed {
		tr.cooldownTo = now.Add(window)
		return alertItem{prefix: pfx, scenario: ScenarioTokenReplayed, count: 1, at: now}, true
	}
	if !now.Before(tr.windowEnd) {
		tr.count, tr.windowEnd = 0, now.Add(window)
	}
	tr.count++
	if tr.count < threshold {
		return alertItem{}, false
	}
	count := tr.count
	tr.count, tr.cooldownTo = 0, now.Add(window)
	return alertItem{prefix: pfx, scenario: ScenarioChallengeFailed, count: count, at: now}, true
}

func (e *Exporter) getOrInsertTrackerLocked(pfx netip.Prefix, now time.Time) *ipTracker {
	if tr, ok := e.tracked[pfx]; ok {
		return tr
	}
	if len(e.tracked) >= maxTrackedIPs {
		e.evictTrackerSlotLocked(now)
	}
	tr := &ipTracker{}
	e.tracked[pfx] = tr
	return tr
}

func (e *Exporter) evictTrackerSlotLocked(now time.Time) {
	var (
		victim   netip.Prefix
		victimAt time.Time
		probes   int
	)
	for k, v := range e.tracked {
		if !now.Before(v.windowEnd) && !now.Before(v.cooldownTo) {
			delete(e.tracked, k)
			return
		}
		exp := v.windowEnd
		if v.cooldownTo.After(exp) {
			exp = v.cooldownTo
		}
		if !victim.IsValid() || exp.Before(victimAt) {
			victim, victimAt = k, exp
		}
		probes++
		if probes >= evictProbeLimit {
			break
		}
	}
	if victim.IsValid() {
		delete(e.tracked, victim)
	}
}

// Start launches the async CrowdSec alert pusher worker and returns Stop, which cancels in-flight pushes and waits for exit.
func (e *Exporter) Start(ctx context.Context) func() {
	e.startOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		e.loopCancel = cancel
		e.wg.Go(func() { e.runWorker(loopCtx) })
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

func (e *Exporter) runWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-e.queue:
			pushed, err := e.pushAlert(ctx, item)
			if err != nil && ctx.Err() != nil {
				return
			}
			e.reportPushResult(item.scenario, pushed, err)
		}
	}
}

func (e *Exporter) reportPushResult(scenario string, pushed bool, err error) {
	if err != nil {
		if e.onError != nil {
			e.onError(err)
		}
		return
	}
	if pushed && e.onPushed != nil {
		e.onPushed(scenario)
	}
}

func (e *Exporter) pushAlert(ctx context.Context, item alertItem) (bool, error) {
	baseURL, machineID, password, ttl, token, ok := e.snapshotCreds()
	if !ok {
		return false, nil
	}
	usedCached := token != ""
	var err error
	if !usedCached {
		if token, err = e.authenticate(ctx, baseURL, machineID, password); err != nil {
			return false, err
		}
	}
	body, err := marshalAlertPayload(item, ttl)
	if err != nil {
		return false, err
	}
	status, err := e.postWithReauth(ctx, baseURL, machineID, password, token, usedCached, body)
	if err != nil {
		return false, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return false, fmt.Errorf("crowdsec: alerts push returned HTTP %d", status)
	}
	return true, nil
}

func (e *Exporter) postWithReauth(ctx context.Context, baseURL, machineID, password, token string, usedCached bool, body []byte) (int, error) {
	status, err := e.postAlerts(ctx, baseURL, token, body)
	if err != nil || status != http.StatusUnauthorized {
		return status, err
	}
	e.evictToken(token)
	if !usedCached {
		return status, nil
	}
	// Re-authenticate once when a previously cached watcher JWT was revoked/expired.
	fresh, err := e.authenticate(ctx, baseURL, machineID, password)
	if err != nil {
		return 0, err
	}
	return e.postAlerts(ctx, baseURL, fresh, body)
}

func (e *Exporter) evictToken(token string) {
	e.mu.Lock()
	if e.token == token {
		e.token, e.tokenExp = "", time.Time{}
	}
	e.mu.Unlock()
}

func (e *Exporter) snapshotCreds() (baseURL, machineID, password string, ttl time.Duration, token string, enabled bool) {
	now := e.clock.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.PushAlerts {
		return "", "", "", 0, "", false
	}
	ttl = e.cfg.AlertDecisionTTL.Duration()
	if ttl <= 0 {
		ttl = defaultDecisionTTL
	}
	if e.token != "" && now.Add(tokenRefreshMargin).Before(e.tokenExp) {
		token = e.token
	}
	return e.cfg.LAPIURL, e.cfg.MachineID, e.password, ttl, token, true
}

func (e *Exporter) authenticate(ctx context.Context, baseURL, machineID, password string) (string, error) {
	payload, _ := json.Marshal(map[string]any{
		"machine_id": machineID,
		"password":   password,
		"scenarios":  []string{ScenarioChallengeFailed, ScenarioTokenReplayed},
	})
	endpoint := strings.TrimRight(baseURL, "/") + "/v1/watchers/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", errors.New("crowdsec: build login request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", exporterUserAgent)
	resp, err := e.client.Do(req)
	if err != nil {
		return "", redactURLErr("login", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("crowdsec: login returned HTTP %d", resp.StatusCode)
	}
	tok, exp, err := ParseLoginResponse(resp.Body, e.clock.Now())
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	if e.cfg.LAPIURL == baseURL && e.cfg.MachineID == machineID && e.password == password {
		e.token, e.tokenExp = tok, exp
	}
	e.mu.Unlock()
	return tok, nil
}

// ParseLoginResponse decodes and validates a bounded CrowdSec /v1/watchers/login JSON response.
func ParseLoginResponse(r io.Reader, now time.Time) (string, time.Time, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxLoginRespBytes+1))
	if err != nil || len(raw) > maxLoginRespBytes {
		return "", time.Time{}, errors.New("crowdsec: invalid login response")
	}
	var out struct {
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&out); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return "", time.Time{}, errors.New("crowdsec: malformed login response")
	}
	if out.Token == "" || strings.ContainsFunc(out.Token, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return "", time.Time{}, errors.New("crowdsec: invalid token in login response")
	}
	exp := now.Add(30 * time.Minute)
	if parsed, err := time.Parse(time.RFC3339, out.Expire); err == nil {
		exp = parsed
	}
	return out.Token, exp, nil
}

func (e *Exporter) postAlerts(ctx context.Context, baseURL, token string, body []byte) (int, error) {
	endpoint := strings.TrimRight(baseURL, "/") + "/v1/alerts"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("crowdsec: build alerts request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", exporterUserAgent)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, redactURLErr("alerts", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

func marshalAlertPayload(item alertItem, ttl time.Duration) ([]byte, error) {
	ts := item.at.UTC().Format(time.RFC3339)
	scope, val, src := alertSource(item.prefix)
	alerts := []map[string]any{{
		"scenario":         item.scenario,
		"scenario_hash":    "",
		"scenario_version": "0.1",
		"message":          fmt.Sprintf("Aegis detected %s from %s", item.scenario, val),
		"events_count":     item.count,
		"start_at":         ts,
		"stop_at":          ts,
		"capacity":         item.count,
		"leakspeed":        "0s",
		"simulated":        false,
		"remediation":      true,
		"labels":           []any{},
		"source":           src,
		"events": []map[string]any{{
			"timestamp": ts,
			"meta":      []map[string]string{{"key": "scenario", "value": item.scenario}},
		}},
		"decisions": []map[string]any{{
			"origin":    "aegis",
			"type":      "ban",
			"scope":     scope,
			"value":     val,
			"duration":  ttl.String(),
			"scenario":  item.scenario,
			"simulated": false,
		}},
	}}
	return json.Marshal(alerts)
}

func alertSource(pfx netip.Prefix) (scope, val string, src map[string]string) {
	if pfx.Addr().Is4() && pfx.Bits() == 32 {
		val = pfx.Addr().String()
		return "Ip", val, map[string]string{"scope": "Ip", "value": val, "ip": val}
	}
	val = pfx.String()
	return "Range", val, map[string]string{"scope": "Range", "value": val, "range": val}
}

func loadSecret(envName, filePath string) (string, error) {
	raw, err := config.ResolveSecret(envName, filePath)
	if err != nil {
		return "", fmt.Errorf("crowdsec: %w", err)
	}
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r >= 0x7f }) {
		return "", errors.New("crowdsec: watcher password must be printable ASCII")
	}
	return s, nil
}

func redactURLErr(op string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("crowdsec: %s request: %w", op, ue.Err)
	}
	return fmt.Errorf("crowdsec: %s request failed", op)
}

func newHTTPClient(base *http.Client) *http.Client {
	var transport http.RoundTripper
	timeout := defaultHTTPTimeout
	if base != nil {
		transport = base.Transport
		if base.Timeout > 0 {
			timeout = base.Timeout
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never forward CrowdSec watcher credentials or Bearer JWTs across HTTP redirects.
			return errors.New("crowdsec: redirects are not allowed")
		},
	}
}
