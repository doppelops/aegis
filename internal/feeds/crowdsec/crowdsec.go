package crowdsec

import (
	"context"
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
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultPollInterval = 10 * time.Second
	defaultFetchTimeout = 15 * time.Second
)

var (
	_             engine.SignalProvider = (*Provider)(nil)
	banResult                           = engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "crowdsec:ban", Tags: []string{"crowdsec:ban"}}
	captchaResult                       = engine.SignalResult{ScoreDelta: config.FeedKindDeltas[2], Reason: "crowdsec:captcha", Tags: []string{"crowdsec:captcha"}}
)

// Options configures clock injection, HTTP client, and observability callbacks.
type Options struct {
	Clock       engine.Clock
	HTTPClient  *http.Client
	OnError     func(err error)
	OnDecisions func(bans, captchas int)
}

type decisionKey struct {
	prefix netip.Prefix
	kind   feeds.KindMask
}

// Provider polls CrowdSec LAPI /v1/decisions/stream off the hot path and evaluates client IPs lock-free.
type Provider struct {
	table       atomic.Pointer[feeds.Table]
	mu          sync.Mutex
	syncMu      sync.Mutex
	clock       engine.Clock
	onError     func(error)
	onDecisions func(int, int)
	cfg         config.CrowdSecConfig
	apiKey      string
	client      *http.Client
	started     bool
	generation  uint64
	decisions   map[decisionKey]time.Time
	wakeCh      chan struct{}
	loopCancel  context.CancelFunc
	startOnce   sync.Once
	stopOnce    sync.Once
	wg          sync.WaitGroup
}

// New constructs a CrowdSec LAPI Provider, validating cfg and resolving API key secrets without blocking on network I/O.
func New(cfg config.CrowdSecConfig, opts Options) (*Provider, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	p := &Provider{
		clock: opts.Clock, client: newLAPIClient(opts.HTTPClient), onError: opts.OnError, onDecisions: opts.OnDecisions,
		decisions: make(map[decisionKey]time.Time), wakeCh: make(chan struct{}, 1),
	}
	commit, err := p.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return p, nil
}

// Name returns the SignalProvider name recorded in decision audit trails.
func (*Provider) Name() string { return "crowdsec" }

// Evaluate looks up snap.Meta.ClientIP in the active CrowdSec table with zero allocations.
func (p *Provider) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	tbl := p.table.Load()
	if tbl == nil || snap == nil {
		return engine.SignalResult{}, nil
	}
	mask := tbl.Lookup(snap.Meta.ClientIP)
	if mask&feeds.KindBlocklist != 0 {
		return banResult, nil
	}
	if mask&feeds.KindChallengelist != 0 {
		return captchaResult, nil
	}
	return engine.SignalResult{}, nil
}

// PrepareReload validates cfg and resolves the CrowdSec API key off-thread, returning an atomic commit function.
func (p *Provider) PrepareReload(cfg config.CrowdSecConfig) (func(), error) {
	if err := config.ValidateCrowdSec(cfg); err != nil {
		return nil, err
	}
	var apiKey string
	if cfg.Enabled {
		var err error
		if apiKey, err = loadAPIKey(cfg.APIKeyEnv, cfg.APIKeyFile); err != nil {
			return nil, err
		}
	}
	return func() { p.commitReload(cfg, apiKey) }, nil
}

func (p *Provider) commitReload(cfg config.CrowdSecConfig, apiKey string) {
	p.mu.Lock()
	reset := !cfg.Enabled || !p.cfg.Enabled || p.cfg.LAPIURL != cfg.LAPIURL || p.cfg.AllowInsecureHTTP != cfg.AllowInsecureHTTP
	keyRotated := cfg.Enabled && p.cfg.Enabled && !reset && p.apiKey != apiKey
	p.cfg, p.apiKey = cfg, apiKey
	if reset {
		p.generation++
		p.started = false
		clear(p.decisions)
	} else if keyRotated {
		// Re-sync full bouncer cursor via startup=true while retaining active bans until swap.
		p.generation++
		p.started = false
	}
	var bans, captchas int
	if reset {
		bans, captchas = p.rebuildTableLocked()
	}
	p.mu.Unlock()
	if reset && p.onDecisions != nil {
		p.onDecisions(bans, captchas)
	}
	if cfg.Enabled {
		select {
		case p.wakeCh <- struct{}{}:
		default:
		}
	}
}

// Start launches the background CrowdSec LAPI polling loop and returns a Stop function that cancels in-flight polls.
func (p *Provider) Start(ctx context.Context) func() {
	p.startOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		p.loopCancel = cancel
		p.wg.Go(func() { p.runLoop(loopCtx) })
	})
	return func() {
		p.stopOnce.Do(func() {
			if p.loopCancel != nil {
				p.loopCancel()
			}
		})
		p.wg.Wait()
	}
}

func (p *Provider) runLoop(ctx context.Context) {
	for ctx.Err() == nil {
		p.SyncOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		var timer *time.Timer
		var timerCh <-chan time.Time
		if interval := p.pollInterval(); interval > 0 {
			timer = time.NewTimer(interval)
			timerCh = timer.C
		}
		select {
		case <-ctx.Done():
		case <-p.wakeCh:
		case <-timerCh:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (p *Provider) pollInterval() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cfg.Enabled {
		return 0
	}
	if d := p.cfg.PollInterval.Duration(); d > 0 {
		return d
	}
	return defaultPollInterval
}

// SyncOnce performs a single CrowdSec LAPI /v1/decisions/stream poll, retaining unexpired cached decisions on error.
func (p *Provider) SyncOnce(ctx context.Context) {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	p.mu.Lock()
	if !p.cfg.Enabled {
		p.mu.Unlock()
		return
	}
	baseURL, apiKey, startup, gen, client := p.cfg.LAPIURL, p.apiKey, !p.started, p.generation, p.client
	p.mu.Unlock()

	delta, err := fetchStream(ctx, client, baseURL, apiKey, startup)
	if ctx.Err() != nil {
		return
	}
	p.applyPoll(gen, startup, delta, err)
}

func (p *Provider) applyPoll(gen uint64, startup bool, delta StreamDelta, pollErr error) {
	p.mu.Lock()
	if p.generation != gen || !p.cfg.Enabled {
		p.mu.Unlock()
		return
	}
	now := p.clock.Now()
	pruned := p.pruneExpiredLocked(now)
	if pollErr != nil {
		var bans, captchas int
		if pruned {
			bans, captchas = p.rebuildTableLocked()
		}
		p.mu.Unlock()
		if pruned && p.onDecisions != nil {
			p.onDecisions(bans, captchas)
		}
		if p.onError != nil {
			p.onError(pollErr)
		}
		return
	}
	bans, captchas, changed := p.applyDeltaLocked(startup, pruned, delta, now)
	p.mu.Unlock()
	if changed && p.onDecisions != nil {
		p.onDecisions(bans, captchas)
	}
}

func (p *Provider) applyDeltaLocked(startup, pruned bool, delta StreamDelta, now time.Time) (bans, captchas int, changed bool) {
	changed = startup || pruned
	if startup {
		clear(p.decisions)
		p.started = true
	}
	for _, d := range delta.Deleted {
		key := decisionKey{prefix: d.Prefix, kind: d.Kind}
		if _, exists := p.decisions[key]; exists {
			delete(p.decisions, key)
			changed = true
		}
	}
	for _, d := range delta.New {
		key, exp := decisionKey{prefix: d.Prefix, kind: d.Kind}, now.Add(d.Duration)
		if cur, exists := p.decisions[key]; exists {
			if exp.After(cur) {
				p.decisions[key] = exp
			}
		} else if len(p.decisions) < maxCrowdSecDecisions {
			p.decisions[key] = exp
			changed = true
		}
	}
	if !changed {
		return 0, 0, false
	}
	bans, captchas = p.rebuildTableLocked()
	return bans, captchas, true
}

func (p *Provider) pruneExpiredLocked(now time.Time) bool {
	pruned := false
	for k, exp := range p.decisions {
		if !exp.After(now) {
			delete(p.decisions, k)
			pruned = true
		}
	}
	return pruned
}

func (p *Provider) rebuildTableLocked() (bans, captchas int) {
	if !p.cfg.Enabled || len(p.decisions) == 0 {
		p.table.Store(nil)
		return 0, 0
	}
	var b feeds.Builder
	for k := range p.decisions {
		if err := b.Insert(k.prefix, k.kind); err != nil {
			continue
		}
		switch k.kind {
		case feeds.KindBlocklist:
			bans++
		case feeds.KindChallengelist:
			captchas++
		case feeds.KindSafelist, feeds.KindDatacenter:
		}
	}
	p.table.Store(b.Build())
	return bans, captchas
}

func fetchStream(ctx context.Context, client *http.Client, baseURL, apiKey string, startup bool) (StreamDelta, error) {
	endpoint := strings.TrimRight(baseURL, "/") + "/v1/decisions/stream?startup=" + fmt.Sprintf("%t", startup)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return StreamDelta{}, errors.New("crowdsec: build request failed")
	}
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return StreamDelta{}, fmt.Errorf("crowdsec: lapi request: %w", ue.Err)
		}
		return StreamDelta{}, errors.New("crowdsec: lapi request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return StreamDelta{}, fmt.Errorf("crowdsec: unexpected HTTP status %d", resp.StatusCode)
	}
	return ParseStreamResponse(resp.Body)
}

func loadAPIKey(envName, filePath string) (string, error) {
	raw, err := config.ResolveSecret(envName, filePath)
	if err != nil {
		return "", fmt.Errorf("crowdsec: %w", err)
	}
	key := strings.TrimSpace(raw)
	if key == "" || strings.ContainsFunc(key, func(r rune) bool { return r < 0x20 || r >= 0x7f }) {
		return "", errors.New("crowdsec: api key must be printable ASCII")
	}
	return key, nil
}

func newLAPIClient(base *http.Client) *http.Client {
	var transport http.RoundTripper
	timeout := defaultFetchTimeout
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
			// Never forward X-Api-Key across HTTP redirects.
			return errors.New("crowdsec: redirects are not allowed")
		},
	}
}
