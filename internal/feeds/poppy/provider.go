package poppy

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

var _ engine.SignalProvider = (*Verifier)(nil)

// Name is the provider's name in decision audits.
const Name = "poppy"

var (
	tagInvalid   = []string{TagInvalid}
	tagUnchecked = []string{TagUnchecked}
)

// Options are the clock, HTTP client and observability callbacks of a Verifier.
type Options struct {
	Clock      engine.Clock
	HTTPClient *http.Client                   // default: public https addresses only, no redirects
	OnResult   func(result string)            // verified, invalid or unchecked
	OnReadErr  func(clientID string, e error) // an agent's metadata or keys could not be read
}

// settings are the Poppy settings in force.
type settings struct {
	enabled       bool
	policy        policy
	invalidScore  int
	allowVerified bool
}

// Verifier is the signal provider: it checks Poppy-Session headers against the keys of the allowed
// agents, which it reads in the background (Start).
type Verifier struct {
	cfg   atomic.Pointer[settings]
	read  atomic.Pointer[clients] // the allowed agents whose keys were read
	k     *checker
	clock engine.Clock
	hc    *http.Client
	opts  Options
	wake  chan struct{}

	mu      sync.Mutex // guards readAt, failed, asked, rekeyed
	readAt  map[string]time.Time
	failed  map[string]time.Time
	asked   map[string]bool
	rekeyed map[string]time.Time
}

// New makes a Verifier with validated settings. It reads nothing until Start.
func New(cfg config.PoppyConfig, opts Options) *Verifier {
	v := &Verifier{clock: cmpClock(opts.Clock), hc: opts.HTTPClient, opts: opts, wake: make(chan struct{}, 1),
		readAt: map[string]time.Time{}, failed: map[string]time.Time{}, asked: map[string]bool{}, rekeyed: map[string]time.Time{}}
	if v.hc == nil {
		v.hc = safeClient()
	}
	v.k = newChecker(v.clock, v.rekey)
	v.read.Store(&clients{})
	commit, _ := v.PrepareReload(cfg)
	commit()
	return v
}

func cmpClock(c engine.Clock) engine.Clock {
	if c == nil {
		return engine.SystemClock{}
	}
	return c
}

// Name implements engine.SignalProvider.
func (*Verifier) Name() string { return Name }

// PrepareReload stages new settings; the returned commit puts them in force and reads the keys of
// newly allowed agents.
func (v *Verifier) PrepareReload(cfg config.PoppyConfig) (func(), error) {
	s := &settings{enabled: cfg.Enabled, invalidScore: cfg.InvalidScore, allowVerified: cfg.AllowVerified,
		policy: policy{allowed: slices.Clone([]string(cfg.AllowedClients)), audience: cfg.Audience, maxAge: cfg.MaxAge.Duration()}}
	return func() { v.cfg.Store(s); v.poke() }, nil
}

// Start reads the allowed agents' keys in the background until the returned stop is called.
func (v *Verifier) Start(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTimer(0)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-v.wake:
			case <-t.C:
			}
			t.Reset(v.readDue(ctx))
		}
	})
	return func() { cancel(); wg.Wait() }
}

func (v *Verifier) poke() {
	select {
	case v.wake <- struct{}{}:
	default:
	}
}

// readDue reads the keys of each allowed agent that has none, an old copy or asked for new ones, and
// says when to look again. Agents no longer allowed are dropped.
func (v *Verifier) readDue(ctx context.Context) time.Duration {
	cfg := v.cfg.Load()
	now := v.clock.Now()
	old, next := *v.read.Load(), clients{}
	wait := refreshOK
	for _, id := range cfg.policy.allowed {
		if !cfg.enabled {
			break
		}
		c := old[id]
		if v.due(id, c != nil, now) {
			c = v.readOne(ctx, id, c, now)
		}
		if c == nil {
			wait = refreshBad
		} else {
			next[id] = c
		}
	}
	v.read.Store(&next)
	return wait
}

// readOne reads id's keys, keeping the last good copy c when the read fails.
func (v *Verifier) readOne(ctx context.Context, id string, c *client, now time.Time) *client {
	nc, err := readClient(ctx, v.hc, id)
	v.mark(id, now, err == nil)
	if err == nil {
		return nc
	}
	if v.opts.OnReadErr != nil {
		v.opts.OnReadErr(id, err)
	}
	return c
}

// due reports whether id's keys (has: read before) are to be read at now.
func (v *Verifier) due(id string, has bool, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if failed, ok := v.failed[id]; ok && now.Sub(failed) < refreshBad {
		return false
	}
	asked := v.asked[id]
	delete(v.asked, id)
	return !has || asked || now.Sub(v.readAt[id]) >= refreshOK
}

// mark records a read of id at now, good or failed.
func (v *Verifier) mark(id string, now time.Time, ok bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if ok {
		v.readAt[id] = now
		delete(v.failed, id)
		return
	}
	v.failed[id] = now
	maps.DeleteFunc(v.failed, func(_ string, t time.Time) bool { return now.Sub(t) > refreshOK })
}

// rekey asks for id's keys again, at most once in rekeyGap: a delegation named a key not read yet.
func (v *Verifier) rekey(id string) {
	now := v.clock.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if last, ok := v.rekeyed[id]; ok && now.Sub(last) < rekeyGap {
		return
	}
	v.rekeyed[id], v.asked[id] = now, true
	v.poke()
}

// Evaluate checks a request's Poppy-Session header. Without one it returns at once, allocating nothing.
// A dry run (explain) gives the same answer but records no jti, user or metric.
func (v *Verifier) Evaluate(ctx context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	cfg := v.cfg.Load()
	if !cfg.enabled {
		return engine.SignalResult{}, nil
	}
	tok := snap.Meta.Headers.Get(Header)
	if tok == "" {
		return engine.SignalResult{}, nil
	}
	var res engine.SignalResult
	dry := engine.IsDryRun(ctx)
	verdict, c, why := v.k.check(&cfg.policy, *v.read.Load(), snap.Meta, tok, dry)
	if !dry {
		v.observe(results[verdict])
	}
	switch verdict {
	case verdictVerified:
		res = engine.SignalResult{Tags: c.tags, Reason: why}
		if cfg.allowVerified {
			res.ShortCircuit = engine.ActionAllow
		}
	case verdictInvalid:
		res = engine.SignalResult{Tags: tagInvalid, ScoreDelta: cfg.invalidScore, Reason: why}
	case verdictUnchecked:
		res = engine.SignalResult{Tags: tagUnchecked, Reason: why}
	}
	return res, nil
}

// results names each verdict for aegis_poppy_sessions_total.
var results = [...]string{verdictVerified: "verified", verdictInvalid: "invalid", verdictUnchecked: "unchecked"}

func (v *Verifier) observe(result string) {
	if v.opts.OnResult != nil {
		v.opts.OnResult(result)
	}
}
