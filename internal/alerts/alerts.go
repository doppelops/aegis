// Package alerts dispatches bounded outbound webhook alerts for Aegis event-rate spikes.
package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultQueueSize = 64
	defaultTimeout   = 5 * time.Second
)

// Options tunes alert delivery behavior.
type Options struct {
	Clock   engine.Clock
	Client  *http.Client
	Logger  *slog.Logger
	OnDrop  func()
	OnError func(error)
}

type alertMessage struct {
	url          string
	format       string
	webhook      string
	trigger      string
	count        int
	threshold    int
	window       time.Duration
	sampleIP     string
	sampleRoute  string
	sampleReason string
	at           time.Time
}

type triggerState struct {
	hits     []time.Time
	lastSent time.Time
}

type activeWebhook struct {
	name      string
	url       string
	format    string
	threshold int
	window    time.Duration
	cooldown  time.Duration
	triggers  map[string]*triggerState
}

// Dispatcher is an asynchronous, non-blocking EventSink that sends webhook alerts on rate spikes.
type Dispatcher struct {
	clock   engine.Clock
	client  *http.Client
	logger  *slog.Logger
	onDrop  func()
	onError func(error)

	mu    sync.Mutex
	hooks []*activeWebhook

	queue   chan alertMessage // never closed so Handle racing Close cannot panic
	stop    chan struct{}
	done    chan struct{}
	stopped atomic.Bool
	once    sync.Once
}

var _ engine.EventSink = (*Dispatcher)(nil)

// NewDispatcher constructs and starts a webhook alert Dispatcher for cfg.
func NewDispatcher(cfg config.AlertsConfig, opts Options) (*Dispatcher, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	if opts.Client == nil {
		opts.Client = &http.Client{
			Timeout:   defaultTimeout,
			Transport: config.SafeTransport(config.DialAllowPrivate),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if opts.OnDrop == nil {
		opts.OnDrop = func() {}
	}
	if opts.OnError == nil {
		opts.OnError = func(error) {}
	}
	d := &Dispatcher{
		clock:   opts.Clock,
		client:  opts.Client,
		logger:  opts.Logger,
		onDrop:  opts.OnDrop,
		onError: opts.OnError,
		queue:   make(chan alertMessage, defaultQueueSize),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	commit, err := d.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	go d.run()
	return d, nil
}

// Name implements engine.EventSink.
func (*Dispatcher) Name() string { return "alerts" }

// PrepareReload resolves and validates webhook targets before atomically swapping active hooks.
func (d *Dispatcher) PrepareReload(cfg config.AlertsConfig) (func(), error) {
	if !cfg.Enabled {
		return func() {
			d.mu.Lock()
			d.hooks = nil
			d.mu.Unlock()
		}, nil
	}
	next := make([]*activeWebhook, 0, len(cfg.Webhooks))
	for _, w := range cfg.Webhooks {
		targetURL, err := resolveWebhookURL(w)
		if err != nil {
			return nil, fmt.Errorf("alerts.webhooks[%q]: %w", w.Name, err)
		}
		trigs := make(map[string]*triggerState)
		for _, tr := range w.EffectiveTriggers() {
			trigs[tr] = &triggerState{}
		}
		next = append(next, &activeWebhook{
			name:      w.Name,
			url:       targetURL,
			format:    w.EffectiveFormat(),
			threshold: w.EffectiveThreshold(),
			window:    w.EffectiveWindow(),
			cooldown:  w.EffectiveCooldown(),
			triggers:  trigs,
		})
	}
	return func() {
		d.mu.Lock()
		d.hooks = next
		d.mu.Unlock()
	}, nil
}

func resolveWebhookURL(w config.WebhookAlertConfig) (string, error) {
	if w.URL != "" {
		if err := config.ValidateFeedURL(w.URL, w.AllowInsecureHTTP); err != nil {
			return "", err
		}
		return w.URL, nil
	}
	resolved, err := config.ResolveSecret(w.URLEnv, w.URLFile)
	if err != nil {
		return "", err
	}
	if err := config.ValidateFeedURL(resolved, w.AllowInsecureHTTP); err != nil {
		return "", err
	}
	return resolved, nil
}

// Handle evaluates ev against configured webhook spike triggers without blocking the EventBus.
func (d *Dispatcher) Handle(_ context.Context, ev engine.Event) error {
	trigger := triggerForEvent(ev.Kind)
	if trigger == "" || d.stopped.Load() {
		return nil
	}
	now := ev.Timestamp
	if now.IsZero() {
		now = d.clock.Now()
	}
	pending := d.collectMatches(trigger, ev, now.UTC())
	for _, msg := range pending {
		d.enqueue(msg)
	}
	return nil
}

func (d *Dispatcher) collectMatches(trigger string, ev engine.Event, now time.Time) []alertMessage {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.hooks) == 0 {
		return nil
	}
	var out []alertMessage
	for _, h := range d.hooks {
		st, ok := h.triggers[trigger]
		if !ok {
			continue
		}
		if !st.lastSent.IsZero() && now.Before(st.lastSent.Add(h.cooldown)) {
			continue
		}
		if msg, fired := recordHit(h, st, trigger, ev, now); fired {
			out = append(out, msg)
		}
	}
	return out
}

func recordHit(h *activeWebhook, st *triggerState, trigger string, ev engine.Event, now time.Time) (alertMessage, bool) {
	cutoff := now.Add(-h.window)
	kept := st.hits[:0]
	for _, ts := range st.hits {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	st.hits = kept
	if len(kept) < h.threshold {
		return alertMessage{}, false
	}
	st.lastSent = now
	st.hits = st.hits[:0]
	return alertMessage{
		url:          h.url,
		format:       h.format,
		webhook:      h.name,
		trigger:      trigger,
		count:        len(kept),
		threshold:    h.threshold,
		window:       h.window,
		sampleIP:     sampleIPString(ev),
		sampleRoute:  ev.Route,
		sampleReason: ev.Reason,
		at:           now,
	}, true
}

func sampleIPString(ev engine.Event) string {
	if ev.ClientIP.IsValid() {
		return ev.ClientIP.String()
	}
	return ""
}

func (d *Dispatcher) enqueue(msg alertMessage) {
	if d.stopped.Load() {
		d.onDrop()
		return
	}
	select {
	case d.queue <- msg:
	default:
		d.logger.Warn("alert delivery queue full; dropped", "webhook", msg.webhook, "trigger", msg.trigger)
		d.onDrop()
	}
}

// Close flushes pending alerts (with a short per-request timeout) and stops the worker goroutine.
func (d *Dispatcher) Close() error {
	d.once.Do(func() {
		d.stopped.Store(true)
		close(d.stop)
		<-d.done
	})
	return nil
}

func (d *Dispatcher) run() {
	defer close(d.done)
	for {
		select {
		case msg := <-d.queue:
			d.deliver(msg)
		case <-d.stop:
			d.drain()
			return
		}
	}
}

func (d *Dispatcher) drain() {
	for {
		select {
		case msg := <-d.queue:
			d.deliver(msg)
		default:
			return
		}
	}
}

func (d *Dispatcher) deliver(msg alertMessage) {
	body, err := formatPayload(msg)
	if err != nil {
		d.onError(err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, msg.url, bytes.NewReader(body))
	if err != nil {
		d.onError(redactErr(msg.webhook, err))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		rerr := redactErr(msg.webhook, err)
		d.logger.Warn("alert webhook delivery failed", "webhook", msg.webhook, "trigger", msg.trigger, "error", rerr)
		d.onError(rerr)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		rerr := fmt.Errorf("webhook %s answered HTTP %d", msg.webhook, resp.StatusCode)
		d.logger.Warn("alert webhook rejected payload", "webhook", msg.webhook, "trigger", msg.trigger, "status", resp.StatusCode)
		d.onError(rerr)
	}
}

// redactErr removes full URLs (which often embed secret Slack/Discord webhook tokens) from errors.
func redactErr(webhook string, err error) error {
	if uerr, ok := err.(*url.Error); ok {
		return fmt.Errorf("webhook %s %s failed: %v", webhook, uerr.Op, uerr.Err)
	}
	return fmt.Errorf("webhook %s delivery failed", webhook)
}

func triggerForEvent(kind engine.EventKind) string {
	switch kind {
	case engine.EventRequestDenied, engine.EventChallengeFailed:
		return config.AlertTriggerDenialSpike
	case engine.EventTokenReplayed, engine.EventTokenBindingMismatch:
		return config.AlertTriggerReplaySpike
	case engine.EventFirewallDrop:
		return config.AlertTriggerFirewallSpike
	case engine.EventRequestAllowed, engine.EventChallengeIssued, engine.EventChallengeSolved, engine.EventVerifyProbe:
		return ""
	default:
		return ""
	}
}

func formatPayload(msg alertMessage) ([]byte, error) {
	summary := fmt.Sprintf("[Aegis] %s: %d events in %s (threshold %d, latest %s on %s: %s)",
		msg.trigger, msg.count, msg.window, msg.threshold,
		cmpOr(msg.sampleIP, "unknown"), cmpOr(msg.sampleRoute, "-"), cmpOr(msg.sampleReason, "-"))
	switch msg.format {
	case config.AlertFormatSlack:
		return json.Marshal(map[string]string{"text": summary})
	case config.AlertFormatDiscord:
		return json.Marshal(map[string]string{"content": summary})
	default:
		return json.Marshal(map[string]any{
			"source":        "aegis",
			"webhook":       msg.webhook,
			"trigger":       msg.trigger,
			"count":         msg.count,
			"window":        msg.window.String(),
			"threshold":     msg.threshold,
			"sample_ip":     msg.sampleIP,
			"sample_route":  msg.sampleRoute,
			"sample_reason": msg.sampleReason,
			"timestamp":     msg.at.Format(time.RFC3339Nano),
		})
	}
}

func cmpOr(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}
