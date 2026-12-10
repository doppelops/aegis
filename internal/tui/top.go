// Package tui implements a zero-dependency ANSI live dashboard for aegisctl top.
package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultInterval     = 2 * time.Second
	minInterval         = 250 * time.Millisecond
	defaultMaxEvents    = 12
	defaultMaxDecisions = 8
	maxCapItems         = 50
	liveEventQueueCap   = 64
)

// TopOptions configures RunTop polling, display bounds, and terminal rendering.
type TopOptions struct {
	Interval                time.Duration
	MaxEvents, MaxDecisions int
	ANSI, Once              bool
	Clock                   engine.Clock
	Tick                    <-chan time.Time // optional deterministic tick channel for tests
}

// EventCounts holds bounded per-category lifecycle event totals observed during the session.
type EventCounts struct {
	Allowed, Denied, Issued, Solved, Failed, TokenWarn, Other int
}

func (c *EventCounts) add(kind engine.EventKind) {
	switch kind {
	case engine.EventRequestAllowed:
		c.Allowed++
	case engine.EventRequestDenied, engine.EventFirewallDrop:
		c.Denied++
	case engine.EventChallengeIssued:
		c.Issued++
	case engine.EventChallengeSolved:
		c.Solved++
	case engine.EventChallengeFailed:
		c.Failed++
	case engine.EventTokenBindingMismatch, engine.EventTokenReplayed:
		c.TokenWarn++
	case engine.EventVerifyProbe:
		c.Other++
	default:
		c.Other++
	}
}

// Snapshot is an immutable view rendered into a single dashboard frame.
type Snapshot struct {
	UpdatedAt             time.Time
	Status                apiclient.Status
	StatusOK              bool
	Decisions             []engine.StoredDecision
	TotalDecision         int
	Events                []engine.Event
	Counts                EventCounts
	LastError, StreamNote string
}

func clampCount(v, def int) int {
	if v <= 0 {
		return def
	}
	return min(v, maxCapItems)
}

func normalizeOptions(opt TopOptions) TopOptions {
	if opt.Interval <= 0 {
		opt.Interval = defaultInterval
	}
	opt.Interval = max(opt.Interval, minInterval)
	opt.MaxEvents = clampCount(opt.MaxEvents, defaultMaxEvents)
	opt.MaxDecisions = clampCount(opt.MaxDecisions, defaultMaxDecisions)
	if opt.Clock == nil {
		opt.Clock = engine.SystemClock{}
	}
	return opt
}

// RunTop polls /api/v1/status and /api/v1/decisions while streaming /api/v1/events?stream=1,
// rendering sanitized ANSI or plain-text dashboard frames to out until ctx is canceled.
func RunTop(ctx context.Context, client *apiclient.Client, out io.Writer, opt TopOptions) error {
	if client == nil || out == nil {
		return errors.New("tui: client and output writer are required")
	}
	opt = normalizeOptions(opt)
	snap := Snapshot{UpdatedAt: opt.Clock.Now()}
	err := refreshSnapshot(ctx, client, &snap, opt, true)
	if opt.Once {
		if err != nil {
			return err
		}
		return RenderFrame(out, snap, opt.ANSI, false)
	}
	if opt.ANSI {
		_, _ = io.WriteString(out, "\x1b[?25l")
		defer func() { _, _ = io.WriteString(out, "\x1b[?25h\x1b[0m\n") }()
	}
	if err := RenderFrame(out, snap, opt.ANSI, opt.ANSI); err != nil {
		return err
	}
	return runLiveLoop(ctx, client, out, opt, &snap)
}

func runLiveLoop(ctx context.Context, client *apiclient.Client, out io.Writer, opt TopOptions, snap *Snapshot) error {
	streamCtx, cancelStream := context.WithCancel(ctx)
	evCh := make(chan engine.Event, liveEventQueueCap)
	errCh := make(chan string, 4)
	doneCh := make(chan struct{})
	go streamWorker(streamCtx, client, opt.Interval, evCh, errCh, doneCh)
	defer func() {
		cancelStream()
		<-doneCh
	}()

	tick := opt.Tick
	if tick == nil {
		t := time.NewTicker(opt.Interval)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-evCh:
			snap.UpdatedAt, snap.StreamNote = opt.Clock.Now(), "connected"
			snap.Counts.add(ev.Kind)
			snap.Events = appendBounded(snap.Events, ev, opt.MaxEvents)
		case note := <-errCh:
			snap.StreamNote = note
		case <-tick:
			_ = refreshSnapshot(ctx, client, snap, opt, false)
			if ctx.Err() != nil {
				return nil
			}
		}
		if err := RenderFrame(out, *snap, opt.ANSI, opt.ANSI); err != nil {
			return err
		}
	}
}

func streamWorker(ctx context.Context, client *apiclient.Client, backoff time.Duration, evCh chan<- engine.Event, errCh chan<- string, done chan<- struct{}) {
	defer close(done)
	for ctx.Err() == nil {
		err := client.StreamEvents(ctx, func(ev engine.Event) error {
			select {
			case evCh <- ev:
			default:
			}
			return nil
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			select {
			case errCh <- "reconnecting: " + err.Error():
			default:
			}
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func refreshSnapshot(ctx context.Context, client *apiclient.Client, snap *Snapshot, opt TopOptions, loadInitialEvents bool) error {
	st, err := client.Status(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		snap.UpdatedAt = opt.Clock.Now()
		snap.StatusOK = false
		snap.LastError = err.Error()
		return err
	}
	snap.UpdatedAt = opt.Clock.Now()
	snap.Status, snap.StatusOK, snap.LastError = st, true, ""

	decs, err := client.ListDecisions(ctx)
	if err != nil {
		if ctx.Err() == nil {
			snap.LastError = err.Error()
		}
	} else {
		snap.TotalDecision = len(decs)
		snap.Decisions = slices.Clone(decs[:min(len(decs), opt.MaxDecisions)])
	}

	if loadInitialEvents {
		seedEvents(ctx, client, snap, opt.MaxEvents)
	}
	return nil
}

func seedEvents(ctx context.Context, client *apiclient.Client, snap *Snapshot, maxEvents int) {
	evs, err := client.RecentEvents(ctx, maxEvents)
	if err != nil {
		if ctx.Err() == nil {
			snap.LastError = err.Error()
		}
		return
	}
	if len(evs) > maxEvents {
		evs = evs[len(evs)-maxEvents:]
	}
	snap.Events = slices.Clone(evs)
	for _, ev := range snap.Events {
		snap.Counts.add(ev.Kind)
	}
}

func appendBounded(list []engine.Event, ev engine.Event, limit int) []engine.Event {
	list = append(list, ev)
	if len(list) > limit {
		copy(list, list[len(list)-limit:])
		list = list[:limit]
	}
	return list
}

// RenderFrame formats snap into a single buffered frame and writes it to w.
func RenderFrame(w io.Writer, snap Snapshot, ansi, clearScreen bool) error {
	var b bytes.Buffer
	if clearScreen {
		b.WriteString("\x1b[H\x1b[2J")
	}
	bold, reset, dim, green, red, yellow := "", "", "", "", "", ""
	if ansi {
		bold, reset, dim = "\x1b[1m", "\x1b[0m", "\x1b[2m"
		green, red, yellow = "\x1b[32m", "\x1b[31m", "\x1b[33m"
	}
	readyTxt := red + "DRAINING" + reset
	if snap.StatusOK && snap.Status.Ready {
		readyTxt = green + "READY" + reset
	} else if !snap.StatusOK {
		readyTxt = red + "UNREACHABLE" + reset
	}
	fmt.Fprintf(&b, "%sAEGIS TOP%s  [%s]  mode=%s  enforcement=%s  routes=%d  uptime=%ds  updated=%s\n",
		bold, reset, readyTxt,
		Sanitize(snap.Status.Mode), Sanitize(snap.Status.Enforcement),
		snap.Status.Routes, snap.Status.UptimeSeconds, snap.UpdatedAt.UTC().Format(time.TimeOnly))

	fmt.Fprintf(&b, "%sEVENTS%s     allowed=%d  denied=%d  chal_issued=%d  chal_solved=%d  chal_failed=%d  token_warn=%d",
		bold, reset, snap.Counts.Allowed, snap.Counts.Denied, snap.Counts.Issued, snap.Counts.Solved, snap.Counts.Failed, snap.Counts.TokenWarn)
	if snap.StreamNote != "" {
		fmt.Fprintf(&b, "  stream=%s", Sanitize(snap.StreamNote))
	}
	b.WriteByte('\n')
	if snap.LastError != "" {
		fmt.Fprintf(&b, "%sWARN:%s %s\n", yellow, reset, Sanitize(snap.LastError))
	}

	writeDecisionsSection(&b, snap, bold, dim, reset)
	writeEventsSection(&b, snap, bold, dim, reset)
	_, err := w.Write(b.Bytes())
	return err
}

func writeDecisionsSection(b *bytes.Buffer, snap Snapshot, bold, dim, reset string) {
	fmt.Fprintf(b, "\n%sACTIVE DECISIONS (%d shown / %d total)%s\n", bold, len(snap.Decisions), snap.TotalDecision, reset)
	if len(snap.Decisions) == 0 {
		fmt.Fprintf(b, "  %s(none)%s\n", dim, reset)
		return
	}
	fmt.Fprintf(b, "  %-8s %-24s %-8s %-20s %s\n", "SCOPE", "KEY", "ACTION", "EXPIRES", "REASON")
	for _, d := range snap.Decisions {
		exp := "never"
		if !d.ExpiresAt.IsZero() {
			exp = d.ExpiresAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(b, "  %-8s %-24s %-8s %-20s %s\n",
			Sanitize(string(d.Scope)), truncate(Sanitize(d.Key), 24),
			Sanitize(string(d.Action)), exp, truncate(Sanitize(d.Reason), 40))
	}
}

func writeEventsSection(b *bytes.Buffer, snap Snapshot, bold, dim, reset string) {
	fmt.Fprintf(b, "\n%sRECENT EVENTS (%d)%s\n", bold, len(snap.Events), reset)
	if len(snap.Events) == 0 {
		fmt.Fprintf(b, "  %s(none)%s\n", dim, reset)
		return
	}
	fmt.Fprintf(b, "  %-10s %-22s %-18s %-12s %-6s %s\n", "TIME", "KIND", "CLIENT", "ACTION", "SCORE", "REASON")
	for i := len(snap.Events) - 1; i >= 0; i-- {
		ev := snap.Events[i]
		ip := "-"
		if ev.ClientIP.IsValid() {
			ip = ev.ClientIP.String()
		}
		fmt.Fprintf(b, "  %-10s %-22s %-18s %-12s %-6d %s\n",
			ev.Timestamp.UTC().Format(time.TimeOnly),
			truncate(Sanitize(string(ev.Kind)), 22),
			truncate(Sanitize(ip), 18),
			truncate(Sanitize(string(ev.Action)), 12), ev.Score,
			truncate(Sanitize(ev.Reason), 36))
	}
}

// Sanitize strips control, Unicode format/line-separator, and invalid UTF-8 runes (including ANSI ESC/CSI and BiDi overrides).
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return -1
		}
		return r
	}, s)
}

func truncate(s string, maxRunes int) string {
	if maxRunes <= 1 || len(s) <= maxRunes {
		return s
	}
	count, cutIdx := 0, 0
	for idx := range s {
		if count == maxRunes-1 {
			cutIdx = idx
		}
		if count == maxRunes {
			return s[:cutIdx] + "…"
		}
		count++
	}
	return s
}
