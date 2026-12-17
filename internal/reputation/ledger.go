package reputation

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// Bounds and the proxy check.
const (
	maxIPsPerASN = 64               // distinct clients tracked per ASN
	maxHits      = 1<<16 - 1        // hits per category saturate here
	period       = 10 * time.Minute // the proxy check judges traffic in periods this long
	minPeriod    = 100              // events in a period before it is judged
	maxGroups    = 4096             // networks counted per period
	minSolves    = 3                // solved challenges that mark a network as many visitors
)

type ipEntry struct {
	key         netip.Prefix
	asn         uint32
	org         string
	country     string
	datacenter  bool
	cats        uint8
	hits        [nCategories]uint16 // counted at most once a minute per category
	lastMin     [nCategories]int64  // the minute last counted, per category
	first, last time.Time
	seq         uint64 // the ledger's seq at its last hub-relevant hit (hubCats)
}

type asnEntry struct {
	asn        uint32
	org        string
	datacenter bool
	ips        []netip.Prefix // distinct clients, at most maxIPsPerASN
	more       bool
	cats       uint8
	hits       int
	last       time.Time
}

type groupCount struct{ events, solves int }

type setAside struct {
	until         time.Time
	share, solves int
}

// Ledger notes bad clients from Aegis's events. It is an events.Writer with a queue of its own, so
// it never slows a request; when that queue is full, events are dropped and counted.
type Ledger struct {
	clock engine.Clock

	mu        sync.Mutex
	window    time.Duration
	maxIPs    int
	maxASNs   int
	never     []netip.Prefix
	ips       map[netip.Prefix]*ipEntry
	asns      map[uint32]*asnEntry
	seq       uint64
	periodAt  time.Time
	total     int
	groups    map[netip.Prefix]*groupCount
	aside     map[netip.Prefix]setAside
	lastPrune time.Time
	push      engine.ReputationPush
}

// New builds a Ledger from validated settings. extraNever lists more addresses or CIDRs never
// noted: the trusted proxies and Cloudflare's ranges. A nil clock is the system clock.
func New(cfg config.ReputationConfig, extraNever []string, clock engine.Clock) *Ledger {
	return &Ledger{clock: cmp.Or[engine.Clock](clock, engine.SystemClock{}), window: time.Duration(cfg.Window),
		maxIPs: cfg.MaxIPs, maxASNs: cfg.MaxASNs, never: never(extraNever, cfg.NeverReport),
		ips: map[netip.Prefix]*ipEntry{}, asns: map[uint32]*asnEntry{}, groups: map[netip.Prefix]*groupCount{}, aside: map[netip.Prefix]setAside{}}
}

// WriteBatch implements events.Writer.
func (l *Ledger) WriteBatch(_ context.Context, batch []engine.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range batch {
		l.noteLocked(&batch[i])
	}
	l.pruneLocked(l.clock.Now(), false)
	return nil
}

// Close implements events.Writer.
func (*Ledger) Close() error { return nil }

// SetPushStatus records the latest outcome of sending findings to a central hub.
func (l *Ledger) SetPushStatus(p engine.ReputationPush) {
	l.mu.Lock()
	l.push = p
	l.mu.Unlock()
}

// Seq returns the ledger's current hub-change sequence number.
func (l *Ledger) Seq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

func (l *Ledger) noteLocked(ev *engine.Event) {
	key, ok := keyOf(ev.ClientIP)
	if !ok || !public(key, l.never) {
		return
	}
	at := cmp.Or(ev.Timestamp, l.clock.Now())
	l.countLocked(groupOf(key), ev.Kind, at)
	cat, ok := classify(ev)
	if a, set := l.aside[groupOf(key)]; !ok || set && at.Before(a.until) {
		return
	}
	e := l.ips[key]
	if e == nil {
		if len(l.ips) >= l.maxIPs {
			l.evictLocked()
		}
		e = &ipEntry{key: key, first: at}
		l.ips[key] = e
	}
	enrich(e, ev)
	e.last = at
	e.cats |= 1 << cat
	if m := at.Unix() / 60; m != e.lastMin[cat] { // a client knocking on and on counts once a minute
		e.lastMin[cat], e.hits[cat] = m, min(e.hits[cat]+1, maxHits)
		if hubCats&(1<<cat) != 0 { // forgeable drops and possibly circular bans never move what a hub sees
			l.seq++
			e.seq = l.seq
		}
		l.noteASNLocked(ev, key, cat, at)
	}
}

// enrich keeps what is known about a client: an event without GeoIP or ASN data (an ingested
// router drop, say) leaves what earlier events said.
func enrich(e *ipEntry, ev *engine.Event) {
	if ev.ASN != 0 {
		e.asn, e.org = ev.ASN, ev.ASNOrg
	}
	e.country = cmp.Or(ev.Country, e.country)
	e.datacenter = e.datacenter || ev.Datacenter
}

func (l *Ledger) noteASNLocked(ev *engine.Event, key netip.Prefix, cat category, at time.Time) {
	if ev.ASN == 0 {
		return
	}
	a := l.asns[ev.ASN]
	if a == nil {
		if len(l.asns) >= l.maxASNs {
			l.evictASNLocked()
		}
		a = &asnEntry{asn: ev.ASN}
		l.asns[ev.ASN] = a
	}
	a.org, a.datacenter, a.last = cmp.Or(ev.ASNOrg, a.org), a.datacenter || ev.Datacenter, at
	a.cats |= 1 << cat
	a.hits++
	switch {
	case slices.Contains(a.ips, key):
	case len(a.ips) < maxIPsPerASN:
		a.ips = append(a.ips, key)
	default:
		a.more = true
	}
}

// countLocked counts every event toward the proxy check and judges a period when the next begins.
// When visitors' addresses are misread, they all seem to come from the proxy: one network carries
// much of the traffic and solves challenges like many people. It is set aside, not noted, for a window.
func (l *Ledger) countLocked(group netip.Prefix, kind engine.EventKind, at time.Time) {
	if at.Sub(l.periodAt) >= period { // events arrive a little out of order: only a later one moves on
		l.judgeLocked(at)
		l.periodAt, l.total = at, 0
		clear(l.groups)
	}
	l.total++
	g := l.groups[group]
	if g == nil {
		if len(l.groups) >= maxGroups {
			return
		}
		g = &groupCount{}
		l.groups[group] = g
	}
	g.events++
	if kind == engine.EventChallengeSolved {
		g.solves++
	}
}

func (l *Ledger) judgeLocked(now time.Time) {
	if l.total < minPeriod {
		return
	}
	for group, g := range l.groups {
		if g.events*10 > l.total*3 && g.solves >= minSolves {
			l.aside[group] = setAside{until: now.Add(l.window), share: g.events * 100 / l.total, solves: g.solves}
			l.forgetLocked(group)
		}
	}
}

func (l *Ledger) forgetLocked(group netip.Prefix) {
	maps.DeleteFunc(l.ips, func(k netip.Prefix, _ *ipEntry) bool { return group.Overlaps(k) })
	for n, a := range l.asns {
		a.ips = slices.DeleteFunc(a.ips, group.Overlaps)
		if len(a.ips) == 0 && !a.more {
			delete(l.asns, n)
		}
	}
}

// pruneLocked drops what is older than the window, at most once a minute unless forced.
func (l *Ledger) pruneLocked(now time.Time, force bool) {
	if !force && now.Sub(l.lastPrune) < time.Minute {
		return
	}
	l.lastPrune = now
	cut := now.Add(-l.window)
	maps.DeleteFunc(l.ips, func(_ netip.Prefix, e *ipEntry) bool { return e.last.Before(cut) })
	maps.DeleteFunc(l.asns, func(_ uint32, a *asnEntry) bool { return a.last.Before(cut) })
	maps.DeleteFunc(l.aside, func(_ netip.Prefix, s setAside) bool { return !now.Before(s.until) })
}

// evictLocked makes room in a full ledger: the sixteenth seen longest ago goes.
func (l *Ledger) evictLocked() {
	es := slices.SortedFunc(maps.Values(l.ips), func(a, b *ipEntry) int { return a.last.Compare(b.last) })
	for _, e := range es[:max(1, len(es)/16)] {
		delete(l.ips, e.key)
	}
}

func (l *Ledger) evictASNLocked() {
	as := slices.SortedFunc(maps.Values(l.asns), func(a, b *asnEntry) int { return a.last.Compare(b.last) })
	for _, a := range as[:max(1, len(as)/16)] {
		delete(l.asns, a.asn)
	}
}
