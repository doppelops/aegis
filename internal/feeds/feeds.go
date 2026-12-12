// Package feeds provides a lock-free CIDR lookup table and local feed SignalProvider.
package feeds

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxFeedFileBytes  = 16 << 20
	defaultMaxEntries = 1_000_000
	validKindMask     = KindSafelist | KindBlocklist | KindChallengelist | KindDatacenter
)

// KindMask is a bitmask of feed kinds matching an IP address.
type KindMask uint8

// Feed classification bits (order matches config.FeedKinds).
const (
	KindSafelist KindMask = 1 << iota
	KindBlocklist
	KindChallengelist
	KindDatacenter
)

var _ engine.SignalProvider = (*Store)(nil)

// ErrFeedLimit is returned when total configured feed entries exceed the 1,000,000-entry cap.
var ErrFeedLimit = errors.New("feeds: entry limit exceeded")

// ErrFeedEmpty reports a refresh that returned no entries for a feed that had some; the old ones stay.
var ErrFeedEmpty = errors.New("feeds: the source returned no entries, keeping the last copy")

var resultsByMask = buildResultsTable() // pre-computed for all 16 masks (0 allocs/op)

func buildResultsTable() (tbl [16]engine.SignalResult) {
	shortCircuit := [4]engine.Action{engine.ActionAllow, engine.ActionDeny, "", ""}
	for m := KindMask(1); m < 16; m++ {
		for i, name := range config.FeedKinds {
			if m&(1<<i) == 0 {
				continue
			}
			tbl[m].Tags = append(tbl[m].Tags, "feed:"+name)
			if m&KindSafelist == 0 {
				tbl[m].ScoreDelta += config.FeedKindDeltas[i]
			}
			if tbl[m].Reason == "" {
				tbl[m].Reason, tbl[m].ShortCircuit = "feed:"+name, shortCircuit[i]
			}
		}
	}
	return tbl
}

type ipRange struct{ lo, hi netip.Addr }

// Table is an immutable, lock-free IPv4/IPv6 CIDR lookup table backed by merged sorted intervals.
// IPv4 and IPv6 ranges are strictly disjoint under netip.Addr.Compare and Addr.Next.
type Table struct {
	ranges           [4][]ipRange
	operatorSafelist []ipRange     // non-preset safelist ranges that override crawler impersonation checks
	crawlers         []crawlerRule // loaded verified-crawler preset rules for UA impersonation scoring
}

// Builder accumulates validated CIDR prefixes (zero value ready to use, capped at 1,000,000 entries).
type Builder struct {
	ranges     [4][]ipRange
	entries    int
	maxEntries int
}

func newBuilderWithLimit(limit int) *Builder { return &Builder{maxEntries: limit} }

// Insert validates and adds prefix p to each feed kind bit set in kind.
func (b *Builder) Insert(p netip.Prefix, kind KindMask) error {
	if kind == 0 || kind&^validKindMask != 0 {
		return fmt.Errorf("feeds: invalid kind mask %d", kind)
	}
	norm, err := config.NormalizeFeedPrefix(p)
	if err != nil {
		return err
	}
	limit := b.maxEntries
	if limit <= 0 {
		limit = defaultMaxEntries
	}
	if b.entries >= limit {
		return ErrFeedLimit
	}
	b.entries++
	r := prefixRange(norm)
	for i := range 4 {
		if kind&(1<<i) != 0 {
			b.ranges[i] = append(b.ranges[i], r)
		}
	}
	return nil
}

// Build clones, sorts, and merges overlapping/adjacent ranges, returning an immutable Table.
func (b *Builder) Build() *Table {
	t := &Table{}
	for i, rs := range b.ranges {
		// Clone before sorting/compacting so reusing Builder can never mutate an already-published Table.
		t.ranges[i] = mergeRanges(slices.Clone(rs))
	}
	return t
}

// Lookup returns the union of all KindMasks containing ip with zero heap allocations.
func (t *Table) Lookup(ip netip.Addr) (mask KindMask) {
	if t == nil || !ip.IsValid() {
		return 0
	}
	ip = ip.Unmap()
	for i, rs := range t.ranges {
		if containsIP(rs, ip) {
			mask |= 1 << i
		}
	}
	return mask
}

func prefixRange(p netip.Prefix) ipRange {
	b := p.Addr().AsSlice()
	for d := p.Bits(); d < len(b)*8; d++ {
		b[d>>3] |= 1 << (7 - uint(d&7))
	}
	hi, _ := netip.AddrFromSlice(b)
	return ipRange{lo: p.Addr(), hi: hi}
}

func mergeRanges(rs []ipRange) []ipRange {
	if len(rs) < 2 {
		return rs
	}
	slices.SortFunc(rs, func(a, b ipRange) int { return a.lo.Compare(b.lo) })
	out := rs[:1]
	for _, cur := range rs[1:] {
		if last := &out[len(out)-1]; cur.lo.Compare(last.hi) > 0 && last.hi.Next() != cur.lo {
			out = append(out, cur)
		} else if cur.hi.Compare(last.hi) > 0 {
			last.hi = cur.hi
		}
	}
	return out
}

// Options configures remote FeedSource syncing, deterministic clock injection, and observability callbacks.
type Options struct {
	Clock         engine.Clock
	HTTPClient    *http.Client
	OnRefreshErr  func(feed string, err error)
	OnFeedEntries func(feed, kind string, count int)
}

// Store holds an atomically swapped Table and implements engine.SignalProvider.
type Store struct {
	table         atomic.Pointer[Table]
	mu            sync.Mutex
	syncMu        sync.Mutex
	clock         engine.Clock
	httpClient    *http.Client
	onRefreshErr  func(string, error)
	onFeedEntries func(string, string, int)
	staticRanges  [4][]ipRange
	staticCount   int
	remotes       map[string]*remoteFeed
	activeFeeds   map[string]string
	wakeCh        chan struct{}
	loopCancel    context.CancelFunc
	startOnce     sync.Once
	stopOnce      sync.Once
	wg            sync.WaitGroup
}

// New builds a Store from configured inline, file, and remote HTTP feeds using default options.
func New(cfgs []config.FeedConfig) (*Store, error) {
	return NewWithOptions(cfgs, Options{})
}

// NewWithOptions builds a Store with custom remote-sync options.
func NewWithOptions(cfgs []config.FeedConfig, opts Options) (*Store, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	if opts.OnRefreshErr == nil {
		opts.OnRefreshErr = func(string, error) {}
	}
	if opts.OnFeedEntries == nil {
		opts.OnFeedEntries = func(string, string, int) {}
	}
	s := &Store{
		clock:         opts.Clock,
		httpClient:    opts.HTTPClient,
		onRefreshErr:  opts.OnRefreshErr,
		onFeedEntries: opts.OnFeedEntries,
		remotes:       make(map[string]*remoteFeed),
		activeFeeds:   make(map[string]string),
		wakeCh:        make(chan struct{}, 1),
	}
	commit, err := s.PrepareReload(cfgs)
	if err != nil {
		return nil, err
	}
	commit()
	return s, nil
}

type feedCount struct {
	name, kind string
	count      int
}

type remoteSpec struct {
	cfg    config.FeedConfig
	preset string
}

// PrepareReload loads and validates all local feeds off-thread and stages remote HTTP feeds,
// returning an atomic commit function that preserves cached snapshots for unchanged remote feeds.
func (s *Store) PrepareReload(cfgs []config.FeedConfig) (func(), error) {
	var b Builder
	var remoteCfgs []remoteSpec
	staticCounts := make([]feedCount, 0, len(cfgs))
	seen := make(map[string]struct{}, len(cfgs))
	for _, raw := range cfgs {
		f, err := config.ExpandFeed(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[f.Name]; f.Name == "" || dup {
			return nil, fmt.Errorf("feeds: missing or duplicate feed name %q", f.Name)
		}
		seen[f.Name] = struct{}{}
		if err := config.ValidateFeed(f); err != nil {
			return nil, fmt.Errorf("feed %q: %w", f.Name, err)
		}
		if f.Type == "http" {
			remoteCfgs = append(remoteCfgs, remoteSpec{cfg: f, preset: raw.Preset})
			continue
		}
		before := b.entries
		if err := loadFeed(&b, f); err != nil {
			return nil, fmt.Errorf("feed %q: %w", f.Name, err)
		}
		staticCounts = append(staticCounts, feedCount{name: f.Name, kind: f.Kind, count: b.entries - before})
	}
	return func() { s.commitReload(b.ranges, b.entries, remoteCfgs, staticCounts) }, nil
}

func (s *Store) commitReload(staticRanges [4][]ipRange, staticCount int, remoteCfgs []remoteSpec, staticCounts []feedCount) {
	s.mu.Lock()
	s.staticRanges, s.staticCount = staticRanges, staticCount
	resetCounts, needWake := s.reconcileRemotesLocked(remoteCfgs)
	removed := s.diffActiveFeedsLocked(staticCounts, remoteCfgs)
	s.table.Store(s.rebuildTableLocked())
	s.mu.Unlock()
	for _, sc := range removed {
		s.onFeedEntries(sc.name, sc.kind, -1)
	}
	for _, sc := range staticCounts {
		s.onFeedEntries(sc.name, sc.kind, sc.count)
	}
	for _, sc := range resetCounts {
		s.onFeedEntries(sc.name, sc.kind, sc.count)
	}
	if needWake {
		select {
		case s.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (s *Store) diffActiveFeedsLocked(staticCounts []feedCount, remoteCfgs []remoteSpec) []feedCount {
	next := make(map[string]string, len(staticCounts)+len(remoteCfgs))
	for _, sc := range staticCounts {
		next[sc.name] = sc.kind
	}
	for _, rf := range remoteCfgs {
		next[rf.cfg.Name] = rf.cfg.Kind
	}
	var removed []feedCount
	for name, oldKind := range s.activeFeeds {
		if next[name] != oldKind {
			removed = append(removed, feedCount{name: name, kind: oldKind})
		}
	}
	s.activeFeeds = next
	return removed
}

// IsDatacenter reports whether a loaded "datacenter" feed lists ip.
func (s *Store) IsDatacenter(ip netip.Addr) bool {
	return s.table.Load().Lookup(ip)&KindDatacenter != 0
}

// Name returns the SignalProvider name recorded in decision audit trails.
func (*Store) Name() string { return "feeds" }

// Evaluate looks up snap.Meta.ClientIP in the active Table and checks loaded verified-crawler feeds
// for User-Agent impersonation with zero allocations on the hot path.
func (s *Store) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	tbl := s.table.Load()
	if tbl == nil || snap == nil {
		return engine.SignalResult{}, nil
	}
	mask := tbl.Lookup(snap.Meta.ClientIP)
	res := resultsByMask[mask]
	if mask&KindSafelist != 0 {
		if len(tbl.crawlers) == 0 || snap.Meta.UserAgent == "" || containsIP(tbl.operatorSafelist, snap.Meta.ClientIP.Unmap()) {
			return res, nil
		}
		if imp, ok := tbl.checkImpersonation(snap.Meta.ClientIP, snap.Meta.UserAgent); ok {
			return mergeImpersonation(resultsByMask[mask&^KindSafelist], imp), nil
		}
		if c, ok := tbl.verifiedCrawler(snap.Meta.ClientIP, snap.Meta.UserAgent); ok {
			return c.verified[mask], nil
		}
		return res, nil
	}
	if mask&KindBlocklist != 0 {
		return res, nil
	}
	if imp, ok := tbl.checkImpersonation(snap.Meta.ClientIP, snap.Meta.UserAgent); ok {
		return mergeImpersonation(res, imp), nil
	}
	return res, nil
}

// ParseCIDRList parses newline-delimited CIDRs or bare IPs, ignoring blank lines and # / ; comments.
func ParseCIDRList(r io.Reader) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if err := parseCIDRStream(r, func(p netip.Prefix) error {
		if len(out) >= defaultMaxEntries {
			return ErrFeedLimit
		}
		out = append(out, p)
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func parseCIDRStream(r io.Reader, onPrefix func(netip.Prefix) error) error {
	lr := &io.LimitedReader{R: r, N: maxFeedFileBytes + 1}
	sc := bufio.NewScanner(lr)
	for lineNo := 1; sc.Scan(); lineNo++ {
		p, ok, err := parseCIDRLine(lineNo, sc.Text(), lr.N == 0)
		if err != nil {
			return err
		}
		if ok {
			if err := onPrefix(p); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read cidr list: %w", err)
	}
	if lr.N == 0 {
		return fmt.Errorf("cidr list exceeds %d-byte limit", maxFeedFileBytes)
	}
	return nil
}

func parseCIDRLine(lineNo int, raw string, truncated bool) (netip.Prefix, bool, error) {
	if lineNo == 1 {
		raw = strings.TrimPrefix(raw, "\xef\xbb\xbf")
	}
	raw, _, _ = strings.Cut(raw, "#")
	raw, _, _ = strings.Cut(raw, ";")
	if raw = strings.TrimSpace(raw); raw == "" {
		return netip.Prefix{}, false, nil
	}
	p, err := config.ParseFeedPrefix(raw)
	if err == nil {
		return p, true, nil
	}
	if truncated {
		return netip.Prefix{}, false, fmt.Errorf("cidr list exceeds %d-byte limit", maxFeedFileBytes)
	}
	if errors.Is(err, config.ErrBroadPrefix) {
		return netip.Prefix{}, false, fmt.Errorf("line %d: %w", lineNo, err)
	}
	// Never echo raw line contents so a misconfigured path to a secret file cannot leak into logs.
	return netip.Prefix{}, false, fmt.Errorf("line %d: invalid IP or CIDR", lineNo)
}

func kindMaskFor(kindName string) (KindMask, error) {
	idx := slices.Index(config.FeedKinds[:], kindName)
	if idx < 0 {
		return 0, fmt.Errorf("unsupported kind %q", kindName)
	}
	return KindMask(1 << idx), nil
}

func loadFeed(b *Builder, f config.FeedConfig) error {
	kind, err := kindMaskFor(f.Kind)
	if err != nil {
		return err
	}
	switch f.Type {
	case "inline":
		if f.Format != "" {
			return fmt.Errorf("inline feed does not support format %q", f.Format)
		}
		return insertRaw(b, f.CIDRs, kind)
	case "file":
		return loadFileFeed(b, f.Path, f.Format, kind)
	default:
		return fmt.Errorf("unsupported feed type %q", f.Type)
	}
}

func insertRaw(b *Builder, entries []string, kind KindMask) error {
	for _, raw := range entries {
		p, err := config.ParseFeedPrefix(raw)
		if err != nil {
			return err
		}
		if err := b.Insert(p, kind); err != nil {
			return err
		}
	}
	return nil
}

func loadFileFeed(b *Builder, path, format string, kind KindMask) error {
	normFormat, err := normalizeFeedFormat(format)
	if err != nil {
		return err
	}
	// Stat before opening so a FIFO or device node at path does not block SIGHUP/shutdown,
	// then verify the opened handle is still a regular file.
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("feed path %q must be a regular file", path)
	}
	file, err := os.Open(path) //nolint:gosec // operator-supplied feed path
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if openInfo, err := file.Stat(); err != nil {
		return err
	} else if !openInfo.Mode().IsRegular() {
		return fmt.Errorf("feed path %q must be a regular file", path)
	}
	if normFormat == "json" {
		prefixes, err := ParseJSONPrefixes(file)
		if err != nil {
			return err
		}
		for _, p := range prefixes {
			if err := b.Insert(p, kind); err != nil {
				return err
			}
		}
		return nil
	}
	return parseCIDRStream(file, func(p netip.Prefix) error {
		return b.Insert(p, kind)
	})
}
