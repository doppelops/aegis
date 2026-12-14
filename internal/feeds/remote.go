package feeds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

const (
	defaultRefreshInterval = time.Hour
	defaultFetchTimeout    = 15 * time.Second
	maxFeedRedirects       = 5
	maxValidatorBytes      = 1024
)

// FetchResult holds a parsed remote feed snapshot or signals 304 Not Modified.
type FetchResult struct {
	Prefixes     []netip.Prefix
	ETag         string
	LastModified string
	NotModified  bool
}

// FeedSource fetches a remote CIDR feed snapshot using conditional HTTP validators.
type FeedSource interface {
	Fetch(ctx context.Context, etag, lastModified string) (FetchResult, error)
}

type remoteFeed struct {
	cfg      config.FeedConfig
	preset   string
	format   string
	kind     KindMask
	interval time.Duration
	src      FeedSource
	etag     string
	lastMod  string
	prefixes []netip.Prefix
	nextPoll time.Time
}

// HTTPSource implements FeedSource over HTTP/HTTPS with ETag/Last-Modified caching and redirect downgrade checks.
type HTTPSource struct {
	url, format string
	client      *http.Client
}

func capValidator(v string) string {
	if len(v) > maxValidatorBytes {
		return ""
	}
	return v
}

func mergeValidator(prev, next string) string {
	if v := capValidator(next); v != "" {
		return v
	}
	return prev
}

// NewHTTPSource constructs an HTTPSource with bounded timeout and strict redirect policy.
func NewHTTPSource(rawURL, format string, allowInsecureHTTP bool, base *http.Client) *HTTPSource {
	var transport http.RoundTripper
	timeout := defaultFetchTimeout
	if base != nil {
		transport = base.Transport
		if base.Timeout > 0 {
			timeout = base.Timeout
		}
	}
	if transport == nil {
		policy := config.DialAllowPrivate
		if allowInsecureHTTP {
			policy = config.DialAllowLoopback
		}
		transport = config.SafeTransport(policy)
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxFeedRedirects {
				return errors.New("feeds: too many redirects")
			}
			// Never allow an https:// hop to downgrade to http:// even when allow_insecure_http is set.
			allowHTTP := allowInsecureHTTP && len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "http")
			return config.ValidateFeedURL(req.URL.String(), allowHTTP)
		},
	}
	return &HTTPSource{url: rawURL, format: format, client: client}
}

// Fetch performs a conditional GET, honoring 304 Not Modified and bounding response size and prefixes.
func (h *HTTPSource) Fetch(ctx context.Context, etag, lastModified string) (FetchResult, error) {
	normFormat, err := normalizeFeedFormat(h.format)
	if err != nil {
		return FetchResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, nil)
	if err != nil {
		return FetchResult{}, errors.New("build http request failed")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			return FetchResult{}, fmt.Errorf("http get: %w", ue.Err)
		}
		return FetchResult{}, errors.New("http get failed")
	}
	defer func() { _ = resp.Body.Close() }()
	return parseHTTPResponse(resp, normFormat, etag, lastModified)
}

func parseHTTPResponse(resp *http.Response, format, etag, lastModified string) (FetchResult, error) {
	if resp.StatusCode == http.StatusNotModified && (etag != "" || lastModified != "") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return FetchResult{
			NotModified:  true,
			ETag:         mergeValidator(etag, resp.Header.Get("ETag")),
			LastModified: mergeValidator(lastModified, resp.Header.Get("Last-Modified")),
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return FetchResult{}, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	parse := ParseCIDRList
	if format == "json" {
		parse = ParseJSONPrefixes
	}
	prefixes, err := parse(resp.Body)
	if err != nil {
		return FetchResult{}, err
	}
	return FetchResult{
		Prefixes:     prefixes,
		ETag:         capValidator(resp.Header.Get("ETag")),
		LastModified: capValidator(resp.Header.Get("Last-Modified")),
	}, nil
}

// Start launches the background remote feed sync loop and returns a Stop function that cancels in-flight fetches and waits for exit.
func (s *Store) Start(ctx context.Context) func() {
	s.startOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		s.loopCancel = cancel
		s.wg.Go(func() { s.runSyncLoop(loopCtx) })
	})
	return func() {
		s.stopOnce.Do(func() {
			if s.loopCancel != nil {
				s.loopCancel()
			}
		})
		s.wg.Wait()
	}
}

func (s *Store) runSyncLoop(ctx context.Context) {
	for ctx.Err() == nil {
		s.syncDue(ctx, false)
		if ctx.Err() != nil {
			return
		}
		var timer *time.Timer
		var timerCh <-chan time.Time
		if wait := s.nextPollWait(); wait > 0 {
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}
		select {
		case <-ctx.Done():
		case <-s.wakeCh:
		case <-timerCh:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// SyncOnce fetches every configured remote feed immediately (ignoring poll timers), retaining last-known-good snapshots on error.
func (s *Store) SyncOnce(ctx context.Context) { s.syncDue(ctx, true) }

func (s *Store) syncDue(ctx context.Context, force bool) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	type pollJob struct {
		name, etag, lastMod string
		rf                  *remoteFeed
		src                 FeedSource
	}
	s.mu.Lock()
	now := s.clock.Now()
	jobs := make([]pollJob, 0, len(s.remotes))
	for name, rf := range s.remotes {
		if force || rf.nextPoll.IsZero() || !now.Before(rf.nextPoll) {
			jobs = append(jobs, pollJob{name: name, etag: rf.etag, lastMod: rf.lastMod, rf: rf, src: rf.src})
		}
	}
	s.mu.Unlock()
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		res, err := job.src.Fetch(ctx, job.etag, job.lastMod)
		if ctx.Err() != nil {
			return
		}
		s.applyFetchResult(job.name, job.rf, res, err)
	}
}

func normalizePrefixes(raw []netip.Prefix) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, len(raw))
	for i, p := range raw {
		norm, err := config.NormalizeFeedPrefix(p)
		if err != nil {
			return nil, err
		}
		out[i] = norm
	}
	return out, nil
}

func (s *Store) applyFetchResult(name string, target *remoteFeed, res FetchResult, fetchErr error) {
	var normalized []netip.Prefix
	if fetchErr == nil && !res.NotModified {
		normalized, fetchErr = normalizePrefixes(res.Prefixes)
	}
	s.mu.Lock()
	rf, ok := s.remotes[name]
	if !ok || rf != target {
		s.mu.Unlock()
		return
	}
	rf.nextPoll = s.clock.Now().Add(rf.interval)
	if fetchErr != nil {
		s.mu.Unlock()
		s.onRefreshErr(name, fetchErr)
		return
	}
	if res.NotModified {
		rf.etag, rf.lastMod = capValidator(res.ETag), capValidator(res.LastModified)
		s.mu.Unlock()
		return
	}
	// An empty reply is far more often a broken source than a list that really became empty, and taking
	// it would silently unblock everything on the list.
	if len(normalized) == 0 && len(rf.prefixes) > 0 {
		s.mu.Unlock()
		s.onRefreshErr(name, ErrFeedEmpty)
		return
	}
	if s.countEntriesLocked(name)+len(normalized) > defaultMaxEntries {
		s.mu.Unlock()
		s.onRefreshErr(name, ErrFeedLimit)
		return
	}
	rf.prefixes, rf.etag, rf.lastMod = normalized, capValidator(res.ETag), capValidator(res.LastModified)
	kind, count := rf.cfg.Kind, len(rf.prefixes)
	s.table.Store(s.rebuildTableLocked())
	s.mu.Unlock()
	s.onFeedEntries(name, kind, count)
}

func (s *Store) countEntriesLocked(exclude string) int {
	total := s.staticCount
	for name, rf := range s.remotes {
		if name != exclude {
			total += len(rf.prefixes)
		}
	}
	return total
}

func (s *Store) nextPollWait() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.remotes) == 0 {
		return 0
	}
	now := s.clock.Now()
	var earliest time.Time
	for _, rf := range s.remotes {
		if rf.nextPoll.IsZero() {
			return time.Millisecond
		}
		if earliest.IsZero() || rf.nextPoll.Before(earliest) {
			earliest = rf.nextPoll
		}
	}
	if d := earliest.Sub(now); d > 0 {
		return d
	}
	return time.Millisecond
}

func (s *Store) reconcileRemotesLocked(cfgs []remoteSpec) ([]feedCount, bool) {
	next := make(map[string]*remoteFeed, len(cfgs))
	var resetCounts []feedCount
	total, needWake := s.staticCount, false
	for _, spec := range cfgs {
		f := spec.cfg
		kind, _ := kindMaskFor(f.Kind)
		format, _ := normalizeFeedFormat(f.Format)
		interval := f.RefreshInterval.Duration()
		if interval <= 0 {
			interval = defaultRefreshInterval
		}
		if cur, ok := s.remotes[f.Name]; ok && cur.cfg.URL == f.URL && cur.format == format && cur.cfg.Kind == f.Kind && cur.cfg.AllowInsecureHTTP == f.AllowInsecureHTTP {
			cur.cfg, cur.preset, cur.interval = f, spec.preset, interval
			if total+len(cur.prefixes) > defaultMaxEntries {
				cur.prefixes, cur.etag, cur.lastMod, cur.nextPoll = nil, "", "", time.Time{}
				resetCounts, needWake = append(resetCounts, feedCount{name: f.Name, kind: f.Kind}), true
			} else {
				total += len(cur.prefixes)
				if maxNext := s.clock.Now().Add(interval); cur.nextPoll.After(maxNext) {
					cur.nextPoll, needWake = maxNext, true
				}
			}
			next[f.Name] = cur
			continue
		}
		next[f.Name] = &remoteFeed{cfg: f, preset: spec.preset, format: format, kind: kind, interval: interval, src: NewHTTPSource(f.URL, format, f.AllowInsecureHTTP, s.httpClient)}
		resetCounts, needWake = append(resetCounts, feedCount{name: f.Name, kind: f.Kind}), true
	}
	s.remotes = next
	return resetCounts, needWake
}

func (s *Store) rebuildTableLocked() *Table {
	var combined [4][]ipRange
	for i := range 4 {
		combined[i] = append(combined[i], s.staticRanges[i]...)
	}
	operatorSafelist := append([]ipRange(nil), s.staticRanges[0]...)
	for _, rf := range s.remotes {
		operatorSafelist = appendRemoteRanges(&combined, operatorSafelist, rf)
	}
	t := &Table{
		operatorSafelist: mergeRanges(operatorSafelist),
		crawlers:         buildCrawlerRules(s.remotes),
	}
	for i, rs := range combined {
		t.ranges[i] = mergeRanges(rs)
	}
	return t
}

func appendRemoteRanges(combined *[4][]ipRange, operatorSafelist []ipRange, rf *remoteFeed) []ipRange {
	isOperatorSafe := rf.preset == "" && rf.kind&KindSafelist != 0
	for _, p := range rf.prefixes {
		r := prefixRange(p)
		for i := range 4 {
			if rf.kind&(1<<i) != 0 {
				combined[i] = append(combined[i], r)
			}
		}
		if isOperatorSafe {
			operatorSafelist = append(operatorSafelist, r)
		}
	}
	return operatorSafelist
}
