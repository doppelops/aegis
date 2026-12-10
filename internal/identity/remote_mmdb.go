package identity

import (
	"bytes"
	"cmp"
	"compress/gzip"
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

	"github.com/oschwald/maxminddb-golang"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	slotASN                   = 0
	slotCountry               = 1
	defaultGeoIPFetchTimeout  = 60 * time.Second
	maxGeoIPDownloadBytes     = 64 << 20
	maxGeoIPUncompressedBytes = 128 << 20
	maxGeoIPRedirects         = 5
	maxGeoIPValidatorBytes    = 1024
	initialGeoIPRetryBackoff  = 30 * time.Second
	maxGeoIPRetryBackoff      = 30 * time.Minute
)

// GeoIPOptions configures optional HTTP, clock, and logging hooks for remote GeoIP MMDB fetching.
type GeoIPOptions struct {
	Client       *http.Client
	Clock        engine.Clock
	OnRefresh    func(slot string, buildTime time.Time, sizeBytes int)
	OnRefreshErr func(slot string, err error)
}

type remoteReaders [2]*maxminddb.Reader

type remoteSlot struct {
	kind, url     string
	allowHTTP     bool
	interval      time.Duration
	etag, lastMod string
	nextPoll      time.Time
	failCount     int
}

type mmdbFetchResult struct {
	reader        *maxminddb.Reader
	size          int
	etag, lastMod string
	notMod        bool
}

type remoteGeoIP struct {
	baseClient   *http.Client
	clock        engine.Clock
	onRefresh    func(string, time.Time, int)
	onRefreshErr func(string, error)
	readers      atomic.Pointer[remoteReaders]
	mu, syncMu   sync.Mutex
	slots        [2]*remoteSlot
	wakeCh       chan struct{}
	startOnce    sync.Once
	stopOnce     sync.Once
	cancel       context.CancelFunc
	wg           sync.WaitGroup
}

func newRemoteGeoIP(opts GeoIPOptions) *remoteGeoIP {
	g := &remoteGeoIP{baseClient: opts.Client, clock: opts.Clock, onRefresh: opts.OnRefresh, onRefreshErr: opts.OnRefreshErr, wakeCh: make(chan struct{}, 1)}
	if g.clock == nil {
		g.clock = engine.SystemClock{}
	}
	if g.onRefresh == nil {
		g.onRefresh = func(string, time.Time, int) {}
	}
	if g.onRefreshErr == nil {
		g.onRefreshErr = func(string, error) {}
	}
	return g
}

func resolveGeoIPSlots(cfg config.GeoIPConfig) ([2]*remoteSlot, error) {
	var out [2]*remoteSlot
	kinds := [2]string{"asn", "country"}
	srcs := [2]config.GeoIPSourceConfig{cfg.ASN, cfg.Country}
	for i, src := range srcs {
		if !src.Enabled() {
			continue
		}
		u, err := src.ResolvedURL(kinds[i])
		if err != nil {
			return [2]*remoteSlot{}, err
		}
		if err := config.ValidateGeoIPURL(u, src.AllowInsecureHTTP); err != nil {
			return [2]*remoteSlot{}, err
		}
		out[i] = &remoteSlot{kind: kinds[i], url: u, allowHTTP: src.AllowInsecureHTTP, interval: src.EffectiveRefreshInterval()}
	}
	return out, nil
}

func (g *remoteGeoIP) applySlots(next [2]*remoteSlot) {
	g.mu.Lock()
	var nr remoteReaders
	if cur := g.readers.Load(); cur != nil {
		nr = *cur
	}
	changed := false
	for i := range 2 {
		prev, want := g.slots[i], next[i]
		if prev != nil && want != nil && prev.url == want.url && prev.allowHTTP == want.allowHTTP {
			prev.interval = want.interval
			continue
		}
		g.slots[i], nr[i], changed = want, nil, true
	}
	if changed {
		g.storeReaders(nr)
	}
	g.mu.Unlock()
	if changed {
		select {
		case g.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (g *remoteGeoIP) storeReaders(r remoteReaders) {
	if r[slotASN] == nil && r[slotCountry] == nil {
		g.readers.Store(nil)
		return
	}
	g.readers.Store(&r)
}

func (g *remoteGeoIP) lookup(ip netip.Addr, needASN, needCountry bool) (asn uint32, asnOrg, country string) {
	if r := g.readers.Load(); r != nil {
		return lookupReaders(r[slotASN], r[slotCountry], ip, needASN, needCountry)
	}
	return 0, "", ""
}

func (g *remoteGeoIP) start(ctx context.Context) func() {
	g.startOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		g.cancel = cancel
		g.wg.Go(func() { g.runLoop(loopCtx) })
	})
	return func() {
		g.stopOnce.Do(func() {
			if g.cancel != nil {
				g.cancel()
			}
		})
		g.wg.Wait()
	}
}

func (g *remoteGeoIP) runLoop(ctx context.Context) {
	for ctx.Err() == nil {
		g.syncDue(ctx, false)
		if ctx.Err() != nil {
			return
		}
		var timer *time.Timer
		var timerCh <-chan time.Time
		if wait := g.nextPollWait(); wait > 0 {
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}
		select {
		case <-ctx.Done():
		case <-g.wakeCh:
		case <-timerCh:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (g *remoteGeoIP) nextPollWait() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock.Now()
	var earliest time.Time
	for _, sl := range g.slots {
		if sl == nil {
			continue
		}
		if sl.nextPoll.IsZero() {
			return time.Millisecond
		}
		if earliest.IsZero() || sl.nextPoll.Before(earliest) {
			earliest = sl.nextPoll
		}
	}
	if earliest.IsZero() {
		return 0
	}
	return max(earliest.Sub(now), time.Millisecond)
}

func (g *remoteGeoIP) syncOnce(ctx context.Context) { g.syncDue(ctx, true) }

func (g *remoteGeoIP) syncDue(ctx context.Context, force bool) {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	type job struct {
		idx                int
		slot               *remoteSlot
		url, etag, lastMod string
		allowHTTP          bool
	}
	g.mu.Lock()
	now := g.clock.Now()
	var jobs []job
	for i, sl := range g.slots {
		if sl != nil && (force || sl.nextPoll.IsZero() || !now.Before(sl.nextPoll)) {
			jobs = append(jobs, job{i, sl, sl.url, sl.etag, sl.lastMod, sl.allowHTTP})
		}
	}
	g.mu.Unlock()
	for _, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		res, err := g.fetchMMDB(ctx, j.url, j.allowHTTP, j.etag, j.lastMod)
		if ctx.Err() == nil {
			g.applyFetch(j.idx, j.slot, res, err)
		}
	}
}

func (g *remoteGeoIP) applyFetch(idx int, target *remoteSlot, res mmdbFetchResult, fetchErr error) {
	g.mu.Lock()
	cur := g.slots[idx]
	if cur != target {
		g.mu.Unlock()
		return
	}
	now := g.clock.Now()
	if fetchErr != nil {
		cur.failCount++
		prev := g.readers.Load()
		cur.nextPoll = now.Add(retryDelay(cur.interval, cur.failCount, prev != nil && prev[idx] != nil))
		g.mu.Unlock()
		g.onRefreshErr(cur.kind, fetchErr)
		return
	}
	cur.failCount, cur.nextPoll, cur.etag, cur.lastMod = 0, now.Add(cur.interval), res.etag, res.lastMod
	var buildTime time.Time
	if !res.notMod && res.reader != nil {
		buildTime = time.Unix(int64(res.reader.Metadata.BuildEpoch), 0).UTC() //nolint:gosec // BuildEpoch is a Unix timestamp in seconds
		var nextReaders remoteReaders
		if prev := g.readers.Load(); prev != nil {
			nextReaders = *prev
		}
		nextReaders[idx] = res.reader
		g.storeReaders(nextReaders)
	}
	g.mu.Unlock()
	if !res.notMod && res.reader != nil {
		g.onRefresh(cur.kind, buildTime, res.size)
	}
}

func retryDelay(interval time.Duration, failCount int, hasLoaded bool) time.Duration {
	if hasLoaded {
		return interval
	}
	d := initialGeoIPRetryBackoff
	for i := 1; i < failCount && d < maxGeoIPRetryBackoff; i++ {
		d *= 2
	}
	return min(d, maxGeoIPRetryBackoff, interval)
}

func (g *remoteGeoIP) httpClient(allowInsecureHTTP bool) *http.Client {
	var transport http.RoundTripper
	timeout := defaultGeoIPFetchTimeout
	if g.baseClient != nil {
		transport = g.baseClient.Transport
		timeout = cmp.Or(g.baseClient.Timeout, defaultGeoIPFetchTimeout)
	}
	if transport == nil {
		policy := config.DialAllowPrivate
		if allowInsecureHTTP {
			policy = config.DialAllowLoopback
		}
		transport = config.SafeTransport(policy)
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxGeoIPRedirects {
				return errors.New("geoip: too many redirects")
			}
			allowHTTP := allowInsecureHTTP && len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "http")
			return config.ValidateGeoIPURL(req.URL.String(), allowHTTP)
		},
	}
}

func (g *remoteGeoIP) fetchMMDB(ctx context.Context, rawURL string, allowHTTP bool, etag, lastMod string) (mmdbFetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return mmdbFetchResult{}, errors.New("build http request failed")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}
	resp, err := g.httpClient(allowHTTP).Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			return mmdbFetchResult{}, fmt.Errorf("http get: %w", ue.Err)
		}
		return mmdbFetchResult{}, errors.New("http get failed")
	}
	defer func() { _ = resp.Body.Close() }()
	return decodeMMDBResponse(resp, etag, lastMod)
}

func decodeMMDBResponse(resp *http.Response, etag, lastMod string) (mmdbFetchResult, error) {
	if resp.StatusCode == http.StatusNotModified && (etag != "" || lastMod != "") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return mmdbFetchResult{
			etag: cmp.Or(capGeoIPValidator(resp.Header.Get("ETag")), etag), lastMod: cmp.Or(capGeoIPValidator(resp.Header.Get("Last-Modified")), lastMod), notMod: true,
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return mmdbFetchResult{}, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	raw, err := readBounded(resp.Body, maxGeoIPDownloadBytes, "geoip download")
	if err != nil {
		return mmdbFetchResult{}, err
	}
	data, err := maybeGunzip(raw)
	if err != nil {
		return mmdbFetchResult{}, err
	}
	reader, err := openMMDBBytes(data)
	if err != nil {
		return mmdbFetchResult{}, err
	}
	return mmdbFetchResult{reader: reader, size: len(data), etag: capGeoIPValidator(resp.Header.Get("ETag")), lastMod: capGeoIPValidator(resp.Header.Get("Last-Modified"))}, nil
}

func readBounded(r io.Reader, limit int64, label string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d byte limit", label, limit)
	}
	return data, nil
}

func maybeGunzip(raw []byte) ([]byte, error) {
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return raw, nil
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("gunzip mmdb: %w", err)
	}
	defer func() { _ = gz.Close() }()
	return readBounded(gz, maxGeoIPUncompressedBytes, "uncompressed geoip mmdb")
}

func capGeoIPValidator(v string) string {
	if len(v) > maxGeoIPValidatorBytes {
		return ""
	}
	return v
}
