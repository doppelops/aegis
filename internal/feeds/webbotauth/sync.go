package webbotauth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

const (
	defaultRefreshInterval = time.Hour
	defaultFetchTimeout    = 15 * time.Second
	maxRedirects           = 5
	maxValidatorBytes      = 1024
)

type remoteDir struct {
	cfg      config.WebBotAuthDirectoryConfig
	interval time.Duration
	client   *http.Client
	etag     string
	lastMod  string
	keys     map[string][]ed25519.PublicKey
	nextPoll time.Time
}

// Start launches the background JWK directory sync loop and returns a Stop function that cancels in-flight fetches.
func (v *Verifier) Start(ctx context.Context) func() {
	v.startOnce.Do(func() {
		loopCtx, cancel := context.WithCancel(ctx)
		v.loopCancel = cancel
		v.wg.Go(func() { v.runSyncLoop(loopCtx) })
	})
	return func() {
		v.stopOnce.Do(func() {
			if v.loopCancel != nil {
				v.loopCancel()
			}
		})
		v.wg.Wait()
	}
}

func (v *Verifier) runSyncLoop(ctx context.Context) {
	for ctx.Err() == nil {
		v.syncDue(ctx, false)
		if ctx.Err() != nil {
			return
		}
		var timer *time.Timer
		var timerCh <-chan time.Time
		if wait := v.nextPollWait(); wait > 0 {
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}
		select {
		case <-ctx.Done():
		case <-v.wakeCh:
		case <-timerCh:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// SyncOnce fetches every configured remote JWK directory immediately when enabled, retaining last-known-good keys on error.
func (v *Verifier) SyncOnce(ctx context.Context) { v.syncDue(ctx, true) }

func (v *Verifier) syncDue(ctx context.Context, force bool) {
	v.syncMu.Lock()
	defer v.syncMu.Unlock()
	type pollJob struct {
		name, rawURL, etag, lastMod string
		rd                          *remoteDir
		client                      *http.Client
	}
	v.mu.Lock()
	if !v.cfg.Enabled {
		v.mu.Unlock()
		return
	}
	now := v.clock.Now()
	jobs := make([]pollJob, 0, len(v.remotes))
	for _, d := range v.cfg.Directories {
		if rd := v.remotes[d.Name]; rd != nil && (force || rd.nextPoll.IsZero() || !now.Before(rd.nextPoll)) {
			jobs = append(jobs, pollJob{name: d.Name, rawURL: rd.cfg.URL, etag: rd.etag, lastMod: rd.lastMod, rd: rd, client: rd.client})
		}
	}
	v.mu.Unlock()
	for _, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		keys, etag, lm, notMod, err := fetchDirectory(ctx, j.client, j.rawURL, j.etag, j.lastMod)
		if ctx.Err() != nil {
			return
		}
		v.applyFetch(j.name, j.rd, keys, etag, lm, notMod, err)
	}
}

func (v *Verifier) applyFetch(name string, target *remoteDir, keys map[string][]ed25519.PublicKey, etag, lm string, notMod bool, fetchErr error) {
	v.mu.Lock()
	rd, ok := v.remotes[name]
	if !ok || rd != target {
		v.mu.Unlock()
		return
	}
	rd.nextPoll = v.clock.Now().Add(rd.interval)
	if fetchErr != nil {
		v.mu.Unlock()
		if v.onRefreshErr != nil {
			v.onRefreshErr(name, fetchErr)
		}
		return
	}
	rd.etag, rd.lastMod = etag, lm
	if !notMod {
		rd.keys = keys
		v.snap.Store(v.buildSnapshotLocked())
	}
	v.mu.Unlock()
}

func (v *Verifier) nextPollWait() time.Duration {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.cfg.Enabled || len(v.remotes) == 0 {
		return 0
	}
	now := v.clock.Now()
	var earliest time.Time
	for _, rd := range v.remotes {
		if rd.nextPoll.IsZero() {
			return time.Millisecond
		}
		if earliest.IsZero() || rd.nextPoll.Before(earliest) {
			earliest = rd.nextPoll
		}
	}
	if d := earliest.Sub(now); d > 0 {
		return d
	}
	return time.Millisecond
}

func (v *Verifier) reconcileRemotesLocked(cfgs []config.WebBotAuthDirectoryConfig) bool {
	next := make(map[string]*remoteDir)
	needWake := false
	for _, d := range cfgs {
		if d.URL == "" {
			continue
		}
		interval := d.RefreshInterval.Duration()
		if interval <= 0 {
			interval = defaultRefreshInterval
		}
		if cur, ok := v.remotes[d.Name]; ok && cur.cfg.URL == d.URL && cur.cfg.AllowInsecureHTTP == d.AllowInsecureHTTP {
			cur.cfg, cur.interval = d, interval
			if maxNext := v.clock.Now().Add(interval); cur.nextPoll.After(maxNext) {
				cur.nextPoll, needWake = maxNext, true
			}
			next[d.Name] = cur
			continue
		}
		next[d.Name] = &remoteDir{cfg: d, interval: interval, client: newDirHTTPClient(d.AllowInsecureHTTP, v.httpClient)}
		needWake = true
	}
	v.remotes = next
	return needWake
}

func fetchDirectory(ctx context.Context, client *http.Client, rawURL, etag, lastMod string) (map[string][]ed25519.PublicKey, string, string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", "", false, errors.New("build http request failed")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, "", "", false, fmt.Errorf("http get: %w", ue.Err)
		}
		return nil, "", "", false, errors.New("http get failed")
	}
	defer func() { _ = resp.Body.Close() }()
	return parseDirectoryResponse(resp, etag, lastMod)
}

func parseDirectoryResponse(resp *http.Response, etag, lastMod string) (map[string][]ed25519.PublicKey, string, string, bool, error) {
	if resp.StatusCode == http.StatusNotModified && (etag != "" || lastMod != "") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, mergeVal(etag, resp.Header.Get("ETag")), mergeVal(lastMod, resp.Header.Get("Last-Modified")), true, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", "", false, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	keys, err := ParseJWKS(resp.Body)
	if err != nil {
		return nil, "", "", false, err
	}
	return keys, capVal(resp.Header.Get("ETag")), capVal(resp.Header.Get("Last-Modified")), false, nil
}

func newDirHTTPClient(allowInsecureHTTP bool, base *http.Client) *http.Client {
	var transport http.RoundTripper
	timeout := defaultFetchTimeout
	if base != nil {
		transport = base.Transport
		if base.Timeout > 0 {
			timeout = base.Timeout
		}
	}
	if transport == nil {
		policy := config.DialPublicOnly
		if allowInsecureHTTP {
			policy = config.DialAllowLoopback
		}
		transport = config.SafeTransport(policy)
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("web_bot_auth: too many redirects")
			}
			// Never allow an https:// hop to downgrade to http:// even when allow_insecure_http is set.
			allowHTTP := allowInsecureHTTP && len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "http")
			return config.ValidateFeedURL(req.URL.String(), allowHTTP)
		},
	}
}

func capVal(v string) string {
	if len(v) > maxValidatorBytes {
		return ""
	}
	return v
}

func mergeVal(prev, next string) string {
	if v := capVal(next); v != "" {
		return v
	}
	return prev
}
