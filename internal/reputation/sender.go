package reputation

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	sightingsPath   = "/v1/reputation/sightings"
	maxBatchIPs     = 250
	httpTimeout     = 10 * time.Second
	maxRespBytes    = 4096
	maxBackoff      = time.Hour
	schemaVersion   = 1
	installIDHexLen = 32
)

// Sender periodically pushes shareable IP and ASN sightings from a Ledger to a central hub.
// It never sends URLs, headers, user agents, cookies, or site domains.
type Sender struct {
	ledger    *Ledger
	endpoint  string
	interval  time.Duration
	installID string
	userAgent string
	client    *http.Client
	clock     engine.Clock
	logger    *slog.Logger

	share      atomic.Bool
	shareEUIPs atomic.Bool

	mu        sync.Mutex
	seq       uint64
	sent      int64
	failures  int
	nextTryAt time.Time
}

type sightingsBatch struct {
	Schema            int           `json:"schema"`
	InstallID         string        `json:"install_id"`
	SentAt            time.Time     `json:"sent_at"`
	EUIPsAcknowledged bool          `json:"eu_ips_acknowledged,omitzero"`
	IPs               []hubIPRecord `json:"ips,omitempty"`
	ASNs              []hubASNRec   `json:"asns,omitempty"`
}

type hubIPRecord struct {
	Prefix     string    `json:"prefix"`
	ASN        uint32    `json:"asn,omitzero"`
	Country    string    `json:"country,omitempty"`
	Datacenter bool      `json:"datacenter,omitzero"`
	Evidence   []string  `json:"evidence"`
	Hits       int       `json:"hits"`
	Score      int       `json:"score"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

type hubASNRec struct {
	ASN        uint32    `json:"asn"`
	Datacenter bool      `json:"datacenter,omitzero"`
	BadIPs     int       `json:"bad_ips"`
	More       bool      `json:"more,omitzero"`
	Evidence   []string  `json:"evidence"`
	Hits       int       `json:"hits"`
	Score      int       `json:"score"`
	LastSeen   time.Time `json:"last_seen"`
}

// NewSender builds a Hub sightings sender for ledger. Returns nil when hub_url is empty or ledger is nil.
func NewSender(cfg config.ReputationConfig, ledger *Ledger, version string, clock engine.Clock, logger *slog.Logger) *Sender {
	if ledger == nil || strings.TrimSpace(cfg.HubURL) == "" {
		return nil
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	policy := config.DialPublicOnly
	if cfg.AllowInsecureHTTP {
		policy = config.DialAllowLoopback
	}
	s := &Sender{
		ledger:    ledger,
		endpoint:  strings.TrimRight(cfg.HubURL, "/") + sightingsPath,
		interval:  cmp.Or(time.Duration(cfg.HubInterval), 5*time.Minute),
		installID: loadOrCreateInstallID(cfg.InstallIDFile, logger),
		userAgent: "aegis/" + cmp.Or(version, "dev"),
		client: &http.Client{
			Transport:     config.SafeTransport(policy),
			Timeout:       httpTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		clock:  cmp.Or[engine.Clock](clock, engine.SystemClock{}),
		logger: logger,
	}
	s.share.Store(cfg.Share)
	s.shareEUIPs.Store(cfg.ShareEUIPs)
	return s
}

// SetSharing updates share and share_eu_ips live without restarting Aegis. Findings recorded while
// opted out are skipped so re-enabling share never backfills opted-out history.
func (s *Sender) SetSharing(share, shareEUIPs bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	wasSharing := s.share.Swap(share)
	s.shareEUIPs.Store(shareEUIPs)
	if !share || !wasSharing {
		s.seq = s.ledger.Seq()
	}
	s.mu.Unlock()
}

// InstallID returns the anonymous 32-hex identifier sent with batches.
func (s *Sender) InstallID() string {
	if s == nil {
		return ""
	}
	return s.installID
}

// Start runs the background push loop and returns a stop function that waits for exit.
func (s *Sender) Start(ctx context.Context) func() {
	if s == nil {
		return func() {}
	}
	loopCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				if err := s.Flush(loopCtx); err != nil && loopCtx.Err() == nil {
					s.logger.Warn("reputation hub push failed", "error", err)
				}
			}
		}
	})
	return func() {
		cancel()
		wg.Wait()
	}
}

// Flush pushes pending shareable findings (up to maxBatchIPs per call) if sharing is on and not in backoff.
func (s *Sender) Flush(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.share.Load() {
		s.seq = s.ledger.Seq()
		return nil
	}
	now := s.clock.Now()
	if now.Before(s.nextTryAt) {
		return nil
	}
	ips, asns, next := s.ledger.Changes(s.seq, maxBatchIPs)
	if next == s.seq {
		return nil
	}
	shareEU := s.shareEUIPs.Load()
	batch := buildBatch(s.installID, now, shareEU, ips, asns)
	if len(batch.IPs) == 0 && len(batch.ASNs) == 0 {
		// Every changed IP was withheld by the EU/unknown-country filter and no ASN changed.
		s.seq = next
		return nil
	}
	retryAfter, err := s.post(ctx, batch)
	if err != nil {
		s.failures++
		wait := cmp.Or(retryAfter, min(s.interval<<min(s.failures-1, 4), maxBackoff))
		s.nextTryAt = now.Add(min(wait, maxBackoff))
		s.ledger.SetPushStatus(engine.ReputationPush{LastAt: now, LastError: err.Error(), Sent: s.sent})
		return err
	}
	s.seq = next
	s.failures = 0
	s.nextTryAt = time.Time{}
	s.sent += int64(len(batch.IPs) + len(batch.ASNs))
	s.ledger.SetPushStatus(engine.ReputationPush{LastAt: now, Sent: s.sent})
	return nil
}

func buildBatch(installID string, now time.Time, shareEU bool, ips []engine.ReputationIP, asns []engine.ReputationASN) sightingsBatch {
	b := sightingsBatch{
		Schema:            schemaVersion,
		InstallID:         installID,
		SentAt:            now.UTC(),
		EUIPsAcknowledged: shareEU,
	}
	for _, ip := range ips {
		if !allowIPForHub(ip, shareEU) {
			continue
		}
		b.IPs = append(b.IPs, hubIPRecord{
			Prefix:     ip.Prefix.String(),
			ASN:        ip.ASN,
			Country:    ip.Country,
			Datacenter: ip.Datacenter,
			Evidence:   ip.Evidence,
			Hits:       ip.Hits,
			Score:      ip.Score,
			FirstSeen:  ip.FirstSeen.UTC(),
			LastSeen:   ip.LastSeen.UTC(),
		})
	}
	for _, a := range asns {
		b.ASNs = append(b.ASNs, hubASNRec{
			ASN:        a.ASN,
			Datacenter: a.Datacenter,
			BadIPs:     a.BadIPs,
			More:       a.More,
			Evidence:   a.Evidence,
			Hits:       a.Hits,
			Score:      a.Score,
			LastSeen:   a.LastSeen.UTC(),
		})
	}
	return b
}

func (s *Sender) post(ctx context.Context, batch sightingsBatch) (time.Duration, error) {
	body, err := json.Marshal(batch)
	if err != nil {
		return 0, fmt.Errorf("marshal sightings batch: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build hub request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.userAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRespBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return 0, nil
	}
	return parseRetryAfter(resp.Header.Get("Retry-After"), s.clock.Now()), fmt.Errorf("hub returned HTTP %d", resp.StatusCode)
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return min(time.Duration(secs)*time.Second, maxBackoff)
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := t.Sub(now); d > 0 {
			return min(d, maxBackoff)
		}
	}
	return 0
}

func loadOrCreateInstallID(path string, logger *slog.Logger) string {
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil { //nolint:gosec // operator-configured server-only path
			if id := strings.TrimSpace(string(raw)); isValidHexID(id) {
				return id
			}
		}
	}
	id := randomInstallID()
	if path == "" {
		return id
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		logger.Warn("could not create directory for reputation install_id_file; using ephemeral id", "error", err)
		return id
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		logger.Warn("could not persist reputation install_id_file; using ephemeral id", "error", err)
	}
	return id
}

func randomInstallID() string {
	var b [installIDHexLen / 2]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isValidHexID(s string) bool {
	if len(s) != installIDHexLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
