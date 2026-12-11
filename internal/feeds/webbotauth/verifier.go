package webbotauth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

var _ engine.SignalProvider = (*Verifier)(nil)

// Options configures clock injection, HTTP client, and observability callbacks for Verifier.
type Options struct {
	Clock        engine.Clock
	HTTPClient   *http.Client
	OnVerify     func(result string)
	OnRefreshErr func(directory string, err error)
}

type activeDir struct {
	name, agent, origin string
	result              engine.SignalResult
	keys                map[string][]Key
}

type snapshot struct {
	enabled                       bool
	maxClockSkew, maxSignatureAge time.Duration
	hosts                         map[string]bool // hostnames a signature may be made for
	dirs                          []activeDir
}

// Verifier verifies RFC 9421 Web Bot Auth signatures against trusted Ed25519 JWK directories.
type Verifier struct {
	snap         atomic.Pointer[snapshot]
	mu           sync.Mutex
	syncMu       sync.Mutex
	clock        engine.Clock
	httpClient   *http.Client
	onVerify     func(string)
	onRefreshErr func(string, error)
	cfg          config.WebBotAuthConfig
	localKeys    map[string]map[string][]Key
	remotes      map[string]*remoteDir
	wakeCh       chan struct{}
	loopCancel   context.CancelFunc
	startOnce    sync.Once
	stopOnce     sync.Once
	wg           sync.WaitGroup
}

// New constructs a Verifier by loading local JWK files and staging remote HTTPS JWK directories without blocking.
func New(cfg config.WebBotAuthConfig, opts Options) (*Verifier, error) {
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	v := &Verifier{
		clock: opts.Clock, httpClient: opts.HTTPClient, onVerify: opts.OnVerify, onRefreshErr: opts.OnRefreshErr,
		localKeys: make(map[string]map[string][]Key), remotes: make(map[string]*remoteDir), wakeCh: make(chan struct{}, 1),
	}
	commit, err := v.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return v, nil
}

// Name returns the SignalProvider name recorded in decision audit trails.
func (*Verifier) Name() string { return "web_bot_auth" }

// Evaluate verifies RFC 9421 Web Bot Auth headers with zero allocations when disabled or headers are absent.
func (v *Verifier) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	s := v.snap.Load()
	if s == nil || !s.enabled || snap == nil || snap.Meta.Headers == nil || len(s.dirs) == 0 {
		return engine.SignalResult{}, nil
	}
	sigInVals, sigVals := snap.Meta.Headers["Signature-Input"], snap.Meta.Headers["Signature"]
	if len(sigInVals) == 0 || len(sigVals) == 0 {
		return engine.SignalResult{}, nil
	}
	res, ok := v.verifyRequest(s, snap.Meta, sigInVals, sigVals)
	if v.onVerify != nil {
		if ok {
			v.onVerify("verified")
		} else {
			v.onVerify("invalid")
		}
	}
	return res, nil
}

func joinBoundedHeader(vals []string) (string, bool) {
	if len(vals) == 1 {
		return vals[0], len(vals[0]) <= maxSigHeaderBytes
	}
	total := (len(vals) - 1) * 2
	for _, v := range vals {
		if total += len(v); total > maxSigHeaderBytes {
			return "", false
		}
	}
	return strings.Join(vals, ", "), true
}

func parseAgentHeader(h http.Header) (agentURL string, hasAgent, ok bool) {
	vals := h["Signature-Agent"]
	if len(vals) != 1 {
		return "", len(vals) > 0, len(vals) == 0
	}
	u, valid := UnquoteStructuredString(vals[0])
	return u, true, valid && u != ""
}

func (v *Verifier) verifyRequest(s *snapshot, meta engine.RequestMeta, sigInVals, sigVals []string) (engine.SignalResult, bool) {
	sigInRaw, ok1 := joinBoundedHeader(sigInVals)
	sigRaw, ok2 := joinBoundedHeader(sigVals)
	agentURL, hasAgent, ok3 := parseAgentHeader(meta.Headers)
	// A signature made for another site verifies against that site's Host header, so only our own
	// hostnames count.
	ours := s.hosts[config.AuthorityHost(cmp.Or(meta.Authority, meta.Host))]
	if !ok1 || !ok2 || !ok3 || !ours {
		return engine.SignalResult{}, false
	}
	inputs, err1 := ParseSignatureInput(sigInRaw)
	sigs, err2 := ParseSignature(sigRaw)
	if err1 != nil || err2 != nil {
		return engine.SignalResult{}, false
	}
	now := v.clock.Now().Unix()
	for _, in := range inputs {
		if sigBytes := sigs[in.label]; len(sigBytes) == ed25519.SignatureSize && validParams(s, in, hasAgent, now) {
			if sigBase, ok := buildSignatureBase(meta, in); ok {
				if res, ok := matchDirectory(s, agentURL, in.keyID, sigBase, sigBytes, now); ok {
					return res, true
				}
			}
		}
	}
	return engine.SignalResult{}, false
}

func validParams(s *snapshot, in SigInput, hasAgent bool, now int64) bool {
	if in.tag != "web-bot-auth" || in.keyID == "" || !in.hasCreated || !in.hasExpires || (in.alg != "" && in.alg != "ed25519") {
		return false
	}
	if !slices.Contains(in.components, "@authority") || (hasAgent && !slices.Contains(in.components, "signature-agent")) {
		return false
	}
	if in.created < 0 || in.expires <= in.created || in.expires > maxSFInt || in.expires-in.created > int64(s.maxSignatureAge.Seconds()) {
		return false
	}
	skew := int64(s.maxClockSkew.Seconds())
	return now >= in.created-skew && now <= in.expires+skew
}

func matchDirectory(s *snapshot, agentURL, keyID string, sigBase, sigBytes []byte, now int64) (engine.SignalResult, bool) {
	normAgent, agentOrigin := normalizeAgentURL(agentURL)
	skew := int64(s.maxClockSkew.Seconds())
	for i := range s.dirs {
		d := &s.dirs[i]
		if d.agent != "" && (normAgent == "" || (normAgent != d.agent && (d.origin == "" || agentOrigin == "" || normAgent != d.origin))) {
			continue
		}
		for _, key := range d.keys[keyID] {
			if key.validAt(now, skew) && ed25519.Verify(key.Public, sigBase, sigBytes) {
				return d.result, true
			}
		}
	}
	return engine.SignalResult{}, false
}

// PrepareReload validates cfg, loads local JWK directory files off-thread, and stages remote HTTPS directories.
func (v *Verifier) PrepareReload(cfg config.WebBotAuthConfig) (func(), error) {
	if cfg.MaxClockSkew == 0 && cfg.MaxSignatureAge == 0 && !cfg.Enabled && len(cfg.Directories) == 0 {
		cfg.MaxClockSkew, cfg.MaxSignatureAge = config.Duration(time.Minute), config.Duration(10*time.Minute)
	}
	if err := config.ValidateWebBotAuth(cfg); err != nil {
		return nil, err
	}
	localKeys, err := loadLocalDirectoryKeys(cfg.Directories)
	if err != nil {
		return nil, err
	}
	return func() { v.commitReload(cfg, localKeys) }, nil
}

func loadLocalDirectoryKeys(cfgs []config.WebBotAuthDirectoryConfig) (map[string]map[string][]Key, error) {
	localKeys := make(map[string]map[string][]Key)
	for _, d := range cfgs {
		if d.Path == "" {
			continue
		}
		raw, err := config.ReadBoundedRegularFile(d.Path, maxDirectoryBytes)
		var keys map[string][]Key
		if err == nil {
			keys, err = ParseJWKS(bytes.NewReader(raw))
		}
		if err != nil {
			return nil, fmt.Errorf("web_bot_auth directory %q: %w", d.Name, err)
		}
		localKeys[d.Name] = keys
	}
	return localKeys, nil
}

func (v *Verifier) commitReload(cfg config.WebBotAuthConfig, localKeys map[string]map[string][]Key) {
	v.mu.Lock()
	wasEnabled := v.cfg.Enabled
	v.cfg, v.localKeys = cfg, localKeys
	needWake := v.reconcileRemotesLocked(cfg.Directories) || (!wasEnabled && cfg.Enabled && len(v.remotes) > 0)
	v.snap.Store(v.buildSnapshotLocked())
	v.mu.Unlock()
	if needWake && cfg.Enabled {
		select {
		case v.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (v *Verifier) buildSnapshotLocked() *snapshot {
	dirs := make([]activeDir, 0, len(v.cfg.Directories))
	for _, d := range v.cfg.Directories {
		res := engine.SignalResult{Tags: []string{"web_bot_auth:verified", "web_bot_auth:" + d.Name}}
		if d.Action == "" || d.Action == "allow" {
			res.ShortCircuit, res.Reason = engine.ActionAllow, "web_bot_auth:"+d.Name
		}
		agentSpec := d.Agent
		if agentSpec == "" {
			agentSpec = stripURLQueryAndFragment(d.URL)
		}
		normAgent, origin := normalizeAgentURL(agentSpec)
		keys := v.localKeys[d.Name]
		if rd := v.remotes[d.Name]; rd != nil {
			keys = rd.keys
		}
		dirs = append(dirs, activeDir{name: d.Name, agent: normAgent, origin: origin, result: res, keys: keys})
	}
	hosts := make(map[string]bool, len(v.cfg.Hosts))
	for _, h := range v.cfg.Hosts {
		hosts[config.AuthorityHost(h)] = true
	}
	return &snapshot{enabled: v.cfg.Enabled, maxClockSkew: v.cfg.MaxClockSkew.Duration(), maxSignatureAge: v.cfg.MaxSignatureAge.Duration(), hosts: hosts, dirs: dirs}
}

func stripURLQueryAndFragment(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

func normalizeAgentURL(raw string) (norm, origin string) {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
		u.Path = strings.TrimRight(u.Path, "/")
		return u.String(), u.Scheme + "://" + u.Host
	}
	return "", ""
}
