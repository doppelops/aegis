// Package admin serves internal health, readiness, Prometheus metrics, and the v1 Control API (/api/v1/*).
package admin

//go:generate go run openapi_gen.go

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

// Options wires optional Control API dependencies into the admin Handler.
type Options struct {
	Store             engine.StateStore
	Clock             engine.Clock
	Config            config.Config
	BearerDigests     [][32]byte
	ReadBearerDigests [][32]byte
	Engine            *engine.Engine // backs POST /api/v1/explain (dry-run only)
	Events            *EventRing                                                // must also be registered as an EventBus sink to receive events
	History           engine.EventHistory                                       // answers time-range queries (events.history); defaults to Events
	PublishEvent      func(engine.Event) bool                                   // optional EventBus.Publish for POST /api/v1/events; falls back to Events.Handle
	LookupIP          func(netip.Addr) (asn uint32, asnOrg, country string)     // optional IP-to-network/country lookup for enriching ingested events
	IsDatacenter      func(netip.Addr) bool                                     // optional datacenter feed check for ingested events
	ValidateConfig    func(config.Config) error                                 // optional dry-run reload validator for POST /api/v1/config/validate
	ApplyConfig       func(rawYAML []byte, cfg config.Config) ([]string, error) // optional atomic write+reload handler for PUT /api/v1/config
	ManageConfig      func(ConfigEdit) ([]string, error)                        // optional; backs the /api/v1/integrations connection endpoints
	MTLS              *MTLSListener                                             // optional active mTLS listener for per-request ClientCA re-verification on keep-alive conns
	OnDecisionDeleted func(scope engine.Scope, key string)                      // optional hook invoked before DELETE /api/v1/decisions (drains behavior buckets)
	Monitor           *ingress.SiteMonitor                                      // per-route activity and site-check records shared with the proxy
	Agents            *ingress.AgentMonitor                                     // MCP, A2A and agent traffic shared with the proxy (GET /api/v1/agents/summary)
	CheckClient       *http.Client                                              // optional client for POST /api/v1/check (default: 8s timeout, no redirects)
	CheckURL          func(host, path string) string                            // optional check URL builder (default https://host/path); tests point it at a local server
	Integrations      func() engine.IntegrationsStatus                          // optional Cloudflare runtime state for GET /api/v1/status
	// TestIntegration runs a read-only connection test for POST /api/v1/integrations/test (optional).
	TestIntegration func(ctx context.Context, name string) engine.IntegrationCheck
	// Panels are the plugins' Console panels (GET /api/v1/plugins), checked by plugin.CollectPanels.
	Panels []plugin.Panel
	// Enrichers populate derived metadata (such as HeaderFP) on synthetic /api/v1/explain requests.
	Enrichers []engine.RequestEnricher
	// Version and Commit identify the running build on GET /api/v1/status (optional).
	Version string
	Commit  string
}

// Handler serves /healthz, /readyz, /metrics, and /api/v1/* on the internal admin listener.
type Handler struct {
	mux               *http.ServeMux
	ready             atomic.Bool
	metrics           *telemetry.Metrics
	store             engine.StateStore
	engine            *engine.Engine
	events            *EventRing
	history           engine.EventHistory
	publishEvent      func(engine.Event) bool
	lookupIP          func(netip.Addr) (asn uint32, asnOrg, country string)
	isDatacenter      func(netip.Addr) bool
	validateConfig    func(config.Config) error
	applyConfig       func(rawYAML []byte, cfg config.Config) ([]string, error)
	validateSem       chan struct{} // bounds concurrent YAML+CEL dry-run compiles
	summarySem        chan struct{} // bounds concurrent event summaries
	manageConfig      func(ConfigEdit) ([]string, error)
	mtls              *MTLSListener
	onDecisionDeleted func(scope engine.Scope, key string)
	monitor           *ingress.SiteMonitor
	agents            *ingress.AgentMonitor
	checkClient       *http.Client
	checkURL          func(host, path string) string
	checkSem          chan struct{}
	integrations      func() engine.IntegrationsStatus
	testIntegration   func(ctx context.Context, name string) engine.IntegrationCheck
	integrationSem    chan struct{}
	panels            []plugin.Panel
	enrichers         []engine.RequestEnricher
	version           string
	commit            string
	pluginMu          sync.Mutex    // one panel change or action at a time
	bootCfg           config.Config // immutable boot baseline for reload-compat and restart-only diffs
	clock             engine.Clock
	startedAt         time.Time
	state             atomic.Pointer[apiState]
}

// New constructs a ready admin Handler backed by metrics and optional Control API dependencies.
func New(metrics *telemetry.Metrics, opts ...Options) *Handler {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.Clock == nil {
		o.Clock = engine.SystemClock{}
	}
	o.CheckClient = checkClientFrom(o.CheckClient)
	if o.CheckURL == nil {
		o.CheckURL = defaultCheckURL
	}
	if o.Events == nil {
		o.Events = NewEventRing(o.Config.Server.Admin.MaxRecentEvents)
	}
	if o.History == nil {
		o.History = o.Events
	}
	h := &Handler{
		mux: http.NewServeMux(), metrics: metrics, store: o.Store, engine: o.Engine, events: o.Events, history: o.History, publishEvent: o.PublishEvent, lookupIP: o.LookupIP, isDatacenter: o.IsDatacenter,
		validateConfig: o.ValidateConfig, applyConfig: o.ApplyConfig, validateSem: make(chan struct{}, maxConcurrentValidations), summarySem: make(chan struct{}, maxConcurrentSummaries),
		manageConfig: o.ManageConfig, mtls: o.MTLS, onDecisionDeleted: o.OnDecisionDeleted,
		monitor: o.Monitor, agents: cmp.Or(o.Agents, o.Monitor.Agents()), checkClient: o.CheckClient, checkURL: o.CheckURL, checkSem: make(chan struct{}, maxConcurrentChecks),
		integrations: o.Integrations, testIntegration: o.TestIntegration, integrationSem: make(chan struct{}, 1), panels: o.Panels, enrichers: o.Enrichers, version: o.Version, commit: o.Commit, bootCfg: o.Config, clock: o.Clock, startedAt: o.Clock.Now(),
	}
	h.UpdateState(o.Config, o.BearerDigests, o.ReadBearerDigests)
	h.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeStatus(w, http.StatusOK, "ok") })
	h.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !h.ready.Load() {
			writeStatus(w, http.StatusServiceUnavailable, "draining")
			return
		}
		writeStatus(w, http.StatusOK, "ready")
	})
	if metrics != nil {
		h.mux.Handle("GET /metrics", metrics.Handler())
	}
	h.registerAPI()
	h.SetReady(true)
	return h
}

// UpdateState atomically swaps live config and admin bearer token digests (used on SIGHUP reload).
// An optional second digest slice supplies read-only Control API tokens.
func (h *Handler) UpdateState(cfg config.Config, digests [][32]byte, readDigests ...[][32]byte) {
	cloned := make([][32]byte, len(digests))
	copy(cloned, digests)
	var clonedRead [][32]byte
	if len(readDigests) > 0 && len(readDigests[0]) > 0 {
		clonedRead = make([][32]byte, len(readDigests[0]))
		copy(clonedRead, readDigests[0])
	}
	h.state.Store(&apiState{cfg: cfg, digests: cloned, readDigests: clonedRead})
}

func (h *Handler) loadState() apiState {
	if p := h.state.Load(); p != nil {
		return *p
	}
	return apiState{}
}

// SetReady toggles /readyz between 200 OK and 503 Service Unavailable.
func (h *Handler) SetReady(ready bool) {
	h.ready.Store(ready)
	h.metrics.SetReady(ready)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.mtls != nil && r.TLS != nil && !h.mtls.VerifyPeer(r.TLS, h.clock.Now()) {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Connection", "close")
		writeJSONError(w, http.StatusUnauthorized, "client certificate no longer trusted")
		return
	}
	h.mux.ServeHTTP(w, r)
}

func writeStatus(w http.ResponseWriter, code int, status string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, "{\"status\":%q}\n", status)
}

// ValidateLoopbackNetAddr verifies the concrete bound listener address is loopback.
func ValidateLoopbackNetAddr(addr net.Addr) error {
	if addr == nil {
		return fmt.Errorf("admin listener address is nil")
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		return fmt.Errorf("admin listener bound to non-loopback address %q", addr.String())
	}
	return nil
}
