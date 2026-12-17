// Package telemetry provides structured logging and bounded-cardinality Prometheus metrics.
package telemetry

//go:generate go run gen.go

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	statusClasses       = [6]string{"other", "1xx", "2xx", "3xx", "4xx", "5xx"}
	evalDurationBuckets = []float64{1e-5, 2.5e-5, 5e-5, 1e-4, 2.5e-4, 5e-4, 1e-3, 2.5e-3, 5e-3, 1e-2, 2.5e-2, 5e-2}
)

// NewLogger creates a structured slog.Logger writing JSON (default) or text to w.
func NewLogger(format string, w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, nil))
	}
	return slog.New(slog.NewJSONHandler(w, nil))
}

// Metrics isolates Aegis's Prometheus registry so tests and replicas share zero global state.
type Metrics struct {
	registry                *prometheus.Registry
	requests                *prometheus.CounterVec
	agentRequests           *prometheus.CounterVec
	trafficRequests         *prometheus.CounterVec
	originErrors            prometheus.Counter
	configReloadErrors      prometheus.Counter
	proxyProtoRejected      *prometheus.CounterVec
	providerErrors          *prometheus.CounterVec
	policyErrors            prometheus.Counter
	decisions               *prometheus.CounterVec
	tokenBindingWeak        prometheus.Gauge
	tokenWeakBindings       prometheus.Counter
	eventsDropped           prometheus.Counter
	nonceCacheFull          prometheus.Counter
	behaviorEvictions       prometheus.Counter
	storeErrors             prometheus.Counter
	storeFallbackActive     prometheus.Gauge
	loadScoreOffset         prometheus.Gauge
	originP95Latency        prometheus.Gauge
	ready                   prometheus.Gauge
	buildInfo               *prometheus.GaugeVec
	configReloadTS          prometheus.Gauge
	challenges              *prometheus.CounterVec
	automation              *prometheus.CounterVec
	interaction             *prometheus.CounterVec
	wasmFallback            *prometheus.CounterVec
	waf                     *prometheus.CounterVec
	tokens                  *prometheus.CounterVec
	behaviorTrips           *prometheus.CounterVec
	behaviorAutoBans        *prometheus.CounterVec
	evalDuration            prometheus.Histogram
	feedRefreshErrors       *prometheus.CounterVec
	feedEntries             *prometheus.GaugeVec
	webBotAuth              *prometheus.CounterVec
	webBotAuthRefreshErrors *prometheus.CounterVec
	poppy                   *prometheus.CounterVec
	poppyReadErrors         prometheus.Counter
	eventSinkDropped        *prometheus.CounterVec
	eventSinkErrors         *prometheus.CounterVec
	untrustedIPHeaders      prometheus.Counter
}

// NewMetrics constructs a Metrics instance backed by a dedicated Prometheus registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		registry:                reg,
		requests:                prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_requests_total", Help: "Total HTTP requests handled by Aegis, by action, status class and matched route (empty before routing or when no route matched)."}, []string{"action", "status_class", "route"}),
		originErrors:            prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_origin_errors_total", Help: "Total upstream origin transport errors."}),
		configReloadErrors:      prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_config_reload_errors_total", Help: "Total rejected configuration reloads."}),
		proxyProtoRejected:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_proxy_protocol_rejected_total", Help: "Total rejected PROXY protocol v2 connections."}, []string{"reason"}),
		providerErrors:          prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_provider_errors_total", Help: "Total fail-open SignalProvider evaluation errors."}, []string{"provider"}),
		policyErrors:            prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_policy_errors_total", Help: "Total fail-open policy rule (CEL runtime) errors."}),
		decisions:               prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_decisions_total", Help: "Total engine decisions by effective mode, action and route."}, []string{"mode", "action", "route"}),
		tokenBindingWeak:        prometheus.NewGauge(prometheus.GaugeOpts{Name: "aegis_token_binding_weak", Help: "1 when static config degrades token binding to header-only (ADR-0003)."}),
		tokenWeakBindings:       prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_token_weak_bindings_total", Help: "Total pass tokens minted with zero non-empty network/TLS binding signals (ADR-0003)."}),
		eventsDropped:           prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_events_dropped_total", Help: "Total async events dropped because the event bus was saturated or stopped."}),
		nonceCacheFull:          prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_nonce_cache_full_total", Help: "Total challenge /verify attempts rejected (fail-closed) because the spent-nonce cache was full."}),
		behaviorEvictions:       prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_behavior_evictions_total", Help: "Total behavioral bucket entries evicted because a shard reached its behavior.max_entries share."}),
		storeErrors:             prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_store_errors_total", Help: "Total fail-open runtime StateStore write errors."}),
		storeFallbackActive:     prometheus.NewGauge(prometheus.GaugeOpts{Name: "aegis_store_fallback_active", Help: "1 when distributed StateStore (e.g. Redis/Valkey) is serving from local mirror fallback."}),
		loadScoreOffset:         prometheus.NewGauge(prometheus.GaugeOpts{Name: "aegis_load_score_offset", Help: "Current adaptive score offset added by origin latency backpressure."}),
		originP95Latency:        prometheus.NewGauge(prometheus.GaugeOpts{Name: "aegis_origin_p95_latency_seconds", Help: "Observed origin p95 response-header latency in seconds over the backpressure window."}),
		ready:                   prometheus.NewGauge(prometheus.GaugeOpts{Name: "aegis_ready", Help: "Readiness state (1 = ready, 0 = draining)."}),
		buildInfo:               prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "aegis_build_info", Help: "Build metadata for this Aegis binary (constant 1)."}, []string{"version", "commit"}),
		configReloadTS:          prometheus.NewGauge(prometheus.GaugeOpts{Name: "aegis_config_last_reload_success_timestamp_seconds", Help: "Unix timestamp of the last successful configuration load or reload."}),
		challenges:              prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_challenges_total", Help: "Total challenge issuance and /verify outcomes."}, []string{"kind", "outcome"}),
		automation:              prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_automation_detected_total", Help: "Total proof-of-work answers that looked like an automated browser, by challenge.automation.mode (observe lets them through)."}, []string{"mode"}),
		interaction:             prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_interaction_detected_total", Help: "Total proof-of-work answers whose page reported faked input (scripted events, robotic movement or timing), by challenge.interaction.mode."}, []string{"mode"}),
		wasmFallback:            prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_challenge_wasm_fallback_total", Help: "Total SHA-256 fallback answers to Argon2id challenges, by signed policy and outcome (solved or rejected)."}, []string{"policy", "outcome"}),
		trafficRequests:         prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_traffic_requests_total", Help: "Requests that reached a site, by the kind of client they looked like (browser, search-crawler, ai-assistant, ai-training, signed-bot, agent, link-preview, script, automation, bot or unknown) and whether a signature or a published address list backed the label."}, []string{"class", "verified"}),
		agentRequests:           prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_agent_requests_total", Help: "Requests on mcp, a2a and agent routes and agent discovery paths, by protocol, method (a fixed list of standard MCP and A2A method names, else other) and status class."}, []string{"protocol", "method", "status_class"}),
		waf:                     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_waf_requests_total", Help: "Total requests checked by the web application firewall, by result: pass, observed (would be blocked), blocked or error."}, []string{"result"}),
		tokens:                  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_tokens_total", Help: "Total aegis_pass cookie verification outcomes."}, []string{"outcome"}),
		behaviorTrips:           prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_behavior_trips_total", Help: "Total behavioral bucket threshold trips by configured bucket name."}, []string{"bucket"}),
		behaviorAutoBans:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_behavior_auto_bans_total", Help: "Total automated persistent bans enqueued by configured behavioral bucket."}, []string{"bucket"}),
		evalDuration:            prometheus.NewHistogram(prometheus.HistogramOpts{Name: "aegis_eval_duration_seconds", Help: "Latency of engine.Evaluate decisions in seconds.", Buckets: evalDurationBuckets}),
		feedRefreshErrors:       prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_feed_refresh_errors_total", Help: "Total fail-open remote threat feed refresh errors by configured feed name."}, []string{"feed"}),
		feedEntries:             prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "aegis_feed_entries", Help: "Active parsed CIDR prefix count per configured feed and kind."}, []string{"feed", "kind"}),
		webBotAuth:              prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_web_bot_auth_total", Help: "Total Web Bot Auth RFC 9421 signature verification attempts by outcome."}, []string{"result"}),
		webBotAuthRefreshErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_web_bot_auth_refresh_errors_total", Help: "Total fail-open Web Bot Auth JWK directory refresh errors by configured directory name."}, []string{"directory"}),
		poppy:                   prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_poppy_sessions_total", Help: "Total Poppy-Session headers checked, by result (verified, invalid or unchecked)."}, []string{"result"}),
		poppyReadErrors:         prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_poppy_key_read_errors_total", Help: "Total failed reads of an allowed Poppy agent's metadata or keys (the previous keys are kept)."}),
		eventSinkDropped:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_event_sink_dropped_total", Help: "Total events not stored or sent because an event history or output queue was full (ADR-0011)."}, []string{"sink"}),
		eventSinkErrors:         prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_event_sink_errors_total", Help: "Total failed writes to an event history or output (ADR-0011)."}, []string{"sink"}),
		untrustedIPHeaders:      prometheus.NewCounter(prometheus.CounterOpts{Name: "aegis_untrusted_client_ip_header_total", Help: "Total requests from a peer outside identity.trusted_proxies carrying a configured client_ip_headers header (ignored)."}),
	}
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.agentRequests, m.trafficRequests, m.originErrors, m.configReloadErrors, m.proxyProtoRejected, m.providerErrors, m.policyErrors,
		m.decisions, m.tokenBindingWeak, m.tokenWeakBindings, m.eventsDropped, m.nonceCacheFull, m.behaviorEvictions,
		m.storeErrors, m.storeFallbackActive, m.loadScoreOffset, m.originP95Latency, m.ready,
		m.buildInfo, m.configReloadTS, m.challenges, m.automation, m.interaction, m.wasmFallback, m.waf, m.tokens, m.behaviorTrips, m.behaviorAutoBans, m.evalDuration,
		m.feedRefreshErrors, m.feedEntries, m.webBotAuth, m.webBotAuthRefreshErrors, m.poppy, m.poppyReadErrors,
		m.eventSinkDropped, m.eventSinkErrors, m.untrustedIPHeaders,
	)
	return m
}

// Handler returns the HTTP handler exposing this Metrics registry for Prometheus scraping.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// ObserveRequest increments aegis_requests_total for a request answered before routing (route "").
func (m *Metrics) ObserveRequest(action string, statusCode int) {
	m.ObserveRouteRequest("", action, statusCode)
}

// ObserveRouteRequest increments aegis_requests_total with action, status_class and route labels. Route
// names come from config, so the label stays bounded.
func (m *Metrics) ObserveRouteRequest(route, action string, statusCode int) {
	if m == nil {
		return
	}
	class := "other"
	if statusCode >= 100 && statusCode < 600 {
		class = statusClasses[statusCode/100]
	}
	m.requests.WithLabelValues(action, class, route).Inc()
}

// ObserveTraffic counts a request of one traffic class. The caller passes only the fixed class names.
func (m *Metrics) ObserveTraffic(class string, verified bool) {
	if m == nil {
		return
	}
	m.trafficRequests.WithLabelValues(class, strconv.FormatBool(verified)).Inc()
}

// ObserveAgentRequest increments aegis_agent_requests_total. method must come from a fixed list.
func (m *Metrics) ObserveAgentRequest(protocol, method string, statusCode int) {
	if m == nil {
		return
	}
	class := "other"
	if statusCode >= 100 && statusCode < 600 {
		class = statusClasses[statusCode/100]
	}
	m.agentRequests.WithLabelValues(protocol, method, class).Inc()
}

// IncOriginError increments aegis_origin_errors_total on upstream transport failures.
func (m *Metrics) IncOriginError() {
	if m != nil {
		m.originErrors.Inc()
	}
}

// IncConfigReloadError increments aegis_config_reload_errors_total when a live config reload is rejected.
func (m *Metrics) IncConfigReloadError() {
	if m != nil {
		m.configReloadErrors.Inc()
	}
}

// IncUntrustedClientIPHeader increments aegis_untrusted_client_ip_header_total.
func (m *Metrics) IncUntrustedClientIPHeader() {
	if m != nil {
		m.untrustedIPHeaders.Inc()
	}
}

// IncProxyProtocolRejected increments aegis_proxy_protocol_rejected_total with a bounded reason label.
func (m *Metrics) IncProxyProtocolRejected(reason string) {
	if m != nil {
		m.proxyProtoRejected.WithLabelValues(reason).Inc()
	}
}

// IncProviderError increments aegis_provider_errors_total when a SignalProvider fails open.
func (m *Metrics) IncProviderError(provider string) {
	if m != nil {
		m.providerErrors.WithLabelValues(provider).Inc()
	}
}

// IncPolicyError increments aegis_policy_errors_total when a policy rule fails open.
func (m *Metrics) IncPolicyError() {
	if m != nil {
		m.policyErrors.Inc()
	}
}

// ObserveDecision increments aegis_decisions_total with bounded mode, action and route labels.
func (m *Metrics) ObserveDecision(route, mode, action string) {
	if m != nil {
		m.decisions.WithLabelValues(mode, action, route).Inc()
	}
}

// SetTokenBindingWeak sets aegis_token_binding_weak to 1 when config lacks strong network/TLS binding.
func (m *Metrics) SetTokenBindingWeak(weak bool) {
	if m == nil {
		return
	}
	var v float64
	if weak {
		v = 1
	}
	m.tokenBindingWeak.Set(v)
}

// IncTokenWeakBinding increments aegis_token_weak_bindings_total when a pass token is minted with weak binding.
func (m *Metrics) IncTokenWeakBinding() {
	if m != nil {
		m.tokenWeakBindings.Inc()
	}
}

// IncEventsDropped increments aegis_events_dropped_total when the event bus drops an event.
func (m *Metrics) IncEventsDropped() {
	if m != nil {
		m.eventsDropped.Inc()
	}
}

// IncNonceCacheFull increments aegis_nonce_cache_full_total when /verify fails closed on a full nonce cache.
func (m *Metrics) IncNonceCacheFull() {
	if m != nil {
		m.nonceCacheFull.Inc()
	}
}

// IncBehaviorEviction increments aegis_behavior_evictions_total when a full behavior shard evicts an entry.
func (m *Metrics) IncBehaviorEviction() {
	if m != nil {
		m.behaviorEvictions.Inc()
	}
}

// IncStoreError increments aegis_store_errors_total on runtime StateStore persistence errors.
func (m *Metrics) IncStoreError() {
	if m != nil {
		m.storeErrors.Inc()
	}
}

// SetStoreFallbackActive sets aegis_store_fallback_active to 1 during distributed store fallback or 0 when healthy.
func (m *Metrics) SetStoreFallbackActive(active bool) {
	if m == nil {
		return
	}
	if active {
		m.storeFallbackActive.Set(1)
		return
	}
	m.storeFallbackActive.Set(0)
}

// SetLoadBackpressure updates the adaptive backpressure score offset and p95 latency gauges.
func (m *Metrics) SetLoadBackpressure(offset int, p95 time.Duration) {
	if m == nil {
		return
	}
	m.loadScoreOffset.Set(float64(offset))
	m.originP95Latency.Set(p95.Seconds())
}

// SetReady sets aegis_ready to 1 when ready or 0 when draining.
func (m *Metrics) SetReady(ready bool) {
	if m == nil {
		return
	}
	if ready {
		m.ready.Set(1)
		return
	}
	m.ready.Set(0)
}

// SetBuildInfo exposes the running binary's version and commit as a constant 1 gauge.
func (m *Metrics) SetBuildInfo(version, commit string) {
	if m == nil {
		return
	}
	m.buildInfo.Reset()
	m.buildInfo.WithLabelValues(version, commit).Set(1)
}

// SetConfigReloadSuccess records the Unix timestamp of the last successful config load or reload.
func (m *Metrics) SetConfigReloadSuccess(at time.Time) {
	if m != nil {
		m.configReloadTS.Set(float64(at.UnixNano()) / 1e9)
	}
}

// ObserveChallenge increments aegis_challenges_total with bounded kind and outcome labels.
func (m *Metrics) ObserveChallenge(kind, outcome string) {
	if m != nil {
		m.challenges.WithLabelValues(kind, outcome).Inc()
	}
}

// ObserveAutomation increments aegis_automation_detected_total; mode is observe, step_up or enforce.
func (m *Metrics) ObserveAutomation(mode string) {
	if m != nil {
		m.automation.WithLabelValues(mode).Inc()
	}
}

// ObserveInteraction increments aegis_interaction_detected_total; mode is observe.
func (m *Metrics) ObserveInteraction(mode string) {
	if m != nil {
		m.interaction.WithLabelValues(mode).Inc()
	}
}

// ObserveWasmFallback increments aegis_challenge_wasm_fallback_total with bounded policy and outcome labels.
func (m *Metrics) ObserveWasmFallback(policy, outcome string) {
	if m != nil {
		m.wasmFallback.WithLabelValues(policy, outcome).Inc()
	}
}

// ObserveWAF increments aegis_waf_requests_total; result is pass, observed, blocked or error.
func (m *Metrics) ObserveWAF(result string) {
	if m != nil {
		m.waf.WithLabelValues(result).Inc()
	}
}

// ObserveToken increments aegis_tokens_total with a bounded pass-cookie verification outcome label.
func (m *Metrics) ObserveToken(outcome string) {
	if m != nil {
		m.tokens.WithLabelValues(outcome).Inc()
	}
}

// IncBehaviorTrip increments aegis_behavior_trips_total for an operator-configured bucket name.
func (m *Metrics) IncBehaviorTrip(bucket string) {
	if m != nil {
		m.behaviorTrips.WithLabelValues(bucket).Inc()
	}
}

// IncBehaviorAutoBan increments aegis_behavior_auto_bans_total when a bucket enqueues a persistent auto-ban.
func (m *Metrics) IncBehaviorAutoBan(bucket string) {
	if m != nil {
		m.behaviorAutoBans.WithLabelValues(bucket).Inc()
	}
}

// ObserveEvalDuration records the latency of an engine.Evaluate call.
func (m *Metrics) ObserveEvalDuration(d time.Duration) {
	if m != nil {
		m.evalDuration.Observe(max(d, 0).Seconds())
	}
}

// IncFeedRefreshError increments aegis_feed_refresh_errors_total for a configured remote feed name.
func (m *Metrics) IncFeedRefreshError(feed string) {
	if m != nil {
		m.feedRefreshErrors.WithLabelValues(feed).Inc()
	}
}

// SetFeedEntries updates aegis_feed_entries for a configured feed name and kind, deleting the series when count < 0.
func (m *Metrics) SetFeedEntries(feed, kind string, count int) {
	if m == nil {
		return
	}
	if count < 0 {
		m.feedEntries.DeleteLabelValues(feed, kind)
		return
	}
	m.feedEntries.WithLabelValues(feed, kind).Set(float64(count))
}

// ObserveWebBotAuth increments aegis_web_bot_auth_total for bounded outcomes ("verified", "invalid", "expired" or "unknown").
func (m *Metrics) ObserveWebBotAuth(result string) {
	if m != nil {
		m.webBotAuth.WithLabelValues(result).Inc()
	}
}

// IncWebBotAuthRefreshError increments aegis_web_bot_auth_refresh_errors_total for a configured directory name.
func (m *Metrics) IncWebBotAuthRefreshError(directory string) {
	if m != nil {
		m.webBotAuthRefreshErrors.WithLabelValues(directory).Inc()
	}
}

// ObservePoppy increments aegis_poppy_sessions_total for a bounded result (verified, invalid or unchecked).
func (m *Metrics) ObservePoppy(result string) {
	if m != nil {
		m.poppy.WithLabelValues(result).Inc()
	}
}

// IncPoppyReadError increments aegis_poppy_key_read_errors_total.
func (m *Metrics) IncPoppyReadError() {
	if m != nil {
		m.poppyReadErrors.Inc()
	}
}

// IncEventSinkDropped increments aegis_event_sink_dropped_total for a bounded sink name.
func (m *Metrics) IncEventSinkDropped(sink string) {
	if m != nil {
		m.eventSinkDropped.WithLabelValues(sink).Inc()
	}
}

// IncEventSinkError increments aegis_event_sink_errors_total for a bounded sink name.
func (m *Metrics) IncEventSinkError(sink string) {
	if m != nil {
		m.eventSinkErrors.WithLabelValues(sink).Inc()
	}
}
