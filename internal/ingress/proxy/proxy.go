// Package proxy implements Aegis's inline reverse-proxy IngressAdapter.
package proxy

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const statusClientClosedRequest = 499

var _ engine.IngressAdapter = (*Handler)(nil)

type clientBodyError struct{ err error }

func (e clientBodyError) Error() string { return e.err.Error() }
func (e clientBodyError) Unwrap() error { return e.err }

// clientBodyReader tags client upload read failures so handleError does not count them as origin outages,
// and optionally accumulates client upload wait time so slow-upload clients cannot spoof origin TTFB.
type clientBodyReader struct {
	io.ReadCloser
	clock  engine.Clock
	readNs *atomic.Int64
}

func (r clientBodyReader) Read(p []byte) (int, error) {
	var t0 time.Time
	if r.clock != nil && r.readNs != nil {
		t0 = r.clock.Now()
	}
	n, err := r.ReadCloser.Read(p)
	if r.clock != nil && r.readNs != nil {
		if dt := r.clock.Now().Sub(t0); dt > 0 {
			r.readNs.Add(int64(dt))
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return n, clientBodyError{err: err}
	}
	return n, err
}

type bodyReadNsKey struct{}

type compiledRoute struct {
	name  string
	prof  string
	hosts []string
	paths []string
	proxy *httputil.ReverseProxy
	hits  *ingress.RouteCounter
	proto string // engine.Route.Protocol
}

// Handler evaluates requests via engine.Engine and proxies allowed traffic to matched routes.
type Handler struct {
	eng       *engine.Engine
	extractor engine.IdentityExtractor
	metrics   *telemetry.Metrics
	logger    *slog.Logger
	transport http.RoundTripper
	bus       *engine.EventBus
	chal      engine.Challenger
	rec       engine.OutcomeRecorder
	clock     engine.Clock
	onLatency func(netip.Prefix, time.Duration)
	accessLog bool
	monitor   *ingress.SiteMonitor
	agents    *ingress.AgentMonitor
	selfTest  atomic.Bool
	routes    atomic.Pointer[[]compiledRoute]
	traps     atomic.Pointer[trapSet]  // nil when traps are off
	firewall  atomic.Pointer[wafState] // nil when the web application firewall is off
	banStore  engine.StateStore        // set once before serving

	respObs    []engine.ResponseObserver // see Options.ResponseObservers
	trailerObs []engine.TrailerObserver  // the ones that also observe trailers
}

// Options configures upstream transport timeouts (zero values use safe defaults), an optional EventBus,
// and the Challenger delivering challenge-tier decisions.
type Options struct {
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
	Clock                 engine.Clock                      // defaults to engine.SystemClock
	EventBus              *engine.EventBus                  // nil disables lifecycle events
	Challenger            engine.Challenger                 // nil disables challenge delivery (challenge tiers forward); cmd/aegis always wires one
	Recorder              engine.OutcomeRecorder            // nil disables inline origin-status and challenge-outcome recording
	OnOriginLatency       func(netip.Prefix, time.Duration) // nil disables origin TTFB latency reporting
	AccessLog             bool                              // log one line per request (server.access_log)
	Monitor               *ingress.SiteMonitor              // nil disables per-route activity and site-check records
	Agents                *ingress.AgentMonitor             // default: Monitor's; nil disables the agent summary (Prometheus agent counts still run)
	ResponseObservers     []engine.ResponseObserver         // see origins' responses before the client does; none: no response hook at all
}

// New constructs a reverse-proxy Handler with bounded transport timeouts.
func New(eng *engine.Engine, extractor engine.IdentityExtractor, metrics *telemetry.Metrics, logger *slog.Logger, opt Options) (*Handler, error) {
	if eng == nil || extractor == nil {
		return nil, errors.New("proxy: engine and identity extractor are required")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if opt.Clock == nil {
		opt.Clock = engine.SystemClock{}
	}
	def := config.Default().Server.Proxy
	if opt.DialTimeout <= 0 {
		opt.DialTimeout = def.DialTimeout.Duration()
	}
	if opt.ResponseHeaderTimeout <= 0 {
		opt.ResponseHeaderTimeout = def.ResponseHeaderTimeout.Duration()
	}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: opt.DialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: opt.ResponseHeaderTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   64,
	}
	h := &Handler{eng: eng, extractor: extractor, metrics: metrics, logger: logger, transport: tr, bus: opt.EventBus, chal: opt.Challenger, rec: opt.Recorder, clock: opt.Clock, onLatency: opt.OnOriginLatency, accessLog: opt.AccessLog, monitor: opt.Monitor, agents: cmp.Or(opt.Agents, opt.Monitor.Agents()),
		respObs: slices.Clone(opt.ResponseObservers)}
	for _, o := range h.respObs {
		if t, ok := o.(engine.TrailerObserver); ok {
			h.trailerObs = append(h.trailerObs, t)
		}
	}
	empty := make([]compiledRoute, 0)
	h.routes.Store(&empty)
	return h, nil
}

// Reload validates all routes before atomically swapping so invalid snapshots never disrupt traffic.
func (h *Handler) Reload(snap engine.RuntimeSnapshot) error {
	commit, err := h.PrepareReload(snap)
	if err != nil {
		return err
	}
	commit()
	return nil
}

// PrepareReload validates and compiles all routes without mutating live traffic until commit is called.
func (h *Handler) PrepareReload(snap engine.RuntimeSnapshot) (func(), error) {
	if len(snap.Routes) == 0 {
		return nil, errors.New("proxy: at least one route is required")
	}
	compiled := make([]compiledRoute, 0, len(snap.Routes))
	for _, rt := range snap.Routes {
		target, err := config.ParseUpstreamURL(rt.Name, rt.Upstream)
		if err != nil {
			return nil, err
		}
		rp := h.newRouteProxy(rt, target)
		hosts := make([]string, len(rt.Hosts))
		for i, host := range rt.Hosts {
			hosts[i] = normalizeHost(host)
		}
		compiled = append(compiled, compiledRoute{name: rt.Name, prof: rt.Profile, hosts: hosts, paths: slices.Clone(rt.Paths), proxy: rp, hits: h.monitor.Route(rt.Name), proto: rt.Protocol})
	}
	return func() {
		h.routes.Store(&compiled)
		h.selfTest.Store(snap.SelfTest)
	}, nil
}

// newRouteProxy builds the reverse proxy for one route: Host handling, forwarded-client headers,
// per-route header stripping and body-read timing.
func (h *Handler) newRouteProxy(rt engine.Route, target *url.URL) *httputil.ReverseProxy {
	routeName, rewriteHost, strip := rt.Name, rt.RewriteHost, stripHeaderSet(rt)
	var modify func(*http.Response) error
	if len(h.respObs) > 0 {
		modify = h.modifyResponse
	}
	return &httputil.ReverseProxy{
		ModifyResponse: modify,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Opaque = "" // identity refuses these; never let one pick the upstream's path
			dropLeadingEmptySegments(pr.Out.URL)
			pr.SetURL(target)
			if rewriteHost {
				pr.Out.Host = target.Host
			} else {
				pr.Out.Host = pr.In.Host
			}
			pr.SetXForwarded()
			forwardClient(pr)
			for _, name := range strip {
				pr.Out.Header.Del(name)
			}
			if pr.Out.Body != nil && pr.Out.Body != http.NoBody {
				readNs, _ := pr.In.Context().Value(bodyReadNsKey{}).(*atomic.Int64)
				pr.Out.Body = clientBodyReader{ReadCloser: pr.Out.Body, clock: h.clock, readNs: readNs}
			}
		},
		Transport: h.transport,
		ErrorLog:  slog.NewLogLogger(h.logger.Handler(), slog.LevelWarn),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			h.handleError(routeName, w, r, proxyErr)
		},
	}
}

// accessEntry collects what serve learned about a request for the access log.
type accessEntry struct {
	meta      engine.RequestMeta
	dec       engine.Decision
	extracted bool
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.accessLog {
		h.serve(w, r, nil)
		return
	}
	start := h.clock.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	var e accessEntry
	h.serve(rec, r, &e)
	h.logAccess(r, rec.status, h.clock.Now().Sub(start), &e)
}

// publishPassEvents reports a pass cookie presented from a different client, or presented again after being spent.
func (h *Handler) publishPassEvents(meta engine.RequestMeta, dec engine.Decision, tokenID string, status engine.VerifyStatus, replayed bool) {
	if status == engine.TokenBindingMismatch {
		ingress.PublishEvent(h.bus, engine.EventTokenBindingMismatch, meta, dec, tokenID)
	}
	if replayed {
		ingress.PublishEvent(h.bus, engine.EventTokenReplayed, meta, dec, tokenID)
	}
}

// admit rejects CONNECT, malformed upgrades and requests whose client identity can't be extracted.
func (h *Handler) admit(w http.ResponseWriter, r *http.Request) (engine.RequestMeta, bool) {
	status := 0
	var meta engine.RequestMeta
	switch {
	case r.Method == http.MethodConnect:
		status = http.StatusMethodNotAllowed
	case hasInvalidUpgradeHeader(r.Header):
		status = http.StatusBadRequest
	default:
		var err error
		if meta, err = h.extractor.Extract(r); err != nil {
			status = http.StatusBadRequest
		}
	}
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		h.metrics.ObserveRequest("none", status)
		return meta, false
	}
	return meta, true
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, e *accessEntry) {
	start := h.clock.Now()
	meta, ok := h.admit(w, r)
	if !ok {
		return
	}
	meta.IsTLS = meta.IsTLS || ingress.IsTrustedHTTPS(meta, r.Header)
	if e != nil {
		e.meta, e.extracted = meta, true
	}
	if h.serveReserved(w, r, meta) {
		return
	}
	// Route on the canonical path so `//api` or `/./api` cannot bypass path-scoped routes.
	rt := h.matchRoute(meta.Host, meta.Path)
	if rt == nil {
		h.monitor.Unmatched(normalizeHost(meta.Host))
		http.NotFound(w, r)
		h.metrics.ObserveRequest("none", http.StatusNotFound)
		return
	}
	rt.hits.Hit(h.clock.Now())
	meta.Route, meta.Profile = rt.name, rt.prof
	if e != nil {
		e.meta = meta
	}
	h.agentCall(r, &meta, rt.proto)
	pass, passStatus, replayed := ingress.CheckPass(w, r, &meta, h.chal, h.rec, h.metrics)
	dec := ingress.Evaluate(r.Context(), h.eng, h.clock, h.metrics, meta)
	ingress.RecordDecision(h.metrics, h.logger, rt.name, rt.prof, dec)
	if e != nil {
		e.dec = dec
	}
	class, verified := ingress.Classify(meta, dec)
	h.agents.CountTraffic(class, verified)
	h.metrics.ObserveTraffic(class.String(), verified)
	h.publishPassEvents(meta, dec, pass.TokenID, passStatus, replayed)
	w, doneAgent := h.observeAgent(w, r, meta, dec, rt.proto)
	defer doneAgent()
	if h.springTrap(w, r, meta, dec, e, start) || h.intercept(w, r, meta, dec, rt.proto, start) || h.inspect(w, r, meta, dec, e) {
		return
	}
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, reqStart: start, reqClock: h.clock}
	defer h.publishAllowed(meta, dec, rec)()
	if h.onLatency != nil {
		rec.start, rec.clock = h.clock.Now(), h.clock
		if r.Body != nil && r.Body != http.NoBody {
			r = r.WithContext(context.WithValue(r.Context(), bodyReadNsKey{}, &rec.bodyReadNs))
		}
	}
	defer h.observeUpstream(dec.Action, meta, rec)
	if meta.ClientIP.IsValid() {
		fc := forwardedClient{ip: meta.ClientIP, viaTrusted: len(meta.TrustedProxyChain) > 0, tls: meta.IsTLS}
		r = r.WithContext(context.WithValue(r.Context(), clientKey{}, fc))
	}
	dropUninspectableUpgrade(r.Header)
	rt.proxy.ServeHTTP(rec, h.withObserved(r, meta, dec))
}

// dropUninspectableUpgrade removes every protocol upgrade except WebSocket. An upgrade such as h2c
// turns the connection into a tunnel whose later requests would skip all of Aegis's checks. The
// request is still forwarded, as ordinary HTTP.
func dropUninspectableUpgrade(h http.Header) {
	h.Del("HTTP2-Settings")
	if v := h.Values("Upgrade"); len(v) > 0 && (len(v) > 1 || !strings.EqualFold(strings.TrimSpace(v[0]), "websocket")) {
		h.Del("Upgrade")
	}
}

// serveReserved answers Aegis's own addresses under challenge.path_prefix, which work on every host
// before route matching. It reports whether it wrote a response.
func (h *Handler) serveReserved(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) bool {
	if h.chal == nil {
		return false
	}
	if ingress.ServeWasmIfMatch(w, r, meta.Path, h.chal) {
		return true
	}
	switch meta.Path {
	case h.chal.VerifyPath():
		ingress.HandleVerify(w, r, meta, h.eng.Enforcement(), h.chal, h.rec, h.bus, h.metrics)
		return true
	case ingress.CheckPath(h.chal):
		var name, prof string
		if rt := h.matchRoute(meta.Host, "/"); rt != nil {
			name, prof = rt.name, rt.prof
		}
		ingress.ServeCheck(w, r, meta, name, prof, h.monitor, h.metrics)
		return true
	case ingress.SelfTestPath(h.chal):
		if !h.selfTest.Load() {
			return false
		}
		if rt := h.matchRoute(meta.Host, "/"); rt != nil {
			meta.Route = rt.name // the site's challenge page shows its display_name
		}
		ingress.ServeSelfTest(w, r, meta, h.eng, h.chal, h.rec, h.bus, h.metrics)
		return true
	}
	return false
}

// clientKey carries the client identity resolved through trusted proxies into the Rewrite hook.
type clientKey struct{}

type forwardedClient struct {
	ip         netip.Addr
	viaTrusted bool
	tls        bool
}

// forwardClient tells the origin which client Aegis evaluated. X-Real-IP is always overwritten so a
// client cannot supply its own. Behind a trusted proxy (such as a platform's edge), X-Forwarded-For
// is replaced too: SetXForwarded wrote the proxy's address, not the visitor's.
func forwardClient(pr *httputil.ProxyRequest) {
	fc, ok := pr.In.Context().Value(clientKey{}).(forwardedClient)
	if !ok {
		pr.Out.Header.Del("X-Real-IP")
		return
	}
	ip := fc.ip.Unmap().String()
	pr.Out.Header.Set("X-Real-IP", ip)
	if !fc.viaTrusted {
		return
	}
	pr.Out.Header.Set("X-Forwarded-For", ip)
	if fc.tls {
		pr.Out.Header.Set("X-Forwarded-Proto", "https")
	}
}

const maxLoggedUA = 256

// logAccess writes one structured line per request. It logs the path without the query string,
// which can carry tokens.
func (h *Handler) logAccess(r *http.Request, status int, d time.Duration, e *accessEntry) {
	attrs := make([]slog.Attr, 0, 16)
	attrs = append(attrs, slog.String("method", r.Method), slog.Int("status", status), slog.Int64("duration_ms", d.Milliseconds()))
	if !e.extracted {
		attrs = append(attrs, slog.String("path", r.URL.Path), slog.String("remote_addr", r.RemoteAddr))
		h.logger.LogAttrs(r.Context(), slog.LevelInfo, "request", attrs...)
		return
	}
	m := e.meta
	ua := m.UserAgent
	if len(ua) > maxLoggedUA {
		ua = ua[:maxLoggedUA]
	}
	attrs = append(attrs, slog.String("host", m.Host), slog.String("path", m.Path), slog.String("client_ip", m.ClientIP.String()), slog.String("ua", ua))
	if m.Country != "" {
		attrs = append(attrs, slog.String("country", m.Country))
	}
	if m.ASN != 0 {
		attrs = append(attrs, slog.Uint64("asn", uint64(m.ASN)))
	}
	if m.Route != "" {
		attrs = append(attrs, slog.String("route", m.Route))
	}
	if e.dec.Action != "" {
		attrs = append(attrs, slog.String("action", string(e.dec.Action)), slog.String("mode", string(e.dec.Mode)), slog.Int("score", e.dec.Score), slog.String("reason", e.dec.Reason))
	}
	h.logger.LogAttrs(r.Context(), slog.LevelInfo, "request", attrs...)
}

func (h *Handler) observeUpstream(action engine.Action, meta engine.RequestMeta, rec *statusRecorder) {
	h.metrics.ObserveRouteRequest(meta.Route, string(action), rec.status)
	if h.onLatency != nil && rec.hasTTFB {
		h.onLatency(meta.Prefix, rec.ttfb)
	}
	if h.rec != nil && !rec.synthetic {
		h.rec.RecordStatus(meta, rec.status)
	}
}

// intercept answers enforced deny and challenge decisions locally and reports whether it wrote a response.
func (h *Handler) intercept(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, proto string, start time.Time) bool {
	if dec.Mode != engine.ModeEnforce {
		return false
	}
	if engine.ProtocolIsAgent(proto) && (dec.Action == engine.ActionDeny || dec.Action == engine.ActionMetaRefresh || dec.Action == engine.ActionPoW) {
		return h.rejectAgentRequest(w, meta, dec, proto, start)
	}
	switch dec.Action {
	case engine.ActionDeny:
		h.deny(w, r, meta, dec, start)
		return true
	case engine.ActionMetaRefresh, engine.ActionPoW:
		if h.chal == nil {
			return false
		}
		out := h.localReply(w, start)
		status, issued := h.chal.Challenge(out, r, meta, dec)
		ingress.ObserveChallengeIssuance(h.metrics, dec.Action, status, issued)
		if status == 0 {
			return false
		}
		resp := out.response()
		resp.Status = status
		ingress.EmitChallengeEvent(h.bus, h.rec, ingress.WithResponse(ingress.NewEvent(engine.EventChallengeIssued, meta, dec, ""), resp), issued)
		h.metrics.ObserveRouteRequest(meta.Route, string(dec.Action), status)
		return true
	case engine.ActionAllow:
	}
	return false
}

type denyPageRenderer interface {
	RenderDeny(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, status, retryAfter int) bool
}

// deny answers an enforced deny on a web route: 403, or 429 with Retry-After when the deny asked the
// client to wait (engine.Decision.RetryAfter). Browser requests receive the styled HTML block page when
// challenge.branding.block_page is enabled; non-browsers keep plain text.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, start time.Time) {
	out := h.localReply(w, start)
	out.Header().Set("Cache-Control", "no-store, private")
	status, secs := http.StatusForbidden, dec.RetryAfterSeconds()
	if secs > 0 {
		status = http.StatusTooManyRequests
		out.Header().Set("Retry-After", strconv.Itoa(secs))
	}
	if rdr, ok := h.chal.(denyPageRenderer); !ok || !rdr.RenderDeny(out, r, meta, status, secs) {
		http.Error(out, http.StatusText(status), status)
	}
	ingress.PublishEventWithResponse(h.bus, engine.EventRequestDenied, meta, dec, out.response())
	h.metrics.ObserveRouteRequest(meta.Route, string(dec.Action), status)
}

// rejectAgentRequest refuses an enforced block or challenge on an mcp, a2a or agent route with JSON.
func (h *Handler) rejectAgentRequest(w http.ResponseWriter, meta engine.RequestMeta, dec engine.Decision, proto string, start time.Time) bool {
	status, retry := rejectForbidden, agentRetryAfter
	switch secs := dec.RetryAfterSeconds(); {
	case secs > 0:
		status, retry = rejectRateLimited, strconv.Itoa(secs) // a deny that asked the client to wait
	case dec.Action != engine.ActionDeny:
		status = rejectRateLimited // a challenge needs a browser; a machine client is told to slow down
	}
	out := h.localReply(w, start)
	rejectAgent(out, proto, status, retry)
	ingress.PublishEventWithResponse(h.bus, engine.EventRequestDenied, meta, dec, out.response())
	h.metrics.ObserveRouteRequest(meta.Route, string(dec.Action), status)
	return true
}

func (h *Handler) handleError(routeName string, w http.ResponseWriter, r *http.Request, err error) {
	if sr, ok := w.(*statusRecorder); ok {
		sr.synthetic = true // synthetic proxy errors (499/400/502/504) never penalize client behavior buckets
	}
	if errors.Is(err, context.Canceled) {
		h.logger.Debug("client canceled upstream request", "route", routeName, "method", r.Method, "path", r.URL.Path)
		w.WriteHeader(statusClientClosedRequest)
		return
	}
	if bodyErr, ok := errors.AsType[clientBodyError](err); ok {
		h.logger.Debug("client request body read failed", "route", routeName, "method", r.Method, "path", r.URL.Path, "error", bodyErr.err)
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	h.metrics.IncOriginError()
	h.logger.Warn("upstream proxy error", "route", routeName, "method", r.Method, "path", r.URL.Path, "error", err)
	status := http.StatusBadGateway
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		status = http.StatusGatewayTimeout
		if sr, ok := w.(*statusRecorder); ok && !sr.wroteHeader {
			sr.recordTTFB()
		}
	}
	http.Error(w, http.StatusText(status), status)
}

// dropLeadingEmptySegments removes empty and "." segments from the start of the path. Rules judge
// `//x/admin` as /x/admin, but a site may read it as the host x and the path /admin. The rest of the
// path is forwarded as sent.
func dropLeadingEmptySegments(u *url.URL) {
	sent := u.EscapedPath()
	path := sent
	for {
		first, rest, more := strings.Cut(strings.TrimPrefix(path, "/"), "/")
		if !more || (first != "" && first != "." && !strings.EqualFold(first, "%2e")) {
			break
		}
		path = "/" + rest
	}
	if path == sent {
		return
	}
	if decoded, err := url.PathUnescape(path); err == nil {
		u.Path, u.RawPath = decoded, path
	}
}

func hasInvalidUpgradeHeader(hdr http.Header) bool {
	for _, val := range hdr.Values("Upgrade") {
		for i := range len(val) {
			if val[i] < 0x20 || val[i] > 0x7e {
				return true
			}
		}
	}
	return false
}

func (h *Handler) matchRoute(hostPort, reqPath string) *compiledRoute {
	host := normalizeHost(hostPort)
	routes := *h.routes.Load()
	for i := range routes {
		if matchHost(routes[i].hosts, host) && matchPath(routes[i].paths, reqPath) {
			return &routes[i]
		}
	}
	return nil
}

func normalizeHost(hostPort string) string {
	host := hostPort
	if parsed, _, err := net.SplitHostPort(hostPort); err == nil {
		host = parsed
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func matchHost(patterns []string, host string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(p string) bool { return p == "*" || p == host })
}

func matchPath(patterns []string, p string) bool { return config.MatchPath(patterns, p) }

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	synthetic   bool
	clock       engine.Clock
	start       time.Time
	bodyReadNs  atomic.Int64
	ttfb        time.Duration
	hasTTFB     bool
	// What the request's event records about the answer (see ingress.Response).
	reqStart    time.Time
	reqClock    engine.Clock
	answeredIn  time.Duration
	contentType string
	bytes       int64
	// onStream, if set, runs when the answer turns out to be a stream or an upgraded connection, so
	// its event is not held until the stream ends.
	onStream func()
}

// localReply wraps w for an answer Aegis writes itself, so its event can say what was sent.
func (h *Handler) localReply(w http.ResponseWriter, start time.Time) *statusRecorder {
	return &statusRecorder{ResponseWriter: w, status: http.StatusOK, synthetic: true, reqStart: start, reqClock: h.clock}
}

// response is what was sent back, for an event.
func (r *statusRecorder) response() ingress.Response {
	return ingress.Response{Status: r.status, Latency: r.answeredIn, Bytes: r.bytes, ContentType: r.contentType}
}

// answered notes when and how the final response started.
func (r *statusRecorder) answered() {
	if r.reqClock != nil {
		r.answeredIn = max(r.reqClock.Now().Sub(r.reqStart), 0)
	}
	r.contentType = r.Header().Get("Content-Type")
	if r.onStream != nil && (r.status == http.StatusSwitchingProtocols || strings.HasPrefix(strings.ToLower(r.contentType), "text/event-stream")) {
		r.onStream()
	}
}

// publishAllowed returns what to defer until the upstream has answered. With request details off the
// event goes out at once, as always; with them on it waits for the answer so it can say what it was
// (a stream or upgraded connection does not hold it back).
func (h *Handler) publishAllowed(meta engine.RequestMeta, dec engine.Decision, rec *statusRecorder) func() {
	if !h.bus.RecordsRequests() {
		ingress.PublishEvent(h.bus, engine.EventRequestAllowed, meta, dec, "")
		return func() {}
	}
	var once sync.Once
	publish := func() {
		once.Do(func() { ingress.PublishEventWithResponse(h.bus, engine.EventRequestAllowed, meta, dec, rec.response()) })
	}
	rec.onStream = publish
	return publish
}

func (r *statusRecorder) recordTTFB() {
	if r.clock == nil {
		return
	}
	ttfb := max(r.clock.Now().Sub(r.start)-time.Duration(r.bodyReadNs.Load()), 0)
	r.ttfb, r.hasTTFB = ttfb, true
}

func (r *statusRecorder) WriteHeader(code int) {
	// Ignore interim 1xx headers so the final response status and origin TTFB are recorded.
	if !r.wroteHeader && (code < 100 || code > 199) {
		r.status = code
		r.wroteHeader = true
		if !r.synthetic {
			r.recordTTFB()
		}
		r.answered()
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

// Hijack records 101 Switching Protocols on successful protocol upgrades.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil && !r.wroteHeader {
		r.status = http.StatusSwitchingProtocols
		r.wroteHeader = true
		r.answered()
	}
	return conn, rw, err
}

// Unwrap lets http.ResponseController access Flusher/deadlines on the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// cloudflareClientHeaders are dropped on rewrite_host routes: a Cloudflare-fronted upstream
// rejects requests that already carry them (Cloudflare error 1000).
var cloudflareClientHeaders = []string{"CF-Connecting-IP", "CF-Connecting-IPv6", "True-Client-IP"}

// stripHeaderSet returns the canonical, de-duplicated request headers to remove for a route.
func stripHeaderSet(rt engine.Route) []string {
	names := slices.Clone(rt.StripRequestHeaders)
	if rt.RewriteHost {
		names = append(names, cloudflareClientHeaders...)
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		c := http.CanonicalHeaderKey(n)
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}
