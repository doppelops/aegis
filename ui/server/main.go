// Command aegis-ui serves the Aegis Mantine Web Console and proxies /api/v1/* to Aegis server-side (ADR-0006).
package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

const (
	cookiePlainName        = "aegis_ui_session"
	cookieSecureName       = "__Host-aegis_ui_session"
	sessionTTL             = 12 * time.Hour
	maxLoginBodyBytes      = 4 << 10
	maxSecretBytes         = 64 << 10
	maxPEMBytes            = 1 << 20
	maxLoginFailures       = 10
	maxLoginGlobalFailures = 100
	maxPasskeyBeginPerIP   = 20
	maxPasskeyBeginGlobal  = 400
	maxRateLimitTrackedIPs = 4096
	loginWindow            = time.Minute
	maxHostWarnsPerWindow  = 5
	hostWarnWindow         = time.Minute
	maxDisplayHostLen      = 253
	uiCSP                  = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
	disallowedHostStyle    = `body{font-family:system-ui,-apple-system,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1.25rem;line-height:1.5;color:#111;background:#fafafa}h1{font-size:1.35rem;margin-bottom:.5rem}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#eee;border-radius:4px}code{padding:.1rem .35rem}pre{padding:.75rem 1rem;overflow-x:auto}`
)

var disallowedHostCSP = sync.OnceValue(func() string {
	sum := sha256.Sum256([]byte(disallowedHostStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
})

type config struct {
	listen         string
	aegisAddr      string
	aegisSocket    string
	tokenFile      string
	tokenEnv       string
	caCert         string
	clientCert     string
	clientKey      string
	caCertPEM      string
	clientCertPEM  string
	clientKeyPEM   string
	staticDir      string
	password       string
	passwordFile   string
	roPassword     string
	roPasswordFile string
	authConfig     string
	allowedHosts   string
	trustedProxies string
	cookieSecure   string
	allowAnonymous bool
	instanceName   string
	instanceEnv    string
	oidcHTTP       *http.Client
}

type server struct {
	auth           *authState
	hmacKey        [32]byte
	instanceName   string // shown before login, so it must not be secret
	instanceEnv    string
	sessionEpoch   atomic.Uint64
	cookieSecure   bool
	allowedHosts   map[string]struct{}
	trustedProxies []netip.Prefix
	proxy          *httputil.ReverseProxy
	staticRoot     *os.Root
	logger         *slog.Logger
	now            func() time.Time

	loginSlots          chan struct{}
	loginLimiter        *ipWindowLimiter
	passkeyBeginLimiter *ipWindowLimiter

	hostWarnMu         sync.Mutex
	hostWarnCount      int
	hostWarnSuppressed int
	hostWarnReset      time.Time
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		os.Exit(runHashPassword(os.Stdin, os.Stdout, os.Stderr))
	}
	cfg := parseFlags()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	h, err := newServer(cfg, logger)
	if err != nil {
		logger.Error("aegis-ui startup failed", "error", err)
		os.Exit(1)
	}
	defer func() { _ = h.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           h,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	logger.Info("aegis-ui listening", "addr", cfg.listen, "auth_required", h.auth.required)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("aegis-ui serve failed", "error", err)
		os.Exit(1)
	}
}

func parseFlags() config {
	var c config
	flag.StringVar(&c.listen, "listen", envOr("AEGIS_UI_LISTEN", "127.0.0.1:9095"), "HTTP listen address")
	flag.StringVar(&c.aegisAddr, "aegis-addr", envOr("AEGIS_ADDR", "http://127.0.0.1:9090"), "Aegis Control API URL")
	flag.StringVar(&c.aegisSocket, "aegis-socket", os.Getenv("AEGIS_SOCKET"), "Aegis Control API Unix socket path")
	flag.StringVar(&c.tokenFile, "token-file", os.Getenv("AEGIS_TOKEN_FILE"), "File holding Aegis admin bearer token")
	flag.StringVar(&c.tokenEnv, "token", os.Getenv("AEGIS_TOKEN"), "Aegis admin bearer token")
	flag.StringVar(&c.caCert, "ca-cert", os.Getenv("AEGIS_CA_CERT"), "mTLS CA certificate path (or AEGIS_CA_CERT_PEM env)")
	flag.StringVar(&c.clientCert, "client-cert", os.Getenv("AEGIS_CLIENT_CERT"), "mTLS client certificate path (or AEGIS_CLIENT_CERT_PEM env)")
	flag.StringVar(&c.clientKey, "client-key", os.Getenv("AEGIS_CLIENT_KEY"), "mTLS client key path (or AEGIS_CLIENT_KEY_PEM env)")
	c.caCertPEM = os.Getenv("AEGIS_CA_CERT_PEM")
	c.clientCertPEM = os.Getenv("AEGIS_CLIENT_CERT_PEM")
	c.clientKeyPEM = os.Getenv("AEGIS_CLIENT_KEY_PEM")
	flag.StringVar(&c.staticDir, "static-dir", envOr("AEGIS_UI_STATIC_DIR", "./dist"), "Compiled SPA static directory")
	flag.StringVar(&c.password, "password", os.Getenv("AEGIS_UI_PASSWORD"), "Optional operator login password")
	flag.StringVar(&c.passwordFile, "password-file", os.Getenv("AEGIS_UI_PASSWORD_FILE"), "Optional file holding operator login password")
	flag.StringVar(&c.roPassword, "readonly-password", os.Getenv("AEGIS_UI_READONLY_PASSWORD"), "Optional read-only operator login password")
	flag.StringVar(&c.roPasswordFile, "readonly-password-file", os.Getenv("AEGIS_UI_READONLY_PASSWORD_FILE"), "Optional file holding read-only operator login password")
	flag.StringVar(&c.authConfig, "auth-config", os.Getenv("AEGIS_UI_AUTH_CONFIG"), "Optional YAML file defining console users and auth methods")
	flag.StringVar(&c.allowedHosts, "allowed-hosts", os.Getenv("AEGIS_UI_ALLOWED_HOSTS"), "Comma-separated extra allowed Host headers (beyond loopback)")
	flag.StringVar(&c.trustedProxies, "trusted-proxies", os.Getenv("AEGIS_UI_TRUSTED_PROXIES"), "Comma-separated trusted proxy IPs or CIDRs whose X-Forwarded-For is honored for login rate limits")
	flag.StringVar(&c.cookieSecure, "cookie-secure", os.Getenv("AEGIS_UI_COOKIE_SECURE"), "Set Secure session cookie (auto: true for non-loopback, false for loopback)")
	flag.BoolVar(&c.allowAnonymous, "allow-anonymous", os.Getenv("AEGIS_UI_ALLOW_ANONYMOUS") == "true", "Allow non-loopback bind without built-in password")
	flag.StringVar(&c.instanceName, "instance-name", os.Getenv("AEGIS_UI_INSTANCE_NAME"), "Optional name shown in the console header, login page and browser tab (for example the site this Aegis protects)")
	flag.StringVar(&c.instanceEnv, "instance-env", os.Getenv("AEGIS_UI_INSTANCE_ENV"), "Optional environment badge: prod, staging, dev or test")
	flag.Parse()
	return c
}

func newServer(cfg config, logger *slog.Logger) (*server, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	loopback := isLoopbackListen(cfg.listen)
	auth, err := loadAuthState(cfg)
	if err != nil {
		return nil, err
	}
	if !loopback && !auth.required && !cfg.allowAnonymous {
		return nil, errors.New("non-loopback listen requires AEGIS_UI_PASSWORD/_FILE, AEGIS_UI_AUTH_CONFIG, or explicit AEGIS_UI_ALLOW_ANONYMOUS=true")
	}
	aegisToken, err := resolveOptionalSecret(cfg.tokenEnv, cfg.tokenFile, true)
	if err != nil {
		return nil, fmt.Errorf("aegis token: %w", err)
	}
	if strings.ContainsAny(aegisToken, "\r\n") {
		return nil, errors.New("aegis token must not contain newlines")
	}
	trustedProxies, err := parseTrustedProxies(cfg.trustedProxies)
	if err != nil {
		return nil, err
	}
	instName, instEnv, err := parseInstance(cfg.instanceName, cfg.instanceEnv)
	if err != nil {
		return nil, err
	}
	rp, err := buildReverseProxy(cfg, aegisToken)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(cfg.staticDir)
	if err != nil {
		return nil, fmt.Errorf("open static dir: %w", err)
	}
	cookieSecure := !loopback
	switch cfg.cookieSecure {
	case "true":
		cookieSecure = true
	case "false":
		cookieSecure = false
	}
	s := &server{
		auth:                auth,
		cookieSecure:        cookieSecure,
		allowedHosts:        parseAllowedHosts(cfg.allowedHosts),
		trustedProxies:      trustedProxies,
		instanceName:        instName,
		instanceEnv:         instEnv,
		proxy:               rp,
		staticRoot:          root,
		logger:              logger,
		now:                 time.Now,
		loginSlots:          make(chan struct{}, maxConcurrentLogins),
		loginLimiter:        newIPWindowLimiter(loginWindow, maxLoginFailures, maxLoginGlobalFailures),
		passkeyBeginLimiter: newIPWindowLimiter(loginWindow, maxPasskeyBeginPerIP, maxPasskeyBeginGlobal),
	}
	s.sessionEpoch.Store(1)
	if _, err := rand.Read(s.hmacKey[:]); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("init session key: %w", err)
	}
	return s, nil
}

func (s *server) Close() error {
	if s.staticRoot != nil {
		return s.staticRoot.Close()
	}
	return nil
}

func buildReverseProxy(cfg config, aegisToken string) (*httputil.ReverseProxy, error) {
	hasMTLS := cfg.caCert != "" || cfg.clientCert != "" || cfg.clientKey != "" ||
		cfg.caCertPEM != "" || cfg.clientCertPEM != "" || cfg.clientKeyPEM != ""
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	// Exceeds Aegis's 20s integration probe timeout (POST /api/v1/integrations/test) so slow API tests do not 502.
	tr.ResponseHeaderTimeout = 25 * time.Second

	var target *url.URL
	if cfg.aegisSocket != "" {
		if hasMTLS {
			return nil, errors.New("cannot combine AEGIS_SOCKET with mTLS certificates")
		}
		target, _ = url.Parse("http://127.0.0.1")
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", cfg.aegisSocket)
		}
	} else {
		var err error
		if target, err = parseAegisURL(cfg.aegisAddr, hasMTLS); err != nil {
			return nil, err
		}
		if hasMTLS {
			tlsCfg, err := buildMTLSConfig(cfg)
			if err != nil {
				return nil, err
			}
			tr.TLSClientConfig = tlsCfg
		} else {
			// Enforce dial-time loopback check so hijacked DNS cannot exfiltrate Bearer tokens (ADR-0006).
			d := &net.Dialer{
				Timeout: 5 * time.Second,
				Control: func(_, addr string, _ syscall.RawConn) error {
					ap, err := netip.ParseAddrPort(addr)
					if err != nil || !ap.Addr().Unmap().IsLoopback() {
						return errors.New("refusing non-loopback Aegis admin dial without mTLS")
					}
					return nil
				},
			}
			tr.DialContext = d.DialContext
		}
	}
	return &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // Zero-buffering SSE for /api/v1/events.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Origin")
			pr.Out.Header.Del("Authorization")
			if pr.In.URL.Path == "/api/v1/capabilities" {
				pr.Out.Header.Del("Accept-Encoding")
			}
			if aegisToken != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+aegisToken)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			if role, _ := resp.Request.Context().Value(ctxRoleKey{}).(string); role == roleReadOnly &&
				resp.StatusCode == http.StatusOK && resp.Request.URL.Path == "/api/v1/capabilities" {
				return maskReadOnlyCapabilities(resp)
			}
			return nil
		},
	}, nil
}

func parseAegisURL(raw string, hasMTLS bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid AEGIS_ADDR URL")
	}
	if hasMTLS {
		if u.Scheme != "https" {
			return nil, errors.New("mTLS requires https:// AEGIS_ADDR")
		}
		return u, nil
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("AEGIS_ADDR scheme must be http or https")
	}
	if !isLoopbackHost(u.Hostname()) {
		return nil, errors.New("non-loopback AEGIS_ADDR requires mTLS (ADR-0006)")
	}
	return u, nil
}

func resolvePEMSource(filePath, rawPEM, label string) ([]byte, error) {
	switch {
	case filePath != "" && rawPEM != "":
		return nil, fmt.Errorf("cannot set both file path and PEM env for %s", label)
	case filePath != "":
		data, err := readRegularFile(filePath, maxPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", label, err)
		}
		return data, nil
	case rawPEM != "":
		return decodePEMValue(rawPEM, label)
	default:
		return nil, errors.New("mTLS requires ca-cert, client-cert, and client-key")
	}
}

// decodePEMValue mirrors internal/config/pem.go DecodePEMValue (separate Go module); keep both in sync.
func decodePEMValue(raw, label string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%s PEM is empty", label)
	}
	if len(trimmed) > maxPEMBytes*2 {
		return nil, fmt.Errorf("%s PEM exceeds size limit", label)
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		if !strings.Contains(trimmed, "\n") && strings.Contains(trimmed, `\n`) {
			trimmed = strings.ReplaceAll(trimmed, `\r\n`, "\n")
			trimmed = strings.ReplaceAll(trimmed, `\n`, "\n")
		}
		if len(trimmed) > maxPEMBytes {
			return nil, fmt.Errorf("%s PEM exceeds size limit", label)
		}
		return []byte(trimmed), nil
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, trimmed)
	decoded, err := base64.StdEncoding.DecodeString(compact)
	if err != nil || len(decoded) > maxPEMBytes || !strings.Contains(string(decoded), "-----BEGIN ") {
		return nil, fmt.Errorf("invalid %s PEM or base64 PEM", label)
	}
	return decoded, nil
}

func buildMTLSConfig(cfg config) (*tls.Config, error) {
	hasCA := cfg.caCert != "" || cfg.caCertPEM != ""
	hasCert := cfg.clientCert != "" || cfg.clientCertPEM != ""
	hasKey := cfg.clientKey != "" || cfg.clientKeyPEM != ""
	if !hasCA || !hasCert || !hasKey {
		return nil, errors.New("mTLS requires ca-cert, client-cert, and client-key")
	}
	caPEM, err := resolvePEMSource(cfg.caCert, cfg.caCertPEM, "ca-cert")
	if err != nil {
		return nil, err
	}
	certPEM, err := resolvePEMSource(cfg.clientCert, cfg.clientCertPEM, "client-cert")
	if err != nil {
		return nil, err
	}
	keyPEM, err := resolvePEMSource(cfg.clientKey, cfg.clientKeyPEM, "client-key")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid ca-cert PEM")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}}, nil
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", uiCSP)

	if !s.isAllowedHost(r.Host) {
		s.handleDisallowedHost(w, r)
		return
	}
	if isMutatingMethod(r.Method) && !s.checkSameOrigin(r) {
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin mutation rejected"})
		return
	}
	switch {
	case r.URL.Path == "/auth/me" && r.Method == http.MethodGet:
		claims, authed := s.authenticate(r)
		writeNoStoreJSON(w, http.StatusOK, s.authMePayload(claims, authed))
	case r.URL.Path == "/auth/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r)
	case r.URL.Path == "/auth/logout" && r.Method == http.MethodPost:
		if claims, ok := s.authenticate(r); ok && claims.ID != "" {
			s.revokeSession(claims.Subject, claims.ID, claims.Exp, s.currentTime().Unix())
		}
		s.clearSessionCookie(w)
		w.Header().Set("Cache-Control", "no-store, private")
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/auth/oidc/login" && r.Method == http.MethodGet:
		s.handleOIDCLogin(w, r)
	case r.URL.Path == "/auth/oidc/callback" && r.Method == http.MethodGet:
		s.handleOIDCCallback(w, r)
	case r.URL.Path == "/auth/passkeys" || strings.HasPrefix(r.URL.Path, "/auth/passkey/"):
		s.handlePasskeyRoute(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/v1/"):
		s.handleAPIProxy(w, r)
	default:
		s.serveStatic(w, r)
	}
}

func isEventStreamRequest(r *http.Request) bool {
	return r.URL.Path == "/api/v1/events" &&
		(r.URL.Query().Get("stream") == "1" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream"))
}

func (s *server) handleAPIProxy(w http.ResponseWriter, r *http.Request) {
	if !isSafeAPIPath(r.URL) {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid API path"})
		return
	}
	claims, ok := s.authenticate(r)
	if !ok {
		writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if !roleAllowsAPI(claims.Role, r.Method, path.Clean(r.URL.Path)) {
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "read-only role cannot perform this action"})
		return
	}
	proxyReq := r.WithContext(context.WithValue(r.Context(), ctxRoleKey{}, claims.Role))
	if s.auth.required && isEventStreamRequest(r) && claims.ID != "" {
		stream, release, ok := s.openStream(w, proxyReq, claims)
		if !ok {
			return
		}
		defer release()
		proxyReq = stream
	}
	s.proxy.ServeHTTP(w, proxyReq)
}

// openStream tracks a live event stream so that logging out or removing the passkey ends it. It
// answers the request itself when ok is false; otherwise release must be called afterwards.
func (s *server) openStream(w http.ResponseWriter, r *http.Request, claims sessionClaims) (stream *http.Request, release func(), ok bool) {
	ctx, cancel := context.WithDeadline(r.Context(), time.Unix(claims.Exp, 0))
	seq, ok := s.registerSSEStream(claims.Subject, claims.ID, claims.PasskeyID, cancel)
	if !ok {
		cancel()
		writeNoStoreJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many live event streams open for this account"})
		return nil, nil, false
	}
	release = func() {
		cancel()
		s.unregisterSSEStream(seq)
	}
	// Check again now that a logout can find the stream: one may have happened just before.
	if _, still := s.authenticate(r); !still {
		release()
		writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return nil, nil, false
	}
	return r.WithContext(ctx), release, true
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.required {
		writeNoStoreJSON(w, http.StatusOK, s.authMePayload(sessionClaims{User: "anonymous", Role: roleAdmin, Via: "none"}, true))
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(s.currentTime().Add(5 * time.Second))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLoginBodyBytes+1))
	if err != nil || len(body) > maxLoginBodyBytes {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed JSON"})
		return
	}
	ip := s.clientIPKey(r)
	if !s.admitLoginAttempt(ip) {
		writeNoStoreJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed logins; retry later"})
		return
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		s.refundLoginAttempt(ip)
		writeNoStoreJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many concurrent logins; retry shortly"})
		return
	}
	acct, ok := s.verifyPasswordLogin(req.Username, req.Password)
	if !ok {
		s.logger.Warn("aegis-ui login rejected")
		writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.refundLoginAttempt(ip)
	s.mintSessionCookie(w, "pw:"+strings.ToLower(acct.username), acct.username, acct.role, "password")
	writeNoStoreJSON(w, http.StatusOK, s.authMePayload(sessionClaims{User: acct.username, Role: acct.role, Via: "password"}, true))
}

type ipRateWindow struct {
	count int
	reset time.Time
}

type ipWindowLimiter struct {
	mu          sync.Mutex
	window      time.Duration
	perIPLimit  int
	globalLimit int
	entries     map[string]ipRateWindow
	global      ipRateWindow
}

func newIPWindowLimiter(window time.Duration, perIPLimit, globalLimit int) *ipWindowLimiter {
	return &ipWindowLimiter{
		window:      window,
		perIPLimit:  perIPLimit,
		globalLimit: globalLimit,
		entries:     make(map[string]ipRateWindow),
	}
}

func (l *ipWindowLimiter) admit(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.global.reset.IsZero() || !now.Before(l.global.reset) {
		l.global = ipRateWindow{reset: now.Add(l.window)}
	}
	e, exists := l.entries[ip]
	if !exists || !now.Before(e.reset) {
		e = ipRateWindow{reset: now.Add(l.window)}
	}
	if e.count >= l.perIPLimit {
		return false
	}
	// Never let a global flood from other IPs lock out a clean client with 0 failures of its own.
	if e.count > 0 && l.global.count >= l.globalLimit {
		return false
	}
	if !exists && len(l.entries) >= maxRateLimitTrackedIPs {
		maps.DeleteFunc(l.entries, func(_ string, w ipRateWindow) bool { return !now.Before(w.reset) })
		if len(l.entries) >= maxRateLimitTrackedIPs {
			evictOldestWindow(l.entries)
		}
	}
	e.count++
	l.entries[ip] = e
	l.global.count++
	return true
}

func evictOldestWindow(entries map[string]ipRateWindow) {
	var oldestKey string
	var oldestReset time.Time
	for k, w := range entries {
		if oldestKey == "" || w.reset.Before(oldestReset) {
			oldestKey, oldestReset = k, w.reset
		}
	}
	if oldestKey != "" {
		delete(entries, oldestKey)
	}
}

func (l *ipWindowLimiter) refund(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[ip]; ok && now.Before(e.reset) && e.count > 0 {
		e.count--
		if e.count == 0 {
			delete(l.entries, ip)
		} else {
			l.entries[ip] = e
		}
	}
	if !l.global.reset.IsZero() && now.Before(l.global.reset) && l.global.count > 0 {
		l.global.count--
	}
}

func (l *ipWindowLimiter) countFor(ip string, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[ip]; ok && now.Before(e.reset) {
		return e.count
	}
	return 0
}

func (s *server) clientIPKey(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return cmp.Or(strings.TrimSpace(host), "unknown")
	}
	addr = addr.Unmap()
	if isTrustedProxy(addr, s.trustedProxies) {
		if fwd, ok := extractForwardedClientIP(r.Header.Values("X-Forwarded-For"), s.trustedProxies); ok {
			addr = fwd
		}
	}
	if addr.Is6() {
		if p, pErr := addr.Prefix(64); pErr == nil {
			return p.Masked().String()
		}
	}
	return addr.String()
}

func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted-proxies CIDR %q: %w", s, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted-proxies IP %q: %w", s, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func isTrustedProxy(addr netip.Addr, proxies []netip.Prefix) bool {
	for _, p := range proxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// extractForwardedClientIP returns the right-most untrusted IP from X-Forwarded-For headers.
func extractForwardedClientIP(headers []string, proxies []netip.Prefix) (netip.Addr, bool) {
	var parts []string
	for _, h := range headers {
		for p := range strings.SplitSeq(h, ",") {
			if s := strings.TrimSpace(p); s != "" {
				parts = append(parts, s)
			}
		}
	}
	for i := len(parts) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(parts[i])
		if err != nil {
			return netip.Addr{}, false
		}
		addr = addr.Unmap()
		if !isTrustedProxy(addr, proxies) {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

func (s *server) admitLoginAttempt(ip string) bool {
	return s.loginLimiter.admit(ip, s.currentTime())
}

func (s *server) refundLoginAttempt(ip string) {
	s.loginLimiter.refund(ip, s.currentTime())
}

func (s *server) cookieName() string {
	if s.cookieSecure {
		return cookieSecureName
	}
	return cookiePlainName
}

func (s *server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: s.cookieSecure,
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

func (s *server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean != "" && clean != "index.html" {
		if info, err := s.staticRoot.Stat(clean); err == nil && info.Mode().IsRegular() {
			// Vite names everything under assets/ by its content hash, so it never changes.
			if strings.HasPrefix(clean, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, s.staticRoot.FS(), clean)
			return
		}
	}
	// The page itself must be re-checked every time: after an upgrade a cached copy would load old assets.
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFileFS(w, r, s.staticRoot.FS(), "index.html")
}

func (s *server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *server) handleDisallowedHost(w http.ResponseWriter, r *http.Request) {
	displayHost, allowHost := sanitizeHostForDisplay(r.Host)
	s.logDisallowedHost(displayHost, allowHost)
	if acceptsHTML(r) {
		writeDisallowedHostHTML(w, r, displayHost, allowHost)
		return
	}
	w.Header().Set("Vary", "Accept")
	writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "disallowed Host header"})
}

func (s *server) logDisallowedHost(displayHost, allowHost string) {
	now := s.currentTime()
	s.hostWarnMu.Lock()
	var suppressed int
	if s.hostWarnReset.IsZero() || !now.Before(s.hostWarnReset) {
		suppressed = s.hostWarnSuppressed
		s.hostWarnCount = 0
		s.hostWarnSuppressed = 0
		s.hostWarnReset = now.Add(hostWarnWindow)
	}
	if s.hostWarnCount >= maxHostWarnsPerWindow {
		s.hostWarnSuppressed++
		s.hostWarnMu.Unlock()
		return
	}
	s.hostWarnCount++
	s.hostWarnMu.Unlock()

	if suppressed > 0 {
		s.logger.Warn("aegis-ui rejected disallowed Host header",
			"host", displayHost,
			"allow_env", "AEGIS_UI_ALLOWED_HOSTS="+allowHost,
			"suppressed", suppressed,
		)
		return
	}
	s.logger.Warn("aegis-ui rejected disallowed Host header",
		"host", displayHost,
		"allow_env", "AEGIS_UI_ALLOWED_HOSTS="+allowHost,
	)
}

func writeDisallowedHostHTML(w http.ResponseWriter, r *http.Request, displayHost, allowHost string) {
	escDisplay := html.EscapeString(displayHost)
	escAllow := html.EscapeString(allowHost)
	w.Header().Set("Content-Security-Policy", disallowedHostCSP())
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Aegis Console: Disallowed Host</title>
<style>%s</style>
</head>
<body>
<h1>Disallowed Host header</h1>
<p>Aegis Web Console rejected the request for host <code>%s</code>. By default, only loopback hosts (<code>localhost</code>, <code>127.0.0.1</code>, <code>::1</code>) are accepted to protect against DNS rebinding.</p>
<p>To allow this host, configure <code>aegis-ui</code> with either:</p>
<pre>AEGIS_UI_ALLOWED_HOSTS=%s</pre>
<p>or the CLI flag:</p>
<pre>--allowed-hosts=%s</pre>
<p>Pass a comma-separated list to allow multiple hosts. Non-loopback binds also require <code>AEGIS_UI_PASSWORD</code> (or <code>AEGIS_UI_PASSWORD_FILE</code>), unless running behind an authenticating proxy with <code>AEGIS_UI_ALLOW_ANONYMOUS=true</code>.</p>
</body>
</html>
`, disallowedHostStyle, escDisplay, escAllow, escAllow)
}

func acceptsHTML(r *http.Request) bool {
	for _, header := range r.Header.Values("Accept") {
		for part := range strings.SplitSeq(header, ",") {
			mediaType, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(mediaType), "text/html") {
				continue
			}
			if !isZeroQuality(params) {
				return true
			}
		}
	}
	return false
}

func isZeroQuality(params string) bool {
	for param := range strings.SplitSeq(params, ";") {
		k, v, ok := strings.Cut(param, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return err == nil && q <= 0
	}
	return false
}

func extractHost(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSpace(host)
	if inner, ok := strings.CutPrefix(host, "["); ok {
		if trimmed, ok := strings.CutSuffix(inner, "]"); ok {
			host = trimmed
		}
	}
	return host
}

func sanitizeHostForDisplay(rawHost string) (displayHost, allowHost string) {
	host := extractHost(rawHost)
	if host == "" {
		return "(missing)", "<host>"
	}
	var b strings.Builder
	b.Grow(min(len(host), maxDisplayHostLen))
	for _, r := range host {
		if b.Len() >= maxDisplayHostLen {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	displayHost = b.String()
	if isSimpleHostToken(displayHost) {
		return displayHost, displayHost
	}
	return displayHost, "<host>"
}

func isSimpleHostToken(s string) bool {
	if s == "" || len(s) > maxDisplayHostLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '-' && c != '_' && c != ':' {
			return false
		}
	}
	return true
}

func (s *server) isAllowedHost(rawHost string) bool {
	host := extractHost(rawHost)
	if isLoopbackHost(host) {
		return true
	}
	_, ok := s.allowedHosts[strings.ToLower(host)]
	return ok
}

func (s *server) checkSameOrigin(r *http.Request) bool {
	sfs := r.Header.Get("Sec-Fetch-Site")
	orig := r.Header.Get("Origin")
	if sfs != "" && sfs != "same-origin" {
		return false
	}
	if orig != "" {
		u, err := url.Parse(orig)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
		if s.cookieSecure || r.TLS != nil {
			return u.Scheme == "https"
		}
		return u.Scheme == "http" || u.Scheme == "https"
	}
	return sfs == "same-origin"
}

func isSafeAPIPath(u *url.URL) bool {
	if u.RawPath != "" {
		lo := strings.ToLower(u.RawPath)
		if strings.Contains(lo, "%2e") || strings.Contains(lo, "%2f") || strings.Contains(lo, "%5c") {
			return false
		}
	}
	if strings.Contains(u.Path, "\\") || strings.Contains(u.Path, "..") {
		return false
	}
	return strings.HasPrefix(path.Clean(u.Path), "/api/v1/")
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodDelete || m == http.MethodPatch
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && isLoopbackHost(host)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func parseAllowedHosts(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	for part := range strings.SplitSeq(raw, ",") {
		if h := strings.ToLower(extractHost(part)); h != "" {
			out[h] = struct{}{}
		}
	}
	return out
}

func resolveOptionalSecret(val, file string, firstLineOnly bool) (string, error) {
	if file != "" {
		raw, err := readRegularFile(file, maxSecretBytes)
		if err != nil {
			return "", err
		}
		if !firstLineOnly {
			trimmed := strings.TrimSpace(string(raw))
			if trimmed == "" {
				return "", errors.New("secret file is empty")
			}
			return trimmed, nil
		}
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); line != "" {
				return line, nil
			}
		}
		return "", errors.New("token file is empty")
	}
	return strings.TrimSpace(val), nil
}

func readRegularFile(filePath string, limit int64) ([]byte, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("must be a regular file")
	}
	if info.Size() > limit {
		return nil, errors.New("file exceeds maximum allowed size")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("read failed or file too large")
	}
	return raw, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func writeNoStoreJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

const maxInstanceNameLen = 64

// parseInstance checks the optional label that tells operators which Aegis they are looking at.
// It is shown on the login page, so it is limited to a short plain-text name and a known environment.
func parseInstance(name, env string) (string, string, error) {
	name, env = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(env))
	if len(name) > maxInstanceNameLen || strings.ContainsFunc(name, unicode.IsControl) {
		return "", "", fmt.Errorf("AEGIS_UI_INSTANCE_NAME must be plain text of at most %d characters", maxInstanceNameLen)
	}
	switch env {
	case "", "prod", "staging", "dev", "test":
		return name, env, nil
	}
	return "", "", errors.New("AEGIS_UI_INSTANCE_ENV must be one of: prod, staging, dev, test")
}
