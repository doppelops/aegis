// Command aegis-ui serves the Aegis Mantine Web Console and proxies /api/v1/* to Aegis server-side (ADR-0006).
package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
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
)

const (
	cookiePlainName   = "aegis_ui_session"
	cookieSecureName  = "__Host-aegis_ui_session"
	sessionTTL        = 12 * time.Hour
	maxLoginBodyBytes = 4 << 10
	maxSecretBytes    = 64 << 10
	maxPEMBytes       = 1 << 20
	maxLoginFailures  = 10
	loginWindow       = time.Minute
	uiCSP             = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)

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
	allowedHosts   string
	cookieSecure   string
	allowAnonymous bool
}

type server struct {
	authRequired bool
	passHash     [32]byte
	hmacKey      [32]byte
	sessionEpoch atomic.Uint64
	cookieSecure bool
	allowedHosts map[string]struct{}
	proxy        *httputil.ReverseProxy
	staticRoot   *os.Root
	logger       *slog.Logger

	loginMu    sync.Mutex
	loginFails int
	loginReset time.Time
}

func main() {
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
	logger.Info("aegis-ui listening", "addr", cfg.listen, "auth_required", h.authRequired)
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
	flag.StringVar(&c.allowedHosts, "allowed-hosts", os.Getenv("AEGIS_UI_ALLOWED_HOSTS"), "Comma-separated extra allowed Host headers (beyond loopback)")
	flag.StringVar(&c.cookieSecure, "cookie-secure", os.Getenv("AEGIS_UI_COOKIE_SECURE"), "Set Secure session cookie (auto: true for non-loopback, false for loopback)")
	flag.BoolVar(&c.allowAnonymous, "allow-anonymous", os.Getenv("AEGIS_UI_ALLOW_ANONYMOUS") == "true", "Allow non-loopback bind without built-in password")
	flag.Parse()
	return c
}

func newServer(cfg config, logger *slog.Logger) (*server, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	loopback := isLoopbackListen(cfg.listen)
	pw, err := resolveOptionalSecret(cfg.password, cfg.passwordFile, false)
	if err != nil {
		return nil, fmt.Errorf("ui password: %w", err)
	}
	if !loopback && pw == "" && !cfg.allowAnonymous {
		return nil, errors.New("non-loopback listen requires AEGIS_UI_PASSWORD/_FILE or explicit AEGIS_UI_ALLOW_ANONYMOUS=true")
	}
	aegisToken, err := resolveOptionalSecret(cfg.tokenEnv, cfg.tokenFile, true)
	if err != nil {
		return nil, fmt.Errorf("aegis token: %w", err)
	}
	if strings.ContainsAny(aegisToken, "\r\n") {
		return nil, errors.New("aegis token must not contain newlines")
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
	if cfg.cookieSecure == "true" {
		cookieSecure = true
	} else if cfg.cookieSecure == "false" {
		cookieSecure = false
	}
	s := &server{
		authRequired: pw != "",
		cookieSecure: cookieSecure,
		allowedHosts: parseAllowedHosts(cfg.allowedHosts),
		proxy:        rp,
		staticRoot:   root,
		logger:       logger,
	}
	s.sessionEpoch.Store(1)
	if s.authRequired {
		s.passHash = sha256.Sum256([]byte(pw))
	}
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
	tr.ResponseHeaderTimeout = 10 * time.Second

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
			if aegisToken != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+aegisToken)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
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
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "disallowed Host header"})
		return
	}
	if isMutatingMethod(r.Method) && !s.checkSameOrigin(r) {
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin mutation rejected"})
		return
	}
	switch {
	case r.URL.Path == "/auth/me" && r.Method == http.MethodGet:
		writeNoStoreJSON(w, http.StatusOK, map[string]bool{"auth_required": s.authRequired, "authenticated": s.isAuthenticated(r)})
	case r.URL.Path == "/auth/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r)
	case r.URL.Path == "/auth/logout" && r.Method == http.MethodPost:
		s.sessionEpoch.Add(1)
		s.clearSessionCookie(w)
		w.Header().Set("Cache-Control", "no-store, private")
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/api/v1/"):
		if !isSafeAPIPath(r.URL) {
			writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid API path"})
			return
		}
		if !s.isAuthenticated(r) {
			writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		s.proxy.ServeHTTP(w, r)
	default:
		s.serveStatic(w, r)
	}
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authRequired {
		writeNoStoreJSON(w, http.StatusOK, map[string]bool{"auth_required": false, "authenticated": true})
		return
	}
	if !s.allowLoginAttempt() {
		writeNoStoreJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed logins; retry later"})
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLoginBodyBytes+1))
	if err != nil || len(body) > maxLoginBodyBytes {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed JSON"})
		return
	}
	got := sha256.Sum256([]byte(req.Password))
	if subtle.ConstantTimeCompare(got[:], s.passHash[:]) != 1 {
		s.recordLoginFailure()
		s.logger.Warn("aegis-ui login rejected")
		writeNoStoreJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(),
		Value:    s.signSession(s.sessionEpoch.Load(), exp),
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeNoStoreJSON(w, http.StatusOK, map[string]bool{"auth_required": true, "authenticated": true})
}

func (s *server) allowLoginAttempt() bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	if now.After(s.loginReset) {
		s.loginFails, s.loginReset = 0, now.Add(loginWindow)
	}
	return s.loginFails < maxLoginFailures
}

func (s *server) recordLoginFailure() {
	s.loginMu.Lock()
	now := time.Now()
	if now.After(s.loginReset) {
		s.loginFails, s.loginReset = 0, now.Add(loginWindow)
	}
	s.loginFails++
	s.loginMu.Unlock()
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

func (s *server) signSession(epoch uint64, exp int64) string {
	msg := strconv.FormatUint(epoch, 10) + ":" + strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, s.hmacKey[:])
	_, _ = mac.Write([]byte(msg))
	return msg + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) isAuthenticated(r *http.Request) bool {
	if !s.authRequired {
		return true
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return false
	}
	payload, sigB64, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	epochStr, expStr, ok := strings.Cut(payload, ":")
	if !ok {
		return false
	}
	epoch, err1 := strconv.ParseUint(epochStr, 10, 64)
	exp, err2 := strconv.ParseInt(expStr, 10, 64)
	if err1 != nil || err2 != nil || epoch != s.sessionEpoch.Load() || time.Now().Unix() > exp {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey[:])
	_, _ = mac.Write([]byte(payload))
	return hmac.Equal(sig, mac.Sum(nil))
}

func (s *server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean != "" {
		if info, err := s.staticRoot.Stat(clean); err == nil && info.Mode().IsRegular() {
			http.ServeFileFS(w, r, s.staticRoot.FS(), clean)
			return
		}
	}
	http.ServeFileFS(w, r, s.staticRoot.FS(), "index.html")
}

func (s *server) isAllowedHost(rawHost string) bool {
	host := rawHost
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		host = h
	}
	if isLoopbackHost(host) {
		return true
	}
	_, ok := s.allowedHosts[strings.ToLower(strings.TrimSpace(host))]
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
	for _, part := range strings.Split(raw, ",") {
		if h := strings.ToLower(strings.TrimSpace(part)); h != "" {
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
			return strings.TrimSpace(string(raw)), nil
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
