package config

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/doppelops/aegis/pkg/engine"
)

// Validate verifies v0.1 config invariants and fails closed on unimplemented security settings.
func (c Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("config: unsupported version %d (must be 1)", c.Version)
	}
	return firstErr(
		c.validateServer(), c.validateRoutes(), c.validateIdentity(),
		c.validateScoring(), c.validateChallenge(), c.validateStoreAndFeeds(), ValidateWebBotAuth(c.WebBotAuth), ValidatePoppy(c.Poppy), ValidateCloudflare(c.Cloudflare), ValidateEvents(c.Events), c.validateEventPaths(), ValidateAlerts(c.Alerts), c.validatePolicies(), c.Behavior.Validate(), c.validateBehaviorMode(), c.validateChallengeKeys(), c.Traps.Validate(), c.WAF.Validate(), c.Reputation.Validate(),
	)
}

func (c Config) validateServer() error {
	s := c.Server
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		return fmt.Errorf("config: invalid server.listen %q: %w", s.Listen, err)
	}
	if err := firstErr(
		oneOf("server.mode", s.Mode, "proxy", "forward-auth", "both"),
		oneOf("server.enforcement", s.Enforcement, "enforce", "shadow"),
		oneOf("server.log_format", s.LogFormat, "json", "text"),
		c.validateAdminAndTLS(),
	); err != nil {
		return err
	}
	if err := c.validateForwardAuth(); err != nil {
		return err
	}
	if s.DrainDelay < 0 || s.ShutdownTimeout <= 0 || s.Proxy.DialTimeout <= 0 || s.Proxy.ResponseHeaderTimeout <= 0 {
		return errors.New("config: server timeouts must be positive (drain_delay >= 0)")
	}
	if s.MaxConnections < 0 || s.RequestBodyTimeout < 0 {
		return errors.New("config: server.max_connections and server.request_body_timeout must be 0 (no limit) or more")
	}
	if s.WatchReload && (s.WatchInterval.Duration() < time.Second || s.WatchInterval.Duration() > 5*time.Minute) {
		return errors.New("config: server.watch_interval must be in [1s,5m]")
	}
	if !s.WatchReload && s.WatchInterval < 0 {
		return errors.New("config: server.watch_interval must be non-negative")
	}
	return nil
}

// AdminMTLSEnabled reports whether all three admin mTLS materials (CA, server cert, server key) are configured.
func (s ServerConfig) AdminMTLSEnabled() bool {
	a := s.Admin
	hasCA := a.MTLSClientCAFile != "" || a.MTLSClientCAEnv != ""
	hasCert := a.TLSCertFile != "" || a.TLSCertEnv != ""
	hasKey := a.TLSKeyFile != "" || a.TLSKeyEnv != ""
	return hasCA && hasCert && hasKey
}

func (c Config) validateAdminAndTLS() error {
	a, tls := c.Server.Admin, c.Server.TLS
	if err := c.validateAdminMTLS(); err != nil {
		return err
	}
	if a.TokenEnv != "" && a.TokenFile != "" {
		return errors.New("config: server.admin cannot set both token_env and token_file")
	}
	if a.ReadTokensEnv != "" && a.ReadTokensFile != "" {
		return errors.New("config: server.admin cannot set both read_tokens_env and read_tokens_file")
	}
	if a.Writable && a.TokenEnv == "" && a.TokenFile == "" {
		return errors.New("config: server.admin.writable requires token_env or token_file while TCP admin_listen is active")
	}
	if a.MaxRecentEvents <= 0 {
		return errors.New("config: server.admin.max_recent_events must be positive")
	}
	if tls.Enabled && (tls.CertFile == "" || tls.KeyFile == "") {
		return errors.New("config: server.tls.enabled requires cert_file and key_file")
	}
	return nil
}

func (c Config) validateAdminMTLS() error {
	a := c.Server.Admin
	if err := checkMutualExclusion(a.MTLSClientCAFile, a.MTLSClientCAEnv, "mtls_client_ca"); err != nil {
		return err
	}
	if err := checkMutualExclusion(a.TLSCertFile, a.TLSCertEnv, "tls_cert"); err != nil {
		return err
	}
	if err := checkMutualExclusion(a.TLSKeyFile, a.TLSKeyEnv, "tls_key"); err != nil {
		return err
	}
	anyMTLS := a.MTLSClientCAFile != "" || a.MTLSClientCAEnv != "" ||
		a.TLSCertFile != "" || a.TLSCertEnv != "" ||
		a.TLSKeyFile != "" || a.TLSKeyEnv != ""
	if anyMTLS && !c.Server.AdminMTLSEnabled() {
		return errors.New("config: server.admin mTLS requires all three of mtls_client_ca_file/_env, tls_cert_file/_env, and tls_key_file/_env")
	}
	if !anyMTLS {
		return ValidateLoopbackAddr(c.Server.AdminListen)
	}
	if _, _, err := net.SplitHostPort(c.Server.AdminListen); err != nil {
		return fmt.Errorf("config: invalid server.admin_listen %q: %w", c.Server.AdminListen, err)
	}
	return nil
}

func checkMutualExclusion(fileVal, envVal, name string) error {
	if fileVal != "" && envVal != "" {
		return fmt.Errorf("config: server.admin cannot set both %s_file and %s_env", name, name)
	}
	return nil
}

func (c Config) validateRoutes() error {
	if len(c.Server.Proxy.Routes) == 0 {
		if c.Server.Mode == "forward-auth" {
			return nil
		}
		return errors.New("config: server.proxy.routes requires at least one route")
	}
	seen := make(map[string]struct{}, len(c.Server.Proxy.Routes))
	for _, rt := range c.Server.Proxy.Routes {
		if rt.Name == "" {
			return errors.New("config: route name is required")
		}
		if _, dup := seen[rt.Name]; dup {
			return fmt.Errorf("config: duplicate route name %q", rt.Name)
		}
		seen[rt.Name] = struct{}{}
		if err := c.validateRoute(rt); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) validateRoute(rt RouteConfig) error {
	if _, err := ParseUpstreamURL(rt.Name, rt.Upstream); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := validateRouteMatch(rt); err != nil {
		return err
	}
	if err := validateStripRequestHeaders(rt); err != nil {
		return err
	}
	if err := oneOfOptional("server.proxy.routes.enforcement", rt.Enforcement, "enforce", "shadow"); err != nil {
		return err
	}
	if err := oneOfOptional("server.proxy.routes.waf", rt.WAF, "off", "observe", "enforce"); err != nil {
		return err
	}
	if err := oneOfOptional("server.proxy.routes.protocol", rt.Protocol, "web", "mcp", "a2a", "agent"); err != nil {
		return err
	}
	if err := validateDisplayName("server.proxy.routes."+rt.Name+".display_name", rt.DisplayName); err != nil {
		return err
	}
	if rt.Profile == "" || rt.Profile == "default" { // the built-in default exists unless overridden
		return nil
	}
	if _, ok := c.Policies.Profiles[rt.Profile]; !ok {
		return fmt.Errorf("config: route %q references unknown profile %q", rt.Name, rt.Profile)
	}
	return nil
}

func validateRouteMatch(rt RouteConfig) error {
	for _, h := range rt.Hosts {
		if !isValidHostPattern(h) {
			return fmt.Errorf("config: route %q has unsupported host pattern %q", rt.Name, h)
		}
	}
	for _, p := range rt.Paths {
		if p != "*" && (!strings.HasPrefix(p, "/") || strings.Contains(strings.TrimSuffix(p, "/*"), "*")) {
			return fmt.Errorf("config: route %q has unsupported path pattern %q", rt.Name, p)
		}
	}
	return nil
}

func validateStripRequestHeaders(rt RouteConfig) error {
	for _, h := range rt.StripRequestHeaders {
		if !isHeaderToken(h) {
			return fmt.Errorf("config: route %q has invalid strip_request_headers name %q", rt.Name, h)
		}
		if strings.EqualFold(h, "Host") {
			return fmt.Errorf("config: route %q cannot strip the Host header (use rewrite_host)", rt.Name)
		}
	}
	return nil
}

func isValidHostPattern(h string) bool {
	if h == "*" {
		return true
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return false
	}
	return h != "" && !strings.ContainsAny(h, "*/ \t\r\n")
}

func (c Config) validateIdentity() error {
	id := c.Identity
	if err := checkCIDRs("identity.trusted_proxies", ExpandTrustedProxies(id.TrustedProxies)); err != nil {
		return err
	}
	if id.TrustedSecretEnv != "" && id.TrustedSecretFile != "" {
		return errors.New("config: identity cannot set both trusted_secret_env and trusted_secret_file")
	}
	hasSecret := id.TrustedSecretEnv != "" || id.TrustedSecretFile != ""
	if (id.TrustedSecretHeader != "") != hasSecret {
		return errors.New("config: identity.trusted_secret_header and trusted_secret_env/file must be configured together")
	}
	if slices.Contains(id.ClientIPHeaders, "") {
		return errors.New("config: identity.client_ip_headers must not contain empty header names")
	}
	if id.ProxyProtocol && len(id.TrustedProxies) == 0 {
		return errors.New("config: identity.proxy_protocol requires non-empty identity.trusted_proxies")
	}
	if id.IPv4PrefixBits < 8 || id.IPv4PrefixBits > 32 || id.IPv6PrefixBits < 16 || id.IPv6PrefixBits > 64 {
		return errors.New("config: ipv4_prefix_bits must be in [8,32] and ipv6_prefix_bits in [16,64]")
	}
	return id.validateGeoIP()
}

func (c Config) validateScoring() error {
	if err := c.scoringPolicy().Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return c.validateLoadBackpressure()
}

// LoadBackpressureRingSize is the fixed circular-ring capacity shared with internal/behavior.
const LoadBackpressureRingSize = 512

const (
	maxLoadP95TriggerMS = 300_000
	maxLoadScoreOffset  = 100
)

// Validate checks LoadBackpressureConfig bounds; shared with internal/behavior to prevent drift.
func (lb LoadBackpressureConfig) Validate() error {
	if !lb.Enabled {
		if lb.P95LatencyMSTrigger < 0 || lb.MaxScoreOffset < 0 || lb.Window < 0 || lb.MinSamples < 0 {
			return errors.New("config: scoring.load_backpressure fields must be non-negative")
		}
		return nil
	}
	if lb.P95LatencyMSTrigger < 1 || lb.P95LatencyMSTrigger > maxLoadP95TriggerMS {
		return fmt.Errorf("config: scoring.load_backpressure.p95_latency_ms_trigger must be in [1,%d]", maxLoadP95TriggerMS)
	}
	if lb.MaxScoreOffset < 1 || lb.MaxScoreOffset > maxLoadScoreOffset {
		return fmt.Errorf("config: scoring.load_backpressure.max_score_offset must be in [1,%d]", maxLoadScoreOffset)
	}
	if lb.Window.Duration() < time.Second || lb.Window.Duration() > 10*time.Minute {
		return errors.New("config: scoring.load_backpressure.window must be in [1s,10m]")
	}
	if lb.MinSamples < 1 || lb.MinSamples > LoadBackpressureRingSize {
		return fmt.Errorf("config: scoring.load_backpressure.min_samples must be in [1,%d]", LoadBackpressureRingSize)
	}
	return nil
}

func (c Config) validateLoadBackpressure() error {
	if err := c.Scoring.LoadBackpressure.Validate(); err != nil {
		return err
	}
	if c.Scoring.LoadBackpressure.Enabled && c.Server.Mode == "forward-auth" {
		return errors.New("config: scoring.load_backpressure requires server.mode proxy or both")
	}
	return nil
}

func (c Config) validateChallenge() error {
	ch := c.Challenge
	if err := firstErr(
		oneOf("challenge.delivery", ch.Delivery, "inline", "redirect"),
		oneOf("challenge.default_kind", ch.DefaultKind, engine.ChallengeKinds()...),
		ch.PoW.validate(),
		ch.Automation.validate(),
		ch.Interaction.validate(),
		ch.StepUp.validate(),
		oneOf("challenge.non_browser_action", ch.NonBrowserAction, "allow", "json_429", "json_403"),
	); err != nil {
		return err
	}
	if ch.ChallengeTTL <= 0 || ch.Token.TTL <= 0 || ch.Token.CookieName == "" {
		return errors.New("config: challenge_ttl, token.ttl must be positive and cookie_name non-empty")
	}
	if len(ch.Token.BindFields) == 0 {
		return errors.New("config: challenge.token.bind_fields must list at least one field")
	}
	for _, f := range ch.Token.BindFields {
		if err := oneOf("challenge.token.bind_fields", f, "ja4", "asn", "ua", "ip_prefix"); err != nil {
			return err
		}
	}
	if !strings.HasPrefix(ch.PathPrefix, "/") || strings.HasSuffix(ch.PathPrefix, "/") || strings.Contains(ch.PathPrefix, "//") {
		return fmt.Errorf("config: challenge.path_prefix %q must start with \"/\" and contain no empty segments or trailing slash", ch.PathPrefix)
	}
	if err := ch.validatePages(); err != nil {
		return err
	}
	if ch.Delivery == "redirect" && c.Server.ForwardAuth.ChallengeBaseURL == "" {
		return errors.New("config: challenge.delivery \"redirect\" requires server.forward_auth.challenge_base_url")
	}
	return nil
}

func (p PoWConfig) validate() error {
	for _, f := range []struct {
		name      string
		v, lo, hi int
	}{
		{"argon2_memory_kib", p.Argon2MemoryKiB, MinArgon2MemoryKiB, MaxArgon2MemoryKiB},
		{"argon2_time", p.Argon2Time, 1, MaxArgon2Time},
		{"argon2_parallelism", p.Argon2Parallelism, 1, MaxArgon2Parallelism},
		{"argon2_bits", p.Argon2Bits, 1, MaxArgon2Bits},
		{"argon2_max_concurrent", p.Argon2MaxConcurrent, 0, MaxArgon2Concurrent},
		{"verify_rate_limit", p.VerifyRateLimit, 1, MaxVerifyRateLimit},
	} {
		if f.v < f.lo || f.v > f.hi {
			return fmt.Errorf("config: challenge.pow.%s must be in [%d,%d]", f.name, f.lo, f.hi)
		}
	}
	return oneOf("challenge.pow.wasm_fallback", p.WasmFallback, "sha256", "sha256_harder", "reject")
}

func (a AutomationCheckConfig) validate() error {
	if a.Threshold < 20 || a.Threshold > 200 {
		return errors.New("config: challenge.automation.threshold must be in [20,200]")
	}
	return oneOf("challenge.automation.mode", a.Mode, "off", "observe", "step_up", "enforce")
}

func (a InteractionCheckConfig) validate() error {
	if a.Threshold < 20 || a.Threshold > 200 {
		return errors.New("config: challenge.interaction.threshold must be in [20,200]")
	}
	if a.Mode == "enforce" {
		return errors.New(`config: challenge.interaction.mode "enforce" is not offered: client-side evidence never refuses on its own; use step_up to ask for a press-and-hold instead`)
	}
	return oneOf("challenge.interaction.mode", a.Mode, "off", "observe", "step_up")
}

func (s StepUpConfig) validate() error {
	if s.HoldMS < 1000 || s.HoldMS > 5000 || s.HoldBits < 8 || s.HoldBits > 22 || s.Attempts < 1 || s.Attempts > 5 {
		return errors.New("config: challenge.step_up.hold_ms must be in [1000,5000], hold_bits in [8,22] and code_attempts in [1,5]")
	}
	if err := oneOf("challenge.step_up.first", s.First, "", "hold", "code"); err != nil {
		return err
	}
	if s.First == "code" && s.Code == "off" {
		return errors.New("config: challenge.step_up.first is code, but challenge.step_up.code is off: choose a code step (digits) or start with hold")
	}
	return oneOf("challenge.step_up.code", s.Code, append([]string{"off", "digits"}, engine.ChallengeSteps()...)...)
}

// validatePages checks the settings that shape challenge and block pages: template and logo paths, name, and attribution mode.
func (ch ChallengeConfig) validatePages() error {
	if strings.ContainsRune(ch.TemplatesDir, 0) || strings.ContainsRune(ch.Branding.LogoFile, 0) {
		return errors.New("config: challenge.templates_dir and challenge.branding.logo_file must not contain NUL bytes")
	}
	if err := oneOf("challenge.branding.attribution", ch.Branding.Attribution, "", "badge", "footer", "none"); err != nil {
		return err
	}
	return validateDisplayName("challenge.branding.name", ch.Branding.Name)
}

func (c Config) validateStoreAndFeeds() error {
	if err := oneOf("store.backend", c.Store.Backend, "memory", "bbolt", "redis"); err != nil {
		return err
	}
	if c.Store.Backend == "bbolt" && c.Store.Path == "" {
		return errors.New("config: store.path is required when store.backend is bbolt")
	}
	if err := c.Store.Redis.validate(c.Store.Backend == "redis"); err != nil {
		return err
	}
	return c.validateFeeds()
}

func (r RedisStoreConfig) validate(active bool) error {
	if active || r.Addr != "" {
		if err := r.validateAddr(); err != nil {
			return err
		}
	}
	if r.DB < 0 {
		return errors.New("config: store.redis.db must be >= 0")
	}
	if err := r.validateAuthAndPaths(); err != nil {
		return err
	}
	if err := r.validateTLSAndTiming(); err != nil {
		return err
	}
	if r.KeyPrefix == "" || len(r.KeyPrefix) > 64 || strings.ContainsFunc(r.KeyPrefix, isUnsafeURLRune) {
		return fmt.Errorf("config: invalid store.redis.key_prefix %q", r.KeyPrefix)
	}
	return nil
}

func (r RedisStoreConfig) validateAddr() error {
	host, portStr, err := net.SplitHostPort(r.Addr)
	if err != nil || host == "" || strings.ContainsFunc(host, isUnsafeURLRune) {
		return fmt.Errorf("config: invalid store.redis.addr %q (expected host:port)", r.Addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("config: invalid store.redis.addr port %q", portStr)
	}
	if !r.TLSEnabled && !r.AllowInsecurePlaintext {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Unmap().IsLoopback() {
			return errors.New("config: non-loopback store.redis.addr requires tls_enabled: true (or explicit allow_insecure_plaintext: true)")
		}
	}
	return nil
}

func (r RedisStoreConfig) validateAuthAndPaths() error {
	if r.PasswordEnv != "" && r.PasswordFile != "" {
		return errors.New("config: store.redis cannot set both password_env and password_file")
	}
	if r.Username != "" {
		if strings.ContainsFunc(r.Username, isUnsafeURLRune) {
			return errors.New("config: store.redis.username contains invalid control or whitespace characters")
		}
		if r.PasswordEnv == "" && r.PasswordFile == "" {
			return errors.New("config: store.redis.username requires password_env or password_file")
		}
	}
	for _, p := range []string{r.PasswordFile, r.TLSCAFile, r.TLSCertFile, r.TLSKeyFile} {
		if strings.ContainsRune(p, 0) {
			return errors.New("config: store.redis file paths must not contain NUL bytes")
		}
	}
	return nil
}

func (r RedisStoreConfig) validateTLSAndTiming() error {
	if (r.TLSCertFile != "") != (r.TLSKeyFile != "") {
		return errors.New("config: store.redis.tls_cert_file and tls_key_file must be set together")
	}
	if !r.TLSEnabled && (r.TLSCAFile != "" || r.TLSCertFile != "" || r.TLSKeyFile != "") {
		return errors.New("config: store.redis TLS file paths require tls_enabled: true")
	}
	if d := r.DialTimeout.Duration(); d < 100*time.Millisecond || d > 30*time.Second {
		return errors.New("config: store.redis.dial_timeout must be in [100ms,30s]")
	}
	if d := r.IOTimeout.Duration(); d < 100*time.Millisecond || d > 30*time.Second {
		return errors.New("config: store.redis.io_timeout must be in [100ms,30s]")
	}
	if d := r.SyncInterval.Duration(); d < time.Second || d > 10*time.Minute {
		return errors.New("config: store.redis.sync_interval must be in [1s,10m]")
	}
	return nil
}

// FeedKinds and FeedKindDeltas list valid feed kinds and their default score deltas in bit-index order
// (shared with internal/feeds as a single source of truth).
var (
	FeedKinds      = [4]string{"safelist", "blocklist", "challengelist", "datacenter"}
	FeedKindDeltas = [4]int{0, 90, 40, 15}
)

func (c Config) validateFeeds() error {
	seen := make(map[string]struct{}, len(c.Feeds))
	for _, raw := range c.Feeds {
		f, err := ExpandFeed(raw)
		if err != nil {
			return err
		}
		if _, dup := seen[f.Name]; f.Name == "" || dup {
			return fmt.Errorf("config: missing or duplicate feed name %q", f.Name)
		}
		seen[f.Name] = struct{}{}
		if err := ValidateFeed(f); err != nil {
			return err
		}
	}
	return nil
}

// ValidateFeedURL verifies a remote HTTP feed URL (HTTPS required unless allowInsecureHTTP is true; no userinfo/fragment/unsafe chars).
func ValidateFeedURL(raw string, allowInsecureHTTP bool) error {
	if raw == "" || strings.ContainsFunc(raw, isUnsafeURLRune) || strings.ContainsRune(raw, '#') {
		return errors.New("feed url must be non-empty, ASCII, free of whitespace/control characters, and without fragments")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" {
		return errors.New("invalid feed url")
	}
	if u.User != nil {
		return errors.New("feed url must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" || (scheme == "http" && allowInsecureHTTP) {
		return nil
	}
	return errors.New("feed url must use https:// (or set allow_insecure_http: true for local http:// feeds)")
}

// ValidateFeed validates a resolved (preset-expanded) FeedConfig.
func ValidateFeed(f FeedConfig) error {
	if err := firstErr(
		oneOf("feeds.type", f.Type, "inline", "file", "http"),
		oneOf("feeds.kind", f.Kind, FeedKinds[:]...),
		oneOfOptional("feeds.format", f.Format, "cidr", "json"),
		validateFeedImpersonation(f),
	); err != nil {
		return err
	}
	switch f.Type {
	case "http":
		return validateHTTPFeed(f)
	case "file":
		return validateFileFeed(f)
	default:
		return validateInlineFeed(f)
	}
}

func validateFeedImpersonation(f FeedConfig) error {
	if err := oneOfOptional("feeds.impersonation_check", f.ImpersonationCheck, "score", "off"); err != nil {
		return err
	}
	if f.ImpersonationScore < 0 || f.ImpersonationScore > maxCrawlerImpersonationScore {
		return fmt.Errorf("config: feed %q impersonation_score must be in [1,%d] (got %d)", f.Name, maxCrawlerImpersonationScore, f.ImpersonationScore)
	}
	if f.ImpersonationCheck == "score" && f.ImpersonationScore == 0 {
		return fmt.Errorf("config: feed %q impersonation_check \"score\" requires positive impersonation_score", f.Name)
	}
	if f.ImpersonationCheck != "score" && f.ImpersonationScore != 0 {
		return fmt.Errorf("config: feed %q must not set impersonation_score when impersonation_check is %q", f.Name, f.ImpersonationCheck)
	}
	return nil
}

func validateHTTPFeed(f FeedConfig) error {
	if f.Path != "" || len(f.CIDRs) > 0 {
		return fmt.Errorf("config: feed %q of type http must not set path or cidrs", f.Name)
	}
	if err := ValidateFeedURL(f.URL, f.AllowInsecureHTTP); err != nil {
		return fmt.Errorf("config: feed %q: %w", f.Name, err)
	}
	if f.RefreshInterval != 0 && (f.RefreshInterval < Duration(time.Minute) || f.RefreshInterval > Duration(24*time.Hour)) {
		return fmt.Errorf("config: feed %q refresh_interval must be in [1m,24h] (got %s)", f.Name, f.RefreshInterval.Duration())
	}
	return nil
}

func validateFileFeed(f FeedConfig) error {
	if f.Path == "" || len(f.CIDRs) > 0 {
		return fmt.Errorf("config: feed %q must set path only for type file (no cidrs)", f.Name)
	}
	if f.URL != "" || f.RefreshInterval != 0 || f.AllowInsecureHTTP {
		return fmt.Errorf("config: feed %q of type file must not set url, refresh_interval, or allow_insecure_http", f.Name)
	}
	return nil
}

func validateInlineFeed(f FeedConfig) error {
	if f.Path != "" {
		return fmt.Errorf("config: feed %q must set path only for type file", f.Name)
	}
	if f.URL != "" || f.Format != "" || f.RefreshInterval != 0 || f.AllowInsecureHTTP {
		return fmt.Errorf("config: feed %q of type inline must set cidrs only (no url/format/refresh_interval/allow_insecure_http)", f.Name)
	}
	for _, raw := range f.CIDRs {
		if _, err := ParseFeedPrefix(raw); err != nil {
			return fmt.Errorf("config: feeds.%s: %w", f.Name, err)
		}
	}
	return nil
}

// ValidateWebBotAuth validates Web Bot Auth configuration and directory entries.
func ValidateWebBotAuth(w WebBotAuthConfig) error {
	if w.MaxClockSkew < 0 || w.MaxClockSkew.Duration() > 5*time.Minute {
		return fmt.Errorf("config: web_bot_auth.max_clock_skew must be in [0s,5m] (got %s)", w.MaxClockSkew.Duration())
	}
	if w.MaxSignatureAge.Duration() < 10*time.Second || w.MaxSignatureAge.Duration() > time.Hour {
		return fmt.Errorf("config: web_bot_auth.max_signature_age must be in [10s,1h] (got %s)", w.MaxSignatureAge.Duration())
	}
	for _, h := range w.Hosts {
		if h == "" || strings.Contains(h, "*") {
			return fmt.Errorf("config: web_bot_auth.hosts: %q is not a hostname; list exact hostnames", h)
		}
	}
	seen := make(map[string]struct{}, len(w.Directories))
	for _, d := range w.Directories {
		if _, dup := seen[d.Name]; d.Name == "" || dup {
			return fmt.Errorf("config: missing or duplicate web_bot_auth directory name %q", d.Name)
		}
		seen[d.Name] = struct{}{}
		if err := validateWebBotAuthDir(d); err != nil {
			return err
		}
	}
	return nil
}

// maxPoppyClients bounds poppy.allowed_clients.
const maxPoppyClients = 64

// ValidatePoppy validates the Poppy settings: each allowed agent is an https client_id URL.
func ValidatePoppy(p PoppyConfig) error {
	switch {
	case p.MaxAge.Duration() < 5*time.Second || p.MaxAge.Duration() > 10*time.Minute:
		return fmt.Errorf("config: poppy.max_age must be in [5s,10m] (got %s)", p.MaxAge.Duration())
	case p.InvalidScore < 0 || p.InvalidScore > 100:
		return fmt.Errorf("config: poppy.invalid_score must be in [0,100] (got %d)", p.InvalidScore)
	case len(p.AllowedClients) > maxPoppyClients:
		return fmt.Errorf("config: poppy.allowed_clients: at most %d agents", maxPoppyClients)
	case p.Audience != "" && (!httpsAddress(p.Audience) || strings.ContainsAny(p.Audience, "?") || strings.HasSuffix(p.Audience, "/")):
		return fmt.Errorf("config: poppy.audience %q must be an https address with no query or trailing slash", p.Audience)
	}
	for i, c := range p.AllowedClients {
		if !httpsAddress(c) {
			return fmt.Errorf("config: poppy.allowed_clients[%d] %q must be an agent's client_id: an https address with no user name or fragment", i, c)
		}
	}
	return nil
}

// httpsAddress reports an absolute https URL with a host and no user name or fragment.
func httpsAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && u.Opaque == "" && !strings.Contains(s, "#")
}

func validateWebBotAuthDir(d WebBotAuthDirectoryConfig) error {
	if err := oneOfOptional("web_bot_auth.directories.action", d.Action, "allow", "tag"); err != nil {
		return err
	}
	if (d.Path == "") == (d.URL == "") {
		return fmt.Errorf("config: web_bot_auth directory %q must set exactly one of path or url", d.Name)
	}
	if d.Agent != "" {
		allowAgentHTTP := d.AllowInsecureHTTP && strings.HasPrefix(strings.ToLower(d.URL), "http://")
		if err := ValidateFeedURL(d.Agent, allowAgentHTTP); err != nil {
			return fmt.Errorf("config: web_bot_auth directory %q agent: %w", d.Name, err)
		}
	}
	if d.Path != "" {
		if strings.ContainsRune(d.Path, 0) || d.RefreshInterval != 0 || d.AllowInsecureHTTP {
			return fmt.Errorf("config: web_bot_auth directory %q with path must not contain NUL or set refresh_interval/allow_insecure_http", d.Name)
		}
		return nil
	}
	if err := ValidateFeedURL(d.URL, d.AllowInsecureHTTP); err != nil {
		return fmt.Errorf("config: web_bot_auth directory %q: %w", d.Name, err)
	}
	if d.RefreshInterval != 0 && (d.RefreshInterval < Duration(time.Minute) || d.RefreshInterval > Duration(24*time.Hour)) {
		return fmt.Errorf("config: web_bot_auth directory %q refresh_interval must be in [1m,24h] (got %s)", d.Name, d.RefreshInterval.Duration())
	}
	return nil
}

// ValidateCloudflare checks the optional read-only Cloudflare integration without disk or network I/O.
func ValidateCloudflare(cf CloudflareConfig) error {
	if strings.ContainsRune(cf.APITokenFile, 0) {
		return errors.New("config: cloudflare.api_token_file contains NUL byte")
	}
	if cf.APITokenEnv != "" && cf.APITokenFile != "" {
		return errors.New("config: cloudflare must set only one of api_token_env or api_token_file")
	}
	if cf.AccountID != "" && !isSafeCloudflareID(cf.AccountID) {
		return errors.New("config: cloudflare.account_id must be a Cloudflare account ID")
	}
	if cf.APIBaseURL != "" {
		if err := ValidateFeedURL(cf.APIBaseURL, cf.AllowInsecureHTTP); err != nil {
			return fmt.Errorf("config: cloudflare.api_base_url: %w", err)
		}
		if strings.ContainsRune(cf.APIBaseURL, '?') {
			return errors.New("config: cloudflare.api_base_url must not contain a query string")
		}
	}
	return validateCloudflareZones(cf.Zones)
}

func validateCloudflareZones(zones []CloudflareZoneConfig) error {
	seen := make(map[string]bool, len(zones))
	for i, z := range zones {
		field := fmt.Sprintf("cloudflare.zones[%d]", i)
		if !isSafeCloudflareID(z.ZoneID) {
			return fmt.Errorf("config: %s.zone_id must be a Cloudflare zone ID", field)
		}
		if seen[z.ZoneID] {
			return fmt.Errorf("config: %s.zone_id %s is listed twice", field, z.ZoneID)
		}
		seen[z.ZoneID] = true
		if strings.TrimSpace(z.Name) == "" || strings.ContainsAny(z.Name, " /*") {
			return fmt.Errorf("config: %s.name must be the zone's domain (got %q)", field, z.Name)
		}
		for _, h := range z.Hosts {
			if h = strings.TrimSpace(h); h == "" || h == "*" || strings.Contains(strings.TrimPrefix(h, "*."), "*") {
				return fmt.Errorf("config: %s.hosts entry %q must be a hostname or *.suffix", field, h)
			}
		}
	}
	return nil
}

func isSafeCloudflareID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}

func (c Config) validateBehaviorMode() error {
	if !c.Behavior.Enabled || c.Server.Mode != "forward-auth" {
		return nil
	}
	for _, b := range c.Behavior.Buckets {
		if len(b.MatchStatus) > 0 {
			return fmt.Errorf("config: behavior bucket %q: match_status requires proxy mode (not supported in forward-auth mode)", b.Name)
		}
		if (b.Event == "challenge.failed" || b.Event == "challenge.abandoned" || b.Event == "verify.probe") && c.Server.ForwardAuth.ChallengeBaseURL == "" {
			return fmt.Errorf("config: behavior bucket %q: event %q requires proxy mode or server.forward_auth.challenge_base_url", b.Name, b.Event)
		}
		if (b.Event == "token.replayed" || b.BypassPass) && c.Challenge.Token.SigningKeysFile == "" {
			return fmt.Errorf("config: behavior bucket %q: token.replayed and bypass_pass require challenge.token.signing_keys_file in forward-auth mode", b.Name)
		}
	}
	return nil
}

// validateChallengeKeys fails closed when feeds, behavior buckets, or policy weights can lift a score into a challenge tier
// without a signing key to mint challenge and pass tokens.
func (c Config) validateChallengeKeys() error { return c.CheckChallengeKeys(0, false) }

// CheckChallengeKeys fails closed when signals plus optional imported Anubis rules can trigger challenges without signing_keys_file.
func (c Config) CheckChallengeKeys(extraWeight int, hasDirectChallenge bool) error {
	var extraScore, abandon int
	if c.Behavior.Enabled {
		for _, b := range c.Behavior.Buckets {
			extraScore += b.ScoreDelta
			if b.Event == "challenge.abandoned" {
				abandon += b.ScoreDelta
			}
		}
		if abandon >= c.Scoring.Thresholds.Deny {
			return errors.New("config: enabled challenge.abandoned score_delta sum must be below scoring.thresholds.deny (ADR-0002)")
		}
	}
	if c.Server.ForwardAuth.ChallengeBaseURL != "" && c.Challenge.Token.SigningKeysFile == "" {
		return errors.New("config: challenge.token.signing_keys_file is required when server.forward_auth.challenge_base_url is set (create one with `aegis keygen`)")
	}
	if c.Scoring.LoadBackpressure.Enabled {
		extraScore += c.Scoring.LoadBackpressure.MaxScoreOffset
	}
	if (c.Server.Mode == "forward-auth" && c.Server.ForwardAuth.ChallengeBaseURL == "") || c.Challenge.Token.SigningKeysFile != "" ||
		(!hasDirectChallenge && c.maxChallengeScore(extraWeight)+extraScore < c.Scoring.Thresholds.MetaRefresh) {
		return nil
	}
	return errors.New("config: challenge.token.signing_keys_file is required when feeds, behavior buckets, load_backpressure, or policy/anubis rules can trigger challenges (create one with `aegis keygen`)")
}

// maxChallengeScore bounds the non-short-circuit score across feeds and the heaviest profile.
func (c Config) maxChallengeScore(defaultExtra int) int {
	feedScore, ruleScore := 0, max(defaultExtra, 0)
	for i, kind := range FeedKinds {
		if kind != "blocklist" && slices.ContainsFunc(c.Feeds, func(f FeedConfig) bool {
			resolved, err := ExpandFeed(f)
			return err == nil && resolved.Kind == kind
		}) {
			feedScore += FeedKindDeltas[i]
		}
	}
	feedScore += c.maxFeedImpersonationScore()
	for name, prof := range c.Policies.Profiles {
		sum := 0
		if name == "default" {
			sum = max(defaultExtra, 0)
		}
		expanded, _ := ExpandProfileRules(prof)
		for _, r := range expanded {
			sum += max(r.Weight, 0)
		}
		ruleScore = max(ruleScore, sum)
	}
	return feedScore + ruleScore
}

func (c Config) maxFeedImpersonationScore() int {
	best := 0
	for _, f := range c.Feeds {
		if resolved, err := ExpandFeed(f); err == nil && resolved.ImpersonationCheck == "score" {
			best = max(best, resolved.ImpersonationScore)
		}
	}
	return best
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Validate checks bucket invariants; internal/behavior relies on it to reject unsafe reloads.
func (b BehaviorConfig) Validate() error {
	if b.MaxEntries <= 0 || b.MaxEntries > 5_000_000 {
		return fmt.Errorf("config: behavior.max_entries must be in [1,5000000] (got %d)", b.MaxEntries)
	}
	if b.ReplayThreshold < 2 || b.ReplayThreshold > 16 {
		return fmt.Errorf("config: behavior.replay_threshold must be in [2,16] (got %d)", b.ReplayThreshold)
	}
	if b.ReplayWindow <= 0 || b.ReplayWindow > Duration(24*time.Hour) {
		return fmt.Errorf("config: behavior.replay_window must be in (0,24h] (got %s)", b.ReplayWindow.Duration())
	}
	seen := make(map[string]struct{}, len(b.Buckets))
	for _, bk := range b.Buckets {
		if _, dup := seen[bk.Name]; dup || !bucketName.MatchString(bk.Name) {
			return fmt.Errorf("config: behavior bucket name %q must be unique and match %s", bk.Name, bucketName)
		}
		seen[bk.Name] = struct{}{}
		if err := validateBucket(bk); err != nil {
			return err
		}
	}
	return nil
}

func validateBucket(bk BucketConfig) error {
	if err := firstErr(
		oneOf("behavior.buckets.scope", bk.Scope, "ip", "prefix", "asn", "ja4", "ip+ja4", "mcp_session"),
		oneOfOptional("behavior.buckets.event", bk.Event, "challenge.failed", "challenge.abandoned", "token.replayed", "verify.probe"),
	); err != nil {
		return err
	}
	if bk.Event != "" && len(bk.MatchStatus) > 0 {
		return fmt.Errorf("config: behavior bucket %q: event and match_status are mutually exclusive", bk.Name)
	}
	if slices.ContainsFunc(bk.MatchStatus, func(s int) bool { return s < 100 || s > 599 }) {
		return fmt.Errorf("config: behavior bucket %q: match_status entries must be HTTP statuses in [100,599]", bk.Name)
	}
	if err := validateBucketMCP(bk); err != nil {
		return err
	}
	minLimit := 1
	if bk.Event == "token.replayed" {
		minLimit = 0
	}
	// Caps keep nanosecond leak arithmetic far from int64 overflow.
	if bk.Window <= 0 || bk.Window > Duration(24*time.Hour) || bk.Limit < minLimit || bk.Limit > 1_000_000 || bk.ScoreDelta <= 0 {
		return fmt.Errorf("config: behavior bucket %q: window must be in (0,24h], limit in [%d,1000000], and score_delta positive", bk.Name, minLimit)
	}
	return validateBucketBanTTL(bk)
}

// validateBucketMCP keeps the agent matchers and the mcp_session scope on buckets that count requests.
func validateBucketMCP(bk BucketConfig) error {
	if bk.Scope != "mcp_session" && len(bk.MatchMCPMethods) == 0 && len(bk.MatchMCPTools) == 0 {
		return nil
	}
	if bk.Event != "" || len(bk.MatchStatus) > 0 {
		return fmt.Errorf("config: behavior bucket %q: scope mcp_session, match_mcp_methods and match_mcp_tools only work on buckets that count requests (no event or match_status)", bk.Name)
	}
	for _, v := range slices.Concat(bk.MatchMCPMethods, bk.MatchMCPTools) {
		if v == "" || len(v) > 64 {
			return fmt.Errorf("config: behavior bucket %q: match_mcp_methods and match_mcp_tools entries must be 1 to 64 characters", bk.Name)
		}
	}
	return nil
}

func validateBucketBanTTL(bk BucketConfig) error {
	if bk.BanTTL == 0 {
		return nil
	}
	if bk.BanTTL < Duration(time.Second) || bk.BanTTL > Duration(24*time.Hour) {
		return fmt.Errorf("config: behavior bucket %q: ban_ttl must be in [1s,24h]", bk.Name)
	}
	if bk.Event != "token.replayed" && bk.Event != "challenge.failed" {
		return fmt.Errorf("config: behavior bucket %q: ban_ttl is allowed only on high-signal events (token.replayed or challenge.failed; ADR-0002)", bk.Name)
	}
	if bk.Scope != "ip" {
		return fmt.Errorf("config: behavior bucket %q: ban_ttl requires scope \"ip\" (broad scopes forbidden)", bk.Name)
	}
	return nil
}

// Broad-prefix guardrails live in internal/config so config validation and internal/feeds
// share one single source of truth without violating depguard peer-adapter boundaries.
const minFeedIPv4Bits, minFeedIPv6Bits = 8, 16

// ErrBroadPrefix is returned when a feed entry is broader than /8 (IPv4) or /16 (IPv6).
var ErrBroadPrefix = errors.New("prefix too broad")

// NormalizeFeedPrefix enforces broad-prefix guardrails, strips zones, unmaps IPv4-in-IPv6, and masks host bits.
func NormalizeFeedPrefix(p netip.Prefix) (netip.Prefix, error) {
	p, err := unmapPrefix(p)
	if err == nil && ((p.Addr().Is4() && p.Bits() < minFeedIPv4Bits) || (p.Addr().Is6() && p.Bits() < minFeedIPv6Bits)) {
		return netip.Prefix{}, fmt.Errorf("%w: %s", ErrBroadPrefix, p)
	}
	return p, err
}

func unmapPrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid prefix %q", p)
	}
	if p.Addr().Is4In6() {
		if p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96); !p.IsValid() {
			return netip.Prefix{}, fmt.Errorf("%w: IPv4-mapped prefix < /96", ErrBroadPrefix)
		}
	}
	return p.Masked(), nil
}

// ParseFeedPrefix parses a CIDR or bare IP string and validates it with NormalizeFeedPrefix.
func ParseFeedPrefix(raw string) (netip.Prefix, error) {
	p, err := parseCIDROrIP(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	return NormalizeFeedPrefix(p)
}

func parseCIDROrIP(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(s); err == nil {
		return unmapPrefix(p)
	}
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return unmapPrefix(netip.PrefixFrom(ip, ip.BitLen()))
	}
	return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR %q", raw)
}

func checkCIDRs(field string, cidrs []string) error {
	for _, raw := range cidrs {
		if p, err := netip.ParsePrefix(raw); err != nil || p.Addr().Zone() != "" {
			return fmt.Errorf("config: invalid %s CIDR %q", field, raw)
		}
	}
	return nil
}

func (c Config) validatePolicies() error {
	if slices.ContainsFunc(c.Policies.AnubisImports, func(p string) bool { return strings.TrimSpace(p) == "" }) {
		return errors.New("config: policies.anubis_imports must not contain empty paths")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Policies.Profiles)) {
		if err := validateProfile(name, c.Policies.Profiles[name]); err != nil {
			return err
		}
	}
	return nil
}

func validateProfile(name string, prof ProfileConfig) error {
	if err := oneOfOptional("policies.profiles.enforcement", prof.Enforcement, "enforce", "shadow"); err != nil {
		return err
	}
	rules, err := ExpandProfileRules(prof)
	if err != nil {
		return fmt.Errorf("config: profile %q: %w", name, err)
	}
	seen := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if r.ID == "" {
			return fmt.Errorf("config: profile %q has rule with empty id", name)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("config: profile %q has duplicate rule id %q", name, r.ID)
		}
		seen[r.ID] = struct{}{}
		// A non-terminal shadow rule would otherwise downgrade the whole request, including score-based denies.
		if r.Mode != "" && r.Action != "allow" && r.Action != "deny" {
			return fmt.Errorf("config: profile %q rule %q: mode requires action allow or deny", name, r.ID)
		}
		if err := firstErr(
			oneOfOptional("policies.rule.action", r.Action, "allow", "deny", "skip_challenge"),
			oneOfOptional("policies.rule.mode", r.Mode, "enforce", "shadow"),
			validateRuleMatchers(r),
		); err != nil {
			return err
		}
	}
	return nil
}

func validateRuleMatchers(r RuleConfig) error {
	if slices.Contains(r.Paths, "") || slices.Contains(r.Methods, "") || slices.Contains(r.Tags, "") || slices.Contains(r.Tags, "!") {
		return fmt.Errorf("config: policy rule %q contains empty or bare '!' matcher", r.ID)
	}
	if r.EmitTag != "" {
		if err := validateEmitTag(r.EmitTag); err != nil {
			return fmt.Errorf("config: policy rule %q: %w", r.ID, err)
		}
	}
	return nil
}

func validateEmitTag(tag string) error {
	if len(tag) > engine.MaxEventTagLen {
		return fmt.Errorf("emit_tag %q exceeds %d bytes", tag, engine.MaxEventTagLen)
	}
	ns, val, ok := strings.Cut(tag, ":")
	if !ok || ns == "" || val == "" || !isTagChars(ns, false) || !isTagChars(val, true) {
		return fmt.Errorf("emit_tag %q must match namespace:name using lowercase ASCII letters, digits, '.', '_', or '-'", tag)
	}
	return nil
}

func isTagChars(s string, allowColon bool) bool {
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' || (allowColon && c == ':')
		if !ok {
			return false
		}
	}
	return true
}

func oneOf(field, val string, allowed ...string) error {
	if slices.Contains(allowed, val) {
		return nil
	}
	return fmt.Errorf("config: invalid %s %q (allowed: %v)", field, val, allowed)
}

func oneOfOptional(field, val string, allowed ...string) error {
	if val == "" {
		return nil
	}
	return oneOf(field, val, allowed...)
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// ValidateAuthPath verifies server.forward_auth.auth_path is already canonical so probe paths can match it.
func ValidateAuthPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?# \t\r\n") {
		return fmt.Errorf("config: invalid server.forward_auth.auth_path %q", p)
	}
	canon, err := engine.CanonicalizePath(p)
	if err != nil || canon != p {
		return fmt.Errorf("config: server.forward_auth.auth_path %q must be canonical", p)
	}
	return nil
}

func (c Config) validateForwardAuth() error {
	s, fa := c.Server, c.Server.ForwardAuth
	if (fa.ChallengeBaseURL != "" || len(fa.AllowedRedirectHosts) > 0) && s.Mode != "forward-auth" && s.Mode != "both" {
		return errors.New("config: server.forward_auth redirect settings require server.mode forward-auth or both")
	}
	if _, err := ValidateChallengeBaseURL(fa.ChallengeBaseURL); err != nil {
		return err
	}
	for _, h := range fa.AllowedRedirectHosts {
		if _, err := ValidateRedirectHost(h); err != nil {
			return err
		}
	}
	if s.Mode != "forward-auth" && s.Mode != "both" {
		return nil
	}
	if len(c.Identity.TrustedProxies) == 0 {
		return fmt.Errorf("config: server.mode %q requires non-empty identity.trusted_proxies", s.Mode)
	}
	if s.TLS.Enabled {
		return fmt.Errorf("config: server.tls.enabled cannot be combined with server.mode %q (reverse-proxy hop TLS would override client JA4/SNI)", s.Mode)
	}
	if err := ValidateAuthPath(fa.AuthPath); err != nil {
		return err
	}
	if fa.AuthPath == c.Challenge.PathPrefix+"/challenge" || fa.AuthPath == c.Challenge.PathPrefix+"/verify" {
		return fmt.Errorf("config: server.forward_auth.auth_path %q collides with challenge.path_prefix %q", fa.AuthPath, c.Challenge.PathPrefix)
	}
	return nil
}

// ValidateChallengeBaseURL validates raw (when non-empty) as a bare https:// (or loopback http://) origin.
func ValidateChallengeBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || strings.ContainsFunc(raw, isUnsafeURLRune) || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("config: server.forward_auth.challenge_base_url %q must be a bare scheme://host[:port] origin", raw)
	}
	host, err := ValidateRedirectHost(u.Host)
	if err != nil {
		return "", fmt.Errorf("config: server.forward_auth.challenge_base_url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return "", fmt.Errorf("config: server.forward_auth.challenge_base_url %q must use https (http allowed only on loopback)", raw)
	}
	return scheme + "://" + host, nil
}

func isLoopbackHost(h string) bool {
	ip, err := netip.ParseAddr(h)
	return strings.EqualFold(h, "localhost") || (err == nil && ip.Unmap().IsLoopback())
}

func isUnsafeURLRune(r rune) bool { return r <= ' ' || r >= 0x7f }

var dnsHostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ValidateRedirectHost validates and normalizes an exact DNS host or IP literal with optional canonical port [1,65535].
func ValidateRedirectHost(raw string) (string, error) {
	host, port, bracketed := raw, "", strings.HasPrefix(raw, "[")
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if n, perr := strconv.Atoi(p); perr != nil || n < 1 || n > 65535 || p[0] == '0' {
			return "", fmt.Errorf("config: invalid redirect host %q", raw)
		}
		host, port = h, p
	} else if bracketed && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	}
	nh, ok := normalizeHostLiteral(host, bracketed)
	if !ok {
		return "", fmt.Errorf("config: invalid redirect host %q", raw)
	}
	switch {
	case port != "":
		return net.JoinHostPort(nh, port), nil
	case bracketed:
		return "[" + nh + "]", nil
	default:
		return nh, nil
	}
}

func normalizeHostLiteral(host string, bracketed bool) (string, bool) {
	if bracketed {
		ip, err := netip.ParseAddr(host)
		return ip.String(), err == nil && ip.Is6() && ip.Zone() == ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), ip.Is4() && ip.Zone() == ""
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return h, len(h) <= 253 && dnsHostRe.MatchString(h)
}

// ValidateLoopbackAddr checks that addr names localhost or a loopback IP (ADR-0006).
// Callers binding a socket must also validate the bound net.Addr after net.Listen.
func ValidateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid admin_listen %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("admin_listen %q must bind to a loopback address", addr)
	}
	return nil
}

// ParseUpstreamURL validates an absolute http(s) origin URL without echoing raw credentials on error.
func ParseUpstreamURL(routeName, raw string) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil {
		// Do not wrap url.Parse errors: they embed the raw URL string, which may contain credentials.
		return nil, fmt.Errorf("route %q: invalid upstream URL", routeName)
	}
	if target.User != nil {
		return nil, fmt.Errorf("route %q: upstream URL must not contain userinfo", routeName)
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" || target.Opaque != "" {
		return nil, fmt.Errorf("route %q: upstream must be an absolute http(s) URL with a host", routeName)
	}
	return target, nil
}

// isHeaderToken reports whether name is a non-empty RFC 9110 field-name token.
func isHeaderToken(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validateDisplayName limits a name shown on the challenge page to 64 printable characters.
func validateDisplayName(field, name string) error {
	if utf8.RuneCountInString(name) > 64 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("config: %s must be at most 64 printable characters", field)
	}
	return nil
}

// validateEventPaths keeps event files apart from the decision database: bbolt locks a file for one
// opener (a shared history path would stop Aegis from starting), and a JSON-lines output would
// corrupt it.
func (c *Config) validateEventPaths() error {
	if c.Store.Backend != "bbolt" {
		return nil
	}
	if c.Events.History.Backend == EventHistoryFile && samePath(c.Events.History.Path, c.Store.Path) {
		return errors.New("config: events.history.path must differ from store.path")
	}
	for i, o := range c.Events.Outputs {
		if o.Type == EventOutputFile && samePath(o.Path, c.Store.Path) {
			return fmt.Errorf("config: events.outputs[%d].path must differ from store.path", i)
		}
	}
	return nil
}
