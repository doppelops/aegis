// Package config loads, validates, and converts Aegis v0.1 YAML configuration.
package config

//go:generate go run gen.go

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/doppelops/aegis/pkg/engine"
)

// Duration wraps time.Duration for YAML string parsing (e.g. "15s", "5m").
type Duration time.Duration

// UnmarshalYAML parses a Go duration string from a YAML scalar node.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
		return fmt.Errorf("duration must be a string (e.g. \"15s\"), got %q", value.Value)
	}
	parsed, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

// Duration returns the underlying time.Duration value.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// MarshalText formats Duration as a Go duration string (e.g. "15s") for JSON/YAML output.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// StringList decodes YAML string sequences while rejecting null/non-string items.
type StringList []string

// UnmarshalYAML ensures every sequence element is an explicit YAML string scalar.
func (s *StringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.SequenceNode {
		return fmt.Errorf("expected YAML list of strings, got %q", value.Value)
	}
	out := make([]string, 0, len(value.Content))
	for _, item := range value.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return fmt.Errorf("list item must be a string, got %q (%s)", item.Value, item.Tag)
		}
		out = append(out, item.Value)
	}
	*s = out
	return nil
}

// Uint32List decodes YAML uint32 sequences while rejecting null/non-integer items.
type Uint32List []uint32

// UnmarshalYAML ensures every sequence element is an explicit YAML uint32 integer scalar.
func (u *Uint32List) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.SequenceNode {
		return fmt.Errorf("expected YAML list of integers, got %q", value.Value)
	}
	out := make([]uint32, 0, len(value.Content))
	for _, item := range value.Content {
		var n uint32
		if item.Kind != yaml.ScalarNode || item.Tag != "!!int" || item.Decode(&n) != nil {
			return fmt.Errorf("list item must be a uint32, got %q (%s)", item.Value, item.Tag)
		}
		out = append(out, n)
	}
	*u = out
	return nil
}

// Config is the root v0.1 aegis.yaml schema accepted under KnownFields(true).
type Config struct {
	// ignoredKeys are removed settings DecodeRaw dropped from an old config; Lint reports them.
	ignoredKeys []string

	Version    int              `yaml:"version" json:"version" doc:"Schema version (must be 1)."`
	Server     ServerConfig     `yaml:"server" json:"server" doc:"HTTP listeners, timeouts, TLS, proxy routes, and admin settings."`
	Identity   IdentityConfig   `yaml:"identity" json:"identity" doc:"Trusted proxy boundaries, client IP headers, and subnet aggregation."`
	Scoring    ScoringConfig    `yaml:"scoring" json:"scoring" doc:"Risk action thresholds and PoW difficulty bounds."`
	Challenge  ChallengeConfig  `yaml:"challenge" json:"challenge" doc:"Challenge delivery, non-browser fallback, and pass-token settings."`
	Store      StoreConfig      `yaml:"store" json:"store" doc:"Decision StateStore backend (memory, bbolt, or redis)."`
	Feeds      []FeedConfig     `yaml:"feeds" json:"feeds" doc:"Inline, file, or remote HTTP CIDR/JSON reputation lists."`
	WebBotAuth WebBotAuthConfig `yaml:"web_bot_auth" json:"web_bot_auth" doc:"Web Bot Auth (RFC 9421 + Ed25519 JWK directory verification synced off the hot path)."`
	Poppy      PoppyConfig      `yaml:"poppy" json:"poppy" doc:"Personal Agent Protocol 1.0 (Poppy) Poppy-Session checks for the agents you allow (their keys read off the hot path)."`
	Cloudflare CloudflareConfig `yaml:"cloudflare" json:"cloudflare" doc:"Optional read-only Cloudflare integration (ADR-0012): Aegis only reads, it never changes the Cloudflare account."`
	Policies   PoliciesConfig   `yaml:"policies" json:"policies" doc:"Named route policy profiles and structured/CEL rules."`
	Behavior   BehaviorConfig   `yaml:"behavior" json:"behavior" doc:"Sharded, memory-bounded behavioral leaky buckets (v0.2)."`
	Traps      TrapsConfig      `yaml:"traps" json:"traps" doc:"Trap paths that no real visitor asks for (proxy mode, off by default)."`
	WAF        WAFConfig        `yaml:"waf" json:"waf" doc:"Optional web application firewall (proxy mode, off by default)."`
	Reputation ReputationConfig `yaml:"reputation" json:"reputation" doc:"The addresses and networks (ASNs) that prove themselves bad here, noted in memory."`
	Events     EventsConfig     `yaml:"events" json:"events" doc:"Event history (memory or on disk) and optional JSON-lines copies for log shippers."`
	Alerts     AlertsConfig     `yaml:"alerts" json:"alerts" doc:"Optional webhook alerts for denial, token-replay, or firewall-drop spikes."`
}

// ServerConfig holds core listener, mode, admin, TLS, proxy, and forward-auth settings.
type ServerConfig struct {
	Listen          string   `yaml:"listen" json:"listen" doc:"Public proxy listen address (default :8080)."`
	AdminListen     string   `yaml:"admin_listen" json:"admin_listen" doc:"Internal admin listen address; non-loopback requires server.admin mTLS."`
	Mode            string   `yaml:"mode" json:"mode" doc:"Ingress mode: proxy, forward-auth, or both."`
	Enforcement     string   `yaml:"enforcement" json:"enforcement" doc:"Global enforcement mode: enforce or shadow."`
	DrainDelay      Duration `yaml:"drain_delay" json:"drain_delay" doc:"Pause after /readyz flips to 503 before draining."`
	ShutdownTimeout Duration `yaml:"shutdown_timeout" json:"shutdown_timeout" doc:"Graceful HTTP shutdown deadline."`
	LogFormat       string   `yaml:"log_format" json:"log_format" doc:"Structured stdout log format: json or text."`
	AccessLog       bool     `yaml:"access_log" json:"access_log" doc:"Proxy mode: log one line per request to stdout (client IP, country, method, host, path without query, User-Agent, status, action, score, reason). Off by default; restart-only."`
	WatchReload     bool     `yaml:"watch_reload" json:"watch_reload" doc:"Poll mounted config, key, cert, and feed files (including K8s symlinks) and hot-reload on change."`
	WatchInterval   Duration `yaml:"watch_interval" json:"watch_interval" doc:"Poll interval for server.watch_reload [1s,5m] (default 5s)."`
	MaxConnections  int      `yaml:"max_connections" json:"max_connections" doc:"Most connections the public listener holds at once; further ones wait. 0 sets no limit (default 10000). Restart-only."`
	// RequestBodyTimeout is enforced by listener.LimitBodyTime.
	RequestBodyTimeout Duration `yaml:"request_body_timeout" json:"request_body_timeout" doc:"Longest a client may pause while sending a request body, which must also average 500 bytes a second after this long. 0 sets no limit (default 30s). Restart-only."`
	Admin              struct {
		UnixSocket         string     `yaml:"unix_socket" json:"unix_socket" doc:"Optional 0660 Unix domain socket path for admin endpoints."`
		Writable           bool       `yaml:"writable" json:"writable" doc:"Enable Control API writes: POST/DELETE /api/v1/decisions and PUT /api/v1/config (requires a bearer token over TCP)."`
		TokenEnv           string     `yaml:"token_env" json:"token_env" doc:"Environment variable name holding admin bearer token."`
		TokenFile          string     `yaml:"token_file" json:"token_file" doc:"Path to 0600 file holding admin bearer token(s)."`
		ReadTokensEnv      string     `yaml:"read_tokens_env" json:"read_tokens_env" doc:"Environment variable name holding read-only Control API bearer token(s) (reads, dry-run explain/validate, and SSE streams only; writes return 403)."`
		ReadTokensFile     string     `yaml:"read_tokens_file" json:"read_tokens_file" doc:"Path to 0600 file holding read-only Control API bearer token(s) (reads, dry-run explain/validate, and SSE streams only; writes return 403)."`
		MTLSClientCAFile   string     `yaml:"mtls_client_ca_file" json:"mtls_client_ca_file" doc:"Path to PEM client CA bundle enabling TLS 1.3 mTLS on admin_listen (allows non-loopback bind)."`
		MTLSClientCAEnv    string     `yaml:"mtls_client_ca_env" json:"mtls_client_ca_env" doc:"Env var holding PEM (or base64 PEM) client CA bundle for admin_listen mTLS."`
		TLSCertFile        string     `yaml:"tls_cert_file" json:"tls_cert_file" doc:"Path to PEM server certificate chain for admin_listen mTLS."`
		TLSCertEnv         string     `yaml:"tls_cert_env" json:"tls_cert_env" doc:"Env var holding PEM (or base64 PEM) server certificate chain for admin_listen mTLS."`
		TLSKeyFile         string     `yaml:"tls_key_file" json:"tls_key_file" doc:"Path to PEM private key for admin_listen mTLS (recommended 0600; redacted in /api/v1/config)."`
		TLSKeyEnv          string     `yaml:"tls_key_env" json:"tls_key_env" doc:"Env var holding PEM (or base64 PEM) private key for admin_listen mTLS (redacted in /api/v1/config)."`
		CORSAllowedOrigins StringList `yaml:"cors_allowed_origins" json:"cors_allowed_origins" doc:"Explicitly allowed CORS origins (empty denies CORS)."`
		MaxRecentEvents    int        `yaml:"max_recent_events" json:"max_recent_events" doc:"Bounded ring buffer capacity for /api/v1/events."`
	} `yaml:"admin" json:"admin" doc:"Control API transport, token, mTLS, and event ring buffer settings."`
	TLS struct {
		Enabled  bool   `yaml:"enabled" json:"enabled" doc:"Enable direct TLS termination and native stdlib JA4 fingerprinting."`
		CertFile string `yaml:"cert_file" json:"cert_file" doc:"Path to PEM certificate chain."`
		KeyFile  string `yaml:"key_file" json:"key_file" doc:"Path to PEM private key."`
	} `yaml:"tls" json:"tls" doc:"Direct static-certificate TLS termination settings."`
	Proxy struct {
		DialTimeout           Duration      `yaml:"dial_timeout" json:"dial_timeout" doc:"TCP dial timeout to upstream origins."`
		ResponseHeaderTimeout Duration      `yaml:"response_header_timeout" json:"response_header_timeout" doc:"Max wait for upstream response headers."`
		Routes                []RouteConfig `yaml:"routes" json:"routes" doc:"Ordered host/path reverse-proxy routes."`
	} `yaml:"proxy" json:"proxy" doc:"Reverse-proxy transport timeouts and route table."`
	ForwardAuth struct {
		AuthPath             string     `yaml:"auth_path" json:"auth_path" doc:"Forward-auth verification path."`
		ChallengeBaseURL     string     `yaml:"challenge_base_url" json:"challenge_base_url" doc:"Public base URL (https:// or loopback http://) for forward-auth challenge redirects."`
		AllowedRedirectHosts StringList `yaml:"allowed_redirect_hosts" json:"allowed_redirect_hosts" doc:"Explicit host allowlist permitted as post-challenge redirect targets (prevents open redirects)."`
	} `yaml:"forward_auth" json:"forward_auth" doc:"Forward-auth endpoint path and redirect challenge settings."`
}

// BrandingConfig sets what challenge and block pages show above their message and in their attribution area.
type BrandingConfig struct {
	Name           string `yaml:"name,omitempty" json:"name,omitempty" doc:"Name shown on challenge and block pages in place of the hostname (a route's display_name wins). At most 64 characters."`
	LogoFile       string `yaml:"logo_file,omitempty" json:"logo_file,omitempty" doc:"PNG, JPEG, GIF, WebP or SVG file shown above the name, at most 64 KiB; inlined into the page and reloaded when it changes."`
	HideFooter     bool   `yaml:"hide_footer,omitempty" json:"hide_footer,omitempty" doc:"Hide product attribution on challenge and block pages (backwards-compatible alias for attribution: none)."`
	Attribution    string `yaml:"attribution,omitempty" json:"attribution,omitempty" doc:"How product attribution appears on challenge and block pages: badge (default, prominent), footer (subtle line), or none (hidden)."`
	BlockPage      *bool  `yaml:"block_page,omitempty" json:"block_page,omitempty" doc:"Serve a styled HTML page for browser (Accept: text/html) 403/429 blocks; non-browsers keep plain text or JSON (default true)."`
	ResponseHeader *bool  `yaml:"response_header,omitempty" json:"response_header,omitempty" doc:"Include the version-free protection response header (X-Protected-By) on challenge and block responses (default true)."`
}

// EffectiveAttribution resolves the active attribution mode, honoring hide_footer when attribution is unset.
func (b BrandingConfig) EffectiveAttribution() engine.AttributionMode {
	if b.Attribution != "" {
		return engine.AttributionMode(b.Attribution)
	}
	if b.HideFooter {
		return engine.AttributionNone
	}
	return engine.AttributionBadge
}

// EffectiveBlockPage reports whether browser 403/429 responses render the styled HTML block page (default true).
func (b BrandingConfig) EffectiveBlockPage() bool { return b.BlockPage == nil || *b.BlockPage }

// EffectiveResponseHeader reports whether challenge and block responses include the protection header (default true).
func (b BrandingConfig) EffectiveResponseHeader() bool {
	return b.ResponseHeader == nil || *b.ResponseHeader
}

// RouteConfig maps host/path patterns to an upstream origin and policy profile.
type RouteConfig struct {
	Name                string     `yaml:"name" json:"name" doc:"Unique route identifier."`
	Hosts               StringList `yaml:"hosts" json:"hosts" doc:"Host match patterns (or *)."`
	Paths               StringList `yaml:"paths" json:"paths" doc:"Path match patterns (exact or /prefix/*)."`
	Upstream            string     `yaml:"upstream" json:"upstream" doc:"Upstream http(s) origin URL (no userinfo)."`
	Profile             string     `yaml:"profile" json:"profile" doc:"Named policy profile attached to this route."`
	RewriteHost         bool       `yaml:"rewrite_host,omitempty" json:"rewrite_host,omitempty" doc:"Rewrite outbound Host header to the upstream URL host; required for Host-routed platforms (Render, Fly, Cloud Run). Also drops CF-Connecting-IP, CF-Connecting-IPv6 and True-Client-IP, which Cloudflare-fronted upstreams reject (error 1000)."`
	StripRequestHeaders StringList `yaml:"strip_request_headers,omitempty" json:"strip_request_headers,omitempty" doc:"Request header names removed before proxying to this route's upstream (Host is not allowed)."`
	DisplayName         string     `yaml:"display_name,omitempty" json:"display_name,omitempty" doc:"Name shown on this route's challenge page in place of the hostname. At most 64 characters."`
	Enforcement         string     `yaml:"enforcement,omitempty" json:"enforcement,omitempty" doc:"Optional route mode: shadow makes the site watch-only (nothing on it is challenged or blocked, whatever the profile or rules say); enforce overrides global and profile shadow. Empty inherits."`
	WAF                 string     `yaml:"waf,omitempty" json:"waf,omitempty" doc:"Web application firewall on this route when waf.enabled is true: off, observe or enforce. Empty uses waf.mode, except on a route whose protocol is mcp, a2a or agent, where it means off (set observe or enforce to turn it on)."`
	Protocol            string     `yaml:"protocol,omitempty" json:"protocol,omitempty" doc:"What this route serves: web (default, browsers), mcp (Model Context Protocol), a2a (Agent2Agent) or agent (another machine-to-machine API). On mcp, a2a and agent routes a challenge or block is answered with JSON (HTTP 429 with Retry-After, or 403), never an HTML page; the firewall is off unless waf is set; and Aegis reads the JSON-RPC method and tool name (never the arguments) to show in the Agents summary."`
}

// IdentityConfig defines trusted proxy boundaries and client metadata extraction.
type IdentityConfig struct {
	TrustedProxies      StringList  `yaml:"trusted_proxies" json:"trusted_proxies" doc:"Static CIDRs allowed to supply forwarding/metadata headers. The entry cloudflare stands for Cloudflare's published edge ranges (for orange-cloud proxied sites reaching Aegis directly, not through a tunnel). Those ranges are shared by all Cloudflare customers, so also set trusted_secret_header or require Authenticated Origin Pulls."`
	TrustedSecretHeader string      `yaml:"trusted_secret_header" json:"trusted_secret_header" doc:"Optional shared-secret header verified constant-time and stripped upstream."`
	TrustedSecretEnv    string      `yaml:"trusted_secret_env" json:"trusted_secret_env" doc:"Env var name holding expected trusted_secret_header value."`
	TrustedSecretFile   string      `yaml:"trusted_secret_file" json:"trusted_secret_file" doc:"0600 file path holding expected trusted_secret_header value."`
	ProxyProtocol       bool        `yaml:"proxy_protocol" json:"proxy_protocol" doc:"Enable PROXY protocol v2 parsing from trusted proxies."`
	ClientIPHeaders     StringList  `yaml:"client_ip_headers" json:"client_ip_headers" doc:"Ordered single-IP headers checked before X-Forwarded-For."`
	CountryHeader       string      `yaml:"country_header" json:"country_header" doc:"Optional trusted ISO country header name."`
	ASNHeader           string      `yaml:"asn_header" json:"asn_header" doc:"Optional trusted ASN header name."`
	JA4Header           string      `yaml:"ja4_header" json:"ja4_header" doc:"Optional trusted JA4 header name (empty by default)."`
	GeoIPASNMMDB        string      `yaml:"geoip_asn_mmdb" json:"geoip_asn_mmdb" doc:"Optional local ASN MaxMind MMDB file path (server-only)."`
	GeoIPCountryMMDB    string      `yaml:"geoip_country_mmdb" json:"geoip_country_mmdb" doc:"Optional local Country MaxMind MMDB file path (server-only)."`
	GeoIP               GeoIPConfig `yaml:"geoip,omitempty" json:"geoip,omitzero" doc:"Optional auto-fetched remote MMDB databases held in memory (zero file management)."`
	IPv4PrefixBits      int         `yaml:"ipv4_prefix_bits" json:"ipv4_prefix_bits" doc:"IPv4 subnet aggregation bits (default 24)."`
	IPv6PrefixBits      int         `yaml:"ipv6_prefix_bits" json:"ipv6_prefix_bits" doc:"IPv6 subnet aggregation bits (default 56, max 64)."`
}

// ScoringConfig sets risk thresholds and PoW difficulty range.
type ScoringConfig struct {
	Thresholds struct {
		MetaRefresh int `yaml:"metarefresh" json:"metarefresh" doc:"Score threshold triggering metarefresh challenge."`
		PoW         int `yaml:"pow" json:"pow" doc:"Score threshold triggering SHA-256 PoW challenge."`
		Deny        int `yaml:"deny" json:"deny" doc:"Score threshold triggering 403 deny."`
	} `yaml:"thresholds" json:"thresholds" doc:"Action score thresholds (metarefresh <= pow <= deny)."`
	PowDifficulty struct {
		Min int `yaml:"min" json:"min" doc:"Minimum PoW leading-zero bits."`
		Max int `yaml:"max" json:"max" doc:"Maximum PoW leading-zero bits."`
	} `yaml:"pow_difficulty" json:"pow_difficulty" doc:"Leading-zero-bit bounds for SHA-256 PoW."`
	LoadBackpressure LoadBackpressureConfig `yaml:"load_backpressure" json:"load_backpressure" doc:"Adaptive origin-latency backpressure raising score and PoW difficulty under load."`
}

// LoadBackpressureConfig configures adaptive scoring offset driven by origin p95 TTFB latency.
type LoadBackpressureConfig struct {
	Enabled             bool     `yaml:"enabled" json:"enabled" doc:"Enable adaptive origin latency backpressure (proxy or both mode only)."`
	P95LatencyMSTrigger int      `yaml:"p95_latency_ms_trigger" json:"p95_latency_ms_trigger" doc:"Origin p95 TTFB latency in milliseconds above which score offset ramps linearly."`
	MaxScoreOffset      int      `yaml:"max_score_offset" json:"max_score_offset" doc:"Maximum score delta added when origin p95 reaches 2x trigger [1,100]."`
	Window              Duration `yaml:"window" json:"window" doc:"Sliding observation window for origin TTFB samples [1s,10m]."`
	MinSamples          int      `yaml:"min_samples" json:"min_samples" doc:"Minimum in-window samples required before adding load offset [1,512]. Each client network contributes at most one slow sample per window."`
}

// ChallengeConfig configures challenge delivery and pass tokens.
type ChallengeConfig struct {
	Delivery    string    `yaml:"delivery" json:"delivery" doc:"Challenge delivery mode: inline or redirect."`
	PathPrefix  string    `yaml:"path_prefix" json:"path_prefix" doc:"Internal challenge verification path prefix."`
	DefaultKind string    `yaml:"default_kind" json:"default_kind" doc:"Default challenge type: pow-sha256, pow-argon2id (memory-hard WebAssembly solver) or metarefresh."`
	PoW         PoWConfig `yaml:"pow" json:"pow" doc:"Proof-of-work parameters and /verify limits."`

	Automation       AutomationCheckConfig  `yaml:"automation" json:"automation" doc:"Checks for automated browsers (Playwright, Puppeteer, Selenium) when a proof-of-work answer arrives."`
	StepUp           StepUpConfig           `yaml:"step_up" json:"step_up" doc:"The press-and-hold step a check sends a suspicious visitor to (mode step_up) instead of passing or refusing them."`
	Interaction      InteractionCheckConfig `yaml:"interaction" json:"interaction" doc:"Checks how the challenge page was used for signs of faked input (scripted events, robotic movement or timing). Never collects where the pointer was, which keys were pressed, or anything about the person."`
	NonBrowserAction string                 `yaml:"non_browser_action" json:"non_browser_action" doc:"Action for non-browser clients: allow, json_429, or json_403."`
	ChallengeTTL     Duration               `yaml:"challenge_ttl" json:"challenge_ttl" doc:"Validity window for issued challenge nonces."`
	TemplatesDir     string                 `yaml:"templates_dir" json:"templates_dir" doc:"Optional directory for custom HTML challenge templates."`
	Branding         BrandingConfig         `yaml:"branding" json:"branding" doc:"Name, logo and footer shown on the challenge page."`
	SelfTest         bool                   `yaml:"self_test" json:"self_test" doc:"Serve <path_prefix>/test on every host (proxy mode): it always challenges (PoW, metarefresh with ?kind=metarefresh, or PoW then the press-and-hold or code step with ?kind=hold or ?kind=code), even on watch-only routes, and once passed shows an Aegis page instead of the site."`
	Token            struct {
		CookieName           string     `yaml:"cookie_name" json:"cookie_name" doc:"Pass-token cookie name."`
		TTL                  Duration   `yaml:"ttl" json:"ttl" doc:"Pass-token cookie lifetime."`
		BindFields           StringList `yaml:"bind_fields" json:"bind_fields" doc:"Client dimensions hashed into token binding (ja4, asn, ua, ip_prefix)."`
		RequireStrongBinding bool       `yaml:"require_strong_binding" json:"require_strong_binding" doc:"Fail startup if effective binding degrades to UA-only."`
		SigningKeysFile      string     `yaml:"signing_keys_file" json:"signing_keys_file" doc:"Path to 0600 keys.json holding 256-bit HS256 keys."`
	} `yaml:"token" json:"token" doc:"Stateless HS256 pass-token cookie configuration."`
}

// PoWConfig tunes the proof-of-work algorithms and protects /verify from being flooded.
type PoWConfig struct {
	Argon2MemoryKiB     int    `yaml:"argon2_memory_kib" json:"argon2_memory_kib" doc:"pow-argon2id memory per guess in KiB [1024,16384] (default 4096). The server uses the same amount to check one answer."`
	Argon2Time          int    `yaml:"argon2_time" json:"argon2_time" doc:"pow-argon2id passes over memory [1,4] (default 1)."`
	Argon2Parallelism   int    `yaml:"argon2_parallelism" json:"argon2_parallelism" doc:"pow-argon2id lanes [1,2] (default 1)."`
	Argon2Bits          int    `yaml:"argon2_bits" json:"argon2_bits" doc:"Leading zero bits a pow-argon2id answer needs [1,12] (default 4, about 16 guesses). scoring.pow_difficulty applies to pow-sha256 only."`
	Argon2MaxConcurrent int    `yaml:"argon2_max_concurrent" json:"argon2_max_concurrent" doc:"Most pow-argon2id answers checked, and code-step pictures made, at once [0,16]; 0 means the CPU count, at most 4. Extra ones get 503."`
	VerifyRateLimit     int    `yaml:"verify_rate_limit" json:"verify_rate_limit" doc:"Answers and ladder-step pages accepted per client IP (IPv6: per /64) per minute [1,600] (default 30). Extra ones get 429."`
	WasmFallback        string `yaml:"wasm_fallback" json:"wasm_fallback" doc:"What a browser without WebAssembly may send for pow-argon2id instead: reject (default), sha256_harder (SHA-256 two bits harder, up to 24) or sha256 (scoring difficulty, 16 bits if none). Enabling a fallback is easier for bots than Argon2id, and any client can ask for it."`
}

// AutomationCheckConfig controls the automated-browser checks run by the challenge page.
type AutomationCheckConfig struct {
	Mode      string `yaml:"mode" json:"mode" doc:"off (default), observe (let them through, but count them and mark the event), step_up (ask them to press and hold a button, see step_up) or enforce (refuse the answer). Only catches tools that do not hide."`
	Threshold int    `yaml:"threshold" json:"threshold" doc:"Score that counts as automated [20,200] (default 80). webdriver, a HeadlessChrome User-Agent or an automation variable score 100 each; a zero-size window, no languages, or missing or unreadable signals score 40 each."`
}

// InteractionCheckConfig is challenge.interaction: faked-input signals from the challenge page. Only
// positive evidence counts; a visitor who does nothing while the page works (the usual case) scores 0.
type InteractionCheckConfig struct {
	Mode      string `yaml:"mode" json:"mode" doc:"off (default), observe (let them through, but count them and mark the event) or step_up (ask them to press and hold a button, see step_up). Client-side evidence never refuses on its own."`
	Threshold int    `yaml:"threshold" json:"threshold" doc:"Score that counts as faked input [20,200] (default 80). Scripted (untrusted) events score 100 and a report copied from another challenge 80, each enough on its own; a robotic straight-line path, metronome-regular key or tap timing, or an unreadable report 40 each; input in the first 50 ms 20."`
}

// StepUpConfig is challenge.step_up: the press-and-hold step of the challenge ladder.
type StepUpConfig struct {
	First    string `yaml:"first" json:"first" doc:"The first step for a visitor a check sends on: hold (default: press and hold, then the code step if the hold fails) or code (straight to the code step; needs code not off)."`
	HoldMS   int    `yaml:"hold_ms" json:"hold_ms" doc:"How long the visitor holds the button, in milliseconds [1000,5000] (default 2000). The server checks that at least this long passed."`
	HoldBits int    `yaml:"hold_bits" json:"hold_bits" doc:"SHA-256 proof of work the page does during the hold, in leading zero bits [8,22] (default 16, well under a second)."`
	Code     string `yaml:"code" json:"code" doc:"The code step after a failed or faked hold: digits (default: six digits in a picture, with a spoken version) or off (refuse with 403). A plugin can add others."`
	Attempts int    `yaml:"code_attempts" json:"code_attempts" doc:"Codes a visitor may try, a new one each time, before a 403 [1,5] (default 3)."`
}

// Bounds on PoWConfig.
const (
	MinArgon2MemoryKiB   = 1024
	MaxArgon2MemoryKiB   = 16384
	MaxArgon2Time        = 4
	MaxArgon2Parallelism = 2
	MaxArgon2Bits        = 12
	MaxArgon2Concurrent  = 16
	MaxVerifyRateLimit   = 600
)

// StoreConfig configures the decision StateStore backend (memory, bbolt, or redis).
type StoreConfig struct {
	Backend string           `yaml:"backend" json:"backend" doc:"StateStore backend: memory, bbolt, or redis."`
	Path    string           `yaml:"path" json:"path" doc:"Filesystem path for bbolt database."`
	Redis   RedisStoreConfig `yaml:"redis" json:"redis" doc:"Redis/Valkey multi-node HA StateStore settings (ADR-0010)."`
}

// RedisStoreConfig configures the zero-dependency Redis/Valkey HA StateStore backend (ADR-0010).
type RedisStoreConfig struct {
	Addr                   string   `yaml:"addr" json:"addr" doc:"Redis/Valkey host:port address (non-loopback requires tls_enabled unless allow_insecure_plaintext is true)."`
	DB                     int      `yaml:"db" json:"db" doc:"Redis/Valkey logical database index (>= 0; default 0)."`
	Username               string   `yaml:"username" json:"username" doc:"Optional Redis 6+ ACL username used with password_env/password_file."`
	PasswordEnv            string   `yaml:"password_env" json:"password_env" doc:"Environment variable holding Redis/Valkey password (mutually exclusive with password_file)."`
	PasswordFile           string   `yaml:"password_file" json:"password_file" doc:"Path to 0600 file holding Redis/Valkey password (mutually exclusive with password_env)."`
	KeyPrefix              string   `yaml:"key_prefix" json:"key_prefix" doc:"Key namespace prefix for shared decision hash (default aegis)."`
	TLSEnabled             bool     `yaml:"tls_enabled" json:"tls_enabled" doc:"Enable TLS 1.3 transport encryption to Redis/Valkey."`
	TLSCAFile              string   `yaml:"tls_ca_file" json:"tls_ca_file" doc:"Optional PEM CA bundle for verifying Redis/Valkey server certificate."`
	TLSCertFile            string   `yaml:"tls_cert_file" json:"tls_cert_file" doc:"Optional PEM client certificate for Redis/Valkey mTLS."`
	TLSKeyFile             string   `yaml:"tls_key_file" json:"tls_key_file" doc:"Optional PEM client private key for Redis/Valkey mTLS (redacted in /api/v1/config)."`
	AllowInsecurePlaintext bool     `yaml:"allow_insecure_plaintext" json:"allow_insecure_plaintext" doc:"Allow plaintext TCP to non-loopback Redis/Valkey addresses (trusted private networks only)."`
	DialTimeout            Duration `yaml:"dial_timeout" json:"dial_timeout" doc:"TCP/TLS dial timeout to Redis/Valkey [100ms,30s] (default 3s)."`
	IOTimeout              Duration `yaml:"io_timeout" json:"io_timeout" doc:"Per-command read/write timeout to Redis/Valkey [100ms,30s] (default 3s)."`
	SyncInterval           Duration `yaml:"sync_interval" json:"sync_interval" doc:"Background HSCAN reconciliation interval across replicas [1s,10m] (default 30s)."`
}

// FeedConfig defines an inline, local file, or remote HTTP CIDR/JSON feed entry.
type FeedConfig struct {
	Name               string     `yaml:"name" json:"name" doc:"Feed name (defaults to preset name when preset is set)."`
	Preset             string     `yaml:"preset" json:"preset" doc:"Built-in feed preset. Verified crawlers: googlebot, bingbot, applebot, openai-searchbot, perplexitybot (default kind: safelist, 12h refresh) and openai-gptbot, openai-chatgpt-user, perplexity-user (require explicit kind). Public threat blocklists: spamhaus-drop, spamhaus-dropv6, emergingthreats-compromised, cins-army (default kind: blocklist, 6h refresh). Hosting and cloud networks: datacenters-ipv4, server-ips (IPv4, default kind: datacenter, 12h refresh)."`
	Type               string     `yaml:"type" json:"type" doc:"Feed source type: inline, file, or http."`
	Kind               string     `yaml:"kind" json:"kind" doc:"Feed kind: safelist (short-circuits ahead of policies/behavior), blocklist, challengelist, or datacenter."`
	Path               string     `yaml:"path" json:"path" doc:"File path for file-backed feeds."`
	URL                string     `yaml:"url" json:"url" doc:"HTTPS URL for remote http feeds (http:// requires allow_insecure_http)."`
	Format             string     `yaml:"format" json:"format" doc:"Payload format for file/http feeds: cidr (default) or json."`
	RefreshInterval    Duration   `yaml:"refresh_interval" json:"refresh_interval" doc:"Poll interval for remote http feeds (default 1h, or 6h/12h for presets; range [1m,24h])."`
	AllowInsecureHTTP  bool       `yaml:"allow_insecure_http" json:"allow_insecure_http" doc:"Allow plaintext http:// URLs for local/LAN remote feeds."`
	CIDRs              StringList `yaml:"cidrs" json:"cidrs" doc:"Inline CIDR entries."`
	ImpersonationCheck string     `yaml:"impersonation_check,omitempty" json:"impersonation_check,omitempty" doc:"Crawler User-Agent impersonation check for built-in feed presets: score (default for safelist presets) or off."`
	ImpersonationScore int        `yaml:"impersonation_score,omitempty" json:"impersonation_score,omitzero" doc:"Score delta added when a request claims this preset crawler's User-Agent from an IP outside its loaded feed (default 50; range [1,100])."`
}

// WebBotAuthConfig configures RFC 9421 HTTP Message Signature verification against trusted Ed25519 JWK directories.
type WebBotAuthConfig struct {
	Enabled                 bool                        `yaml:"enabled" json:"enabled" doc:"Enable Web Bot Auth signature verification (default false)."`
	MaxClockSkew            Duration                    `yaml:"max_clock_skew" json:"max_clock_skew" doc:"Allowed clock skew on created/expires timestamps [0s,5m] (default 60s)."`
	MaxSignatureAge         Duration                    `yaml:"max_signature_age" json:"max_signature_age" doc:"Maximum expires-created validity window [10s,1h] (default 10m)."`
	SkipDatacenterChallenge bool                        `yaml:"skip_datacenter_challenge,omitempty" json:"skip_datacenter_challenge,omitempty" doc:"Let verified signed agents skip the datacenter-challenge and datacenter-deny presets (adds the web_bot_auth:skip_datacenter tag to verified agents). Default false."`
	Directories             []WebBotAuthDirectoryConfig `yaml:"directories" json:"directories" doc:"Explicitly trusted bot Ed25519 JWK directories synced off the hot path."`
	Hosts                   StringList                  `yaml:"hosts,omitempty" json:"hosts,omitempty" doc:"Your hostnames; a bot signature must be made for one of them (default: the hostnames listed on proxy routes)."`
}

// PoppyConfig configures Personal Agent Protocol 1.0 (Poppy) session checks: the signed
// Poppy-Session header an agent sends for a person (spec §5.2-5.3).
type PoppyConfig struct {
	Enabled        bool       `yaml:"enabled" json:"enabled" doc:"Check Poppy-Session headers (default false). Requests without one are never touched."`
	AllowedClients StringList `yaml:"allowed_clients,omitempty" json:"allowed_clients,omitempty" doc:"Agents' client_id URLs (https) whose sessions are checked; their metadata and keys are read off the hot path from public https addresses, without redirects. A session from any other agent is only tagged poppy:unchecked."`
	Audience       string     `yaml:"audience,omitempty" json:"audience,omitempty" doc:"This site's identifier a session must name (aud). Default https://<request host> (with the port when not 443); set it to your issuer if the site runs a Poppy issuer."`
	MaxAge         Duration   `yaml:"max_age" json:"max_age" doc:"How far a session's iat may be from now [5s,10m] (default 60s)."`
	InvalidScore   int        `yaml:"invalid_score" json:"invalid_score" doc:"Score added to a request whose session is forged or broken [0,100] (default 45; 0 only tags it poppy:invalid)."`
	AllowVerified  bool       `yaml:"allow_verified,omitempty" json:"allow_verified,omitempty" doc:"Let a request with a valid session skip challenges; bans still apply. Default false (only tagged poppy:verified)."`
}

// WebBotAuthDirectoryConfig defines a single trusted Web Bot Auth Ed25519 JWK directory (local file or remote HTTPS).
type WebBotAuthDirectoryConfig struct {
	Name              string   `yaml:"name" json:"name" doc:"Unique trusted directory identifier."`
	Agent             string   `yaml:"agent" json:"agent" doc:"Optional expected Signature-Agent HTTPS URL or origin (defaults to url when url is set)."`
	Path              string   `yaml:"path" json:"path" doc:"Path to local Ed25519 JWKS JSON file (mutually exclusive with url; capped at 256 KiB)."`
	URL               string   `yaml:"url" json:"url" doc:"Remote HTTPS URL of /.well-known/http-message-signatures-directory (mutually exclusive with path)."`
	Action            string   `yaml:"action" json:"action" doc:"Action on verified signature: allow (default, short-circuit safelist) or tag (tag-only for policy rules)."`
	RefreshInterval   Duration `yaml:"refresh_interval" json:"refresh_interval" doc:"Background poll interval for remote url directories [1m,24h] (default 1h)."`
	AllowInsecureHTTP bool     `yaml:"allow_insecure_http" json:"allow_insecure_http" doc:"Allow plaintext http:// directory URLs for local/LAN testing (url directories only)."`
}

// CloudflareConfig configures the optional, read-only Cloudflare integration (ADR-0012). Aegis only
// reads from Cloudflare; it never changes anything in the account.
type CloudflareConfig struct {
	Enabled           bool                   `yaml:"enabled" json:"enabled" doc:"Enable the read-only Cloudflare integration (default false). Aegis only reads from Cloudflare; it never changes the account."`
	APIBaseURL        string                 `yaml:"api_base_url" json:"api_base_url" doc:"Cloudflare API v4 base URL (defaults to https://api.cloudflare.com/client/v4)."`
	AllowInsecureHTTP bool                   `yaml:"allow_insecure_http" json:"allow_insecure_http" doc:"Allow plaintext http:// api_base_url for local test harnesses."`
	APITokenEnv       string                 `yaml:"api_token_env" json:"api_token_env" doc:"Environment variable holding a read-only Cloudflare API token (mutually exclusive with api_token_file)."`
	APITokenFile      string                 `yaml:"api_token_file" json:"api_token_file" doc:"Path to a file holding a read-only Cloudflare API token (mutually exclusive with api_token_env)."`
	AccountID         string                 `yaml:"account_id,omitempty" json:"account_id,omitempty" doc:"Optional Cloudflare account ID, for account-owned tokens and account-level reads."`
	Zones             []CloudflareZoneConfig `yaml:"zones,omitempty" json:"zones,omitempty" doc:"Cloudflare zones (domains) Aegis reads, and which Aegis hosts belong to each."`
}

// CloudflareZoneConfig names one Cloudflare zone (domain) Aegis reads.
type CloudflareZoneConfig struct {
	Name   string     `yaml:"name" json:"name" doc:"The zone's domain, for example example.com."`
	ZoneID string     `yaml:"zone_id" json:"zone_id" doc:"Cloudflare Zone ID (dashboard: the domain's Overview page)."`
	Hosts  StringList `yaml:"hosts,omitempty" json:"hosts,omitempty" doc:"Aegis hostnames served through this zone (default: all)."`
}

// removedCrowdSecKey is the top-level block of the removed CrowdSec integration.
const removedCrowdSecKey = "crowdsec"

// removedCloudflareKeys are settings of the old Cloudflare write integration (ADR-0009, superseded
// by ADR-0012). DecodeRaw drops them from old configs and Lint reports them.
var removedCloudflareKeys = []string{
	"dry_run", "writer_enabled", "list_id", "max_items", "item_ttl", "reconcile_interval",
	"asn_rule", "under_attack", "export",
}

// PoliciesConfig maps named profiles to enforcement rules and optional Anubis botPolicies.yaml imports.
type PoliciesConfig struct {
	AnubisImports StringList               `yaml:"anubis_imports" json:"anubis_imports" doc:"Optional paths to Anubis botPolicies.yaml files imported into the default policy profile."`
	Profiles      map[string]ProfileConfig `yaml:"profiles" json:"profiles" doc:"Named policy profiles referenced by routes."`
}

// ProfileConfig groups enforcement mode, optional built-in presets, and ordered rules for a route profile.
type ProfileConfig struct {
	Enforcement string       `yaml:"enforcement" json:"enforcement" doc:"Profile enforcement override: enforce or shadow."`
	Presets     StringList   `yaml:"presets" json:"presets" doc:"Optional built-in starter policy presets expanded after explicit rules (public-discovery, link-previews, common-probes, ai-scrapers, ai-training, agent-endpoints, datacenter-challenge, datacenter-deny)."`
	Rules       []RuleConfig `yaml:"rules" json:"rules" doc:"Ordered structured/CEL policy rules."`
}

// RuleConfig defines a single structured YAML or CEL policy rule.
type RuleConfig struct {
	ID      string     `yaml:"id" json:"id" doc:"Unique rule identifier within a profile."`
	Paths   StringList `yaml:"paths" json:"paths" doc:"Path match globs (OR-ed)."`
	Methods StringList `yaml:"methods" json:"methods" doc:"HTTP methods (OR-ed)."`
	Tags    StringList `yaml:"tags" json:"tags" doc:"Required or negated (!tag) tags (AND-ed)."`
	ASN     Uint32List `yaml:"asn" json:"asn" doc:"Autonomous System Numbers (OR-ed)."`
	CEL     string     `yaml:"cel" json:"cel" doc:"Optional canonical CEL boolean expression."`
	Action  string     `yaml:"action" json:"action" doc:"Rule action: allow, deny, or skip_challenge."`
	Weight  int        `yaml:"weight" json:"weight" doc:"Score delta accumulated when matched."`
	EmitTag string     `yaml:"emit_tag,omitempty" json:"emit_tag,omitempty" doc:"Optional tag stamped onto matching requests (namespace:name, e.g. custom:webmcp); flows into Events, downstream rules, and post-policy providers."`
	Mode    string     `yaml:"mode" json:"mode" doc:"Optional mode override for allow/deny rules only: enforce or shadow."`
}

// BehaviorConfig configures inline behavioral leaky buckets (ADR-0001).
type BehaviorConfig struct {
	Enabled         bool           `yaml:"enabled" json:"enabled" doc:"Enable behavioral bucket scoring."`
	MaxEntries      int            `yaml:"max_entries" json:"max_entries" doc:"Hard cap on tracked (bucket, scope key) entries across all shards."`
	ReplayThreshold int            `yaml:"replay_threshold" json:"replay_threshold" doc:"Distinct bindings presenting the same pass-token jti within replay_window before emitting token.replayed [2,16]."`
	ReplayWindow    Duration       `yaml:"replay_window" json:"replay_window" doc:"Sliding window for tracking distinct bindings per pass-token jti."`
	Buckets         []BucketConfig `yaml:"buckets" json:"buckets" doc:"Leaky buckets emitting behavior:<name> tags and score deltas when exceeded."`
}

// BucketConfig defines one leaky bucket counting requests, origin statuses, or challenge events per scope key.
type BucketConfig struct {
	Name            string     `yaml:"name" json:"name" doc:"Unique tag-safe bucket name (tag behavior:<name>)."`
	Scope           string     `yaml:"scope" json:"scope" doc:"Aggregation key: ip, prefix, asn, ja4, ip+ja4, or mcp_session (the Mcp-Session-Id header, hashed; a client without one counts by IP). mcp_session works only on request-counting buckets and cannot set ban_ttl."`
	Event           string     `yaml:"event" json:"event" doc:"Optional event counted: challenge.failed, challenge.abandoned, token.replayed, or verify.probe (a tokenless GET of the verify address: a weak link-scanner signal, so no ban_ttl)."`
	MatchMCPMethods StringList `yaml:"match_mcp_methods,omitempty" json:"match_mcp_methods,omitempty" doc:"Optional: count only requests to an mcp, a2a or agent site whose JSON-RPC method is one of these (for example tools/call). Request-counting buckets only."`
	MatchMCPTools   StringList `yaml:"match_mcp_tools,omitempty" json:"match_mcp_tools,omitempty" doc:"Optional: count only tools/call and prompts/get requests for one of these tool or prompt names. Request-counting buckets only."`
	MatchStatus     []int      `yaml:"match_status" json:"match_status" doc:"Optional origin HTTP statuses counted (exclusive with event; proxy mode only)."`
	Window          Duration   `yaml:"window" json:"window" doc:"Leak window: limit events drain per window."`
	Limit           int        `yaml:"limit" json:"limit" doc:"Events per window tolerated before the bucket trips (0 allowed for token.replayed to trip on first replay)."`
	ScoreDelta      int        `yaml:"score_delta" json:"score_delta" doc:"Score added while the bucket is tripped."`
	BypassPass      bool       `yaml:"bypass_pass" json:"bypass_pass" doc:"When true, a tripped bucket overrides valid aegis_pass cookies (closes solve-once, scrape-fast)."`
	BanTTL          Duration   `yaml:"ban_ttl" json:"ban_ttl" doc:"Optional automated ban TTL persisted asynchronously to StateStore (scope ip on token.replayed or challenge.failed only; ADR-0002)."`
}

// MarshalYAML serializes cfg to canonical YAML accepted by Decode.
func MarshalYAML(cfg Config) ([]byte, error) {
	return yaml.Marshal(cfg)
}

// Default returns a Config populated with Aegis v0.1 defaults.
func Default() Config {
	var c Config
	c.Version = 1
	c.Events = defaultEvents()
	c.Server.Listen, c.Server.AdminListen = ":8080", "127.0.0.1:9090"
	c.Server.Mode, c.Server.Enforcement, c.Server.LogFormat = "proxy", "enforce", "json"
	c.Server.ShutdownTimeout = Duration(15 * time.Second)
	c.Server.WatchInterval = Duration(5 * time.Second)
	c.Server.MaxConnections, c.Server.RequestBodyTimeout = 10000, Duration(30*time.Second)
	c.Server.Admin.MaxRecentEvents = 1000
	c.Server.Proxy.DialTimeout, c.Server.Proxy.ResponseHeaderTimeout = Duration(5*time.Second), Duration(30*time.Second)
	c.Server.ForwardAuth.AuthPath = "/_aegis/auth"
	c.Identity.TrustedProxies = StringList{"127.0.0.1/32", "::1/128"}
	c.Identity.IPv4PrefixBits, c.Identity.IPv6PrefixBits = 24, 56
	defScore := engine.DefaultScoringPolicy()
	c.Scoring.Thresholds.MetaRefresh, c.Scoring.Thresholds.PoW, c.Scoring.Thresholds.Deny = defScore.MetaRefresh, defScore.PoW, defScore.Deny
	c.Scoring.PowDifficulty.Min, c.Scoring.PowDifficulty.Max = defScore.PowMin, defScore.PowMax
	c.Scoring.LoadBackpressure = LoadBackpressureConfig{
		P95LatencyMSTrigger: 500,
		MaxScoreOffset:      25,
		Window:              Duration(30 * time.Second),
		MinSamples:          20,
	}
	c.Challenge.Delivery, c.Challenge.PathPrefix = "inline", "/.well-known/aegis"
	c.Challenge.DefaultKind, c.Challenge.NonBrowserAction = "pow-sha256", "json_429"
	c.Challenge.ChallengeTTL = Duration(5 * time.Minute)
	c.Challenge.Automation = AutomationCheckConfig{Mode: "off", Threshold: 80}
	c.Challenge.Interaction = InteractionCheckConfig{Mode: "off", Threshold: 80}
	c.Challenge.StepUp = StepUpConfig{First: "hold", HoldMS: 2000, HoldBits: 16, Code: "digits", Attempts: 3}
	c.Challenge.PoW = PoWConfig{
		Argon2MemoryKiB: 4096, Argon2Time: 1, Argon2Parallelism: 1, Argon2Bits: 4,
		VerifyRateLimit: 30, WasmFallback: "reject",
	}
	c.Challenge.Token.CookieName, c.Challenge.Token.TTL = "aegis_pass", Duration(24*time.Hour)
	c.Challenge.Token.BindFields = StringList{"ja4", "asn", "ua"}
	c.Store.Backend = "memory"
	c.Store.Redis.KeyPrefix = "aegis"
	c.Store.Redis.DialTimeout = Duration(3 * time.Second)
	c.Store.Redis.IOTimeout = Duration(3 * time.Second)
	c.Store.Redis.SyncInterval = Duration(30 * time.Second)
	c.Traps = defaultTraps()
	c.WAF = defaultWAF()
	c.Reputation = defaultReputation()
	c.Behavior.MaxEntries = 250_000
	c.Behavior.ReplayThreshold = 3
	c.Behavior.ReplayWindow = Duration(5 * time.Minute)
	c.WebBotAuth.MaxClockSkew = Duration(time.Minute)
	c.WebBotAuth.MaxSignatureAge = Duration(10 * time.Minute)
	c.Poppy.MaxAge, c.Poppy.InvalidScore = Duration(time.Minute), 45
	return c
}

const maxConfigFileBytes = 1 << 20

// Load reads, strictly decodes, and validates a YAML config file (FIFO-safe and capped at 1 MiB).
func Load(path string) (Config, error) {
	data, err := ReadBoundedRegularFile(path, maxConfigFileBytes)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg, err := Decode(bytes.NewReader(data))
	if err != nil {
		return Config{}, fmt.Errorf("load config %q: %w", path, err)
	}
	return cfg, nil
}

// DecodeRaw strictly decodes a single YAML document onto v0.1 defaults without running semantic Validate().
func DecodeRaw(r io.Reader) (Config, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxConfigFileBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if len(raw) > maxConfigFileBytes {
		return Config{}, fmt.Errorf("decode config: larger than %d bytes", maxConfigFileBytes)
	}
	cfg, err := decodeStrict(raw)
	if err == nil || errors.Is(err, errEmptyConfig) {
		return cfg, err
	}
	// An older config (written by hand, or saved whole by the console) may still carry removed
	// settings. Refusing to start would take every site down on upgrade, so they are dropped and
	// reported by Lint instead.
	stripped, removed := stripRemovedKeys(raw)
	if len(removed) == 0 {
		return Config{}, err
	}
	cfg, err = decodeStrict(stripped)
	if err != nil {
		return Config{}, err
	}
	cfg.ignoredKeys = removed
	return cfg, nil
}

var errEmptyConfig = errors.New("decode config: empty YAML document")

func decodeStrict(raw []byte) (Config, error) {
	if err := checkAliases(raw); err != nil {
		return Config{}, err
	}
	cfg := Default()
	cfg.Version = 0 // require explicit `version: 1` in YAML
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, errEmptyConfig
		}
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureSingleYAMLDoc(dec); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	return cfg, nil
}

// stripRemovedKeys removes the old CrowdSec block and Cloudflare write settings from a
// single-document config, returning the new document and the settings removed (none if there was
// nothing to remove or the document could not be read).
func stripRemovedKeys(raw []byte) ([]byte, []string) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 {
		return nil, nil
	}
	var extra yaml.Node
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, nil // more than one document: let the strict decode report it
	}
	cf := mappingValue(doc.Content[0], "cloudflare")
	removed := append(deleteKeys(cf, "cloudflare.", removedCloudflareKeys), stripZoneKeys(mappingValue(cf, "zones"))...)
	removed = append(removed, deleteKeys(doc.Content[0], "", []string{removedCrowdSecKey})...)
	if len(removed) == 0 {
		return nil, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, nil
	}
	return out, removed
}

// stripZoneKeys removes the old per-zone write settings from every zone, naming each once.
func stripZoneKeys(zones *yaml.Node) []string {
	if zones == nil || zones.Kind != yaml.SequenceNode {
		return nil
	}
	var removed []string
	for _, z := range zones.Content {
		removed = append(removed, deleteKeys(z, "cloudflare.zones[].", []string{"asn_rule", "under_attack"})...)
	}
	slices.Sort(removed)
	return slices.Compact(removed)
}

// mappingValue returns the value node for key in mapping node m, or nil.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// deleteKeys removes keys from mapping node m and returns them, prefixed, in the order found.
func deleteKeys(m *yaml.Node, prefix string, keys []string) []string {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	var removed []string
	kept := m.Content[:0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if slices.Contains(keys, m.Content[i].Value) {
			removed = append(removed, prefix+m.Content[i].Value)
			continue
		}
		kept = append(kept, m.Content[i], m.Content[i+1])
	}
	m.Content = kept
	return removed
}

// Decode strictly decodes a single YAML document onto v0.1 defaults and validates it.
func Decode(r io.Reader) (Config, error) {
	cfg, err := DecodeRaw(r)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func ensureSingleYAMLDoc(dec *yaml.Decoder) error {
	for {
		var extra any
		if err := dec.Decode(&extra); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("trailing YAML error: %w", err)
		} else if extra != nil {
			return errors.New("multiple YAML documents are not supported")
		}
	}
}

func (c Config) scoringPolicy() engine.ScoringPolicy {
	t, p := c.Scoring.Thresholds, c.Scoring.PowDifficulty
	return engine.ScoringPolicy{MetaRefresh: t.MetaRefresh, PoW: t.PoW, Deny: t.Deny, PowMin: p.Min, PowMax: p.Max}
}

// ToRuntimeSnapshot converts proxy routes, scoring policy, and enforcement mode into an engine.RuntimeSnapshot.
func (c Config) ToRuntimeSnapshot() engine.RuntimeSnapshot {
	routes := make([]engine.Route, 0, len(c.Server.Proxy.Routes))
	for _, rt := range c.Server.Proxy.Routes {
		routes = append(routes, engine.Route{Name: rt.Name, Hosts: rt.Hosts, Paths: rt.Paths, Upstream: rt.Upstream, Profile: rt.Profile, RewriteHost: rt.RewriteHost, StripRequestHeaders: rt.StripRequestHeaders, Enforcement: engine.Mode(rt.Enforcement), Protocol: rt.Protocol})
	}
	baseURL, _ := ValidateChallengeBaseURL(c.Server.ForwardAuth.ChallengeBaseURL)
	return engine.RuntimeSnapshot{
		Enforcement: engine.Mode(c.Server.Enforcement), Routes: routes, Scoring: c.scoringPolicy(), SelfTest: c.Challenge.SelfTest,
		AuthPath: c.Server.ForwardAuth.AuthPath, ChallengeBaseURL: baseURL, AllowedRedirectHosts: c.Server.ForwardAuth.AllowedRedirectHosts,
	}
}

const maxSecretFileBytes = 64 << 10

// ResolveSecret loads a secret via the uniform *_env / *_file convention, trimming trailing CR/LF.
// It fails closed on unset, empty, non-regular (FIFO), oversized (>64 KiB), or unreadable sources and never echoes the secret in errors.
func ResolveSecret(envName, filePath string) (string, error) {
	var raw string
	switch {
	case envName != "" && filePath != "":
		return "", errors.New("config: secret cannot set both *_env and *_file")
	case envName != "":
		raw = os.Getenv(envName)
	case filePath != "":
		data, err := ReadBoundedRegularFile(filePath, maxSecretFileBytes)
		if err != nil {
			return "", fmt.Errorf("config: read secret file %q: %w", filePath, err)
		}
		raw = string(data)
	default:
		return "", errors.New("config: secret requires *_env or *_file")
	}
	secret := strings.TrimRight(raw, "\r\n")
	if secret == "" {
		return "", fmt.Errorf("config: secret from env %q / file %q is empty", envName, filePath)
	}
	return secret, nil
}

// ErrNonRegularFile indicates a path points to a FIFO, device, directory, or other non-regular file.
var ErrNonRegularFile = errors.New("not a regular file")

// StatRegularFile stats path and verifies it refers to a regular file without opening FIFOs or devices.
func StatRegularFile(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q: %w", path, ErrNonRegularFile)
	}
	return info, nil
}

// OpenRegularFile opens path only after confirming it is a regular file both before and after open (closing the FIFO/TOCTOU window).
func OpenRegularFile(path string) (*os.File, os.FileInfo, error) {
	if _, err := StatRegularFile(path); err != nil {
		return nil, nil, err
	}
	f, err := os.Open(path) //nolint:gosec // operator-configured file path verified regular above
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%q: %w", path, ErrNonRegularFile)
	}
	return f, info, nil
}

// ReadBoundedRegularFile reads a regular file up to maxBytes, failing closed on non-regular files (FIFOs/devices) or oversize payloads.
func ReadBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, _, err := OpenRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d-byte limit", path, maxBytes)
	}
	return raw, nil
}

// CheckReloadCompatible rejects config changes that cannot be applied safely without a restart.
// Both SIGHUP reload and POST /api/v1/config/validate share this single source of truth.
func CheckReloadCompatible(boot, next Config) error {
	if next.Server.Mode != boot.Server.Mode {
		return errors.New("config: server.mode change requires restart")
	}
	if next.Identity.ProxyProtocol != boot.Identity.ProxyProtocol {
		return errors.New("config: identity.proxy_protocol change requires restart")
	}
	if next.Server.AdminMTLSEnabled() != boot.Server.AdminMTLSEnabled() {
		return errors.New("config: server.admin mTLS toggle requires restart")
	}
	return nil
}

// DiffRestartRequired returns the names of restart-only fields that differ between prev and next.
func DiffRestartRequired(prev, next Config) []string {
	var changed []string
	checks := []struct {
		name string
		diff bool
	}{
		{"server.listen", prev.Server.Listen != next.Server.Listen},
		{"server.admin_listen", prev.Server.AdminListen != next.Server.AdminListen},
		{"server.admin.unix_socket", prev.Server.Admin.UnixSocket != next.Server.Admin.UnixSocket},
		{"server.admin.max_recent_events", prev.Server.Admin.MaxRecentEvents != next.Server.Admin.MaxRecentEvents},
		{"server.tls.enabled", prev.Server.TLS.Enabled != next.Server.TLS.Enabled},
		{"server.log_format", prev.Server.LogFormat != next.Server.LogFormat},
		{"server.access_log", prev.Server.AccessLog != next.Server.AccessLog},
		{"server.max_connections", prev.Server.MaxConnections != next.Server.MaxConnections},
		{"server.request_body_timeout", prev.Server.RequestBodyTimeout != next.Server.RequestBodyTimeout},
		{"server.proxy.dial_timeout", prev.Server.Proxy.DialTimeout != next.Server.Proxy.DialTimeout},
		{"server.proxy.response_header_timeout", prev.Server.Proxy.ResponseHeaderTimeout != next.Server.Proxy.ResponseHeaderTimeout},
		{"store.backend", prev.Store.Backend != next.Store.Backend},
		{"store.path", prev.Store.Path != next.Store.Path},
		{"store.redis", prev.Store.Redis != next.Store.Redis},
		{"events.history", !prev.Events.History.Equal(next.Events.History)},
		{"events.outputs", !slices.Equal(prev.Events.Outputs, next.Events.Outputs)},
		{"reputation", !reputationEqual(prev.Reputation, next.Reputation)},
	}
	for _, c := range checks {
		if c.diff {
			changed = append(changed, c.name)
		}
	}
	return changed
}

// RouteByName returns the configured route with the given name.
func (c Config) RouteByName(name string) (RouteConfig, bool) {
	for _, rt := range c.Server.Proxy.Routes {
		if rt.Name == name {
			return rt, true
		}
	}
	return RouteConfig{}, false
}

// RouteMode returns the enforcement mode a route's decisions get when no rule sets its own: the route's
// own enforcement, else that of its profile ("default" when unset), else server.enforcement.
func (c Config) RouteMode(name string) string {
	rt, ok := c.RouteByName(name)
	if !ok {
		return c.Server.Enforcement
	}
	if rt.Enforcement != "" {
		return rt.Enforcement
	}
	if p, ok := c.Policies.Profiles[cmp.Or(rt.Profile, "default")]; ok && p.Enforcement != "" {
		return p.Enforcement
	}
	return c.Server.Enforcement
}

// MatchPath reports whether request path p matches one of a route's path patterns: "*" or "/*" (all),
// an exact path, or "/prefix/*" (the prefix itself and everything under it). No patterns match all.
func MatchPath(patterns []string, p string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(pat string) bool {
		if pat == "*" || pat == "/*" || pat == p {
			return true
		}
		prefix, ok := strings.CutSuffix(pat, "/*")
		return ok && (p == prefix || strings.HasPrefix(p, prefix+"/"))
	})
}

// RouteForRequest returns the name of the first route that serves host and path, the way the proxy
// picks one: a route lists the host (or "*", or no hosts) and a matching path pattern.
func (c Config) RouteForRequest(host, path string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, rt := range c.Server.Proxy.Routes {
		listed := len(rt.Hosts) == 0 || slices.ContainsFunc(rt.Hosts, func(h string) bool {
			return h == "*" || strings.EqualFold(strings.TrimSuffix(h, "."), host)
		})
		if listed && MatchPath(rt.Paths, path) {
			return rt.Name, true
		}
	}
	return "", false
}

// RouteForHost returns the name of the first route listing host exactly (case-insensitive, no "*").
func (c Config) RouteForHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, rt := range c.Server.Proxy.Routes {
		for _, h := range rt.Hosts {
			if h != "*" && strings.EqualFold(strings.TrimSuffix(h, "."), host) {
				return rt.Name, true
			}
		}
	}
	return "", false
}
