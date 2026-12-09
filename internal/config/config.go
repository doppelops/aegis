// Package config loads, validates, and converts Aegis v0.1 YAML configuration.
package config

//go:generate go run gen.go

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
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
	Version    int              `yaml:"version" json:"version" doc:"Schema version (must be 1)."`
	Server     ServerConfig     `yaml:"server" json:"server" doc:"HTTP listeners, timeouts, TLS, proxy routes, and admin settings."`
	Identity   IdentityConfig   `yaml:"identity" json:"identity" doc:"Trusted proxy boundaries, client IP headers, and subnet aggregation."`
	Scoring    ScoringConfig    `yaml:"scoring" json:"scoring" doc:"Risk action thresholds and PoW difficulty bounds."`
	Challenge  ChallengeConfig  `yaml:"challenge" json:"challenge" doc:"Challenge delivery, non-browser fallback, and pass-token settings."`
	Store      StoreConfig      `yaml:"store" json:"store" doc:"Decision StateStore backend (memory, bbolt, or redis)."`
	Feeds      []FeedConfig     `yaml:"feeds" json:"feeds" doc:"Inline, file, or remote HTTP CIDR/JSON reputation lists."`
	WebBotAuth WebBotAuthConfig `yaml:"web_bot_auth" json:"web_bot_auth" doc:"Web Bot Auth (RFC 9421 + Ed25519 JWK directory verification synced off the hot path)."`
	CrowdSec   CrowdSecConfig   `yaml:"crowdsec" json:"crowdsec" doc:"CrowdSec LAPI integration (inbound decision stream and optional outbound alert reporting)."`
	Cloudflare CloudflareConfig `yaml:"cloudflare" json:"cloudflare" doc:"Optional Cloudflare edge exporter pushing high-confidence bans to a Custom IP List (ADR-0009)."`
	Policies   PoliciesConfig   `yaml:"policies" json:"policies" doc:"Named route policy profiles and structured/CEL rules."`
	Behavior   BehaviorConfig   `yaml:"behavior" json:"behavior" doc:"Sharded, memory-bounded behavioral leaky buckets (v0.2)."`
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
	Admin           struct {
		UnixSocket         string     `yaml:"unix_socket" json:"unix_socket" doc:"Optional 0660 Unix domain socket path for admin endpoints."`
		Writable           bool       `yaml:"writable" json:"writable" doc:"Enable POST/DELETE /api/v1/decisions (requires bearer token over TCP)."`
		TokenEnv           string     `yaml:"token_env" json:"token_env" doc:"Environment variable name holding admin bearer token."`
		TokenFile          string     `yaml:"token_file" json:"token_file" doc:"Path to 0600 file holding admin bearer token(s)."`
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

// RouteConfig maps host/path patterns to an upstream origin and policy profile.
type RouteConfig struct {
	Name                string     `yaml:"name" json:"name" doc:"Unique route identifier."`
	Hosts               StringList `yaml:"hosts" json:"hosts" doc:"Host match patterns (or *)."`
	Paths               StringList `yaml:"paths" json:"paths" doc:"Path match patterns (exact or /prefix/*)."`
	Upstream            string     `yaml:"upstream" json:"upstream" doc:"Upstream http(s) origin URL (no userinfo)."`
	Profile             string     `yaml:"profile" json:"profile" doc:"Named policy profile attached to this route."`
	RewriteHost         bool       `yaml:"rewrite_host,omitempty" json:"rewrite_host,omitempty" doc:"Rewrite outbound Host header to the upstream URL host; required for Host-routed platforms (Render, Fly, Cloud Run). Also drops CF-Connecting-IP, CF-Connecting-IPv6 and True-Client-IP, which Cloudflare-fronted upstreams reject (error 1000)."`
	StripRequestHeaders StringList `yaml:"strip_request_headers,omitempty" json:"strip_request_headers,omitempty" doc:"Request header names removed before proxying to this route's upstream (Host is not allowed)."`
}

// IdentityConfig defines trusted proxy boundaries and client metadata extraction.
type IdentityConfig struct {
	TrustedProxies      StringList `yaml:"trusted_proxies" json:"trusted_proxies" doc:"Static CIDRs allowed to supply forwarding/metadata headers."`
	TrustedSecretHeader string     `yaml:"trusted_secret_header" json:"trusted_secret_header" doc:"Optional shared-secret header verified constant-time and stripped upstream."`
	TrustedSecretEnv    string     `yaml:"trusted_secret_env" json:"trusted_secret_env" doc:"Env var name holding expected trusted_secret_header value."`
	TrustedSecretFile   string     `yaml:"trusted_secret_file" json:"trusted_secret_file" doc:"0600 file path holding expected trusted_secret_header value."`
	ProxyProtocol       bool       `yaml:"proxy_protocol" json:"proxy_protocol" doc:"Enable PROXY protocol v2 parsing from trusted proxies."`
	ClientIPHeaders     StringList `yaml:"client_ip_headers" json:"client_ip_headers" doc:"Ordered single-IP headers checked before X-Forwarded-For."`
	CountryHeader       string     `yaml:"country_header" json:"country_header" doc:"Optional trusted ISO country header name."`
	ASNHeader           string     `yaml:"asn_header" json:"asn_header" doc:"Optional trusted ASN header name."`
	JA4Header           string     `yaml:"ja4_header" json:"ja4_header" doc:"Optional trusted JA4 header name (empty by default)."`
	GeoIPASNMMDB        string     `yaml:"geoip_asn_mmdb" json:"geoip_asn_mmdb" doc:"Optional ASN MaxMind MMDB file path."`
	GeoIPCountryMMDB    string     `yaml:"geoip_country_mmdb" json:"geoip_country_mmdb" doc:"Optional Country MaxMind MMDB file path."`
	IPv4PrefixBits      int        `yaml:"ipv4_prefix_bits" json:"ipv4_prefix_bits" doc:"IPv4 subnet aggregation bits (default 24)."`
	IPv6PrefixBits      int        `yaml:"ipv6_prefix_bits" json:"ipv6_prefix_bits" doc:"IPv6 subnet aggregation bits (default 56, max 64)."`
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
	MinSamples          int      `yaml:"min_samples" json:"min_samples" doc:"Minimum in-window samples required before adding load offset [1,512]."`
}

// ChallengeConfig configures challenge delivery and pass tokens.
type ChallengeConfig struct {
	Delivery         string   `yaml:"delivery" json:"delivery" doc:"Challenge delivery mode: inline or redirect."`
	PathPrefix       string   `yaml:"path_prefix" json:"path_prefix" doc:"Internal challenge verification path prefix."`
	DefaultKind      string   `yaml:"default_kind" json:"default_kind" doc:"Default challenge type: pow-sha256 or metarefresh."`
	NonBrowserAction string   `yaml:"non_browser_action" json:"non_browser_action" doc:"Action for non-browser clients: allow, json_429, or json_403."`
	ChallengeTTL     Duration `yaml:"challenge_ttl" json:"challenge_ttl" doc:"Validity window for issued challenge nonces."`
	TemplatesDir     string   `yaml:"templates_dir" json:"templates_dir" doc:"Optional directory for custom HTML challenge templates."`
	Token            struct {
		CookieName           string     `yaml:"cookie_name" json:"cookie_name" doc:"Pass-token cookie name."`
		TTL                  Duration   `yaml:"ttl" json:"ttl" doc:"Pass-token cookie lifetime."`
		BindFields           StringList `yaml:"bind_fields" json:"bind_fields" doc:"Client dimensions hashed into token binding (ja4, asn, ua, ip_prefix)."`
		RequireStrongBinding bool       `yaml:"require_strong_binding" json:"require_strong_binding" doc:"Fail startup if effective binding degrades to UA-only."`
		SigningKeysFile      string     `yaml:"signing_keys_file" json:"signing_keys_file" doc:"Path to 0600 keys.json holding 256-bit HS256 keys."`
	} `yaml:"token" json:"token" doc:"Stateless HS256 pass-token cookie configuration."`
}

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
	Preset             string     `yaml:"preset" json:"preset" doc:"Built-in verified-crawler feed preset (googlebot, bingbot, applebot, openai-searchbot default to kind: safelist & 12h refresh; openai-gptbot and openai-chatgpt-user require explicit kind)."`
	Type               string     `yaml:"type" json:"type" doc:"Feed source type: inline, file, or http."`
	Kind               string     `yaml:"kind" json:"kind" doc:"Feed kind: safelist (short-circuits ahead of policies/behavior), blocklist, challengelist, or datacenter."`
	Path               string     `yaml:"path" json:"path" doc:"File path for file-backed feeds."`
	URL                string     `yaml:"url" json:"url" doc:"HTTPS URL for remote http feeds (http:// requires allow_insecure_http)."`
	Format             string     `yaml:"format" json:"format" doc:"Payload format for file/http feeds: cidr (default) or json."`
	RefreshInterval    Duration   `yaml:"refresh_interval" json:"refresh_interval" doc:"Poll interval for remote http feeds (default 1h, or 12h for presets; range [1m,24h])."`
	AllowInsecureHTTP  bool       `yaml:"allow_insecure_http" json:"allow_insecure_http" doc:"Allow plaintext http:// URLs for local/LAN remote feeds."`
	CIDRs              StringList `yaml:"cidrs" json:"cidrs" doc:"Inline CIDR entries."`
	ImpersonationCheck string     `yaml:"impersonation_check,omitempty" json:"impersonation_check,omitempty" doc:"Crawler User-Agent impersonation check for built-in feed presets: score (default for safelist presets) or off."`
	ImpersonationScore int        `yaml:"impersonation_score,omitempty" json:"impersonation_score,omitzero" doc:"Score delta added when a request claims this preset crawler's User-Agent from an IP outside its loaded feed (default 50; range [1,100])."`
}

// WebBotAuthConfig configures RFC 9421 HTTP Message Signature verification against trusted Ed25519 JWK directories.
type WebBotAuthConfig struct {
	Enabled         bool                        `yaml:"enabled" json:"enabled" doc:"Enable Web Bot Auth signature verification (default false)."`
	MaxClockSkew    Duration                    `yaml:"max_clock_skew" json:"max_clock_skew" doc:"Allowed clock skew on created/expires timestamps [0s,5m] (default 60s)."`
	MaxSignatureAge Duration                    `yaml:"max_signature_age" json:"max_signature_age" doc:"Maximum expires-created validity window [10s,1h] (default 10m)."`
	Directories     []WebBotAuthDirectoryConfig `yaml:"directories" json:"directories" doc:"Explicitly trusted bot Ed25519 JWK directories synced off the hot path."`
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

// CrowdSecConfig configures bidirectional CrowdSec LAPI integration (inbound decision stream and outbound alerts).
type CrowdSecConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled" doc:"Enable CrowdSec LAPI decision-stream polling (default false)."`
	LAPIURL           string   `yaml:"lapi_url" json:"lapi_url" doc:"Base URL of the CrowdSec Local API (https:// required unless allow_insecure_http is true)."`
	APIKeyEnv         string   `yaml:"api_key_env" json:"api_key_env" doc:"Environment variable holding the CrowdSec bouncer X-Api-Key (mutually exclusive with api_key_file)."`
	APIKeyFile        string   `yaml:"api_key_file" json:"api_key_file" doc:"Path to file holding the CrowdSec bouncer X-Api-Key (mutually exclusive with api_key_env)."`
	PollInterval      Duration `yaml:"poll_interval" json:"poll_interval" doc:"Decision stream poll interval [5s,5m] (default 10s)."`
	AllowInsecureHTTP bool     `yaml:"allow_insecure_http" json:"allow_insecure_http" doc:"Allow plaintext http:// LAPI URLs for loopback/LAN deployments."`
	PushAlerts        bool     `yaml:"push_alerts" json:"push_alerts" doc:"Push high-confidence challenge-abuse alerts to CrowdSec LAPI POST /v1/alerts (default false)."`
	MachineID         string   `yaml:"machine_id" json:"machine_id" doc:"CrowdSec watcher machine_id for POST /v1/watchers/login (required when push_alerts is true)."`
	PasswordEnv       string   `yaml:"password_env" json:"password_env" doc:"Environment variable holding the CrowdSec watcher password (mutually exclusive with password_file)."`
	PasswordFile      string   `yaml:"password_file" json:"password_file" doc:"Path to file holding the CrowdSec watcher password (mutually exclusive with password_env)."`
	AlertThreshold    int      `yaml:"alert_threshold" json:"alert_threshold" doc:"Minimum challenge.failed events per IP within alert_window before pushing an alert [1,1000] (default 5)."`
	AlertWindow       Duration `yaml:"alert_window" json:"alert_window" doc:"Window for counting challenge.failed events and deduplicating outbound alerts [10s,1h] (default 5m)."`
	AlertDecisionTTL  Duration `yaml:"alert_decision_ttl" json:"alert_decision_ttl" doc:"Ban decision duration attached to pushed CrowdSec alerts [1m,24h] (default 1h)."`
}

// CloudflareConfig configures the optional Cloudflare edge exporter (ADR-0009).
type CloudflareConfig struct {
	Enabled           bool                        `yaml:"enabled" json:"enabled" doc:"Enable the Cloudflare edge exporter (default false)."`
	DryRun            bool                        `yaml:"dry_run" json:"dry_run" doc:"Log and meter Cloudflare writes without mutating the Cloudflare API (default true)."`
	WriterEnabled     bool                        `yaml:"writer_enabled" json:"writer_enabled" doc:"Single-writer HA ownership flag: allow this node to write Cloudflare resources (default true; set false on standby replicas)."`
	APIBaseURL        string                      `yaml:"api_base_url" json:"api_base_url" doc:"Cloudflare API v4 base URL (defaults to https://api.cloudflare.com/client/v4)."`
	AllowInsecureHTTP bool                        `yaml:"allow_insecure_http" json:"allow_insecure_http" doc:"Allow plaintext http:// api_base_url for local test harnesses."`
	APITokenEnv       string                      `yaml:"api_token_env" json:"api_token_env" doc:"Environment variable holding a minimally scoped Cloudflare API Bearer token (mutually exclusive with api_token_file)."`
	APITokenFile      string                      `yaml:"api_token_file" json:"api_token_file" doc:"Path to file holding a minimally scoped Cloudflare API Bearer token (mutually exclusive with api_token_env)."`
	AccountID         string                      `yaml:"account_id" json:"account_id" doc:"Cloudflare Account ID owning the target Custom IP List."`
	ListID            string                      `yaml:"list_id" json:"list_id" doc:"Pre-created Cloudflare Custom IP List ID managed by Aegis."`
	MaxItems          int                         `yaml:"max_items" json:"max_items" doc:"Plan-aware cap on synced Custom IP List items [1,10000] (default 1000)."`
	ItemTTL           Duration                    `yaml:"item_ttl" json:"item_ttl" doc:"Local TTL for automated token.replayed IP/prefix entries [1m,24h] (default 1h)."`
	ReconcileInterval Duration                    `yaml:"reconcile_interval" json:"reconcile_interval" doc:"Background reconciliation interval [5s,10m] (default 30s)."`
	ASNRule           CloudflareASNRuleConfig     `yaml:"asn_rule" json:"asn_rule" doc:"Optional single Aegis-owned Cloudflare Custom WAF rule updated from manual ASN bans."`
	UnderAttack       CloudflareUnderAttackConfig `yaml:"under_attack" json:"under_attack" doc:"Optional hysteresis-gated Cloudflare Under Attack security-level trigger."`
}

// CloudflareASNRuleConfig targets one pre-created Aegis-owned Custom WAF rule for manual ASN bans (ADR-0009).
type CloudflareASNRuleConfig struct {
	Enabled   bool   `yaml:"enabled" json:"enabled" doc:"Enable syncing manual ASN bans to a single designated Cloudflare Custom WAF rule (default false)."`
	ZoneID    string `yaml:"zone_id" json:"zone_id" doc:"Cloudflare Zone ID owning the Custom WAF ruleset."`
	RulesetID string `yaml:"ruleset_id" json:"ruleset_id" doc:"Cloudflare Custom WAF ruleset ID."`
	RuleID    string `yaml:"rule_id" json:"rule_id" doc:"Pre-created Aegis-owned rule ID inside ruleset_id."`
	Action    string `yaml:"action" json:"action" doc:"Cloudflare rule action: managed_challenge (default), js_challenge, or block."`
	MaxASNs   int    `yaml:"max_asns" json:"max_asns" doc:"Maximum manual banned ASNs included in the rule expression [1,200] (default 50)."`
}

// CloudflareUnderAttackConfig configures hysteresis-gated Under Attack toggling on high-confidence abuse spikes (ADR-0009).
type CloudflareUnderAttackConfig struct {
	Enabled               bool     `yaml:"enabled" json:"enabled" doc:"Enable hysteresis-gated Under Attack security-level toggling (default false)."`
	ZoneID                string   `yaml:"zone_id" json:"zone_id" doc:"Cloudflare Zone ID whose security_level setting is managed."`
	EnableThreshold       int      `yaml:"enable_threshold" json:"enable_threshold" doc:"High-confidence abuse events within window to enable under_attack [1,100000] (default 200)."`
	DisableThreshold      int      `yaml:"disable_threshold" json:"disable_threshold" doc:"Event count at or below which baseline_security_level is restored after min_hold (< enable_threshold; default 40)."`
	Window                Duration `yaml:"window" json:"window" doc:"Sliding observation window for Under Attack hysteresis [10s,30m] (default 1m)."`
	MinHold               Duration `yaml:"min_hold" json:"min_hold" doc:"Minimum time to remain in under_attack before restoring baseline [1m,24h] (default 15m)."`
	BaselineSecurityLevel string   `yaml:"baseline_security_level" json:"baseline_security_level" doc:"Security level restored after an attack subsides: off, essentially_off, low, medium, or high (default high)."`
}

// PoliciesConfig maps named profiles to enforcement rules and optional Anubis botPolicies.yaml imports.
type PoliciesConfig struct {
	AnubisImports StringList               `yaml:"anubis_imports" json:"anubis_imports" doc:"Optional paths to Anubis botPolicies.yaml files imported into the default policy profile."`
	Profiles      map[string]ProfileConfig `yaml:"profiles" json:"profiles" doc:"Named policy profiles referenced by routes."`
}

// ProfileConfig groups enforcement mode, optional built-in presets, and ordered rules for a route profile.
type ProfileConfig struct {
	Enforcement string       `yaml:"enforcement" json:"enforcement" doc:"Profile enforcement override: enforce or shadow."`
	Presets     StringList   `yaml:"presets" json:"presets" doc:"Optional built-in starter policy presets expanded after explicit rules (public-discovery, link-previews, common-probes, ai-scrapers)."`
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
	Name        string   `yaml:"name" json:"name" doc:"Unique tag-safe bucket name (tag behavior:<name>)."`
	Scope       string   `yaml:"scope" json:"scope" doc:"Aggregation key: ip, prefix, asn, ja4, or ip+ja4."`
	Event       string   `yaml:"event" json:"event" doc:"Optional event counted: challenge.failed, challenge.abandoned, or token.replayed."`
	MatchStatus []int    `yaml:"match_status" json:"match_status" doc:"Optional origin HTTP statuses counted (exclusive with event; proxy mode only)."`
	Window      Duration `yaml:"window" json:"window" doc:"Leak window: limit events drain per window."`
	Limit       int      `yaml:"limit" json:"limit" doc:"Events per window tolerated before the bucket trips (0 allowed for token.replayed to trip on first replay)."`
	ScoreDelta  int      `yaml:"score_delta" json:"score_delta" doc:"Score added while the bucket is tripped."`
	BypassPass  bool     `yaml:"bypass_pass" json:"bypass_pass" doc:"When true, a tripped bucket overrides valid aegis_pass cookies (closes solve-once, scrape-fast)."`
	BanTTL      Duration `yaml:"ban_ttl" json:"ban_ttl" doc:"Optional automated ban TTL persisted asynchronously to StateStore (scope ip on token.replayed or challenge.failed only; ADR-0002)."`
}

// MarshalYAML serializes cfg to canonical YAML accepted by Decode.
func MarshalYAML(cfg Config) ([]byte, error) {
	return yaml.Marshal(cfg)
}

// Default returns a Config populated with Aegis v0.1 defaults.
func Default() Config {
	var c Config
	c.Version = 1
	c.Server.Listen, c.Server.AdminListen = ":8080", "127.0.0.1:9090"
	c.Server.Mode, c.Server.Enforcement, c.Server.LogFormat = "proxy", "enforce", "json"
	c.Server.ShutdownTimeout = Duration(15 * time.Second)
	c.Server.WatchInterval = Duration(5 * time.Second)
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
	c.Challenge.Token.CookieName, c.Challenge.Token.TTL = "aegis_pass", Duration(24*time.Hour)
	c.Challenge.Token.BindFields = StringList{"ja4", "asn", "ua"}
	c.Store.Backend = "memory"
	c.Store.Redis.KeyPrefix = "aegis"
	c.Store.Redis.DialTimeout = Duration(3 * time.Second)
	c.Store.Redis.IOTimeout = Duration(3 * time.Second)
	c.Store.Redis.SyncInterval = Duration(30 * time.Second)
	c.Behavior.MaxEntries = 250_000
	c.Behavior.ReplayThreshold = 3
	c.Behavior.ReplayWindow = Duration(5 * time.Minute)
	c.WebBotAuth.MaxClockSkew = Duration(time.Minute)
	c.WebBotAuth.MaxSignatureAge = Duration(10 * time.Minute)
	c.CrowdSec.PollInterval = Duration(10 * time.Second)
	c.CrowdSec.AlertThreshold = 5
	c.CrowdSec.AlertWindow = Duration(5 * time.Minute)
	c.CrowdSec.AlertDecisionTTL = Duration(time.Hour)
	c.Cloudflare.DryRun = true
	c.Cloudflare.WriterEnabled = true
	c.Cloudflare.MaxItems = 1000
	c.Cloudflare.ItemTTL = Duration(time.Hour)
	c.Cloudflare.ReconcileInterval = Duration(30 * time.Second)
	c.Cloudflare.ASNRule.Action = "managed_challenge"
	c.Cloudflare.ASNRule.MaxASNs = 50
	c.Cloudflare.UnderAttack.EnableThreshold = 200
	c.Cloudflare.UnderAttack.DisableThreshold = 40
	c.Cloudflare.UnderAttack.Window = Duration(time.Minute)
	c.Cloudflare.UnderAttack.MinHold = Duration(15 * time.Minute)
	c.Cloudflare.UnderAttack.BaselineSecurityLevel = "high"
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
	cfg := Default()
	cfg.Version = 0 // require explicit `version: 1` in YAML
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, errors.New("decode config: empty YAML document")
		}
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureSingleYAMLDoc(dec); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	return cfg, nil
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
		routes = append(routes, engine.Route{Name: rt.Name, Hosts: rt.Hosts, Paths: rt.Paths, Upstream: rt.Upstream, Profile: rt.Profile, RewriteHost: rt.RewriteHost, StripRequestHeaders: rt.StripRequestHeaders})
	}
	baseURL, _ := ValidateChallengeBaseURL(c.Server.ForwardAuth.ChallengeBaseURL)
	return engine.RuntimeSnapshot{
		Enforcement: engine.Mode(c.Server.Enforcement), Routes: routes, Scoring: c.scoringPolicy(),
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
		{"server.proxy.dial_timeout", prev.Server.Proxy.DialTimeout != next.Server.Proxy.DialTimeout},
		{"server.proxy.response_header_timeout", prev.Server.Proxy.ResponseHeaderTimeout != next.Server.Proxy.ResponseHeaderTimeout},
		{"store.backend", prev.Store.Backend != next.Store.Backend},
		{"store.path", prev.Store.Path != next.Store.Path},
		{"store.redis", prev.Store.Redis != next.Store.Redis},
	}
	for _, c := range checks {
		if c.diff {
			changed = append(changed, c.name)
		}
	}
	return changed
}
