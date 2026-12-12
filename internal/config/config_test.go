package config_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const validMinimalYAML = `version: 1
server:
  proxy:
    routes:
      - name: "default"
        hosts: ["*"]
        paths: ["/*"]
        upstream: "http://127.0.0.1:3000"
`

func TestDecodeValidAndDefaults(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader(validMinimalYAML))
	if err != nil {
		t.Fatalf("Decode valid minimal config: %v", err)
	}
	if cfg.Server.Listen != ":8080" || cfg.Server.AdminListen != "127.0.0.1:9090" {
		t.Fatalf("unexpected default listeners: %+v", cfg.Server)
	}
	if cfg.Server.ShutdownTimeout.Duration() != 15*time.Second {
		t.Fatalf("default shutdown_timeout = %v, want 15s", cfg.Server.ShutdownTimeout.Duration())
	}
	if cfg.Server.Proxy.DialTimeout.Duration() != 5*time.Second || cfg.Server.Proxy.ResponseHeaderTimeout.Duration() != 30*time.Second {
		t.Fatalf("unexpected default proxy timeouts: %+v", cfg.Server.Proxy)
	}
	if cfg.Server.Enforcement != "enforce" || cfg.Server.LogFormat != "json" {
		t.Fatalf("unexpected server defaults: %+v", cfg.Server)
	}
	if _, err := config.Decode(strings.NewReader(validMinimalYAML + "---\n")); err != nil {
		t.Fatalf("Decode with harmless trailing document separator failed: %v", err)
	}
}

func TestLoadMissingFileFails(t *testing.T) {
	if _, err := config.Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error loading nonexistent config file")
	}
}

func TestDecodeRejectsInvalidConfigs(t *testing.T) {
	tests := []decodeRejectCase{
		{name: "empty YAML document", yaml: "", wantErr: "empty YAML document"},
		{name: "missing version", yaml: strings.Replace(validMinimalYAML, "version: 1\n", "", 1), wantErr: "unsupported version 0"},
		{name: "unsupported version", yaml: strings.Replace(validMinimalYAML, "version: 1", "version: 2", 1), wantErr: "unsupported version 2"},
		{name: "unknown top-level key", yaml: validMinimalYAML + "\nbogus: 1\n", wantErr: "field bogus not found"},
		{name: "unknown nested key", yaml: "version: 1\nserver:\n  bogus_nested: true\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "field bogus_nested not found"},
		{name: "unknown key in waf section", yaml: validMinimalYAML + "\nwaf:\n  coraza:\n    enabled: true\n", wantErr: "field coraza not found"},
		{name: "multi-document YAML", yaml: validMinimalYAML + "\n---\nversion: 1\n", wantErr: "multiple YAML documents"},
		{name: "multi-document YAML after empty separator", yaml: validMinimalYAML + "\n---\n---\nbogus: 1\n", wantErr: "multiple YAML documents"},
		{name: "trailing YAML parse error", yaml: validMinimalYAML + "\n---\n: bad: [yaml\n", wantErr: "trailing YAML error"},
		{name: "non-string duration", yaml: "version: 1\nserver:\n  shutdown_timeout: 15\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "duration must be a string"},
		{name: "invalid duration string", yaml: "version: 1\nserver:\n  shutdown_timeout: \"nope\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "invalid duration"},
		{name: "empty server.listen", yaml: "version: 1\nserver:\n  listen: \"\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "invalid server.listen"},
		{name: "malformed server.listen", yaml: "version: 1\nserver:\n  listen: \"8080\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "invalid server.listen"},
		{name: "invalid server.mode", yaml: "version: 1\nserver:\n  mode: \"grpc\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "invalid server.mode"},
		{name: "forward-auth without trusted_proxies rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\nidentity:\n  trusted_proxies: []\n", wantErr: "requires non-empty identity.trusted_proxies"},
		{name: "forward-auth with server.tls.enabled rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  tls:\n    enabled: true\n    cert_file: /tmp/c.pem\n    key_file: /tmp/k.pem\n", wantErr: "server.tls.enabled cannot be combined"},
		{name: "forward-auth challenge_base_url requires signing keys", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  forward_auth:\n    challenge_base_url: \"https://auth.example.com\"\n", wantErr: "signing_keys_file is required"},
		{name: "forward-auth invalid auth_path rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  forward_auth:\n    auth_path: \"no-slash\"\n", wantErr: "invalid server.forward_auth.auth_path"},
		{name: "forward-auth double-slash auth_path rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  forward_auth:\n    auth_path: \"/_aegis//auth\"\n", wantErr: "must be canonical"},
		{name: "forward-auth dot-segment auth_path rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  forward_auth:\n    auth_path: \"/_aegis/./auth\"\n", wantErr: "must be canonical"},
		{name: "forward-auth escaped auth_path rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  forward_auth:\n    auth_path: \"/a%20b\"\n", wantErr: "must be canonical"},
		{name: "forward-auth semicolon auth_path rejected", yaml: "version: 1\nserver:\n  mode: \"forward-auth\"\n  forward_auth:\n    auth_path: \"/a;b\"\n", wantErr: "must be canonical"},
		{name: "both mode without routes rejected", yaml: "version: 1\nserver:\n  mode: \"both\"\n", wantErr: "requires at least one route"},
		{name: "invalid server.enforcement", yaml: "version: 1\nserver:\n  enforcement: \"block\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "invalid server.enforcement"},
		{name: "invalid server.log_format", yaml: "version: 1\nserver:\n  log_format: \"xml\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "invalid server.log_format"},
		{name: "negative drain_delay", yaml: "version: 1\nserver:\n  drain_delay: \"-1s\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "server timeouts must be positive"},
		{name: "zero dial_timeout", yaml: "version: 1\nserver:\n  proxy:\n    dial_timeout: \"0s\"\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "server timeouts must be positive"},
		{name: "non-loopback admin_listen", yaml: "version: 1\nserver:\n  admin_listen: \"0.0.0.0:9090\"\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "loopback address"},
		{name: "both admin token_env and token_file", yaml: "version: 1\nserver:\n  admin:\n    token_env: A\n    token_file: /tmp/t\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "both token_env and token_file"},
		{name: "writable TCP admin without token even with unix_socket", yaml: "version: 1\nserver:\n  admin:\n    writable: true\n    unix_socket: /tmp/a.sock\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "requires token_env or token_file"},
		{name: "zero max_recent_events", yaml: "version: 1\nserver:\n  admin:\n    max_recent_events: 0\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "max_recent_events must be positive"},
		{name: "tls enabled without cert/key", yaml: "version: 1\nserver:\n  tls:\n    enabled: true\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n", wantErr: "requires cert_file and key_file"},
		{name: "missing routes", yaml: "version: 1\nserver:\n  mode: proxy\n", wantErr: "requires at least one route"},
		{name: "empty route name", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: \"\"\n        upstream: http://127.0.0.1:3000\n", wantErr: "route name is required"},
		{name: "duplicate route names", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: dup\n        upstream: http://127.0.0.1:3000\n      - name: dup\n        upstream: http://127.0.0.1:3001\n", wantErr: "duplicate route name"},
		{name: "unknown route profile", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n        profile: missing\n", wantErr: "unknown profile"},
		{name: "invalid strip_request_headers name", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n        strip_request_headers: [\"Bad Header\"]\n", wantErr: "invalid strip_request_headers name"},
		{name: "strip_request_headers Host", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        upstream: http://127.0.0.1:3000\n        strip_request_headers: [host]\n", wantErr: "cannot strip the Host header"},
		{name: "upstream with userinfo", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        upstream: http://user:s3cr3t@127.0.0.1:3000\n", wantErr: "userinfo"},
		{name: "wildcard subdomain host rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        hosts: [\"*.example.com\"]\n        upstream: http://127.0.0.1:3000\n", wantErr: "unsupported host pattern"},
		{name: "host with scheme rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        hosts: [\"https://example.com\"]\n        upstream: http://127.0.0.1:3000\n", wantErr: "unsupported host pattern"},
		{name: "host with port rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        hosts: [\"api.example.com:8443\"]\n        upstream: http://127.0.0.1:3000\n", wantErr: "unsupported host pattern"},
		{name: "null item in hosts rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        hosts: [~]\n        upstream: http://127.0.0.1:3000\n", wantErr: "must be a string"},
		{name: "null item in paths rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        paths:\n          -\n        upstream: http://127.0.0.1:3000\n", wantErr: "must be a string"},
		{name: "path without leading slash rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        paths: [\"api/*\"]\n        upstream: http://127.0.0.1:3000\n", wantErr: "unsupported path pattern"},
		{name: "path with mid-segment glob rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        paths: [\"/api*\"]\n        upstream: http://127.0.0.1:3000\n", wantErr: "unsupported path pattern"},
		{name: "path with double-star rejected", yaml: "version: 1\nserver:\n  proxy:\n    routes:\n      - name: d\n        paths: [\"/api/**\"]\n        upstream: http://127.0.0.1:3000\n", wantErr: "unsupported path pattern"},
		{name: "invalid profile enforcement", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      enforcement: invalid\n", wantErr: "invalid policies.profiles.enforcement"},
		{name: "empty rule id", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - action: allow\n", wantErr: "rule with empty id"},
		{name: "duplicate rule id", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          action: allow\n        - id: r1\n          action: allow\n", wantErr: "duplicate rule id"},
		{name: "invalid rule action", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          action: tarpit\n", wantErr: "invalid policies.rule.action"},
		{name: "mode on weight rule", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          weight: 5\n          mode: shadow\n", wantErr: "mode requires action allow or deny"},
		{name: "mode on skip_challenge rule", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          action: skip_challenge\n          mode: enforce\n", wantErr: "mode requires action allow or deny"},
	}
	assertDecodeRejects(t, tests)
}

func TestDecodeRejectsInvalidV01Sections(t *testing.T) {
	tests := []decodeRejectCase{
		{name: "invalid trusted_proxies CIDR", yaml: validMinimalYAML + "identity:\n  trusted_proxies: [\"not-a-cidr\"]\n", wantErr: "invalid identity.trusted_proxies CIDR"},
		{name: "ipv6_prefix_bits above 64 rejected", yaml: validMinimalYAML + "identity:\n  ipv6_prefix_bits: 128\n", wantErr: "ipv6_prefix_bits"},
		{name: "identity both secret env and file", yaml: validMinimalYAML + "identity:\n  trusted_secret_env: A\n  trusted_secret_file: /tmp/s\n", wantErr: "both trusted_secret_env and trusted_secret_file"},
		{name: "identity trusted_secret_header without secret", yaml: validMinimalYAML + "identity:\n  trusted_secret_header: X-Origin-Secret\n", wantErr: "must be configured together"},
		{name: "identity trusted_secret_env without header", yaml: validMinimalYAML + "identity:\n  trusted_secret_env: ORIGIN_SECRET\n", wantErr: "must be configured together"},
		{name: "identity empty client_ip_headers entry", yaml: validMinimalYAML + "identity:\n  client_ip_headers: [\"\"]\n", wantErr: "must not contain empty header names"},
		{name: "identity proxy_protocol with empty trusted_proxies", yaml: validMinimalYAML + "identity:\n  proxy_protocol: true\n  trusted_proxies: []\n", wantErr: "requires non-empty identity.trusted_proxies"},
		{name: "out-of-order scoring thresholds", yaml: validMinimalYAML + "scoring:\n  thresholds:\n    metarefresh: 50\n    pow: 40\n    deny: 90\n", wantErr: "scoring.thresholds"},
		{name: "invalid pow_difficulty range", yaml: validMinimalYAML + "scoring:\n  pow_difficulty:\n    min: 24\n    max: 16\n", wantErr: "scoring.pow_difficulty"},
		{name: "invalid challenge delivery", yaml: validMinimalYAML + "challenge:\n  delivery: popup\n", wantErr: "invalid challenge.delivery"},
		{name: "redirect delivery requires challenge_base_url", yaml: validMinimalYAML + "challenge:\n  delivery: redirect\n", wantErr: "requires server.forward_auth.challenge_base_url"},
		{name: "empty challenge bind_fields", yaml: validMinimalYAML + "challenge:\n  token:\n    bind_fields: []\n", wantErr: "must list at least one field"},
		{name: "invalid challenge bind_field", yaml: validMinimalYAML + "challenge:\n  token:\n    bind_fields: [\"ja4\", \"bogus\"]\n", wantErr: "invalid challenge.token.bind_fields"},
		{name: "nul byte in templates_dir", yaml: validMinimalYAML + "challenge:\n  templates_dir: \"/tmp/bad\\0dir\"\n", wantErr: "templates_dir"},
		{name: "rule paths null item rejected", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          paths: [~]\n          action: allow\n", wantErr: "must be a string"},
		{name: "rule methods non-string rejected", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          methods: [1]\n          action: allow\n", wantErr: "must be a string"},
		{name: "rule unquoted !tag rejected", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          tags: [!feed:blocklist ]\n          action: allow\n", wantErr: "must be a string"},
		{name: "rule bare ! tag rejected", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          tags: [\"!\"]\n          action: allow\n", wantErr: "empty or bare '!' matcher"},
		{name: "rule asn null item rejected", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          asn: [~]\n          action: allow\n", wantErr: "must be a uint32"},
		{name: "rule asn non-int item rejected", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: r1\n          asn: [\"13335\"]\n          action: allow\n", wantErr: "must be a uint32"},
		{name: "invalid store backend", yaml: validMinimalYAML + "store:\n  backend: sqlite\n", wantErr: "invalid store.backend"},
		{name: "bbolt without path", yaml: validMinimalYAML + "store:\n  backend: bbolt\n", wantErr: "store.path is required"},
		{name: "feed with invalid kind", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: magic\n", wantErr: "invalid feeds.kind"},
		{name: "feed with invalid CIDR", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: blocklist\n    cidrs: [\"999.0.0.1/24\"]\n", wantErr: "invalid IP or CIDR"},
		{name: "feed with duplicate name", yaml: validMinimalYAML + "feeds:\n  - name: dup\n    type: inline\n    kind: blocklist\n  - name: dup\n    type: inline\n    kind: safelist\n", wantErr: "missing or duplicate feed name"},
		{name: "feed with broad v4 prefix rejected", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: blocklist\n    cidrs: [\"10.0.0.0/7\"]\n", wantErr: "prefix too broad"},
		{name: "feed with broad v6 prefix rejected", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: blocklist\n    cidrs: [\"2001::/15\"]\n", wantErr: "prefix too broad"},
		{name: "feed with broad v4-in-v6 prefix rejected", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: blocklist\n    cidrs: [\"::ffff:0:0/103\"]\n", wantErr: "prefix too broad"},
		{name: "inline feed with path rejected", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: blocklist\n    path: /tmp/list.txt\n", wantErr: "path only for type file"},
		{name: "file feed with cidrs rejected", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: file\n    kind: blocklist\n    path: /tmp/list.txt\n    cidrs: [\"203.0.113.0/24\"]\n", wantErr: "path only for type file"},
		{name: "file feed without path rejected", yaml: validMinimalYAML + "feeds:\n  - name: f1\n    type: file\n    kind: blocklist\n", wantErr: "path only for type file"},
		{name: "zero metarefresh threshold rejected", yaml: validMinimalYAML + "scoring:\n  thresholds:\n    metarefresh: 0\n    pow: 40\n    deny: 90\n", wantErr: "scoring.thresholds"},
		{name: "challengelist feed without signing keys fails closed", yaml: validMinimalYAML + challengelistFeedYAML, wantErr: "signing_keys_file is required"},
		{name: "datacenter feed reaching challenge tier without signing keys fails closed", yaml: validMinimalYAML + "scoring:\n  thresholds:\n    metarefresh: 15\n    pow: 40\n    deny: 90\nfeeds:\n  - name: dc\n    type: inline\n    kind: datacenter\n    cidrs: [\"192.0.2.0/24\"]\n", wantErr: "signing_keys_file is required"},
		{name: "per-profile weights reaching challenge tier without signing keys fail closed", yaml: validMinimalYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - {id: a, weight: 12}\n        - {id: b, weight: 8}\n", wantErr: "signing_keys_file is required"},
		{name: "challenge path_prefix with trailing slash rejected", yaml: validMinimalYAML + "challenge:\n  path_prefix: /aegis/\n", wantErr: "challenge.path_prefix"},
		{name: "relative challenge path_prefix rejected", yaml: validMinimalYAML + "challenge:\n  path_prefix: aegis\n", wantErr: "challenge.path_prefix"},
	}
	assertDecodeRejects(t, tests)

	// Valid inline and file feeds (safelist/blocklist/datacenter) decode cleanly.
	if _, err := config.Decode(strings.NewReader(validMinimalYAML + "feeds:\n  - name: f1\n    type: inline\n    kind: blocklist\n    cidrs: [\"203.0.113.0/24\", \"198.51.100.77\"]\n  - name: f2\n    type: file\n    kind: safelist\n    path: /etc/aegis/safelist.txt\n")); err != nil {
		t.Fatalf("valid inline/file feeds rejected: %v", err)
	}
	// Challenge-capable feeds are accepted once a signing key exists; weights split across profiles never sum.
	withKeys := validMinimalYAML + "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n" + challengelistFeedYAML
	if _, err := config.Decode(strings.NewReader(withKeys)); err != nil {
		t.Fatalf("challengelist feed with signing keys rejected: %v", err)
	}
	split := validMinimalYAML + "policies:\n  profiles:\n    a:\n      rules: [{id: a, weight: 12}]\n    b:\n      rules: [{id: b, weight: 12}]\n"
	if _, err := config.Decode(strings.NewReader(split)); err != nil {
		t.Fatalf("per-profile weights below metarefresh rejected: %v", err)
	}
}

const challengelistFeedYAML = "feeds:\n  - name: f1\n    type: inline\n    kind: challengelist\n    cidrs: [\"203.0.113.0/24\"]\n"

type decodeRejectCase struct {
	name    string
	yaml    string
	wantErr string
}

func assertDecodeRejects(t *testing.T, tests []decodeRejectCase) {
	t.Helper()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Decode(strings.NewReader(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q for %s, got nil", tc.wantErr, tc.name)
			}
			if cfg.Version != 0 {
				t.Fatalf("Decode returned non-zero Config on error: %+v", cfg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error leaked upstream secret: %v", err)
			}
		})
	}
}

func TestValidateLoopbackAddr(t *testing.T) {
	for _, valid := range []string{"127.0.0.1:9090", "127.0.0.1:0", "[::1]:9090", "localhost:9090", "[::ffff:127.0.0.1]:9090"} {
		if err := config.ValidateLoopbackAddr(valid); err != nil {
			t.Fatalf("ValidateLoopbackAddr(%q) failed: %v", valid, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:9090", "[::]:9090", "192.0.2.1:9090", ":9090", "not-an-addr"} {
		if err := config.ValidateLoopbackAddr(bad); err == nil {
			t.Fatalf("ValidateLoopbackAddr(%q) succeeded, want error", bad)
		}
	}
}

func TestParseUpstreamURL(t *testing.T) {
	u, err := config.ParseUpstreamURL("api", "https://origin.example.com:8443/base")
	if err != nil || u.Hostname() != "origin.example.com" {
		t.Fatalf("ParseUpstreamURL valid failed: %v, %v", u, err)
	}
	for _, bad := range []string{
		"http://user:s3cr3t@127.0.0.1:3000",
		"http://user:s3cr3t@[::1",
		"ftp://user:s3cr3t@127.0.0.1:3000",
		"http:opaque-s3cr3t",
		"/relative/only",
	} {
		_, err := config.ParseUpstreamURL("api", bad)
		if err == nil {
			t.Fatalf("ParseUpstreamURL(%q) succeeded, want error", bad)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("ParseUpstreamURL(%q) leaked secret: %v", bad, err)
		}
	}
}

func TestDecodeAcceptsPolicyRulesAndPropagatesProfile(t *testing.T) {
	yml := `version: 1
server:
  proxy:
    routes:
      - name: web
        upstream: "http://127.0.0.1:3000"
        profile: web
      - name: plain
        upstream: "http://127.0.0.1:3001"
        profile: default
challenge:
  token:
    signing_keys_file: /etc/aegis/keys.json
policies:
  profiles:
    web:
      enforcement: shadow
      rules:
        - id: deny-admin
          paths: ["/admin/*"]
          action: deny
          mode: enforce
        - id: dc-weight
          tags: ["feed:datacenter", "!feed:safelist"]
          cel: 'req.ua.startsWith("curl/")'
          weight: 30
`
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("Decode deny/cel/weight rules: %v", err)
	}
	// An explicit "default" profile is valid even when only custom profiles are configured (built-in default).
	if routes := cfg.ToRuntimeSnapshot().Routes; len(routes) != 2 || routes[0].Profile != "web" || routes[1].Profile != "default" {
		t.Fatalf("snapshot routes = %+v, want profiles \"web\" and \"default\"", routes)
	}
}

func TestDiffRestartRequiredAndSnapshotEnforcement(t *testing.T) {
	prev := config.Default()
	next := config.Default()
	next.Server.Enforcement = "shadow"
	if snap := next.ToRuntimeSnapshot(); snap.Enforcement != "shadow" {
		t.Fatalf("snapshot enforcement = %q, want shadow", snap.Enforcement)
	}
	if diff := config.DiffRestartRequired(prev, next); len(diff) != 0 {
		t.Fatalf("expected no restart-only diff for enforcement change, got %v", diff)
	}
	next.Server.Listen = ":8443"
	next.Server.AdminListen = "127.0.0.1:9091"
	next.Server.Admin.UnixSocket = "/run/aegis/admin.sock"
	next.Server.Admin.MaxRecentEvents = 50
	next.Store.Backend = "bbolt"
	diff := config.DiffRestartRequired(prev, next)
	want := []string{"server.listen", "server.admin_listen", "server.admin.unix_socket", "server.admin.max_recent_events", "store.backend"}
	if strings.Join(diff, ",") != strings.Join(want, ",") {
		t.Fatalf("DiffRestartRequired = %v, want %v", diff, want)
	}
}

func TestAdminUnixSocketAccepted(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader(strings.Replace(validMinimalYAML, "server:\n", "server:\n  admin:\n    unix_socket: /run/aegis/admin.sock\n", 1)))
	if err != nil {
		t.Fatalf("Decode unix_socket config: %v", err)
	}
	if cfg.Server.Admin.UnixSocket != "/run/aegis/admin.sock" {
		t.Fatalf("unix_socket = %q", cfg.Server.Admin.UnixSocket)
	}
}

func TestIdentityHeaderFeaturesEnabled(t *testing.T) {
	yaml := validMinimalYAML + `identity:
  trusted_proxies: ["10.0.0.0/8"]
  trusted_secret_header: "X-Origin-Secret"
  trusted_secret_env: "ORIGIN_SECRET"
  proxy_protocol: true
  client_ip_headers: ["CF-Connecting-IPv6", "CF-Connecting-IP"]
  country_header: "CF-IPCountry"
  asn_header: "X-ASN"
  ja4_header: "X-JA4"
  geoip_asn_mmdb: "/var/lib/aegis/asn.mmdb"
  geoip_country_mmdb: "/var/lib/aegis/country.mmdb"
`
	cfg, err := config.Decode(strings.NewReader(yaml))
	if err != nil {
		t.Fatalf("Decode identity header config: %v", err)
	}
	if cfg.Identity.TrustedSecretHeader != "X-Origin-Secret" || !cfg.Identity.ProxyProtocol || cfg.Identity.GeoIPASNMMDB == "" {
		t.Fatalf("unexpected decoded identity config: %+v", cfg.Identity)
	}
}

func TestResolveSecret(t *testing.T) {
	const secret = "s3cr3t-value"
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	t.Setenv("AEGIS_TEST_SECRET", secret+"\n")
	t.Setenv("AEGIS_TEST_EMPTY_SECRET", "\r\n")

	ok := []struct{ env, file string }{
		{env: "AEGIS_TEST_SECRET"},
		{file: write("crlf", secret+"\r\n")},
		{file: write("plain", secret)},
	}
	for _, tc := range ok {
		got, err := config.ResolveSecret(tc.env, tc.file)
		if err != nil || got != secret {
			t.Fatalf("ResolveSecret(%q, %q) = %q, %v; want secret", tc.env, tc.file, got, err)
		}
	}

	bad := []struct{ name, env, file string }{
		{name: "neither"},
		{name: "both", env: "AEGIS_TEST_SECRET", file: write("both", secret)},
		{name: "unset env", env: "AEGIS_TEST_UNSET_SECRET_XYZ"},
		{name: "empty env", env: "AEGIS_TEST_EMPTY_SECRET"},
		{name: "missing file", file: filepath.Join(dir, "missing")},
		{name: "empty file", file: write("empty", "\n")},
	}
	for _, tc := range bad {
		_, err := config.ResolveSecret(tc.env, tc.file)
		if err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: error leaked secret: %v", tc.name, err)
		}
	}
}

func TestDefaultScoringMatchesEngine(t *testing.T) {
	got := config.Default().ToRuntimeSnapshot().Scoring
	want := engine.DefaultScoringPolicy()
	if got != want {
		t.Fatalf("config.Default().ToRuntimeSnapshot().Scoring = %+v, want engine.DefaultScoringPolicy() %+v", got, want)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(validMinimalYAML))
	f.Add([]byte("version: 1\nserver:\n  mode: forward-auth\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"))
	f.Add([]byte(validMinimalYAML + "unknown_key: true\n"))
	f.Add([]byte("version: 1\n---\nversion: 1\n"))
	f.Add([]byte("a: &a [1, 2, 3]\nb: [*a, *a, *a]\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		cfg, err := config.Decode(bytes.NewReader(data))
		if err == nil {
			if cfg.Version != 1 {
				t.Fatalf("Decode succeeded with unexpected Version=%d", cfg.Version)
			}
			if verr := cfg.Validate(); verr != nil {
				t.Fatalf("Decode succeeded but Validate failed: %v", verr)
			}
		}
	})
}

func TestDecodeBehavior(t *testing.T) {
	const keys = "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n"
	bucket := func(fields string) string {
		return validMinimalYAML + keys + "behavior:\n  enabled: true\n  buckets:\n    - {name: b1, scope: ip, window: 1m, limit: 5, score_delta: 25" + fields + "}\n"
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "max_entries zero", yaml: validMinimalYAML + "behavior:\n  max_entries: 0\n", wantErr: "behavior.max_entries"},
		{name: "max_entries over cap", yaml: validMinimalYAML + "behavior:\n  max_entries: 5000001\n", wantErr: "behavior.max_entries"},
		{name: "bad scope", yaml: strings.Replace(bucket(""), "scope: ip", "scope: cookie", 1), wantErr: "behavior.buckets.scope"},
		{name: "unsafe name", yaml: strings.Replace(bucket(""), "name: b1", "name: \"B 1\"", 1), wantErr: "must be unique"},
		{name: "duplicate name", yaml: bucket("") + "    - {name: b1, scope: asn, window: 1m, limit: 5, score_delta: 10}\n", wantErr: "must be unique"},
		{name: "unknown event", yaml: bucket(", event: request.allowed"), wantErr: "behavior.buckets.event"},
		{name: "event with match_status", yaml: bucket(", event: challenge.failed, match_status: [404]"), wantErr: "mutually exclusive"},
		{name: "status out of range", yaml: bucket(", match_status: [99]"), wantErr: "match_status"},
		{name: "zero limit", yaml: strings.Replace(bucket(""), "limit: 5", "limit: 0", 1), wantErr: "window must be"},
		{name: "window over 24h", yaml: strings.Replace(bucket(""), "window: 1m", "window: 25h", 1), wantErr: "window must be"},
		{name: "unknown bucket key", yaml: bucket(", action: deny"), wantErr: "not found"},
		{name: "enabled buckets reaching metarefresh without signing keys fail closed", yaml: strings.Replace(bucket(""), keys, "", 1), wantErr: "signing_keys_file is required"},
		{name: "abandoned score sum reaching deny rejected (ADR-0002)", yaml: strings.Replace(bucket(", event: challenge.abandoned"), "score_delta: 25", "score_delta: 90", 1), wantErr: "below scoring.thresholds.deny"},
		{name: "ban_ttl forbidden on challenge.abandoned (ADR-0002)", yaml: bucket(", event: challenge.abandoned, ban_ttl: 10m"), wantErr: "high-signal events"},
		{name: "ban_ttl forbidden on request-rate bucket", yaml: bucket(", ban_ttl: 10m"), wantErr: "high-signal events"},
		{name: "ban_ttl forbidden on match_status bucket", yaml: bucket(", match_status: [404], ban_ttl: 10m"), wantErr: "high-signal events"},
		{name: "ban_ttl rejected on asn scope", yaml: strings.Replace(bucket(", event: token.replayed, ban_ttl: 10m"), "scope: ip", "scope: asn", 1), wantErr: "requires scope \"ip\""},
		{name: "ban_ttl rejected on ja4 scope", yaml: strings.Replace(bucket(", event: challenge.failed, ban_ttl: 10m"), "scope: ip", "scope: ja4", 1), wantErr: "requires scope \"ip\""},
		{name: "ban_ttl over 24h rejected", yaml: bucket(", event: token.replayed, ban_ttl: 25h"), wantErr: "ban_ttl must be"},
		{name: "replay_threshold below 2 rejected", yaml: validMinimalYAML + "behavior:\n  replay_threshold: 1\n", wantErr: "replay_threshold"},
		{name: "replay_window over 24h rejected", yaml: validMinimalYAML + "behavior:\n  replay_window: 25h\n", wantErr: "replay_window"},
		{name: "match_status rejected in forward-auth mode", yaml: "version: 1\nserver:\n  mode: forward-auth\nbehavior:\n  enabled: true\n  buckets:\n    - {name: nf, scope: ip, match_status: [404], window: 1m, limit: 5, score_delta: 10}\n", wantErr: "requires proxy mode"},
		{name: "event bucket rejected in forward-auth mode without challenge_base_url", yaml: "version: 1\nserver:\n  mode: forward-auth\nbehavior:\n  enabled: true\n  buckets:\n    - {name: fl, scope: ip, event: challenge.failed, window: 1m, limit: 5, score_delta: 10}\n", wantErr: "requires proxy mode or server.forward_auth.challenge_base_url"},
	})
	cfg, err := config.Decode(strings.NewReader(bucket(", match_status: [404, 410]")))
	if err != nil {
		t.Fatalf("valid behavior config rejected: %v", err)
	}
	// token.replayed allows limit: 0 + ban_ttl, and ip+ja4 is accepted for challenge.abandoned.
	replayedYAML := validMinimalYAML + keys + "behavior:\n  enabled: true\n  replay_threshold: 3\n  replay_window: 5m\n  buckets:\n    - {name: rep, scope: ip, event: token.replayed, window: 5m, limit: 0, score_delta: 95, ban_ttl: 1h}\n    - {name: ab, scope: ip+ja4, event: challenge.abandoned, window: 5m, limit: 10, score_delta: 30}\n    - {name: burst, scope: ip, window: 1m, limit: 60, score_delta: 45, bypass_pass: true}\n"
	if _, err := config.Decode(strings.NewReader(replayedYAML)); err != nil {
		t.Fatalf("valid v0.2 closure behavior config rejected: %v", err)
	}
	if !cfg.Behavior.Enabled || cfg.Behavior.MaxEntries != 250_000 || len(cfg.Behavior.Buckets) != 1 || cfg.Behavior.Buckets[0].Window.Duration() != time.Minute {
		t.Fatalf("decoded behavior = %+v", cfg.Behavior)
	}
	// Disabled buckets cannot raise the score, so they never require signing keys.
	if _, err := config.Decode(strings.NewReader(strings.Replace(strings.Replace(bucket(""), keys, "", 1), "enabled: true", "enabled: false", 1))); err != nil {
		t.Fatalf("disabled behavior without keys rejected: %v", err)
	}
}

func TestDecodeAdminMTLSValidation(t *testing.T) {
	mk := func(adminListen, adminBlock string) string {
		return "version: 1\nserver:\n  admin_listen: \"" + adminListen + "\"\n  admin:\n" + adminBlock + "  proxy:\n    routes:\n      - {name: d, upstream: \"http://127.0.0.1:3000\"}\n"
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "partial mTLS (CA only)", yaml: mk("127.0.0.1:9090", "    mtls_client_ca_file: /ca.pem\n"), wantErr: "mtls_client_ca_file"},
		{name: "partial mTLS (cert+key only)", yaml: mk("127.0.0.1:9090", "    tls_cert_file: /c.pem\n    tls_key_file: /k.pem\n"), wantErr: "mtls_client_ca_file"},
		{name: "non-loopback without mTLS", yaml: mk("0.0.0.0:9090", "    writable: false\n"), wantErr: "loopback"},
	})
	mtlsBlock := "    mtls_client_ca_file: /ca.pem\n    tls_cert_file: /c.pem\n    tls_key_file: /k.pem\n"
	mtlsCfg, err := config.Decode(strings.NewReader(mk("0.0.0.0:9090", mtlsBlock)))
	if err != nil || !mtlsCfg.Server.AdminMTLSEnabled() {
		t.Fatalf("non-loopback admin_listen with full mTLS = (%v, %v), want valid+enabled", mtlsCfg.Server.AdminMTLSEnabled(), err)
	}
	plainCfg, err := config.Decode(strings.NewReader(validMinimalYAML))
	if err != nil {
		t.Fatalf("Decode plain: %v", err)
	}
	if err := config.CheckReloadCompatible(mtlsCfg, plainCfg); err == nil || !strings.Contains(err.Error(), "mTLS toggle") {
		t.Fatalf("CheckReloadCompatible(mtls->plain) = %v, want mTLS toggle rejection", err)
	}
	if err := config.CheckReloadCompatible(plainCfg, mtlsCfg); err == nil || !strings.Contains(err.Error(), "mTLS toggle") {
		t.Fatalf("CheckReloadCompatible(plain->mtls) = %v, want mTLS toggle rejection", err)
	}
}

func TestDecodeLoadBackpressure(t *testing.T) {
	const keys = "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n"
	mk := func(block string) string {
		return validMinimalYAML + keys + "scoring:\n  load_backpressure:\n" + block
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "forward-auth rejects load_backpressure", yaml: "version: 1\nserver:\n  mode: forward-auth\nscoring:\n  load_backpressure:\n    enabled: true\n", wantErr: "proxy or both"},
		{name: "enabled without signing keys reaching metarefresh", yaml: validMinimalYAML + "scoring:\n  load_backpressure:\n    enabled: true\n", wantErr: "signing_keys_file is required"},
		{name: "trigger zero", yaml: mk("    enabled: true\n    p95_latency_ms_trigger: 0\n"), wantErr: "p95_latency_ms_trigger"},
		{name: "max_score_offset zero", yaml: mk("    enabled: true\n    max_score_offset: 0\n"), wantErr: "max_score_offset"},
		{name: "max_score_offset over 100", yaml: mk("    enabled: true\n    max_score_offset: 101\n"), wantErr: "max_score_offset"},
		{name: "window under 1s", yaml: mk("    enabled: true\n    window: 500ms\n"), wantErr: "window"},
		{name: "min_samples over 512", yaml: mk("    enabled: true\n    min_samples: 513\n"), wantErr: "min_samples"},
		{name: "negative when disabled", yaml: validMinimalYAML + "scoring:\n  load_backpressure:\n    enabled: false\n    max_score_offset: -1\n", wantErr: "non-negative"},
	})
	cfg, err := config.Decode(strings.NewReader(mk("    enabled: true\n")))
	if err != nil {
		t.Fatalf("valid load_backpressure rejected: %v", err)
	}
	lb := cfg.Scoring.LoadBackpressure
	if !lb.Enabled || lb.P95LatencyMSTrigger != 500 || lb.MaxScoreOffset != 25 || lb.Window.Duration() != 30*time.Second || lb.MinSamples != 20 {
		t.Fatalf("unexpected defaults: %+v", lb)
	}
}

func TestDecodeForwardAuthRedirect(t *testing.T) {
	const keys = "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n"
	mk := func(fa string) string {
		return "version: 1\nserver:\n  mode: forward-auth\n  forward_auth:\n" + fa + keys
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "challenge_base_url rejected in proxy mode", yaml: "version: 1\nserver:\n  mode: proxy\n  proxy:\n    routes:\n      - {name: d, upstream: \"http://127.0.0.1:3000\"}\n  forward_auth:\n    challenge_base_url: \"https://auth.example.com\"\n" + keys, wantErr: "forward-auth or both"},
		{name: "non-loopback http rejected", yaml: mk("    challenge_base_url: \"http://auth.example.com\"\n"), wantErr: "must use https"},
		{name: "path in base url rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com/sub\"\n"), wantErr: "bare scheme://host"},
		{name: "userinfo in base url rejected", yaml: mk("    challenge_base_url: \"https://user@auth.example.com\"\n"), wantErr: "bare scheme://host"},
		{name: "wildcard redirect host rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com\"\n    allowed_redirect_hosts: [\"*.example.com\"]\n"), wantErr: "invalid redirect host"},
		{name: "CSP-injecting semicolon host rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com;script-src\"\n"), wantErr: "invalid redirect host"},
		{name: "invalid port zero rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com:0\"\n"), wantErr: "invalid redirect host"},
		{name: "leading zero port rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com:0443\"\n"), wantErr: "invalid redirect host"},
		{name: "bracketed non-IP rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com\"\n    allowed_redirect_hosts: [\"[not:an:ip]:8443\"]\n"), wantErr: "invalid redirect host"},
		{name: "double trailing dot rejected", yaml: mk("    challenge_base_url: \"https://auth.example.com\"\n    allowed_redirect_hosts: [\"app.example.com..\"]\n"), wantErr: "invalid redirect host"},
		{name: "auth_path colliding with challenge path rejected", yaml: mk("    auth_path: \"/.well-known/aegis/challenge\"\n"), wantErr: "collides with challenge.path_prefix"},
		{name: "auth_path colliding with verify path rejected", yaml: mk("    auth_path: \"/.well-known/aegis/verify\"\n"), wantErr: "collides with challenge.path_prefix"},
	})
	cfg, err := config.Decode(strings.NewReader(mk("    challenge_base_url: \"https://auth.example.com/\"\n    allowed_redirect_hosts: [\"app.example.com\"]\n")))
	if err != nil {
		t.Fatalf("valid forward-auth redirect config rejected: %v", err)
	}
	if snap := cfg.ToRuntimeSnapshot(); snap.ChallengeBaseURL != "https://auth.example.com" || len(snap.AllowedRedirectHosts) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	// Loopback http:// (IPv4 and bare IPv6) allowed for local dev/testing.
	for _, base := range []string{"http://127.0.0.1:8080", "http://[::1]", "http://[::1]:8080"} {
		if _, err := config.Decode(strings.NewReader(mk("    challenge_base_url: \"" + base + "\"\n"))); err != nil {
			t.Fatalf("loopback http challenge_base_url %q rejected: %v", base, err)
		}
	}
}

func TestDecodeWatchReload(t *testing.T) {
	mk := func(block string) string {
		return "version: 1\nserver:\n" + block + "  proxy:\n    routes:\n      - {name: d, upstream: \"http://127.0.0.1:3000\"}\n"
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "interval under 1s", yaml: mk("  watch_reload: true\n  watch_interval: 500ms\n"), wantErr: "watch_interval"},
		{name: "interval over 5m", yaml: mk("  watch_reload: true\n  watch_interval: 10m\n"), wantErr: "watch_interval"},
		{name: "negative when disabled", yaml: mk("  watch_reload: false\n  watch_interval: -1s\n"), wantErr: "non-negative"},
	})
	cfg, err := config.Decode(strings.NewReader(mk("  watch_reload: true\n")))
	if err != nil || !cfg.Server.WatchReload || cfg.Server.WatchInterval.Duration() != 5*time.Second {
		t.Fatalf("watch_reload defaults = (%v, %s, %v), want (true, 5s, nil)", cfg.Server.WatchReload, cfg.Server.WatchInterval.Duration(), err)
	}
}

func TestDecodeRedisStoreValidationAndRestartDiff(t *testing.T) {
	mk := func(storeBlock string) string {
		return "version: 1\nserver:\n  proxy:\n    routes:\n      - {name: d, upstream: \"http://127.0.0.1:3000\"}\nstore:\n" + storeBlock
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "missing addr", yaml: mk("  backend: redis\n"), wantErr: "store.redis.addr"},
		{name: "invalid port", yaml: mk("  backend: redis\n  redis:\n    addr: \"127.0.0.1:99999\"\n"), wantErr: "port"},
		{name: "dns plaintext rejected", yaml: mk("  backend: redis\n  redis:\n    addr: \"localhost:6379\"\n"), wantErr: "tls_enabled"},
		{name: "remote plaintext rejected", yaml: mk("  backend: redis\n  redis:\n    addr: \"10.0.0.5:6379\"\n"), wantErr: "tls_enabled"},
		{name: "both password sources even when memory", yaml: mk("  backend: memory\n  redis:\n    password_env: A\n    password_file: /tmp/a\n"), wantErr: "both password_env"},
		{name: "username without password", yaml: mk("  backend: memory\n  redis:\n    username: aegis\n"), wantErr: "requires password"},
		{name: "username control char", yaml: mk("  backend: memory\n  redis:\n    username: \"bad\\ruser\"\n    password_env: A\n"), wantErr: "username"},
		{name: "nul in password_file", yaml: mk("  backend: memory\n  redis:\n    password_file: \"/tmp/a\\x00b\"\n"), wantErr: "NUL"},
		{name: "tls files without tls_enabled", yaml: mk("  backend: memory\n  redis:\n    tls_ca_file: /etc/ca.pem\n"), wantErr: "tls_enabled"},
		{name: "unpaired client cert", yaml: mk("  backend: memory\n  redis:\n    tls_enabled: true\n    tls_cert_file: /etc/c.pem\n"), wantErr: "set together"},
		{name: "negative db", yaml: mk("  backend: memory\n  redis:\n    db: -1\n"), wantErr: "db must be >= 0"},
		{name: "sync_interval too small", yaml: mk("  backend: memory\n  redis:\n    sync_interval: 500ms\n"), wantErr: "sync_interval"},
	})
	cfgA, err := config.Decode(strings.NewReader(mk("  backend: redis\n  redis:\n    addr: \"127.0.0.1:6379\"\n")))
	if err != nil || cfgA.Store.Redis.KeyPrefix != "aegis" {
		t.Fatalf("valid loopback redis decode = (%+v, %v)", cfgA.Store.Redis, err)
	}
	cfgB := cfgA
	cfgB.Store.Redis.DB = 2
	if diffs := config.DiffRestartRequired(cfgA, cfgB); len(diffs) != 1 || diffs[0] != "store.redis" {
		t.Fatalf("DiffRestartRequired(store.redis) = %v, want [store.redis]", diffs)
	}
}

func TestPublicListenerLimitsRejectNegatives(t *testing.T) {
	for name, set := range map[string]func(*config.Config){
		"max_connections":      func(c *config.Config) { c.Server.MaxConnections = -1 },
		"request_body_timeout": func(c *config.Config) { c.Server.RequestBodyTimeout = -1 },
	} {
		cfg := config.Default()
		set(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("negative %s: err = %v", name, err)
		}
	}
}

func TestMatchPathAndRouteForRequest(t *testing.T) {
	for _, tc := range []struct {
		patterns []string
		path     string
		want     bool
	}{
		{nil, "/anything", true},
		{[]string{"/*"}, "/a/b", true},
		{[]string{"/mcp", "/mcp/*"}, "/mcp", true},
		{[]string{"/mcp/*"}, "/mcp/search", true},
		{[]string{"/mcp/*"}, "/mcpx", false},
		{[]string{"/mcp/*"}, "/__aegis/check", false},
		{[]string{"/exact"}, "/exact", true},
		{[]string{"/exact"}, "/exact/more", false},
	} {
		if got := config.MatchPath(tc.patterns, tc.path); got != tc.want {
			t.Errorf("MatchPath(%v, %q) = %v, want %v", tc.patterns, tc.path, got, tc.want)
		}
	}
	cfg := config.Default()
	cfg.Server.Proxy.Routes = []config.RouteConfig{
		{Name: "agent", Hosts: config.StringList{"Site.example"}, Paths: config.StringList{"/mcp/*"}, Upstream: "http://127.0.0.1:1"},
		{Name: "web", Hosts: config.StringList{"site.example"}, Upstream: "http://127.0.0.1:1"},
		{Name: "any", Hosts: config.StringList{"*"}, Upstream: "http://127.0.0.1:1"},
	}
	for _, tc := range []struct{ host, path, want string }{
		{"site.example.", "/mcp/search", "agent"},
		{"site.example", "/", "web"},
		{"other.example", "/", "any"},
	} {
		if got, ok := cfg.RouteForRequest(tc.host, tc.path); !ok || got != tc.want {
			t.Errorf("RouteForRequest(%q, %q) = %q, %v, want %q", tc.host, tc.path, got, ok, tc.want)
		}
	}
}
