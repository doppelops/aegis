package config_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const validAnubisYAML = `
dnsbl: false
status_codes: {challenge: 200, deny: 403}
openGraph: {enabled: false}
bots:
  - name: allow-health
    path_regex: "^/healthz$"
    action: allow
  - name: deny-headers-and-cidr
    user_agent_regex: "(?i)scraper"
    headers_regex:
      x-custom: "^bad"
      X-Empty: ""
    remote_addresses: ["198.51.100.0/24", "203.0.113.5", "::ffff:192.0.2.0/120", "2001:db8::/32"]
    action: DENY
  - name: challenge-default
    path_regex: "^/c1"
    action: CHALLENGE
  - name: challenge-fast
    expression:
      all: ['path.startsWith("/c2")', 'userAgent != ""']
      any: ['method == "GET"', 'host == "example.com"']
    action: CHALLENGE
    challenge: {difficulty: 5, algorithm: fast, report_as: 4}
  - name: challenge-slow-fallback
    path_regex: "^/c3"
    action: CHALLENGE
    challenge: {difficulty: 4, algorithm: slow}
  - name: challenge-preact-fallback
    path_regex: "^/c4"
    action: CHALLENGE
    challenge: {difficulty: 3, algorithm: preact}
  - name: challenge-metarefresh
    path_regex: "^/c5"
    action: CHALLENGE
    challenge: {difficulty: 2, algorithm: metarefresh}
  - name: weigh-rule
    expression: 'remoteAddress == "192.0.2.7"'
    action: WEIGH
    weight: {adjust: 30}
`

func TestDecodeAnubisPoliciesValid(t *testing.T) {
	rules, err := config.DecodeAnubisPolicies(strings.NewReader(validAnubisYAML))
	if err != nil {
		t.Fatalf("DecodeAnubisPolicies: %v", err)
	}
	want := []struct {
		id     string
		action engine.Action
		diff   int
		weight int
	}{
		{"anubis:allow-health", engine.ActionAllow, 0, 0},
		{"anubis:deny-headers-and-cidr", engine.ActionDeny, 0, 0},
		{"anubis:challenge-default", engine.ActionPoW, 0, 0},
		{"anubis:challenge-fast", engine.ActionPoW, 20, 0},
		{"anubis:challenge-slow-fallback", engine.ActionPoW, 16, 0},
		{"anubis:challenge-preact-fallback", engine.ActionPoW, 12, 0},
		{"anubis:challenge-metarefresh", engine.ActionMetaRefresh, 0, 0},
		{"anubis:weigh-rule", "", 0, 30},
	}
	if len(rules) != len(want) {
		t.Fatalf("len(rules) = %d, want %d", len(rules), len(want))
	}
	for i, w := range want {
		if rules[i].ID != w.id || rules[i].Action != w.action || rules[i].Difficulty != w.diff || rules[i].Weight != w.weight {
			t.Fatalf("rules[%d] = %+v, want %+v", i, rules[i], w)
		}
	}
	if len(rules[1].HeaderRes) != 2 || rules[1].HeaderRes[0].Key != "X-Custom" || len(rules[1].RemoteAddresses) != 4 || rules[1].RemoteAddresses[2].String() != "192.0.2.0/24" {
		t.Fatalf("rules[1] headers/cidrs = %+v", rules[1])
	}
	if !strings.Contains(rules[3].Expression, "&&") || !strings.Contains(rules[3].Expression, "||") {
		t.Fatalf("rules[3].Expression = %q, want combined all/any", rules[3].Expression)
	}
}

func TestDecodeAnubisPoliciesRejectsInvalid(t *testing.T) {
	cases := []struct {
		name, yml string
	}{
		{"empty", ""},
		{"multi-doc", "bots: []\n---\nbots: []\n"},
		{"unknown top key", "bots: []\ntypo_key: true\n"},
		{"unknown bot key", "bots:\n  - name: a\n    user_agents_regex: bot\n    action: DENY\n"},
		{"dnsbl true", "dnsbl: true\nbots: []\n"},
		{"thresholds non-empty", "thresholds:\n  - name: t\nbots: []\n"},
		{"nested import", "bots:\n  - import: (data)/common.yaml\n"},
		{"empty name", "bots:\n  - name: \"\"\n    path_regex: ^/\n    action: DENY\n"},
		{"duplicate name trimmed", "bots:\n  - {name: dup, path_regex: ^/a, action: DENY}\n  - {name: ' dup ', path_regex: ^/b, action: ALLOW}\n"},
		{"no matchers", "bots:\n  - {name: empty, action: DENY}\n"},
		{"bad path regex", "bots:\n  - {name: r, path_regex: '(', action: DENY}\n"},
		{"bad ua regex", "bots:\n  - {name: r, user_agent_regex: '(', action: DENY}\n"},
		{"bad header regex", "bots:\n  - {name: r, headers_regex: {X-A: '('}, action: DENY}\n"},
		{"duplicate canonical header", "bots:\n  - name: r\n    headers_regex:\n      x-foo: a\n      X-Foo: b\n    action: DENY\n"},
		{"non-string header value", "bots:\n  - name: r\n    headers_regex:\n      X-Foo: 123\n    action: DENY\n"},
		{"bad cidr", "bots:\n  - {name: r, remote_addresses: ['not-an-ip'], action: DENY}\n"},
		{"short mapped cidr", "bots:\n  - {name: r, remote_addresses: ['::ffff:0.0.0.0/90'], action: DENY}\n"},
		{"unknown action", "bots:\n  - {name: r, path_regex: ^/, action: BENCHMARK}\n"},
		{"allow with weight", "bots:\n  - {name: r, path_regex: ^/, action: ALLOW, weight: {adjust: 5}}\n"},
		{"challenge with weight", "bots:\n  - {name: r, path_regex: ^/, action: CHALLENGE, weight: {adjust: 5}}\n"},
		{"weigh missing weight", "bots:\n  - {name: r, path_regex: ^/, action: WEIGH}\n"},
		{"weigh zero adjust", "bots:\n  - {name: r, path_regex: ^/, action: WEIGH, weight: {}}\n"},
		{"weigh adjust overflow", "bots:\n  - {name: r, path_regex: ^/, action: WEIGH, weight: {adjust: 9223372036854775807}}\n"},
		{"weigh adjust below min", "bots:\n  - {name: r, path_regex: ^/, action: WEIGH, weight: {adjust: -1001}}\n"},
		{"difficulty too high", "bots:\n  - {name: r, path_regex: ^/, action: CHALLENGE, challenge: {difficulty: 9}}\n"},
		{"difficulty negative", "bots:\n  - {name: r, path_regex: ^/, action: CHALLENGE, challenge: {difficulty: -1}}\n"},
		{"unknown algorithm", "bots:\n  - {name: r, path_regex: ^/, action: CHALLENGE, challenge: {algorithm: bogus}}\n"},
		{"empty expression map", "bots:\n  - {name: r, expression: {}, action: DENY}\n"},
		{"expression unknown key", "bots:\n  - {name: r, expression: {none: ['true']}, action: DENY}\n"},
		{"expression empty item", "bots:\n  - {name: r, expression: {all: [' ']}, action: DENY}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.DecodeAnubisPolicies(strings.NewReader(tc.yml)); err == nil {
				t.Fatalf("DecodeAnubisPolicies(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestLoadAnubisImportsMultipleFilesAndLimits(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "a.yaml")
	f2 := filepath.Join(dir, "b.yaml")
	if err := os.WriteFile(f1, []byte("bots:\n  - {name: one, path_regex: ^/a, action: ALLOW}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("bots:\n  - {name: two, path_regex: ^/b, action: DENY}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := config.LoadAnubisImports([]string{f1, f2})
	if err != nil || len(rules) != 2 {
		t.Fatalf("LoadAnubisImports = (%d, %v), want (2, nil)", len(rules), err)
	}
	// Duplicate bot name across files must fail closed.
	if _, err := config.LoadAnubisImports([]string{f1, f1}); err == nil {
		t.Fatal("duplicate bot name across files succeeded, want error")
	}
	// Missing file fails closed.
	if _, err := config.LoadAnubisImports([]string{filepath.Join(dir, "missing.yaml")}); err == nil {
		t.Fatal("missing file succeeded, want error")
	}
	// Empty path rejected by Config.Validate.
	cfg := config.Default()
	cfg.Server.Mode = "forward-auth"
	cfg.Policies.AnubisImports = config.StringList{" "}
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty anubis_imports path passed Validate, want error")
	}
	// Oversized (>1 MiB) file fails closed.
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, append([]byte("bots: []\n#"), bytes.Repeat([]byte("a"), 1<<20)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadAnubisImports([]string{big}); err == nil {
		t.Fatal("oversized anubis import succeeded, want error")
	}
}

func TestDecodeAnubisLimits(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("bots:\n")
	for i := range 1001 {
		sb.WriteString("  - {name: b" + strconv.Itoa(i) + ", path_regex: ^/, action: DENY}\n")
	}
	if _, err := config.DecodeAnubisPolicies(strings.NewReader(sb.String())); err == nil {
		t.Fatal("1001 rules succeeded, want limit error")
	}
	sb.Reset()
	sb.WriteString("bots:\n  - name: many-cidrs\n    action: DENY\n    remote_addresses:\n")
	for range 10_001 {
		sb.WriteString("      - 192.0.2.1/32\n")
	}
	if _, err := config.DecodeAnubisPolicies(strings.NewReader(sb.String())); err == nil {
		t.Fatal("10001 CIDRs succeeded, want limit error")
	}
	sb.Reset()
	sb.WriteString("bots:\n  - name: many-hdrs\n    action: DENY\n    headers_regex:\n")
	for i := range 10_001 {
		sb.WriteString("      X-H-" + strconv.Itoa(i) + ": '('\n") // invalid regexes never reached because cap fires first
	}
	if _, err := config.DecodeAnubisPolicies(strings.NewReader(sb.String())); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("10001 headers_regex err = %v, want limit error", err)
	}
}

func FuzzDecodeAnubisPolicies(f *testing.F) {
	f.Add([]byte("bots:\n  - {name: a, path_regex: '^/api/', action: ALLOW}\n"))
	f.Add([]byte("bots:\n  - name: b\n    expression:\n      all: ['path == \"/\"', 'userAgent != \"\"']\n    action: CHALLENGE\n    challenge: {difficulty: 4, algorithm: fast}\n"))
	f.Add([]byte("bots:\n  - {name: c, remote_addresses: ['192.0.2.0/24'], headers_regex: {X-A: '^x'}, action: WEIGH, weight: {adjust: 20}}\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		_, _ = config.DecodeAnubisPolicies(bytes.NewReader(data))
	})
}

func TestAnubisImportErrorsNeverShowFileContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.token")
	if err := os.WriteFile(path, []byte("aegis_adm_s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := config.LoadAnubisImports([]string{path})
	if err == nil || strings.Contains(err.Error(), "aegis_") || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("error must not quote the file: %v", err)
	}
}
