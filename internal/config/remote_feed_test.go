package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestRemoteHTTPFeedValidation(t *testing.T) {
	rejects := []decodeRejectCase{
		{
			name:    "http feed without url rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n",
			wantErr: "feed url",
		},
		{
			name:    "plaintext http feed rejected by default",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: http://feeds.example.com/drop.txt\n",
			wantErr: "https://",
		},
		{
			name:    "http feed with userinfo rejected without leaking secret",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: https://user:s3cr3t@feeds.example.com/drop.txt\n",
			wantErr: "userinfo",
		},
		{
			name:    "malformed http feed with credentials rejected without leaking secret",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: \"https://user:s3cr3t@\"\n",
			wantErr: "invalid feed url",
		},
		{
			name:    "http feed with trailing hash fragment rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: \"https://feeds.example.com/drop.txt#\"\n",
			wantErr: "without fragments",
		},
		{
			name:    "http feed with hostless port rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: \"https://:443/drop.txt\"\n",
			wantErr: "invalid feed url",
		},
		{
			name:    "http feed with path rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: https://feeds.example.com/drop.txt\n    path: /tmp/x\n",
			wantErr: "must not set path or cidrs",
		},
		{
			name:    "http feed refresh_interval below 1m rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: https://feeds.example.com/drop.txt\n    refresh_interval: 30s\n",
			wantErr: "refresh_interval",
		},
		{
			name:    "http feed refresh_interval above 24h rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    url: https://feeds.example.com/drop.txt\n    refresh_interval: 48h\n",
			wantErr: "refresh_interval",
		},
		{
			name:    "http challengelist feed without signing keys fails closed",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: challengelist\n    url: https://feeds.example.com/challenge.txt\n",
			wantErr: "signing_keys_file is required",
		},
		{
			name:    "http feed with unsupported format rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: r1\n    type: http\n    kind: blocklist\n    format: xml\n    url: https://feeds.example.com/drop.xml\n",
			wantErr: "feeds.format",
		},
		{
			name:    "inline feed with format rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: i1\n    type: inline\n    kind: blocklist\n    format: json\n    cidrs: [\"203.0.113.0/24\"]\n",
			wantErr: "type inline must set cidrs only",
		},
		{
			name:    "file feed with url rejected",
			yaml:    validMinimalYAML + "feeds:\n  - name: f1\n    type: file\n    kind: blocklist\n    path: /tmp/a.txt\n    url: https://feeds.example.com/a.txt\n",
			wantErr: "type file must not set",
		},
	}
	assertDecodeRejects(t, rejects)
}

func TestRemoteHTTPFeedValidConfigs(t *testing.T) {
	valid := validMinimalYAML + `feeds:
  - name: googlebot
    type: http
    format: json
    kind: safelist
    url: https://developers.google.com/static/search/apis/ipranges/googlebot.json
    refresh_interval: 12h
  - name: local-json
    type: file
    format: json
    kind: safelist
    path: /etc/aegis/crawlers.json
  - name: local-http
    type: http
    kind: safelist
    url: http://127.0.0.1:8080/allow.txt
    allow_insecure_http: true
`
	cfg, err := config.Decode(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("valid remote feeds rejected: %v", err)
	}
	if len(cfg.Feeds) != 3 || cfg.Feeds[0].Format != "json" || cfg.Feeds[1].Format != "json" || !cfg.Feeds[2].AllowInsecureHTTP {
		t.Fatalf("unexpected decoded feeds: %+v", cfg.Feeds)
	}
}

func FuzzValidateFeedURL(f *testing.F) {
	for _, s := range []string{
		"https://feeds.example.com/drop.txt",
		"http://127.0.0.1:8080/list.txt",
		"https://:443/x",
		"https://user:pass@example.com/x",
		"https://example.com/x#",
		"https://example.com/x\r\n",
		"https://example.com/x y",
	} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, raw string, allowHTTP bool) {
		err := config.ValidateFeedURL(raw, allowHTTP)
		if err == nil {
			if strings.ContainsAny(raw, "# \t\r\n") {
				t.Fatalf("ValidateFeedURL accepted unsafe chars in %q", raw)
			}
			if !allowHTTP && !strings.HasPrefix(strings.ToLower(raw), "https://") {
				t.Fatalf("ValidateFeedURL accepted non-https %q with allowHTTP=false", raw)
			}
		}
	})
}
