package config_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

func TestTrapsDefaultOff(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader(validMinimalYAML))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	tr := cfg.Traps
	if tr.Enabled || tr.Action != "ban" || tr.BanTTL.Duration() != 24*time.Hour || tr.StatusCode != 404 || len(tr.Patterns()) != 0 {
		t.Fatalf("default traps = %+v", tr)
	}
}

func TestTrapsPatterns(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader(validMinimalYAML + "traps:\n  enabled: true\n  presets: [wordpress, dotfiles]\n  paths: [/admin.php, /backup/*, /.env]\n"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := []string{
		"/wp-login.php", "/xmlrpc.php", "/wp-admin/*", "/wp-includes/*",
		"/.env", "/.git/*", "/.svn/*", "/.htaccess", "/.DS_Store",
		"/admin.php", "/backup/*",
	}
	if got := cfg.Traps.Patterns(); !slices.Equal(got, want) {
		t.Fatalf("Patterns = %q, want %q", got, want)
	}
}

func TestTrapsValidation(t *testing.T) {
	decode := func(body string) error {
		_, err := config.Decode(strings.NewReader(validMinimalYAML + "traps:\n" + body))
		return err
	}
	for _, ok := range []string{
		"  enabled: false\n",
		"  enabled: true\n  presets: [dotfiles]\n",
		"  enabled: true\n  paths: [/a, /b/*, /c/]\n  action: deny\n  status_code: 418\n  ban_ttl: 1m\n",
		"  never_ban: [192.0.2.1, 192.0.2.0/24, \"2001:db8::/32\"]\n  ban_ttl: 720h\n",
	} {
		if err := decode(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for body, wantErr := range map[string]string{
		"  enabled: true\n":                 "at least one",
		"  presets: [joomla]\n":             "unknown preset",
		"  paths: [\"\"]\n":                 "traps.paths",
		"  paths: [wp-login.php]\n":         "must start with",
		"  paths: [\"/a b\"]\n":             "no spaces",
		"  paths: [\"/a\\0\"]\n":            "control characters",
		"  paths: [/]\n":                    "every visitor",
		"  paths: [\"/*\"]\n":               "every visitor",
		"  paths: [\"/*.php\"]\n":           "plain path",
		"  paths: [\"/a/../b\"]\n":          "plain path",
		"  paths: [\"//a\"]\n":              "plain path",
		"  paths: [\"/a?x=1\"]\n":           "plain path",
		"  action: log\n":                   "traps.action",
		"  ban_ttl: 59s\n":                  "traps.ban_ttl",
		"  ban_ttl: 721h\n":                 "traps.ban_ttl",
		"  status_code: 200\n":              "traps.status_code",
		"  never_ban: [example.com]\n":      "traps.never_ban",
		"  never_ban: [\"fe80::1%eth0\"]\n": "traps.never_ban",
	} {
		if err := decode(body); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%q: error = %v, want one containing %q", body, err, wantErr)
		}
	}
}
