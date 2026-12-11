package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestLintSharedCloudflareRanges(t *testing.T) {
	warned := func(c config.Config) bool {
		return slices.ContainsFunc(c.Lint(), func(w string) bool { return strings.Contains(w, "all of Cloudflare") })
	}
	cfg := lintCfg()
	cfg.Identity.TrustedProxies = config.StringList{"127.0.0.1/32", "Cloudflare"}
	if !warned(cfg) {
		t.Fatalf("lint = %v, want a warning for the cloudflare entry without a shared secret", cfg.Lint())
	}
	cfg.Identity.TrustedSecretHeader = "X-Origin-Secret"
	if warned(cfg) {
		t.Fatal("a shared secret header must silence the warning")
	}
}
