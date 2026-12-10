package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestPoWSettings(t *testing.T) {
	want := config.PoWConfig{
		Argon2MemoryKiB: 4096, Argon2Time: 1, Argon2Parallelism: 1, Argon2Bits: 4,
		VerifyRateLimit: 30, WasmFallback: "reject",
	}
	d := config.Default()
	if d.Challenge.DefaultKind != "pow-sha256" || d.Challenge.PoW != want {
		t.Fatalf("defaults = %q %+v", d.Challenge.DefaultKind, d.Challenge.PoW)
	}
	// Setting one field keeps the other defaults.
	cfg, err := config.Decode(strings.NewReader(validMinimalYAML + "challenge:\n  default_kind: pow-argon2id\n  pow:\n    argon2_memory_kib: 8192\n"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want.Argon2MemoryKiB = 8192
	if cfg.Challenge.PoW != want {
		t.Fatalf("pow = %+v, want %+v", cfg.Challenge.PoW, want)
	}
	for _, w := range cfg.Lint() {
		if strings.Contains(w, "pow-argon2id") {
			t.Fatalf("unexpected pow-argon2id lint warning: %q", w)
		}
	}
}

func TestPoWSettingsBounds(t *testing.T) {
	for field, values := range map[string]struct{ ok, bad []string }{
		"argon2_memory_kib":     {[]string{"1024", "16384"}, []string{"1023", "16385"}},
		"argon2_time":           {[]string{"1", "4"}, []string{"0", "5"}},
		"argon2_parallelism":    {[]string{"1", "2"}, []string{"0", "3"}},
		"argon2_bits":           {[]string{"1", "12"}, []string{"0", "13"}},
		"argon2_max_concurrent": {[]string{"0", "16"}, []string{"-1", "17"}},
		"verify_rate_limit":     {[]string{"1", "600"}, []string{"0", "601"}},
		"wasm_fallback":         {[]string{"sha256", "sha256_harder", "reject"}, []string{`""`, "none"}},
	} {
		decode := func(v string) error {
			_, err := config.Decode(strings.NewReader(validMinimalYAML + "challenge:\n  pow:\n    " + field + ": " + v + "\n"))
			return err
		}
		for _, v := range values.ok {
			if err := decode(v); err != nil {
				t.Errorf("%s: %s rejected: %v", field, v, err)
			}
		}
		for _, v := range values.bad {
			if err := decode(v); err == nil || !strings.Contains(err.Error(), "challenge.pow."+field) {
				t.Errorf("%s: %s gave %v, want a challenge.pow.%s error", field, v, err, field)
			}
		}
	}
}

func TestAutomationSettings(t *testing.T) {
	if got := config.Default().Challenge.Automation; got.Mode != "off" || got.Threshold != 80 {
		t.Fatalf("default automation = %+v, want off at 80", got)
	}
	decode := func(body string) error {
		_, err := config.Decode(strings.NewReader(validMinimalYAML + "challenge:\n  automation:\n    " + body + "\n"))
		return err
	}
	for _, ok := range []string{"mode: observe", "mode: enforce", "mode: \"off\"", "threshold: 20", "threshold: 200"} {
		if err := decode(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"mode: block", "mode: \"\"", "threshold: 19", "threshold: 201"} {
		if err := decode(bad); err == nil || !strings.Contains(err.Error(), "challenge.automation.") {
			t.Errorf("%s: error = %v", bad, err)
		}
	}
}
