package config

import (
	"strings"
	"testing"
)

func TestWAFValidate(t *testing.T) {
	d := Default().WAF
	if d.Enabled || d.Mode != "observe" || d.ParanoiaLevel != 1 {
		t.Fatalf("defaults = %+v; want off, observe, paranoia 1", d)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	for name, mutate := range map[string]func(*WAFConfig){
		"mode":           func(w *WAFConfig) { w.Mode = "block" },
		"paranoia low":   func(w *WAFConfig) { w.ParanoiaLevel = 0 },
		"paranoia high":  func(w *WAFConfig) { w.ParanoiaLevel = 5 },
		"rule id":        func(w *WAFConfig) { w.ExcludeRules = []int{942100, -1} },
		"negative limit": func(w *WAFConfig) { w.RequestBodyLimit = -1 },
		"huge limit":     func(w *WAFConfig) { w.RequestBodyLimit = maxWAFBodyLimit + 1 },
	} {
		w := d
		mutate(&w)
		if err := w.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	on := d
	on.Enabled = true
	err := on.Validate()
	if wafBuilt && err != nil {
		t.Fatalf("enabled: %v", err)
	}
	if !wafBuilt && (err == nil || !strings.Contains(err.Error(), "aegis_no_waf")) {
		t.Fatalf("enabled without the firewall built in: err = %v, want a message naming aegis_no_waf", err)
	}
}

func TestWAFRouteOverride(t *testing.T) {
	const doc = "version: 1\nserver:\n  proxy:\n    routes:\n      - name: a\n        upstream: http://127.0.0.1:9\n        waf: "
	if _, err := Decode(strings.NewReader(doc + "enforce\n")); err != nil {
		t.Fatalf("waf: enforce: %v", err)
	}
	if _, err := Decode(strings.NewReader(doc + "block\n")); err == nil {
		t.Fatal("waf: block was accepted")
	}
}
