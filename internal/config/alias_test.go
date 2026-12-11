package config_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

// A short document can name one long list thousands of times. Decoding it must not copy the list
// every time.
func TestDecodeRefusesRunawayAliases(t *testing.T) {
	doc := "version: 1\nserver:\n  proxy:\n    routes:\n" +
		"      - hosts: &many [" + strings.Repeat("a,", 20000) + "a]\n" +
		strings.Repeat("      - hosts: *many\n", 500)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := config.DecodeRaw(strings.NewReader(doc))
	runtime.ReadMemStats(&after)
	t.Logf("%d KiB document, %d MiB allocated, err=%v", len(doc)>>10, (after.TotalAlloc-before.TotalAlloc)>>20, err)
	if err == nil || !strings.Contains(err.Error(), "alias") {
		t.Fatalf("DecodeRaw error = %v, want the aliases refused", err)
	}
}

func TestDecodeKeepsOrdinaryAliases(t *testing.T) {
	cfg, err := config.DecodeRaw(strings.NewReader(`
version: 1
server:
  proxy:
    routes:
      - {name: a, hosts: &site [a.example.com], paths: ["/*"], upstream: "http://127.0.0.1:1"}
      - {name: b, hosts: *site, paths: ["/x"], upstream: "http://127.0.0.1:1"}
`))
	if err != nil || len(cfg.Server.Proxy.Routes) != 2 || len(cfg.Server.Proxy.Routes[1].Hosts) != 1 {
		t.Fatalf("DecodeRaw = %+v, %v", cfg.Server.Proxy.Routes, err)
	}
}
