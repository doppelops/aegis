//go:build aegis_no_waf

// Package waf is the optional web application firewall. This build was made without it.
package waf

import (
	"errors"
	"net/http"
	"net/netip"

	"github.com/doppelops/aegis/internal/config"
)

// Firewall is never constructed in this build.
type Firewall struct{}

// New always fails: config validation already refuses waf.enabled in this build.
func New(config.WAFConfig) (*Firewall, error) {
	return nil, errors.New("waf: this build of Aegis was made without the web application firewall (build tag aegis_no_waf)")
}

// Inspect lets every request through.
func (*Firewall) Inspect(*http.Request, netip.Addr) (int, []int, error) { return 0, nil, nil }
