package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/doppelops/aegis/pkg/engine"
)

// TrapsConfig configures trap paths: addresses no real visitor asks for, so asking for one marks the
// client as a scanner.
type TrapsConfig struct {
	Enabled    bool       `yaml:"enabled" json:"enabled" doc:"Turn on trap paths (proxy mode). Off by default. Needs at least one entry in presets or paths."`
	Presets    StringList `yaml:"presets,omitempty" json:"presets,omitempty" doc:"Built-in trap sets: wordpress (/wp-login.php, /xmlrpc.php, /wp-admin/*, /wp-includes/*; never use it in front of a real WordPress site) and dotfiles (/.env, /.git/*, /.svn/*, /.htaccess, /.DS_Store)."`
	Paths      StringList `yaml:"paths,omitempty" json:"paths,omitempty" doc:"Your own trap paths: an exact path, or /prefix/* for the prefix and everything under it."`
	Action     string     `yaml:"action" json:"action" doc:"What a trap hit does: ban (refuse it and ban the address for ban_ttl) or deny (refuse that request only). Watch-only routes only record the hit."`
	BanTTL     Duration   `yaml:"ban_ttl" json:"ban_ttl" doc:"How long a trap ban lasts [1m,720h] (default 24h)."`
	StatusCode int        `yaml:"status_code" json:"status_code" doc:"HTTP status sent for a trap hit: 403, 404 (default), 410 or 418."`
	NeverBan   StringList `yaml:"never_ban,omitempty" json:"never_ban,omitempty" doc:"IP addresses or CIDR ranges a trap never bans. Private, loopback and trusted proxy addresses are never banned either."`
}

var trapPresets = map[string][]string{
	"wordpress": {"/wp-login.php", "/xmlrpc.php", "/wp-admin/*", "/wp-includes/*"},
	"dotfiles":  {"/.env", "/.git/*", "/.svn/*", "/.htaccess", "/.DS_Store"},
}

// TrapPresetNames lists the built-in trap sets in alphabetical order.
func TrapPresetNames() []string {
	names := make([]string, 0, len(trapPresets))
	for name := range trapPresets {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func defaultTraps() TrapsConfig {
	return TrapsConfig{Action: "ban", BanTTL: Duration(24 * time.Hour), StatusCode: 404}
}

// Patterns returns the trap patterns from the presets and custom paths, without duplicates.
func (t TrapsConfig) Patterns() []string {
	var out []string
	add := func(list []string) {
		for _, p := range list {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	for _, name := range t.Presets {
		add(trapPresets[name])
	}
	add(t.Paths)
	return out
}

// Validate checks the trap settings, whether or not they are enabled.
func (t TrapsConfig) Validate() error {
	for _, name := range t.Presets {
		if _, ok := trapPresets[name]; !ok {
			return fmt.Errorf("config: traps.presets: unknown preset %q (want wordpress or dotfiles)", name)
		}
	}
	for _, p := range t.Paths {
		if err := validateTrapPath(p); err != nil {
			return err
		}
	}
	if t.Enabled && len(t.Presets) == 0 && len(t.Paths) == 0 {
		return errors.New("config: traps.enabled needs at least one entry in traps.presets or traps.paths")
	}
	if err := oneOf("traps.action", t.Action, "ban", "deny"); err != nil {
		return err
	}
	if ttl := t.BanTTL.Duration(); ttl < time.Minute || ttl > 720*time.Hour {
		return errors.New("config: traps.ban_ttl must be in [1m,720h]")
	}
	if !slices.Contains([]int{403, 404, 410, 418}, t.StatusCode) {
		return errors.New("config: traps.status_code must be 403, 404, 410 or 418")
	}
	for _, raw := range t.NeverBan {
		if _, err := ParseAddrOrPrefix(raw); err != nil {
			return fmt.Errorf("config: traps.never_ban: %w", err)
		}
	}
	return nil
}

func validateTrapPath(p string) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsFunc(p, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return fmt.Errorf("config: traps.paths: %q must start with \"/\" and contain no spaces or control characters", p)
	}
	if p == "/" || p == "/*" {
		return fmt.Errorf("config: traps.paths: %q would trap every visitor", p)
	}
	// Requests are matched on their canonical path, so a pattern in any other form would never match.
	base := strings.TrimSuffix(p, "/*")
	if canon, err := engine.CanonicalizePath(base); err != nil || canon != base || strings.ContainsAny(base, "*?#") {
		return fmt.Errorf("config: traps.paths: %q must be a plain path or end in /* (no query, other wildcards, \"..\" or \"//\")", p)
	}
	return nil
}

// ParseAddrOrPrefix reads an IP address or CIDR range (no zone) as a masked prefix.
func ParseAddrOrPrefix(raw string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(raw); err == nil {
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR range", raw)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
