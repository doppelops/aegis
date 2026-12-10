package config

import (
	"errors"
	"fmt"
	"slices"
)

// maxWAFBodyLimit caps how much of a request body the web application firewall may hold in memory.
const maxWAFBodyLimit = 10 << 20

// WAFConfig configures the optional web application firewall: Coraza with the OWASP Core Rule Set.
type WAFConfig struct {
	Enabled          bool   `yaml:"enabled" json:"enabled" doc:"Turn on the web application firewall (proxy mode): the OWASP Core Rule Set checks each request on its way to the upstream for SQL injection, cross-site scripting and similar attacks. Off by default."`
	Mode             string `yaml:"mode" json:"mode" doc:"observe (default: record what would be blocked, block nothing) or enforce (block it). Watch-only (shadow) routes are never blocked. A route can override this with its waf setting."`
	ParanoiaLevel    int    `yaml:"paranoia_level" json:"paranoia_level" doc:"Core Rule Set paranoia level 1-4 (default 1). Higher levels catch more and block more legitimate requests."`
	ExcludeRules     []int  `yaml:"exclude_rules,omitempty" json:"exclude_rules,omitempty" doc:"Rule IDs to turn off, for example 911100 to allow PUT, PATCH and DELETE."`
	RulesFile        string `yaml:"rules_file,omitempty" json:"rules_file,omitempty" doc:"Optional file of your own SecLang rules (at most 1 MiB), loaded before the Core Rule Set. Changed only on the server."`
	RequestBodyLimit int    `yaml:"request_body_limit" json:"request_body_limit" doc:"Bytes of each request body to inspect [0,10485760] (default 32768). Larger bodies are passed on whole but only this much is checked; 0 checks no bodies. Checking costs about 3 ms of CPU per KiB."`
}

func defaultWAF() WAFConfig {
	return WAFConfig{Mode: "observe", ParanoiaLevel: 1, RequestBodyLimit: 32 << 10}
}

// Validate checks the firewall settings, whether or not it is enabled.
func (w WAFConfig) Validate() error {
	if w.Enabled && !wafBuilt {
		return errors.New("config: waf.enabled: this build of Aegis was made without the web application firewall (build tag aegis_no_waf); set waf.enabled to false or use a standard build")
	}
	if err := oneOf("waf.mode", w.Mode, "observe", "enforce"); err != nil {
		return err
	}
	if w.ParanoiaLevel < 1 || w.ParanoiaLevel > 4 {
		return errors.New("config: waf.paranoia_level must be 1, 2, 3 or 4")
	}
	if i := slices.IndexFunc(w.ExcludeRules, func(id int) bool { return id <= 0 }); i >= 0 {
		return fmt.Errorf("config: waf.exclude_rules: %d is not a rule ID", w.ExcludeRules[i])
	}
	if w.RequestBodyLimit < 0 || w.RequestBodyLimit > maxWAFBodyLimit {
		return fmt.Errorf("config: waf.request_body_limit must be in [0,%d]", maxWAFBodyLimit)
	}
	return nil
}
