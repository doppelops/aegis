package challenge

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxSignalsBytes = 512
	strongSignal    = 100 // a stock automation tool says so itself
	weakSignal      = 40  // odd, but some real browsers do it too
)

// automationSignals is what the challenge page reports in the "signals" form field. These checks catch
// stock automation tools that do not hide; a client that lies in them passes.
type automationSignals struct {
	WebDriver   bool     `json:"wd"` // navigator.webdriver
	HeadlessUA  bool     `json:"hl"` // User-Agent names HeadlessChrome
	Globals     []string `json:"ag"` // variables that automation tools leave on the page
	ZeroWindow  bool     `json:"zw"` // the window has no outer size
	NoLanguages bool     `json:"nl"` // navigator.languages is empty
}

// scoreAutomation scores a "signals" field. The returned tags are fixed names, never client text.
// scripted marks a submission made by script, which the built-in page always sends signals with.
func scoreAutomation(raw string, scripted bool) (score int, tags []string) {
	add := func(hit bool, weight int, tag string) {
		if hit {
			score += weight
			tags = append(tags, tag)
		}
	}
	if raw == "" {
		add(scripted, weakSignal, "missing_signals")
		return score, tags
	}
	var s automationSignals
	if len(raw) > maxSignalsBytes || json.Unmarshal([]byte(raw), &s) != nil {
		add(true, weakSignal, "malformed_signals")
		return score, tags
	}
	add(s.WebDriver, strongSignal, "webdriver")
	add(s.HeadlessUA, strongSignal, "headless_ua")
	add(len(s.Globals) > 0, strongSignal, "automation_global")
	add(s.ZeroWindow, weakSignal, "zero_window")
	add(s.NoLanguages, weakSignal, "no_languages")
	return score, tags
}

// checkAutomation applies challenge.automation to a proof-of-work answer that has already been
// accepted, so only a client that did the work learns anything. detected lists the tags when the score
// reaches the threshold; reject is true if the answer must be refused for it. Metarefresh challenges
// run no script and are never checked.
func (c *Challenger) checkAutomation(r *http.Request, cfg config.AutomationCheckConfig, kind engine.Action) (detected string, reject bool) {
	if kind != engine.ActionPoW || (cfg.Mode != "observe" && cfg.Mode != "enforce") {
		return "", false
	}
	score, tags := scoreAutomation(r.Form.Get("signals"), wantsJSONVerify(r))
	if score < cfg.Threshold {
		return "", false
	}
	c.metrics.ObserveAutomation(cfg.Mode)
	return strings.Join(tags, ","), cfg.Mode == "enforce"
}
