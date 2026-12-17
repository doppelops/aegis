package challenge

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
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

// automationCheck is the built-in engine.VerifyCheck: challenge.automation applied to a proof-of-work
// answer. It reports the tags when the score reaches the threshold, and refuses the answer in enforce
// mode. Metarefresh challenges run no script and are never checked.
type automationCheck struct {
	cfg     func() config.AutomationCheckConfig
	metrics *telemetry.Metrics
}

func (automationCheck) Name() string { return "automation" }

func (a automationCheck) Check(r *http.Request, _ engine.RequestMeta, sub engine.VerifySubmission) engine.VerifyCheckResult {
	cfg := a.cfg()
	if sub.Kind != engine.ActionPoW || cfg.Mode == "off" {
		return engine.VerifyCheckResult{}
	}
	score, tags := scoreAutomation(r.Form.Get("signals"), sub.Scripted)
	if score < cfg.Threshold {
		return engine.VerifyCheckResult{}
	}
	a.metrics.ObserveAutomation(cfg.Mode)
	return engine.VerifyCheckResult{Score: score, Tags: tags, Reject: cfg.Mode == "enforce", StepUp: cfg.Mode == "step_up"}
}

// checkVerdict is what the checks made of an accepted answer. reject is the first refusing check's
// reason ("<name>:<tags>"); stepUp the first step-up verdict ("<name>-stepup:<tags>"); observed lists
// what the others saw ("<name>-observed:<tags>", joined by "; "). toCode reports that a check stepping
// up asked for the code step. tags is every tag the checks that ran reported, as "<name>:<tag>", so
// the answer's event can be found by tag.
type checkVerdict struct {
	observed, stepUp, reject string
	toCode                   bool
	tags                     []string
}

// runChecks runs every VerifyCheck on an accepted answer, until one refuses it.
func (c *Challenger) runChecks(r *http.Request, meta engine.RequestMeta, p challengePayload) checkVerdict {
	var v checkVerdict
	var seen []string
	for _, chk := range *c.checks.Load() {
		name := chk.Name()
		res := chk.Check(r, meta, engine.VerifySubmission{
			Kind: p.Kind, Alg: p.Alg, Nonce: p.Nonce, Scripted: wantsJSONVerify(r), Data: p.CheckData[name],
		})
		if len(res.Tags) == 0 && !res.Reject && !res.StepUp {
			continue
		}
		label := name
		if len(res.Tags) > 0 {
			label += ":" + strings.Join(res.Tags, ",")
		}
		for _, t := range res.Tags {
			v.tags = append(v.tags, name+":"+t)
		}
		switch {
		case res.Reject:
			v.reject = label
			return v
		case res.StepUp:
			v.toCode = v.toCode || res.StepTo == engine.StepToCode
			if v.stepUp == "" {
				v.stepUp = strings.Replace(label, name, name+"-stepup", 1)
			} else {
				seen = append(seen, strings.Replace(label, name, name+"-observed", 1))
			}
		default:
			seen = append(seen, strings.Replace(label, name, name+"-observed", 1))
		}
	}
	v.observed = strings.Join(seen, "; ")
	return v
}

// AddVerifyCheck adds a check that every accepted challenge answer must pass, after the built-in
// automation check. Call it while wiring, before serving; it is safe to call at any time.
func (c *Challenger) AddVerifyCheck(chk engine.VerifyCheck) {
	for {
		cur := c.checks.Load()
		next := append(append(make([]engine.VerifyCheck, 0, len(*cur)+1), *cur...), chk)
		if c.checks.CompareAndSwap(cur, &next) {
			return
		}
	}
}

// maxCheckDataTotal bounds all checks' values together, so the challenge token stays under maxTokenBytes.
const maxCheckDataTotal = 2 * engine.MaxVerifyCheckDataBytes

// checkData asks each check that sends the page a value for this challenge's value. A value that is
// too long, or would take the total past maxCheckDataTotal, is left out (that check then gets "").
// A check with a page script gets its value only when the page serves its script (scripted).
func (c *Challenger) checkData(meta engine.RequestMeta, dec engine.Decision, scripted []string) map[string]string {
	var out map[string]string
	total := 0
	for _, chk := range *c.checks.Load() {
		pd, ok := chk.(engine.VerifyCheckPageData)
		if !ok {
			continue
		}
		if _, sc := chk.(engine.VerifyCheckScript); sc && !slices.Contains(scripted, chk.Name()) {
			continue
		}
		v := pd.PageData(meta, dec)
		if v == "" || len(v) > engine.MaxVerifyCheckDataBytes || total+len(chk.Name())+len(v) > maxCheckDataTotal {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[chk.Name()] = v
		total += len(chk.Name()) + len(v)
	}
	return out
}
