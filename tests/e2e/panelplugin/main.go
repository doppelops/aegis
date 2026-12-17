// Command panelplugin is Aegis with one demo plugin panel, one demo code step, one demo tagger and one demo
// check with a page script, for the end-to-end tests of the Console's Add-ons page, the code step picker
// and engine.VerifyCheckScript (make test-e2e builds it as bin/aegis-e2e-panels). It is not shipped.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/doppelops/aegis/cmd/aegis/aegiscmd"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

// demo keeps its settings in memory; they last until the process stops.
type demo struct {
	mu     sync.Mutex
	mode   string
	limit  int
	checks int
	paths  []string
	days   []string
	rules  []map[string]any
}

func (*demo) PanelID() string { return "e2e-demo" }

func (d *demo) Snapshot(context.Context) plugin.PanelState {
	d.mu.Lock()
	defer d.mu.Unlock()
	lo, hi := 1, 1000
	status := map[string]plugin.PanelStatus{"off": plugin.StatusOff, "observe": plugin.StatusObserve, "enforce": plugin.StatusOK}[d.mode]
	return plugin.PanelState{
		Title: "Demo panel", Summary: "A test plugin with one setting of each common kind.",
		Category: plugin.CategoryProtection, Status: status, EventsTag: "demo:",
		Metrics: []plugin.PanelMetric{
			{Label: "Checks run", Value: fmt.Sprint(d.checks), EventsTag: "demo:check"},
			{Label: "Limit", Value: fmt.Sprint(d.limit)},
			{Label: "Detail counter", Value: "0", Secondary: true, EventsTag: "demo:detail"},
		},
		Fields: []plugin.PanelField{
			{Key: "mode", Label: "Mode", Kind: plugin.KindMode, Value: d.mode},
			{Key: "limit", Label: "Limit", Help: "1 to 1000", Kind: plugin.KindInt, Value: d.limit, Min: &lo, Max: &hi, Unit: "items"},
			{Key: "paths", Label: "Paths", Kind: plugin.KindStringList, Value: slices.Clone(d.paths), Group: "Lists"},
			{Key: "days", Label: "Days", Kind: plugin.KindMultiSelect, Value: slices.Clone(d.days), Group: "Lists",
				Options: []plugin.PanelOption{{Value: "mon", Label: "Monday"}, {Value: "sat", Label: "Saturday"}, {Value: "sun", Label: "Sunday"}}},
			{Key: "rules", Label: "Pacing rules", Kind: plugin.KindTable, Value: cloneRows(d.rules), Group: "Rules",
				Columns: []plugin.PanelColumn{
					{Key: "name", Label: "Rule name", Kind: plugin.KindString},
					{Key: "rate", Label: "Rate", Kind: plugin.KindInt, Default: 30, Min: &lo, Max: &hi, Unit: "/min"},
					{Key: "tags", Label: "Tags", Kind: plugin.KindStringList},
				}},
		},
		Actions:  []plugin.PanelAction{{ID: "check", Label: "Run check", Confirm: "Run the demo check now?"}},
		Writable: true,
	}
}

func (d *demo) Apply(ctx context.Context, values map[string]any) (plugin.PanelState, error) {
	// A check across fields, which only the plugin can make.
	if n, ok := values["limit"].(int); ok && n > 500 && values["mode"] == "enforce" {
		return plugin.PanelState{}, fmt.Errorf("try a limit above 500 in Watch first: %w", plugin.ErrPanelValidation)
	}
	d.mu.Lock()
	if m, ok := values["mode"].(string); ok {
		d.mode = m
	}
	if n, ok := values["limit"].(int); ok {
		d.limit = n
	}
	if l, ok := values["paths"].([]string); ok {
		d.paths = l
	}
	if l, ok := values["days"].([]string); ok {
		d.days = l
	}
	if rows, ok := values["rules"].([]map[string]any); ok {
		d.rules = cloneRows(rows)
	}
	d.mu.Unlock()
	return d.Snapshot(ctx), nil
}

func (d *demo) Invoke(ctx context.Context, action string) (plugin.PanelActionResult, error) {
	if action != "check" {
		return plugin.PanelActionResult{}, plugin.ErrUnknownAction
	}
	d.mu.Lock()
	d.checks++
	d.mu.Unlock()
	s := d.Snapshot(ctx)
	return plugin.PanelActionResult{OK: true, Message: "Demo check passed.", State: &s}, nil
}

// hits tags requests under /demo-hit/ with demo:hit (score 0), so the Add-ons page's Watch → Enforce
// check has real events to count. Requests under /demo-check/ get a proof-of-work challenge.
type hits struct{}

var hitTags, challengeTags = []string{"demo:hit"}, []string{"demo:challenge"}

var _ engine.SignalProvider = hits{}

func (hits) Name() string { return "e2e-hits" }
func (hits) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	switch {
	case strings.HasPrefix(snap.Meta.Path, "/demo-hit/"):
		return engine.SignalResult{Tags: hitTags}, nil
	case strings.HasPrefix(snap.Meta.Path, "/demo-check/"):
		return engine.SignalResult{ShortCircuit: engine.ActionPoW, Tags: challengeTags}, nil
	}
	return engine.SignalResult{}, nil
}

// probe is a demo check with a page script: the script echoes the challenge's data back in a field of
// its own, and the check notes whether the answer came back (probe_ok) or not (probe_missing).
type probe struct{}

const probeData, probeField = "e2e-data", "e2e_probe"

// probeScript runs on the challenge page under its CSP: it reads its data and adds its answer to the form.
const probeScript = `(function () {
  var data = JSON.parse(document.getElementById("aegis-checks").dataset.checks)["e2e-probe"];
  var el = document.createElement("input");
  el.type = "hidden";
  el.name = "` + probeField + `";
  el.setAttribute("data-aegis-check", "");
  el.value = "seen:" + data;
  document.getElementById("aegis-pow").appendChild(el);
})();`

var _ engine.VerifyCheckScript = probe{}

func (probe) Name() string                                        { return "e2e-probe" }
func (probe) PageData(engine.RequestMeta, engine.Decision) string { return probeData }
func (probe) PageScript() (uint64, string)                        { return 1, probeScript }
func (probe) Check(r *http.Request, _ engine.RequestMeta, sub engine.VerifySubmission) engine.VerifyCheckResult {
	switch {
	case sub.Data == "": // no script was served with this challenge
		return engine.VerifyCheckResult{}
	case r.Form.Get(probeField) == "seen:"+sub.Data:
		return engine.VerifyCheckResult{Tags: []string{"probe_ok"}}
	}
	return engine.VerifyCheckResult{Tags: []string{"probe_missing"}}
}

// word is a demo code step: the visitor types a word.
type word struct{}

func (word) Name() string              { return "e2e-word" }
func (word) Label() string             { return "Demo word" }
func (word) Summary() string           { return "Type the word on the page." }
func (word) Normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
func (word) New(engine.RequestMeta) (engine.StepInstance, error) {
	return engine.StepInstance{Answer: "aegis", Page: engine.StepPage{Prompt: "Type the word aegis.", MaxLen: 16}}, nil
}

func cloneRows(in []map[string]any) []map[string]any {
	out := make([]map[string]any, len(in))
	for i, r := range in {
		cp := make(map[string]any, len(r))
		for k, v := range r {
			if sl, ok := v.([]string); ok {
				cp[k] = slices.Clone(sl)
			} else {
				cp[k] = v
			}
		}
		out[i] = cp
	}
	return out
}

func main() {
	engine.RegisterChallengeStep(word{})
	plugin.RegisterSignalProvider("e2e-hits", func(plugin.Env) (hits, error) { return hits{}, nil })
	plugin.RegisterVerifyCheck("e2e-probe", func(plugin.Env) (probe, error) { return probe{}, nil })
	plugin.RegisterPanel("e2e-demo", func(plugin.Env) (*demo, error) { return &demo{mode: "observe", limit: 10}, nil })
	os.Exit(aegiscmd.Main(os.Args[1:], aegiscmd.Build{}))
}
