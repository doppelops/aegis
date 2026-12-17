package ingress

import (
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const selfTestReason = "self-test"

// selfTestPassedPage is the page Aegis itself serves at the test address once the visitor holds a pass.
var selfTestPassedPage = template.Must(template.New("passed").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Passed · {{.Product}} test</title>
<style>body{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f8fb;color:#1a2232}
main{max-width:30rem;padding:2rem;text-align:center}h1{font-size:1.4rem;margin:0 0 .5rem}p{margin:.4rem 0;color:#4a5568}code{font-size:.9em}</style>
</head><body><main><h1>Passed</h1>
<p><code>{{.Host}}</code> is behind {{.Product}}: this page came from {{.Product}}, not from the site.</p>
<p>You solved a {{.Kind}} challenge and hold a pass for this browser.</p>
{{if or (eq .Kind "hold") (eq .Kind "code")}}<p>Open this address again in a minute to try the same step again.</p>{{end}}
<p>Try another: <a href="?kind=hold">press and hold</a> · <a href="?kind=code">type a code</a> · <a href="?kind=metarefresh">no-JavaScript</a></p>
<p><a href="/">Go to the site</a></p></main></body></html>`))

// stepRetryAfter is how long a pass through a ladder step shows the passed page: long enough to land on
// it after solving, short enough that opening the address again tries the step again.
const stepRetryAfter = time.Minute

// selfTestPassed reports whether a pass of tier held, issued at issued, answers a test of want. A harder
// plain challenge clears an easier one (metarefresh < PoW); a ladder step (hold, code) is cleared only
// by passing that same step just now, so every visit to its address can try it again.
func selfTestPassed(held, want engine.Action, issued time.Time) bool {
	if want == "hold" || want == "code" {
		return held == want && time.Since(issued) < stepRetryAfter
	}
	rank := map[engine.Action]int{engine.ActionMetaRefresh: 1, engine.ActionPoW: 2, "hold": 2, "code": 2}
	return rank[held] >= rank[want] && rank[held] > 0
}

// SelfTestPath returns the always-challenge test address, <challenge.path_prefix>/test.
func SelfTestPath(chal engine.Challenger) string {
	return strings.TrimSuffix(chal.VerifyPath(), "/verify") + "/test"
}

// ServeSelfTest always challenges (PoW, metarefresh with ?kind=metarefresh, or PoW then a ladder
// step with ?kind=hold or ?kind=code) in enforce mode,
// whatever the route's mode, using the real token, verify and pass-cookie flow. Once the visitor holds a
// pass of that tier, Aegis answers with its own page instead of proxying. The pass earned here works
// only here, and neither issuing nor solving a test challenge is recorded in behavior buckets.
func ServeSelfTest(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, eng *engine.Engine, chal engine.Challenger, rec engine.OutcomeRecorder, bus *engine.EventBus, metrics *telemetry.Metrics) {
	kind, want := engine.ActionPoW, engine.ActionPoW
	switch r.URL.Query().Get("kind") {
	case "metarefresh":
		kind, want = engine.ActionMetaRefresh, engine.ActionMetaRefresh
	case "hold", "code": // a step of the challenge ladder, after the usual proof of work
		want = engine.Action(r.URL.Query().Get("kind"))
	}
	pass, passStatus, replayed := CheckPass(w, r, &meta, chal, rec, metrics)
	held := meta.PassTier
	if tier, ok := strings.CutPrefix(pass.ClearedTier, engine.SelfTestTierPrefix); ok && passStatus == engine.TokenValid && !replayed {
		held = engine.Action(tier)
	}
	if selfTestPassed(held, want, pass.IssuedAt) {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = selfTestPassedPage.Execute(w, map[string]string{"Host": meta.Host, "Kind": string(held), "Product": engine.DefaultProductIdentity().Name})
		metrics.ObserveRequest("allow", http.StatusOK)
		return
	}
	dec := engine.Decision{Action: kind, Mode: engine.ModeEnforce, Reason: selfTestReason, EvaluatedAt: time.Now(), SelfTest: true}
	if want == "hold" || want == "code" {
		dec.SelfTestStep = string(want)
	}
	if kind == engine.ActionPoW {
		dec.Difficulty = eng.Scoring().PowMin
	}
	status, issued := chal.Challenge(w, r, meta, dec)
	ObserveChallengeIssuance(metrics, kind, status, issued)
	if issued {
		EmitChallenge(bus, rec, engine.EventChallengeIssued, meta, dec, "", false)
	}
	metrics.ObserveRequest(string(kind), status)
}
