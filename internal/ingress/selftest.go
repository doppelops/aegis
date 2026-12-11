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

// selfTestPassed is the page Aegis itself serves at the test address once the visitor holds a pass.
var selfTestPassed = template.Must(template.New("passed").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Passed · Aegis test</title>
<style>body{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f8fb;color:#1a2232}
main{max-width:30rem;padding:2rem;text-align:center}h1{font-size:1.4rem;margin:0 0 .5rem}p{margin:.4rem 0;color:#4a5568}code{font-size:.9em}</style>
</head><body><main><h1>Passed</h1>
<p><code>{{.Host}}</code> is behind Aegis: this page came from Aegis, not from the site.</p>
<p>You solved a {{.Kind}} challenge and hold a pass for this browser.</p>
<p><a href="/">Go to the site</a></p></main></body></html>`))

// SelfTestPath returns the always-challenge test address, <challenge.path_prefix>/test.
func SelfTestPath(chal engine.Challenger) string {
	return strings.TrimSuffix(chal.VerifyPath(), "/verify") + "/test"
}

// ServeSelfTest always challenges (PoW, or metarefresh with ?kind=metarefresh) in enforce mode,
// whatever the route's mode, using the real token, verify and pass-cookie flow. Once the visitor holds a
// pass of that tier, Aegis answers with its own page instead of proxying. The pass earned here works
// only here, and neither issuing nor solving a test challenge is recorded in behavior buckets.
func ServeSelfTest(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, eng *engine.Engine, chal engine.Challenger, rec engine.OutcomeRecorder, bus *engine.EventBus, metrics *telemetry.Metrics) {
	kind := engine.ActionPoW
	if r.URL.Query().Get("kind") == "metarefresh" {
		kind = engine.ActionMetaRefresh
	}
	pass, passStatus, replayed := CheckPass(w, r, &meta, chal, rec, metrics)
	held := meta.PassTier
	if tier, ok := strings.CutPrefix(pass.ClearedTier, engine.SelfTestTierPrefix); ok && passStatus == engine.TokenValid && !replayed {
		held = engine.Action(tier)
	}
	if held == engine.ActionPoW || held == kind {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = selfTestPassed.Execute(w, map[string]string{"Host": meta.Host, "Kind": string(held)})
		metrics.ObserveRequest("allow", http.StatusOK)
		return
	}
	dec := engine.Decision{Action: kind, Mode: engine.ModeEnforce, Reason: selfTestReason, EvaluatedAt: time.Now(), SelfTest: true}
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
