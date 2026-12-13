package challenge_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// answerWithInteraction solves a challenge and sends report as the "interaction" field; {n} in report
// becomes the start of this challenge's nonce, the way the built-in page fills it.
func answerWithInteraction(t *testing.T, h harness, report string) engine.VerifyResult {
	t.Helper()
	rec, form := h.issue(t, "/", strongMeta, powDec)
	m := nonceRe.FindStringSubmatch(rec.Body.String())
	if form == nil || m == nil {
		t.Fatal("no form or nonce on the challenge page")
	}
	if report != "" {
		form.Set("interaction", strings.ReplaceAll(report, "{n}", m[1][:8]))
	}
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return h.chal.Verify(httptest.NewRecorder(), req, strongMeta)
}

func TestInteractionObserve(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.Interaction.Mode = "observe" })
	for _, tc := range []struct {
		name, report, reason string // reason "" means a plain pass
	}{
		// Real visitors of every kind: nothing they do scores, and doing nothing is the usual case.
		{"touched nothing", `{"n":"{n}","u":0,"f":[]}`, ""},
		{"no report (custom template)", "", ""},
		{"keyboard or screen reader (no pointer at all)", `{"n":"{n}","u":0,"f":[]}`, ""},
		{"one weak flag alone", `{"n":"{n}","u":0,"f":["lin"]}`, ""},
		{"instant input alone", `{"n":"{n}","u":0,"f":["early"]}`, ""},
		{"unknown flags ignored", `{"n":"{n}","u":0,"f":["zz","lin"]}`, ""},
		{"a flag listed twice counts once", `{"n":"{n}","u":0,"f":["lin","lin"]}`, ""},
		// Faked input.
		{"scripted events", `{"n":"{n}","u":3,"f":[]}`, "interaction-observed:untrusted_events"},
		{"robotic path and metronome timing", `{"n":"{n}","u":0,"f":["met","lin"]}`, "interaction-observed:metronome_timing,robotic_path"},
		{"report from another challenge", `{"n":"AAAAAAAA","u":0,"f":[]}`, "interaction-observed:nonce_mismatch"},
		{"copied report with a flag", `{"n":"AAAAAAAA","u":0,"f":["lin"]}`, "interaction-observed:nonce_mismatch,robotic_path"},
		{"unreadable report", `{"n":`, ""},
		{"oversized report", `{"n":"{n}","u":0,"f":["` + strings.Repeat("x", 300) + `"]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := answerWithInteraction(t, h, tc.report)
			want := tc.reason
			if want == "" {
				want = "pow"
			}
			if !res.Solved || res.Reason != want {
				t.Fatalf("result = %+v, want a pass with reason %q (observe never refuses)", res, want)
			}
		})
	}
}

func TestInteractionMalformedScoresAtLowThreshold(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.Interaction.Mode, c.Interaction.Threshold = "observe", 40 })
	if res := answerWithInteraction(t, h, `{"n":`); res.Reason != "interaction-observed:malformed_interaction" {
		t.Fatalf("reason = %q", res.Reason)
	}
}

func TestInteractionOffIgnoresTheReport(t *testing.T) {
	h := newHarness(t, 0, nil) // the default
	if res := answerWithInteraction(t, h, `{"n":"{n}","u":5,"f":["lin","met"]}`); !res.Solved || res.Reason != "pow" {
		t.Fatalf("off = %+v, want a plain pass", res)
	}
}

func TestInteractionCounted(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.Interaction.Mode = "observe" })
	answerWithInteraction(t, h, `{"n":"{n}","u":1,"f":[]}`)
	m := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), `aegis_interaction_detected_total{mode="observe"} 1`) {
		t.Fatal("interaction detection not counted")
	}
}

// A check that refuses without tags is named on its own, with no trailing colon.
func TestRefusalWithoutTagsHasNoTrailingColon(t *testing.T) {
	h := automationHarness(t, "off")
	h.chal.AddVerifyCheck(fakeCheck{name: "probe", result: engine.VerifyCheckResult{Reject: true}})
	if _, res := answer(t, h, powDec, cleanSignals, true); res.Reason != "probe" {
		t.Fatalf("reason = %q, want probe", res.Reason)
	}
}
