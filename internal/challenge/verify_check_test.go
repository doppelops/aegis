package challenge_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

// fakeCheck is a VerifyCheck a program outside Aegis could add.
type fakeCheck struct {
	name   string
	result engine.VerifyCheckResult
	data   string // PageData value; "" sends none
	got    *[]engine.VerifySubmission
}

func (f fakeCheck) Name() string { return f.name }

func (f fakeCheck) Check(_ *http.Request, _ engine.RequestMeta, sub engine.VerifySubmission) engine.VerifyCheckResult {
	if f.got != nil {
		*f.got = append(*f.got, sub)
	}
	return f.result
}

type fakeDataCheck struct{ fakeCheck }

func (f fakeDataCheck) PageData(engine.RequestMeta, engine.Decision) string { return f.data }

func TestAddedVerifyCheckCanRefuse(t *testing.T) {
	h := automationHarness(t, "off")
	h.chal.AddVerifyCheck(fakeCheck{name: "probe", result: engine.VerifyCheckResult{Score: 90, Tags: []string{"no_pointer", "fast"}, Reject: true}})
	rec, res := answer(t, h, powDec, cleanSignals, true)
	if res.Solved || res.Status != http.StatusForbidden || res.Reason != "probe:no_pointer,fast" || len(rec.Result().Cookies()) != 0 ||
		!slices.Equal(res.Tags, []string{"probe:no_pointer", "probe:fast"}) {
		t.Fatalf("result = %+v, want 403 probe:no_pointer,fast and no cookie", res)
	}
}

func TestAddedVerifyChecksReportWhatTheySaw(t *testing.T) {
	h := automationHarness(t, "observe")
	h.chal.AddVerifyCheck(fakeCheck{name: "quiet"}) // saw nothing: not in the reason
	h.chal.AddVerifyCheck(fakeCheck{name: "probe", result: engine.VerifyCheckResult{Score: 10, Tags: []string{"odd_timing"}}})
	_, res := answer(t, h, powDec, `{"wd":true}`, true)
	want := "automation-observed:webdriver; probe-observed:odd_timing"
	if !res.Solved || res.Reason != want || !slices.Equal(res.Tags, []string{"automation:webdriver", "probe:odd_timing"}) {
		t.Fatalf("result = %+v, want a pass with reason %q", res, want)
	}
}

func TestBuiltInAutomationRefusesBeforeAddedChecks(t *testing.T) {
	h := automationHarness(t, "enforce")
	var got []engine.VerifySubmission
	h.chal.AddVerifyCheck(fakeCheck{name: "probe", result: engine.VerifyCheckResult{Tags: []string{"x"}, Reject: true}, got: &got})
	if _, res := answer(t, h, powDec, `{"wd":true}`, true); res.Reason != "automation:webdriver" {
		t.Fatalf("reason = %q, want the built-in check's", res.Reason)
	}
	if len(got) != 0 {
		t.Fatal("a later check ran after an earlier one refused")
	}
}

func TestVerifyCheckGetsItsPageDataBack(t *testing.T) {
	h := automationHarness(t, "off")
	var got []engine.VerifySubmission
	h.chal.AddVerifyCheck(fakeDataCheck{fakeCheck{name: "probe", data: "probe-7", got: &got}})
	h.chal.AddVerifyCheck(fakeDataCheck{fakeCheck{name: "big", data: strings.Repeat("x", engine.MaxVerifyCheckDataBytes+1), got: &got}})
	h.chal.AddVerifyCheck(fakeCheck{name: "plain", got: &got})
	if _, res := answer(t, h, powDec, cleanSignals, true); !res.Solved {
		t.Fatalf("result = %+v, want a pass", res)
	}
	if len(got) != 3 {
		t.Fatalf("checks run = %d, want 3", len(got))
	}
	for i, want := range []string{"probe-7", "", ""} {
		if got[i].Data != want {
			t.Errorf("check %d Data = %.20q, want %q (oversized values are dropped)", i, got[i].Data, want)
		}
	}
	if got[0].Kind != engine.ActionPoW || got[0].Alg != "" || got[0].Nonce == "" || !got[0].Scripted {
		t.Fatalf("submission = %+v, want pow, sha256 (empty claim), a nonce, scripted", got[0])
	}
}

func TestRegisteredChallengeKindIsListed(t *testing.T) {
	engine.RegisterChallengeKind("test-kind")
	engine.RegisterChallengeKind("test-kind")
	kinds := engine.ChallengeKinds()
	if !slices.Contains(kinds, "test-kind") || slices.Index(kinds, "test-kind") != len(kinds)-1 || kinds[0] != engine.KindPoWSHA256 {
		t.Fatalf("kinds = %v, want built-ins first and test-kind once at the end", kinds)
	}
}
