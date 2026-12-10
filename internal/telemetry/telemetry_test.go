package telemetry_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/telemetry"
)

func TestNewLoggerFormats(t *testing.T) {
	t.Run("json default", func(t *testing.T) {
		var buf bytes.Buffer
		telemetry.NewLogger("json", &buf).Info("hello", "k", "v")
		out := buf.String()
		if !strings.Contains(out, `"msg":"hello"`) || !strings.Contains(out, `"k":"v"`) {
			t.Fatalf("unexpected json log: %s", out)
		}
	})

	t.Run("text format", func(t *testing.T) {
		var buf bytes.Buffer
		telemetry.NewLogger("text", &buf).Info("hello", "k", "v")
		out := buf.String()
		if !strings.Contains(out, "msg=hello") || !strings.Contains(out, "k=v") {
			t.Fatalf("unexpected text log: %s", out)
		}
	})
}

func TestMetricsNilSafety(_ *testing.T) {
	var nilMetrics *telemetry.Metrics
	nilMetrics.ObserveRequest("allow", http.StatusOK)
	nilMetrics.IncOriginError()
	nilMetrics.IncConfigReloadError()
	nilMetrics.IncProxyProtocolRejected("untrusted_peer")
	nilMetrics.IncProviderError("feeds")
	nilMetrics.IncPolicyError()
	nilMetrics.ObserveDecision("", "shadow", "deny")
	nilMetrics.SetBuildInfo("v0.2.0", "abc123")
	nilMetrics.SetConfigReloadSuccess(time.Unix(1700000000, 0))
	nilMetrics.ObserveChallenge("pow", "issued")
	nilMetrics.ObserveToken("valid")
	nilMetrics.IncBehaviorTrip("burst")
	nilMetrics.IncBehaviorAutoBan("burst")
	nilMetrics.ObserveEvalDuration(100 * time.Microsecond)
	nilMetrics.IncFeedRefreshError("drop")
	nilMetrics.SetFeedEntries("drop", "blocklist", 10)
	nilMetrics.SetReady(true)
}

func TestMetricsRecording(t *testing.T) {
	m := telemetry.NewMetrics()
	for _, code := range []int{101, 200, 302, 404, 502, 999} {
		m.ObserveRequest("allow", code)
	}
	m.IncOriginError()
	m.IncConfigReloadError()
	m.IncProxyProtocolRejected("untrusted_peer")
	m.IncProviderError("feeds")
	m.IncPolicyError()
	m.ObserveDecision("", "shadow", "deny")
	m.SetBuildInfo("v0.1.0", "old")
	m.SetBuildInfo("v0.2.0", "abc123")
	m.SetConfigReloadSuccess(time.Unix(1700000000, 0))
	m.ObserveChallenge("pow", "issued")
	m.ObserveChallenge("verify", "solved")
	m.ObserveToken("valid")
	m.ObserveToken("binding_mismatch")
	m.IncBehaviorTrip("burst")
	m.IncBehaviorAutoBan("burst")
	m.ObserveEvalDuration(150 * time.Microsecond)
	m.ObserveEvalDuration(-5 * time.Millisecond)
	m.IncFeedRefreshError("drop")
	m.SetFeedEntries("drop", "blocklist", 12)
	m.SetReady(true)

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`aegis_requests_total{action="allow",route="",status_class="1xx"} 1`,
		`aegis_requests_total{action="allow",route="",status_class="2xx"} 1`,
		`aegis_requests_total{action="allow",route="",status_class="3xx"} 1`,
		`aegis_requests_total{action="allow",route="",status_class="4xx"} 1`,
		`aegis_requests_total{action="allow",route="",status_class="5xx"} 1`,
		`aegis_requests_total{action="allow",route="",status_class="other"} 1`,
		`aegis_origin_errors_total 1`,
		`aegis_config_reload_errors_total 1`,
		`aegis_proxy_protocol_rejected_total{reason="untrusted_peer"} 1`,
		`aegis_provider_errors_total{provider="feeds"} 1`,
		`aegis_policy_errors_total 1`,
		`aegis_decisions_total{action="deny",mode="shadow",route=""} 1`,
		`aegis_build_info{commit="abc123",version="v0.2.0"} 1`,
		`aegis_config_last_reload_success_timestamp_seconds 1.7e+09`,
		`aegis_challenges_total{kind="pow",outcome="issued"} 1`,
		`aegis_challenges_total{kind="verify",outcome="solved"} 1`,
		`aegis_tokens_total{outcome="valid"} 1`,
		`aegis_tokens_total{outcome="binding_mismatch"} 1`,
		`aegis_behavior_trips_total{bucket="burst"} 1`,
		`aegis_behavior_auto_bans_total{bucket="burst"} 1`,
		`aegis_eval_duration_seconds_count 2`,
		`aegis_feed_refresh_errors_total{feed="drop"} 1`,
		`aegis_feed_entries{feed="drop",kind="blocklist"} 12`,
		`go_goroutines `,
		`aegis_ready 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, `version="v0.1.0"`) {
		t.Fatalf("SetBuildInfo should replace previous build_info series:\n%s", body)
	}
	if runtime.GOOS == "linux" && !strings.Contains(body, "process_resident_memory_bytes ") {
		t.Fatalf("missing process_resident_memory_bytes on linux:\n%s", body)
	}

	m.SetReady(false)
	rec2 := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec2.Body.String(), "aegis_ready 0") {
		t.Fatalf("expected aegis_ready 0 after SetReady(false):\n%s", rec2.Body.String())
	}
}
