package acceptance_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
)

func TestV02AegisctlTopOnceAndAssets(t *testing.T) {
	s := newSlice7bStack(t)
	sockPath := mountTestAdminUnixSocket(t, s.handler)
	ctlBin := buildTestAegisctl(t)

	// Seed an active decision (including an embedded ANSI escape to prove terminal sanitization) and a request event.
	runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "decisions", "add",
		"--scope", "ip", "--key", "198.51.100.88", "--ttl", "10m", "--reason", "top\x1b[31m-ban")
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, s.public.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.88")
	assertPublicStatus(t, req, http.StatusForbidden)

	out := runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "top", "--once", "--no-ansi")
	for _, want := range []string{"AEGIS TOP", "mode=proxy", "enforcement=enforce", "198.51.100.88", "top[31m-ban", "request.denied"} {
		if !strings.Contains(out, want) {
			t.Fatalf("aegisctl top --once output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("aegisctl top --once --no-ansi leaked raw ESC byte:\n%q", out)
	}
}

func TestV02GrafanaAndDockerComposeAssets(t *testing.T) {
	// Verify Grafana dashboard JSON is valid and every aegis_* metric referenced actually exists.
	dashRaw, err := os.ReadFile("../../deploy/grafana/aegis-overview.json")
	if err != nil {
		t.Fatalf("read grafana dashboard: %v", err)
	}
	var dash map[string]any
	if err := json.Unmarshal(dashRaw, &dash); err != nil {
		t.Fatalf("invalid grafana dashboard JSON: %v", err)
	}
	if panels, _ := dash["panels"].([]any); len(panels) < 4 {
		t.Fatalf("grafana dashboard has %d panels, want >= 4", len(panels))
	}
	assertDashboardMetricsExist(t, string(dashRaw))

	// Verify examples/docker-compose.yml exists and mounts hardened Aegis + Prometheus + Grafana.
	composeRaw, err := os.ReadFile("../../examples/docker-compose.yml")
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	compose := string(composeRaw)
	for _, want := range []string{"aegis:", "prometheus:", "grafana:", "read_only: true", "cap_drop:", "aegis-overview.json"} {
		if !strings.Contains(compose, want) {
			t.Fatalf("examples/docker-compose.yml missing %q", want)
		}
	}
	if _, err := config.Load(filepath.Join("..", "..", "examples", "compose", "aegis.yaml")); err != nil {
		t.Fatalf("examples/compose/aegis.yaml failed strict config.Load: %v", err)
	}
}

func assertDashboardMetricsExist(t *testing.T, dashJSON string) {
	t.Helper()
	// Scrape real telemetry exposition (touching vector metrics so HELP/TYPE lines appear) and verify every referenced metric exists.
	m := telemetry.NewMetrics()
	m.ObserveRequest("allow", 200)
	m.ObserveDecision("enforce", "allow")
	m.IncProviderError("feeds")
	m.IncProxyProtocolRejected("invalid")
	m.ObserveChallenge("pow", "issued")
	m.ObserveToken("valid")
	m.IncBehaviorTrip("burst")
	m.IncBehaviorAutoBan("burst")
	m.SetBuildInfo("dev", "none")
	m.ObserveEvalDuration(time.Millisecond)
	m.IncFeedRefreshError("googlebot")
	m.SetFeedEntries("googlebot", "safelist", 1)
	m.ObserveWebBotAuth("verified")
	m.IncWebBotAuthRefreshError("dir1")
	m.SetCrowdSecDecisions(1, 0)
	m.IncCrowdSecAlertPushed("aegis/token-replayed")
	m.IncCloudflareAction("ip_list_sync", "dry_run")
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	expo := rec.Body.String()
	metricRe := regexp.MustCompile(`aegis_[a-z0-9_]+`)
	seen := map[string]bool{}
	for _, name := range metricRe.FindAllString(dashJSON, -1) {
		if seen[name] {
			continue
		}
		seen[name] = true
		if base, isBucket := strings.CutSuffix(name, "_bucket"); isBucket {
			if !strings.Contains(expo, "# TYPE "+base+" histogram") || !strings.Contains(expo, name+"{") {
				t.Fatalf("grafana dashboard references unknown Prometheus histogram metric %q", name)
			}
			continue
		}
		if !strings.Contains(expo, "# TYPE "+name+" ") {
			t.Fatalf("grafana dashboard references unknown Prometheus metric %q", name)
		}
	}
	if len(seen) < 5 {
		t.Fatalf("grafana dashboard references only %d aegis_* metrics, want >= 5", len(seen))
	}
}
