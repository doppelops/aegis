package admin_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

// fakePanel is a panel with one field of every kind and one action.
type fakePanel struct {
	id       string
	category plugin.PanelCategory
	order    int
	mu       sync.Mutex
	values   map[string]any
	applied  []map[string]any
	invoked  []string
	readOnly string // non-empty: Snapshot says not writable, with this reason
	applyErr error
}

func newFake(id string, cat plugin.PanelCategory, order int) *fakePanel {
	return &fakePanel{id: id, category: cat, order: order, values: map[string]any{"mode": "observe", "on": true, "limit": 10, "pick": "a", "note": "", "days": []string{}, "tags": []string{}, "rows": []map[string]any{}}}
}

func (f *fakePanel) PanelID() string { return f.id }

func (f *fakePanel) Snapshot(context.Context) plugin.PanelState {
	f.mu.Lock()
	defer f.mu.Unlock()
	lo, hi := 1, 100
	return plugin.PanelState{
		ID: "ignored", Title: f.id, Category: f.category, Order: f.order, Status: plugin.StatusObserve,
		Fields: []plugin.PanelField{
			{Key: "mode", Label: "Mode", Kind: plugin.KindMode, Value: f.values["mode"]},
			{Key: "on", Label: "On", Kind: plugin.KindBool, Value: f.values["on"]},
			{Key: "limit", Label: "Limit", Kind: plugin.KindInt, Value: f.values["limit"], Min: &lo, Max: &hi},
			{Key: "pick", Label: "Pick", Kind: plugin.KindSelect, Value: f.values["pick"], Options: []plugin.PanelOption{{Value: "a", Label: "A"}, {Value: "b", Label: "B"}}},
			{Key: "note", Label: "Note", Kind: plugin.KindString, Value: f.values["note"]},
			{Key: "fixed", Label: "Fixed", Kind: plugin.KindString, Value: "x", ReadOnly: true},
			{Key: "days", Label: "Days", Kind: plugin.KindMultiSelect, Value: f.values["days"], Group: "Lists", Options: []plugin.PanelOption{{Value: "mon", Label: "Monday"}, {Value: "tue", Label: "Tuesday"}}},
			{Key: "tags", Label: "Tags", Kind: plugin.KindStringList, Value: f.values["tags"], Group: "Lists"},
			{Key: "rows", Label: "Rows", Kind: plugin.KindTable, Value: f.values["rows"], Columns: []plugin.PanelColumn{
				{Key: "name", Label: "Name", Kind: plugin.KindString},
				{Key: "rate", Label: "Rate", Kind: plugin.KindInt, Min: &lo, Max: &hi},
				{Key: "match", Label: "Match", Kind: plugin.KindStringList},
			}},
		},
		Actions:        []plugin.PanelAction{{ID: "run", Label: "Run now"}},
		Writable:       f.readOnly == "",
		ReadOnlyReason: f.readOnly,
	}
}

func (f *fakePanel) Apply(ctx context.Context, values map[string]any) (plugin.PanelState, error) {
	if f.applyErr != nil {
		return plugin.PanelState{}, f.applyErr
	}
	f.mu.Lock()
	f.applied = append(f.applied, values)
	maps.Copy(f.values, values)
	f.mu.Unlock()
	return f.Snapshot(ctx), nil
}

func (f *fakePanel) Invoke(ctx context.Context, action string) (plugin.PanelActionResult, error) {
	f.invoked = append(f.invoked, action)
	s := f.Snapshot(ctx)
	return plugin.PanelActionResult{OK: true, Message: "done", State: &s}, nil
}

// statusOnly is a panel with nothing to change and no actions; it reports no lists at all.
type statusOnly struct{}

func (statusOnly) PanelID() string { return "status" }
func (statusOnly) Snapshot(context.Context) plugin.PanelState {
	return plugin.PanelState{Title: "Status", Category: plugin.CategorySystem, Status: plugin.StatusOK, Writable: true}
}

const pluginToken = "plugin-test-token"

func pluginHandler(writable bool, panels ...plugin.Panel) *admin.Handler {
	cfg := config.Default()
	cfg.Server.Admin.Writable = writable
	return admin.New(telemetry.NewMetrics(), admin.Options{
		Config: cfg, Monitor: ingress.NewSiteMonitor(engine.SystemClock{}),
		BearerDigests: [][32]byte{sha256.Sum256([]byte(pluginToken))}, Panels: panels,
	})
}

func callPlugins(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	req.Host = "127.0.0.1"
	req.Header.Set("Authorization", "Bearer "+pluginToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func listPanels(t *testing.T, h http.Handler) []plugin.PanelState {
	t.Helper()
	rec := callPlugins(h, http.MethodGet, "/api/v1/plugins", "")
	var got struct {
		Plugins []plugin.PanelState `json:"plugins"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("GET /api/v1/plugins = %d %s", rec.Code, rec.Body.String())
	}
	return got.Plugins
}

func TestPluginsEmptyIsAnEmptyList(t *testing.T) {
	rec := callPlugins(pluginHandler(true), http.MethodGet, "/api/v1/plugins", "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"plugins":[]}` {
		t.Fatalf("no panels = %d %s, want an empty list", rec.Code, rec.Body.String())
	}
	caps := callPlugins(pluginHandler(true), http.MethodGet, "/api/v1/capabilities", "").Body.String()
	if !strings.Contains(caps, `"/api/v1/plugins"`) || !strings.Contains(caps, `"code_steps":[`) {
		t.Fatalf("capabilities lack /api/v1/plugins or code_steps: %s", caps)
	}
}

func TestPluginsListedInOrder(t *testing.T) {
	h := pluginHandler(true, newFake("zeta", plugin.CategoryIntegrations, 0), newFake("beta", plugin.CategoryProtection, 2),
		newFake("alpha", plugin.CategoryProtection, 2), newFake("odd", "elsewhere", 0), statusOnly{}, newFake("first", plugin.CategoryProtection, 1))
	got := listPanels(t, h)
	var ids []string
	for _, p := range got {
		ids = append(ids, p.ID)
	}
	if want := "status first alpha beta zeta odd"; strings.Join(ids, " ") != want {
		t.Fatalf("order = %v, want %s", ids, want)
	}
	s := got[0]
	if s.Writable || s.Metrics == nil || s.Fields == nil || s.Actions == nil {
		t.Fatalf("status-only panel = %+v: no writer means not writable, and lists are never null", s)
	}
	raw := callPlugins(h, http.MethodGet, "/api/v1/plugins", "").Body.String()
	if strings.Contains(raw, "null") || strings.Contains(raw, "ignored") {
		t.Fatalf("raw list has null or a panel-chosen id: %s", raw)
	}
}

func TestPluginUpdateChecksValues(t *testing.T) {
	f := newFake("demo", plugin.CategoryProtection, 0)
	h := pluginHandler(true, f)
	rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", `{"values":{"mode":"enforce","limit":42,"on":false,"pick":"b","note":"hi"}}`)
	var st plugin.PanelState
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.Fields[0].Value != "enforce" || st.ID != "demo" {
		t.Fatalf("update = %d %s", rec.Code, rec.Body.String())
	}
	if n, ok := f.applied[0]["limit"].(int); !ok || n != 42 {
		t.Fatalf("limit reached the panel as %T %v, want int 42", f.applied[0]["limit"], f.applied[0]["limit"])
	}
	for _, body := range []string{
		`{"values":{"mode":"on"}}`, `{"values":{"on":"yes"}}`, `{"values":{"limit":0}}`, `{"values":{"limit":101}}`,
		`{"values":{"limit":1.5}}`, `{"values":{"pick":"c"}}`, `{"values":{"note":` + fmt.Sprintf("%q", strings.Repeat("x", 1025)) + `}}`,
		`{"values":{"fixed":"y"}}`, `{"values":{"unknown":1}}`, `{"values":{}}`, `{"other":1}`, `{"values":{"on":true}} {}`, `[]`,
		`{"values":{"days":"mon"}}`, `{"values":{"days":["wed"]}}`, `{"values":{"days":["mon","mon"]}}`, `{"values":{"tags":[1]}}`,
		`{"values":{"tags":["a","a"]}}`, `{"values":{"tags":` + manyTags(257) + `}}`,
		`{"values":{"tags":["` + strings.Repeat("x", 257) + `"]}}`,
	} {
		if rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
	if len(f.applied) != 1 {
		t.Fatalf("refused values reached the panel: %v", f.applied)
	}
	if rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", `{"values":{"note":"`+strings.Repeat("x", 70<<10)+`"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body = %d", rec.Code)
	}
}

func TestPluginListValuesReachThePanelAsStrings(t *testing.T) {
	f := newFake("demo", plugin.CategoryProtection, 0)
	h := pluginHandler(true, f)
	rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", `{"values":{"days":["tue","mon"],"tags":["10.0.0.0/8","a b"]}}`)
	if rec.Code != http.StatusOK || len(f.applied) != 1 {
		t.Fatalf("lists = %d %s", rec.Code, rec.Body.String())
	}
	days, ok1 := f.applied[0]["days"].([]string)
	tags, ok2 := f.applied[0]["tags"].([]string)
	if !ok1 || !ok2 || strings.Join(days, ",") != "tue,mon" || strings.Join(tags, ",") != "10.0.0.0/8,a b" {
		t.Fatalf("lists reached the panel as %#v, want []string in order", f.applied[0])
	}
}

func manyTags(n int) string {
	tags := make([]string, n)
	for i := range tags {
		tags[i] = fmt.Sprintf("%q", fmt.Sprint(i))
	}
	return "[" + strings.Join(tags, ",") + "]"
}

func TestPluginUpdateRefusals(t *testing.T) {
	f := newFake("demo", plugin.CategoryProtection, 0)
	h := pluginHandler(true, f, statusOnly{})
	cases := []struct {
		path string
		code int
	}{
		{"/api/v1/plugins/missing", http.StatusNotFound},
		{"/api/v1/plugins/status", http.StatusForbidden},
	}
	for _, c := range cases {
		if rec := callPlugins(h, http.MethodPut, c.path, `{"values":{"mode":"off"}}`); rec.Code != c.code {
			t.Errorf("PUT %s = %d, want %d", c.path, rec.Code, c.code)
		}
	}
	f.readOnly = "set in the config file"
	if rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", `{"values":{"mode":"off"}}`); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "config file") {
		t.Errorf("read-only panel = %d %s", rec.Code, rec.Body.String())
	}
	f.readOnly = ""
	for err, code := range map[error]int{
		fmt.Errorf("too high: %w", plugin.ErrPanelValidation): http.StatusBadRequest,
		plugin.ErrPanelReadOnly:                               http.StatusForbidden,
		errors.New("disk full"):                               http.StatusInternalServerError,
		context.DeadlineExceeded:                              http.StatusGatewayTimeout,
	} {
		f.applyErr = err
		if rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", `{"values":{"mode":"off"}}`); rec.Code != code {
			t.Errorf("Apply error %v = %d, want %d", err, rec.Code, code)
		}
	}
}

func TestPluginWritesNeedWritableAdmin(t *testing.T) {
	f := newFake("demo", plugin.CategoryProtection, 0)
	h := pluginHandler(false, f)
	if st := listPanels(t, h)[0]; st.Writable || !strings.Contains(st.ReadOnlyReason, "server.admin.writable") {
		t.Fatalf("panel on a read-only Aegis = %+v", st)
	}
	for _, c := range [][2]string{{http.MethodPut, "/api/v1/plugins/demo"}, {http.MethodPost, "/api/v1/plugins/demo/actions/run"}} {
		if rec := callPlugins(h, c[0], c[1], `{"values":{"mode":"off"}}`); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", c[0], c[1], rec.Code)
		}
	}
	if len(f.applied)+len(f.invoked) != 0 {
		t.Fatal("a write reached the panel")
	}
}

func TestPluginActions(t *testing.T) {
	f := newFake("demo", plugin.CategoryProtection, 0)
	h := pluginHandler(true, f, statusOnly{})
	rec := callPlugins(h, http.MethodPost, "/api/v1/plugins/demo/actions/run", "")
	var res plugin.PanelActionResult
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &res) != nil || !res.OK || res.State == nil || res.State.ID != "demo" {
		t.Fatalf("action = %d %s", rec.Code, rec.Body.String())
	}
	for _, p := range []string{"/api/v1/plugins/demo/actions/other", "/api/v1/plugins/status/actions/run", "/api/v1/plugins/missing/actions/run"} {
		if rec := callPlugins(h, http.MethodPost, p, ""); rec.Code != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 404", p, rec.Code)
		}
	}
	if len(f.invoked) != 1 {
		t.Fatalf("invoked = %v, want only the declared action once", f.invoked)
	}
}

func TestPluginTableValues(t *testing.T) {
	f := newFake("demo", plugin.CategoryProtection, 0)
	h := pluginHandler(true, f)
	rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", `{"values":{"rows":[{"name":"applebot","rate":30,"match":["applebot"]}]}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid table = %d %s", rec.Code, rec.Body.String())
	}
	rows, ok := f.applied[0]["rows"].([]map[string]any)
	if !ok || len(rows) != 1 || rows[0]["name"] != "applebot" || rows[0]["rate"] != 30 {
		t.Fatalf("table reached panel as %T %#v", f.applied[0]["rows"], f.applied[0]["rows"])
	}
	var tooMany strings.Builder
	tooMany.WriteString(`{"values":{"rows":[`)
	for i := range 65 {
		if i > 0 {
			tooMany.WriteByte(',')
		}
		fmt.Fprintf(&tooMany, `{"name":"r%d","rate":10}`, i)
	}
	tooMany.WriteString(`]}}`)
	for _, body := range []string{
		`{"values":{"rows":"bad"}}`,
		`{"values":{"rows":["bad"]}}`,
		`{"values":{"rows":[{"unknown":1}]}}`,
		`{"values":{"rows":[{"rate":0}]}}`,
		`{"values":{"rows":[{"rate":101}]}}`,
		`{"values":{"rows":[{"match":[1]}]}}`,
		tooMany.String(),
	} {
		if rec := callPlugins(h, http.MethodPut, "/api/v1/plugins/demo", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
}
