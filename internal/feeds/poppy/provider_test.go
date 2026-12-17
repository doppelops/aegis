package poppy

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// provider is a Verifier with testAgent's keys read already.
func provider(t *testing.T, edit func(*config.PoppyConfig)) (*Verifier, *clock, *[]string) {
	t.Helper()
	cfg := config.Default().Poppy
	cfg.Enabled, cfg.AllowedClients = true, config.StringList{agentID}
	edit(&cfg)
	clk := &clock{time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	var results []string
	v := New(cfg, Options{Clock: clk, OnResult: func(r string) { results = append(results, r) }})
	v.read.Store(&clients{agentID: {id: agentID, host: "agent.example", keys: testAgent.keys, tags: []string{TagVerified, TagClientPrefix + "agent.example"}}})
	return v, clk, &results
}

func eval(t *testing.T, v *Verifier, m engine.RequestMeta) engine.SignalResult {
	t.Helper()
	res, err := v.Evaluate(t.Context(), &engine.EvalSnapshot{Meta: m})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A verified session is tagged with its agent and, with allow_verified, let through; a forged one is
// scored; one from an agent not allowed is only tagged; with Poppy off nothing happens.
func TestEvaluate(t *testing.T) {
	v, clk, results := provider(t, func(*config.PoppyConfig) {})
	if res := eval(t, v, meta(newSession(clk.now).token())); strings.Join(res.Tags, ",") != "poppy:verified,poppy:client:agent.example" || res.ShortCircuit != "" || res.ScoreDelta != 0 {
		t.Fatalf("verified: %+v", res)
	}
	if res := eval(t, v, meta("x.y.z")); res.Tags[0] != TagInvalid || res.ScoreDelta != 45 || res.Reason != whyMalformed {
		t.Fatalf("forged: %+v", res)
	}
	if !slices.Equal(*results, []string{"verified", "invalid"}) {
		t.Fatalf("results %v", *results)
	}
	v, clk, _ = provider(t, func(c *config.PoppyConfig) { c.AllowVerified, c.InvalidScore = true, 0 })
	if res := eval(t, v, meta(newSession(clk.now).token())); res.ShortCircuit != engine.ActionAllow {
		t.Fatalf("allow_verified: %+v", res)
	}
	if res := eval(t, v, meta("x.y.z")); res.ScoreDelta != 0 || res.Tags[0] != TagInvalid {
		t.Fatalf("invalid_score 0 only tags: %+v", res)
	}
	v, clk, _ = provider(t, func(c *config.PoppyConfig) { c.AllowedClients = nil; c.AllowVerified = true })
	if res := eval(t, v, meta(newSession(clk.now).token())); res.Tags[0] != TagUnchecked || res.ShortCircuit != "" || res.ScoreDelta != 0 {
		t.Fatalf("not allowed: %+v", res)
	}
	v, _, _ = provider(t, func(c *config.PoppyConfig) { c.Enabled = false })
	if res := eval(t, v, meta("x.y.z")); len(res.Tags) != 0 {
		t.Fatalf("off: %+v", res)
	}
}

// A dry run (explain) gives the answer but neither counts nor uses up the session.
func TestDryRun(t *testing.T) {
	v, clk, results := provider(t, func(*config.PoppyConfig) {})
	dry := newSession(clk.now).token()
	for range 2 {
		res, _ := v.Evaluate(engine.WithDryRun(t.Context()), &engine.EvalSnapshot{Meta: meta(dry)})
		if res.Tags[0] != TagVerified {
			t.Fatalf("dry run: %+v", res)
		}
	}
	if res := eval(t, v, meta(dry)); res.Tags[0] != TagVerified || !slices.Equal(*results, []string{"verified"}) {
		t.Fatalf("after dry runs: %+v, results %v", res, *results)
	}
}

// Requests without the header cost nothing.
func TestNoHeaderAllocs(t *testing.T) {
	v, _, _ := provider(t, func(*config.PoppyConfig) {})
	ctx := t.Context()
	snap := &engine.EvalSnapshot{Meta: engine.RequestMeta{Headers: http.Header{"Accept": {"text/html"}}}}
	if n := testing.AllocsPerRun(100, func() { _, _ = v.Evaluate(ctx, snap) }); n != 0 {
		t.Errorf("Evaluate: %.0f allocs", n)
	}
}

// A delegation by an unknown key asks for the keys again at most once in five minutes.
func TestRekeyRateLimited(t *testing.T) {
	v, clk, _ := provider(t, func(*config.PoppyConfig) {})
	unknown := func() {
		s := newSession(clk.now)
		s.dlgHeader["kid"] = "es-new"
		eval(t, v, meta(s.token()))
	}
	<-v.wake // New's commit
	unknown()
	unknown()
	if !v.asked[agentID] || len(v.wake) != 1 {
		t.Fatalf("asked %v, wake %d", v.asked, len(v.wake))
	}
	<-v.wake
	delete(v.asked, agentID)
	clk.now = clk.now.Add(time.Minute)
	unknown()
	if v.asked[agentID] {
		t.Fatal("asked again within five minutes")
	}
}

// agentServer serves an agent's metadata and keys over TLS; edit changes the metadata.
func agentServer(t *testing.T, edit func(md map[string]any, mux *http.ServeMux)) (*httptest.Server, string) {
	t.Helper()
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	id := ts.URL + "/client.json"
	md := map[string]any{"client_id": id, "client_name": "Example Agent", "jwks_uri": ts.URL + "/jwks.json"}
	edit(md, mux)
	mux.HandleFunc("/client.json", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(md) })
	es := ecJWK(&testAgent.es.PublicKey)
	es["kid"] = "es-1"
	rsaKey := map[string]any{"kty": "RSA", "kid": "ps-1", "n": b64.EncodeToString(testAgent.ps.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(testAgent.ps.E)).Bytes())}
	leaked := ecJWK(&testAgent.dlg.PublicKey)
	leaked["kid"], leaked["d"] = "leak", "AAAA"
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{es, rsaKey, leaked, map[string]any{"kty": "oct", "kid": "k", "k": "AAAA"}}})
	})
	return ts, id
}

// noRedirects is the test server's client, which never follows a redirect, as safeClient does not.
func noRedirects(ts *httptest.Server) *http.Client {
	hc := *ts.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hc
}

// Keys are read from the metadata's jwks_uri: public EC and RSA keys with a kid only.
func TestReadClient(t *testing.T) {
	ts, id := agentServer(t, func(map[string]any, *http.ServeMux) {})
	c, err := readClient(t.Context(), noRedirects(ts), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.keys) != 2 || c.keys["es-1"] == nil || c.keys["ps-1"] == nil || c.host != "127.0.0.1" {
		t.Fatalf("client %+v", c)
	}
}

// Metadata naming another client_id, keys on another domain or over http, a redirect, an oversized
// document, or (with the default client) a non-public address are refused.
func TestReadClientRefuses(t *testing.T) {
	for name, edit := range map[string]func(map[string]any, *http.ServeMux){
		"other client_id": func(md map[string]any, _ *http.ServeMux) { md["client_id"] = "https://other.example/c.json" },
		"jwks elsewhere":  func(md map[string]any, _ *http.ServeMux) { md["jwks_uri"] = "https://other.example/jwks.json" },
		"jwks http": func(md map[string]any, _ *http.ServeMux) {
			md["jwks_uri"] = strings.Replace(md["jwks_uri"].(string), "https", "http", 1)
		},
		"redirect": func(md map[string]any, mux *http.ServeMux) {
			md["jwks_uri"] = strings.Replace(md["jwks_uri"].(string), "jwks.json", "moved", 1)
			mux.Handle("/moved", http.RedirectHandler("/jwks.json", http.StatusFound))
		},
		"too big": func(md map[string]any, _ *http.ServeMux) { md["client_name"] = strings.Repeat("a", maxDoc) },
	} {
		ts, id := agentServer(t, edit)
		if _, err := readClient(t.Context(), noRedirects(ts), id); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	_, id := agentServer(t, func(map[string]any, *http.ServeMux) {})
	if _, err := readClient(t.Context(), safeClient(), id); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Errorf("loopback with the default client: %v", err)
	}
}

// readDue reads the allowed agents, keeps the last good keys when a read fails, waits five minutes
// before trying again, and drops an agent no longer allowed.
func TestReadDue(t *testing.T) {
	ts, id := agentServer(t, func(map[string]any, *http.ServeMux) {})
	v, clk, _ := provider(t, func(*config.PoppyConfig) {})
	var readErrs int
	v.opts.OnReadErr = func(string, error) { readErrs++ }
	cfg := config.Default().Poppy
	cfg.Enabled, cfg.AllowedClients = true, config.StringList{id}
	commit, _ := v.PrepareReload(cfg)
	commit()
	v.hc = noRedirects(ts)
	ctx := t.Context()
	if wait := v.readDue(ctx); wait != refreshOK || (*v.read.Load())[id] == nil || (*v.read.Load())[agentID] != nil {
		t.Fatalf("wait %v, read %v", wait, *v.read.Load())
	}
	ts.Close()
	clk.now = clk.now.Add(2 * time.Hour)
	if v.readDue(ctx); (*v.read.Load())[id] == nil || readErrs != 1 {
		t.Fatalf("after a failed read: %v, %d errors", *v.read.Load(), readErrs)
	}
	clk.now = clk.now.Add(time.Minute)
	if v.readDue(ctx); readErrs != 1 {
		t.Fatalf("tried again within five minutes: %d errors", readErrs)
	}
}
