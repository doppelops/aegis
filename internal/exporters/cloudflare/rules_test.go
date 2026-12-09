package cloudflare_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/exporters/cloudflare"
	"github.com/doppelops/aegis/pkg/engine"
)

type asnRulePatch struct {
	Action     string `json:"action"`
	Enabled    bool   `json:"enabled"`
	Expression string `json:"expression"`
}

func startMockCFRulesServer(t *testing.T, wantTok string) (*httptest.Server, *sync.Mutex, *[]asnRulePatch, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var asnPatches []asnRulePatch
	var secLevels []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/client/v4/zones/z1/rulesets/rs1/rules/r1":
			var p asnRulePatch
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			asnPatches = append(asnPatches, p)
		case r.Method == http.MethodPatch && r.URL.Path == "/client/v4/zones/z1/settings/security_level":
			var body struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			secLevels = append(secLevels, body.Value)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Simulate >64 KiB parent ruleset JSON returned by Cloudflare Rulesets PATCH API.
		if r.URL.Path == "/client/v4/zones/z1/rulesets/rs1/rules/r1" {
			_, _ = io.WriteString(w, `{"success":true,"result":{"pad":"`+strings.Repeat("x", 80*1024)+`"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"success":true}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &mu, &asnPatches, &secLevels
}

func TestCloudflareExporterASNRuleAndUnderAttackHysteresis(t *testing.T) {
	clk := &stepClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := &fakeStore{}
	envName := "AEGIS_TEST_CF_RULES"
	t.Setenv(envName, "cf-rules-tok")

	cfAPI, mu, asnPatchesPtr, secLevelsPtr := startMockCFRulesServer(t, "cf-rules-tok")
	var actions []string

	cfg := config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: true,
		APIBaseURL: cfAPI.URL + "/client/v4", AllowInsecureHTTP: true, APITokenEnv: envName,
		AccountID: "a1", ListID: "l1",
		ASNRule: config.CloudflareASNRuleConfig{
			Enabled: true, ZoneID: "z1", RulesetID: "rs1", RuleID: "r1", Action: "block", MaxASNs: 2,
		},
		UnderAttack: config.CloudflareUnderAttackConfig{
			Enabled: true, ZoneID: "z1", EnableThreshold: 4, DisableThreshold: 1,
			Window: config.Duration(time.Minute), MinHold: config.Duration(10 * time.Minute), BaselineSecurityLevel: "medium",
		},
	}
	exp, err := cloudflare.New(cfg, cloudflare.Options{
		Clock: clk, Store: st,
		OnAction: func(action, mode string) {
			mu.Lock()
			actions = append(actions, action+":"+mode)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("cloudflare.New: %v", err)
	}

	// 1. ASN rule: manual ASN bans (including AS-prefixed) sorted & capped at MaxASNs=2; automated ignored.
	st.Set(
		engine.StoredDecision{Scope: engine.ScopeASN, Key: "64514", Action: engine.ActionDeny},
		engine.StoredDecision{Scope: engine.ScopeASN, Key: "AS64512", Action: engine.ActionDeny},
		engine.StoredDecision{Scope: engine.ScopeASN, Key: "64513", Action: engine.ActionDeny},
		engine.StoredDecision{Scope: engine.ScopeASN, Key: "64515", Action: engine.ActionDeny, Automated: true},
	)
	exp.Reconcile(context.Background())
	// Unchanged reconcile is a no-op.
	exp.Reconcile(context.Background())
	// Reloading asn_rule.action while clearing ASN bans must STILL disable the rule (not orphan it!).
	reloadCfg := cfg
	reloadCfg.ASNRule.Action = "managed_challenge"
	commitReload, err := exp.PrepareReload(reloadCfg)
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commitReload()
	st.Set()
	exp.Reconcile(context.Background())

	// 2. Under Attack hysteresis runs independently even when StateStore ListDecisions fails!
	exerciseUnderAttackHysteresis(exp, clk, st)

	mu.Lock()
	defer mu.Unlock()
	asnPatches, secLevels := *asnPatchesPtr, *secLevelsPtr
	if len(asnPatches) != 2 || !asnPatches[0].Enabled || asnPatches[0].Action != "block" || asnPatches[0].Expression != "(ip.src.asnum in {64512 64513})" {
		t.Fatalf("unexpected ASN patches[0]: %+v", asnPatches)
	}
	if asnPatches[1].Enabled || asnPatches[1].Expression != "(ip.src.asnum in {0})" {
		t.Fatalf("unexpected ASN disable patch[1]: %+v", asnPatches[1])
	}
	if !slices.Equal(secLevels, []string{"under_attack", "medium"}) {
		t.Fatalf("secLevels = %v, want [under_attack medium]", secLevels)
	}
	wantActions := []string{"asn_rule_sync:live", "asn_rule_sync:live", "under_attack_on:live", "under_attack_off:live"}
	if !slices.Equal(actions, wantActions) {
		t.Fatalf("actions = %v, want %v", actions, wantActions)
	}
}

func exerciseUnderAttackHysteresis(exp *cloudflare.Exporter, clk *stepClock, st *fakeStore) {
	st.SetErr(errors.New("store unavailable"))
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeShadow})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce, Reason: "nonce-cache-full"})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenBindingMismatch, Mode: engine.ModeEnforce})
	for range 3 {
		_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce})
	}
	exp.Reconcile(context.Background()) // count=3 < 4 -> still off
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce})
	exp.Reconcile(context.Background()) // count=4 -> enables under_attack
	clk.Advance(5 * time.Minute)
	exp.Reconcile(context.Background()) // < min_hold -> stays on
	clk.Advance(5 * time.Minute)
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce})
	exp.Reconcile(context.Background()) // count=2 > disable_threshold=1 -> stays on
	clk.Advance(2 * time.Minute)
	exp.Reconcile(context.Background()) // count=0 <= 1 after min_hold -> restores baseline
}

func TestCloudflareExporterUnderAttackDryRunAndBackwardsClockSafe(t *testing.T) {
	clk := &stepClock{t: time.Time{}} // zero time must not panic on negative UnixNano()
	var dryActions []string
	exp, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: true, WriterEnabled: true, AccountID: "a1", ListID: "l1",
		UnderAttack: config.CloudflareUnderAttackConfig{
			Enabled: true, ZoneID: "z1", EnableThreshold: 2, DisableThreshold: 0,
			Window: config.Duration(time.Minute), MinHold: config.Duration(time.Minute), BaselineSecurityLevel: "high",
		},
	}, cloudflare.Options{Clock: clk, OnAction: func(a, m string) { dryActions = append(dryActions, a+":"+m) }})
	if err != nil {
		t.Fatalf("cloudflare.New: %v", err)
	}
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce})
	clk.Advance(-5 * time.Minute) // backwards clock jump must reset cleanly without panicking or wedging
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce})
	exp.Reconcile(context.Background())
	if !slices.Equal(dryActions, []string{"under_attack_on:dry_run"}) {
		t.Fatalf("dryActions = %v, want [under_attack_on:dry_run]", dryActions)
	}
}
