package engine_test

import (
	"slices"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestEventQueryDatacenterAndOutcome(t *testing.T) {
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	events := map[string]engine.Event{
		"allowed":          {Kind: engine.EventRequestAllowed, Timestamp: at},
		"allowed dc":       {Kind: engine.EventRequestAllowed, Timestamp: at, Datacenter: true},
		"denied":           {Kind: engine.EventRequestDenied, Timestamp: at, Mode: engine.ModeEnforce},
		"denied watched":   {Kind: engine.EventRequestDenied, Timestamp: at, Mode: engine.ModeShadow},
		"challenge dc":     {Kind: engine.EventChallengeIssued, Timestamp: at, Datacenter: true},
		"challenge solved": {Kind: engine.EventChallengeSolved, Timestamp: at},
		"drop":             {Kind: engine.EventFirewallDrop, Timestamp: at},
	}
	match := func(q engine.EventQuery) []string {
		var got []string
		for name, ev := range events {
			if q.Matches(ev) {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		return got
	}
	for _, tc := range []struct {
		name string
		q    engine.EventQuery
		want []string
	}{
		{"everything", engine.EventQuery{}, []string{"allowed", "allowed dc", "challenge dc", "challenge solved", "denied", "denied watched", "drop"}},
		{"datacenter", engine.EventQuery{Datacenter: true}, []string{"allowed dc", "challenge dc"}},
		{"stopped is what the Overview counts: enforced blocks and challenges, not watch-only ones", engine.EventQuery{Outcome: engine.OutcomeStopped}, []string{"challenge dc", "denied"}},
		{"blocked leaves out a deny that was only watched", engine.EventQuery{Outcome: engine.OutcomeBlocked}, []string{"denied"}},
		{"challenged is the challenges issued", engine.EventQuery{Outcome: engine.OutcomeChallenged}, []string{"challenge dc"}},
		{"dropped", engine.EventQuery{Outcome: engine.OutcomeDropped}, []string{"drop"}},
		{"allowed", engine.EventQuery{Outcome: engine.OutcomeAllowed}, []string{"allowed", "allowed dc"}},
		{"datacenter and stopped", engine.EventQuery{Datacenter: true, Outcome: engine.OutcomeStopped}, []string{"challenge dc"}},
	} {
		if got := match(tc.q); !slices.Equal(got, tc.want) {
			t.Errorf("%s: matched %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEventQueryKindFilter(t *testing.T) {
	for _, tc := range []struct {
		name     string
		q        engine.EventQuery
		want     []engine.EventKind
		wantNone bool
	}{
		{"no filter", engine.EventQuery{}, nil, false},
		{"kinds only", engine.EventQuery{Kinds: []engine.EventKind{engine.EventRequestAllowed}}, []engine.EventKind{engine.EventRequestAllowed}, false},
		{"outcome only", engine.EventQuery{Outcome: engine.OutcomeStopped}, []engine.EventKind{engine.EventRequestDenied, engine.EventChallengeIssued}, false},
		{"both narrow to what they share", engine.EventQuery{Kinds: []engine.EventKind{engine.EventRequestDenied, engine.EventRequestAllowed}, Outcome: engine.OutcomeStopped}, []engine.EventKind{engine.EventRequestDenied}, false},
		{"both and nothing shared", engine.EventQuery{Kinds: []engine.EventKind{engine.EventRequestAllowed}, Outcome: engine.OutcomeBlocked}, nil, true},
		{"an unknown outcome matches nothing", engine.EventQuery{Outcome: "bogus"}, nil, true},
	} {
		got, none := tc.q.KindFilter()
		if none != tc.wantNone || !slices.Equal(got, tc.want) {
			t.Errorf("%s: KindFilter() = %v, %v; want %v, %v", tc.name, got, none, tc.want, tc.wantNone)
		}
	}
}
