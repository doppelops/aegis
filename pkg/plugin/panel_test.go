package plugin

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

type card struct {
	id  string
	log *[]string
}

func (c card) PanelID() string                     { return c.id }
func (c card) Snapshot(context.Context) PanelState { return PanelState{Title: c.id} }
func (c card) Close() error                        { *c.log = append(*c.log, "close "+c.id); return nil }

// panelProvider is a detector that also shows a panel.
type panelProvider struct{ provider }

func (p panelProvider) PanelID() string                     { return p.name }
func (p panelProvider) Snapshot(context.Context) PanelState { return PanelState{} }

// panelWriter is an event writer that also shows a panel.
type panelWriter struct{ card }

func (panelWriter) WriteBatch(context.Context, []engine.Event) error { return nil }

func TestPanelsAreCollectedFromEveryKind(t *testing.T) {
	reset(t)
	var log []string
	RegisterSignalProvider("detector", func(Env) (panelProvider, error) { return panelProvider{provider{"detector", &log}}, nil })
	RegisterPanel("status", func(Env) (card, error) { return card{id: "status", log: &log}, nil })
	RegisterVerifyCheck("c", func(Env) (check, error) { return check{}, nil })
	s, err := Build(Env{})
	if err != nil {
		t.Fatal(err)
	}
	writers := []NamedEventWriter{{Name: "out", Writer: panelWriter{card{id: "out", log: &log}}}}
	panels, err := CollectPanels(s, writers)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(panels))
	for _, p := range panels {
		ids = append(ids, p.PanelID())
	}
	if !slices.Equal(ids, []string{"detector", "status", "out"}) {
		t.Fatalf("panels = %v, want plugins in build order, then writers", ids)
	}
	if err := s.Close(); err != nil || !slices.Equal(log, []string{"close status", "close detector"}) {
		t.Fatalf("close = %v %v: a panel-only plugin must be closed too", err, log)
	}
}

func TestCollectPanelsRefusesBadOrTakenIDs(t *testing.T) {
	var log []string
	for _, ids := range [][]string{{""}, {"Upper"}, {"-lead"}, {"has space"}, {"a234567890123456789012345678901234"}, {"same", "same"}} {
		s := &Set{}
		for _, id := range ids {
			s.Panels = append(s.Panels, card{id: id, log: &log})
		}
		if _, err := CollectPanels(s, nil); err == nil {
			t.Errorf("ids %q were accepted", ids)
		}
	}
	s := &Set{Panels: []Panel{card{id: "shared", log: &log}}}
	if _, err := CollectPanels(s, []NamedEventWriter{{Name: "w", Writer: panelWriter{card{id: "shared", log: &log}}}}); err == nil {
		t.Error("a writer panel with a plugin's id was accepted")
	}
	if got, err := CollectPanels(nil, nil); err != nil || len(got) != 0 {
		t.Errorf("no plugins: %v %v, want none", got, err)
	}
}

func TestPanelErrorsAreDistinct(t *testing.T) {
	errs := []error{ErrPanelValidation, ErrPanelReadOnly, ErrUnknownAction}
	for i, a := range errs {
		for j, b := range errs {
			if (i == j) != errors.Is(a, b) {
				t.Fatalf("%v and %v", a, b)
			}
		}
	}
}
