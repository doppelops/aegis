package plugin

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

type writer struct {
	name string
	log  *[]string
}

func (writer) WriteBatch(context.Context, []engine.Event) error { return nil }
func (w writer) Close() error                                     { *w.log = append(*w.log, "close "+w.name); return nil }

func writers(log *[]string, names ...string) func(Env) ([]NamedEventWriter, error) {
	return func(Env) ([]NamedEventWriter, error) {
		var out []NamedEventWriter
		for _, n := range names {
			out = append(out, NamedEventWriter{Name: n, Writer: writer{n, log}})
		}
		return out, nil
	}
}

// Writer factories may return none or several, and are built apart from the other plugins.
func TestBuildEventWriters(t *testing.T) {
	reset(t)
	var log []string
	RegisterEventWriters("off", writers(&log))
	RegisterEventWriters("ship", writers(&log, "loki", "s3"))
	RegisterSignalProvider("p", func(Env) (provider, error) { return provider{"p", &log}, nil })
	got, err := BuildEventWriters(Env{})
	if err != nil || len(got) != 2 || got[0].Name != "loki" || got[1].Name != "s3" {
		t.Fatalf("BuildEventWriters = %+v, %v", got, err)
	}
	set, err := Build(Env{})
	if err != nil || len(set.Providers) != 1 {
		t.Fatalf("Build = %+v, %v: the writer factories must not be built here", set, err)
	}
}

// A bad or duplicate name, or a failing factory, closes every writer made so far and fails start-up.
func TestBuildEventWritersRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		second func(*[]string) func(Env) ([]NamedEventWriter, error)
		want   string
	}{
		"bad name":          {func(l *[]string) func(Env) ([]NamedEventWriter, error) { return writers(l, "ok", "Bad Name") }, "Bad Name"},
		"long name":         {func(l *[]string) func(Env) ([]NamedEventWriter, error) { return writers(l, strings.Repeat("a", 33)) }, "invalid"},
		"taken by another":  {func(l *[]string) func(Env) ([]NamedEventWriter, error) { return writers(l, "first") }, `"first"`},
		"taken in the same": {func(l *[]string) func(Env) ([]NamedEventWriter, error) { return writers(l, "dup", "dup") }, `"dup"`},
		"factory error": {func(*[]string) func(Env) ([]NamedEventWriter, error) {
			return func(Env) ([]NamedEventWriter, error) { return nil, errors.New("no config") }
		}, "no config"},
	} {
		reset(t)
		var log []string
		RegisterEventWriters("one", writers(&log, "first"))
		RegisterEventWriters("two", c.second(&log))
		got, err := BuildEventWriters(Env{})
		if err == nil || got != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v", name, got, err)
			continue
		}
		want := []string{"close first"}
		if name == "bad name" {
			want = []string{"close ok", "close Bad Name", "close first"}
		}
		if name == "taken in the same" {
			want = []string{"close dup", "close dup", "close first"}
		}
		if name == "taken by another" {
			want = []string{"close first", "close first"} // the second factory's writer and the first's
		}
		if name == "long name" {
			want = []string{"close " + strings.Repeat("a", 33), "close first"}
		}
		if !slices.Equal(log, want) {
			t.Errorf("%s: closed %v, want %v", name, log, want)
		}
	}
}
