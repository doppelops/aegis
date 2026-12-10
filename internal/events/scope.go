package events

import (
	"context"

	"github.com/doppelops/aegis/pkg/engine"
)

// Scoped writes only ingested events to w (scope "ingested") or only the others ("web"). Any other
// scope returns w unchanged.
func Scoped(w Writer, scope string) Writer {
	if scope != "web" && scope != "ingested" {
		return w
	}
	return scoped{Writer: w, ingested: scope == "ingested"}
}

type scoped struct {
	Writer
	ingested bool
}

func (s scoped) WriteBatch(ctx context.Context, batch []engine.Event) error {
	keep := make([]engine.Event, 0, len(batch))
	for _, ev := range batch {
		if engine.IsIngestedEventKind(ev.Kind) == s.ingested {
			keep = append(keep, ev)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	return s.Writer.WriteBatch(ctx, keep)
}
