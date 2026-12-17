package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/doppelops/aegis/pkg/engine"
)

// responseKey carries a forwarded request's meta and decision to the response observers.
type responseKey struct{}

type observed struct {
	meta engine.RequestMeta
	dec  engine.Decision
}

// withObserved puts meta and dec on r's context when there are response observers; otherwise r is
// returned as is, so the hot path pays nothing.
func (h *Handler) withObserved(r *http.Request, meta engine.RequestMeta, dec engine.Decision) *http.Request {
	if len(h.respObs) == 0 {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), responseKey{}, &observed{meta: meta, dec: dec}))
}

// modifyResponse calls each ResponseObserver with an origin's response, and wraps the body so each
// TrailerObserver sees its trailers when the body ends. A protocol upgrade's body is the connection
// itself and is never wrapped.
func (h *Handler) modifyResponse(resp *http.Response) error {
	o, ok := resp.Request.Context().Value(responseKey{}).(*observed)
	if !ok {
		return nil
	}
	ctx := resp.Request.Context()
	for _, obs := range h.respObs {
		obs.ObserveResponse(ctx, o.meta, o.dec, resp.StatusCode, resp.Header)
	}
	if len(h.trailerObs) == 0 || resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	resp.Body = &trailerBody{ReadCloser: resp.Body, resp: resp, ctx: ctx, o: o, obs: h.trailerObs}
	return nil
}

// trailerBody calls the trailer observers once, when the origin's body reaches its end; the
// reverse proxy copies trailers only after that, so one an observer deletes is never sent.
type trailerBody struct {
	io.ReadCloser
	resp *http.Response
	ctx  context.Context //nolint:containedctx // the request's context, used once when the body ends
	o    *observed
	obs  []engine.TrailerObserver
	once sync.Once
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) && len(b.resp.Trailer) > 0 {
		b.once.Do(func() {
			for _, obs := range b.obs {
				obs.ObserveTrailer(b.ctx, b.o.meta, b.o.dec, b.resp.Trailer)
			}
		})
	}
	return n, err
}
