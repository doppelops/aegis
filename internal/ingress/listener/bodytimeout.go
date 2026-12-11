package listener

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// bodyMinRate is the slowest, in bytes a second, a request body may arrive on average once the
// timeout has passed. Pause limit plus minimum rate is the rule of Apache's mod_reqtimeout.
const bodyMinRate = 500

// LimitBodyTime gives up on a request body that stalls for timeout or trickles in below bodyMinRate.
// Large uploads that keep moving take as long as they need, and only time spent waiting for the
// client counts. A timeout of 0 sets no limit.
func LimitBodyTime(next http.Handler, timeout time.Duration) http.Handler {
	if timeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		body := &timedBody{ReadCloser: r.Body, rc: http.NewResponseController(w), timeout: timeout, http1: r.ProtoMajor == 1}
		defer body.release()
		if body.http1 {
			// Also bounds the server reading off a body the handler never touched.
			body.setDeadline(time.Now().Add(timeout))
		}
		// A copy, because the server looks at its own request's body after the handler returns.
		limited := *r
		limited.Body = body
		next.ServeHTTP(w, &limited)
	})
}

type timedBody struct {
	io.ReadCloser
	rc      *http.ResponseController
	timeout time.Duration
	http1   bool

	waited   time.Duration // spent inside Read
	received int64
	ended    bool
	latest   time.Time // set by LimitRead

	mu       sync.Mutex
	released bool // the handler returned, so rc must not be used
}

// LimitRead sets a time by which the whole body must have arrived.
func (b *timedBody) LimitRead(t time.Time) { b.latest = t }

func (b *timedBody) Read(p []byte) (int, error) {
	// After the end the server reads the connection itself, and a deadline would break it.
	if b.ended {
		return b.ReadCloser.Read(p)
	}
	start := time.Now()
	allowed := b.timeout + time.Duration(b.received)*(time.Second/bodyMinRate) - b.waited
	b.setDeadline(b.capped(start.Add(min(allowed, b.timeout))))
	n, err := b.ReadCloser.Read(p)
	b.waited += time.Since(start)
	b.received += int64(n)
	b.ended = err != nil
	switch {
	case err == nil && b.http1:
		b.setDeadline(b.capped(time.Now().Add(b.timeout)))
	case !b.http1 && (err == nil || errors.Is(err, io.EOF)):
		// HTTP/2 drops the stream when its deadline passes, even with nobody reading.
		b.setDeadline(time.Time{})
	}
	return n, err
}

func (b *timedBody) capped(t time.Time) time.Time {
	if !b.latest.IsZero() && b.latest.Before(t) {
		return b.latest
	}
	return t
}

func (b *timedBody) setDeadline(t time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.released {
		_ = b.rc.SetReadDeadline(t) // unsupported only by test recorders
	}
}

func (b *timedBody) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.released = true
}
