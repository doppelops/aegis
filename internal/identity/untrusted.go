package identity

import (
	"net/netip"
	"sync"
	"time"
)

const (
	untrustedWarnEvery  = time.Hour
	maxUntrustedSenders = 1024
	untrustedV4Bits     = 24
	untrustedV6Bits     = 48
)

// UntrustedHeaderWarner turns untrusted client-IP-header sightings into a counter and at most one
// warning per sender network (/24 or /48) per hour.
type UntrustedHeaderWarner struct {
	now   func() time.Time
	warn  func(peer netip.Addr, network netip.Prefix, header string)
	count func()

	mu   sync.Mutex
	last map[netip.Prefix]time.Time
}

// NewUntrustedHeaderWarner returns a warner; now defaults to time.Now and count may be nil.
func NewUntrustedHeaderWarner(now func() time.Time, warn func(peer netip.Addr, network netip.Prefix, header string), count func()) *UntrustedHeaderWarner {
	if now == nil {
		now = time.Now
	}
	return &UntrustedHeaderWarner{now: now, warn: warn, count: count, last: map[netip.Prefix]time.Time{}}
}

// Observe records one sighting; use it as the Extractor's untrusted-header hook.
func (w *UntrustedHeaderWarner) Observe(peer netip.Addr, header string) {
	if w.count != nil {
		w.count()
	}
	if w.warn == nil || !peer.IsValid() {
		return
	}
	bits := untrustedV6Bits
	if peer.Is4() {
		bits = untrustedV4Bits
	}
	network, _ := peer.Prefix(bits)
	now := w.now()
	w.mu.Lock()
	if t, ok := w.last[network]; ok && now.Sub(t) < untrustedWarnEvery {
		w.mu.Unlock()
		return
	}
	if len(w.last) >= maxUntrustedSenders {
		for n, t := range w.last {
			if now.Sub(t) >= untrustedWarnEvery {
				delete(w.last, n)
			}
		}
		if len(w.last) >= maxUntrustedSenders {
			w.mu.Unlock()
			return
		}
	}
	w.last[network] = now
	w.mu.Unlock()
	w.warn(peer, network, header)
}
