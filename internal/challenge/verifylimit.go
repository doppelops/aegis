package challenge

import (
	"net/netip"
	"sync"
	"time"
)

// maxVerifyClients bounds the limiter's memory within one window.
const maxVerifyClients = 65536

// verifyLimiter counts authenticated /verify submissions per client in one-minute windows. The map is
// emptied each window and never holds more than maxVerifyClients entries. A client that does not fit
// is let through: the concurrency limit on heavy verification still protects the server.
type verifyLimiter struct {
	mu    sync.Mutex
	start time.Time
	seen  map[netip.Addr]int
}

// allow records one submission from ip and reports whether it is within limit per minute (limit <= 0
// means no limit). IPv6 clients are counted per /64, and all unknown addresses share one count.
func (l *verifyLimiter) allow(ip netip.Addr, limit int, now time.Time) bool {
	if limit <= 0 {
		return true
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			ip = p.Addr()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil || now.Before(l.start) || !now.Before(l.start.Add(time.Minute)) {
		l.start, l.seen = now, make(map[netip.Addr]int)
	}
	n, ok := l.seen[ip]
	if !ok && len(l.seen) >= maxVerifyClients {
		return true
	}
	if n >= limit {
		return false
	}
	l.seen[ip] = n + 1
	return true
}
