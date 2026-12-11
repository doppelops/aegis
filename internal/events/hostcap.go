package events

import (
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// Visitors choose the Host header, so the per-minute counts must not grow one row per name they make
// up. Counts beyond these limits are kept under the empty host: totals stay right, only the split by
// site is lost. The operator's own hosts are never folded.
const (
	// MaxHostsPerMinute is the most other hosts counted separately in one minute. Web and ingested
	// events each have this allowance, so web visitors cannot use up the router's.
	MaxHostsPerMinute = 200
	// MaxHostRows is the most rows for other hosts that one counts query returns.
	MaxHostRows = 100_000
	// limitedMinutes is how many recent minutes a HostLimiter remembers.
	limitedMinutes = 5
)

// HostLimiter picks the host to count an event under. The zero value is ready. Only SetSiteHosts
// and Rows are safe to call concurrently with the rest.
type HostLimiter struct {
	sites   atomic.Pointer[map[string]bool]
	minutes map[allowance]map[string]struct{}
}

type allowance struct {
	minute   int64
	ingested bool
}

// SetSiteHosts names the operator's own hosts, which are always counted separately.
func (l *HostLimiter) SetSiteHosts(hosts []string) {
	sites := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		sites[strings.ToLower(h)] = true
	}
	l.sites.Store(&sites)
}

func (l *HostLimiter) siteHosts() map[string]bool {
	if sites := l.sites.Load(); sites != nil {
		return *sites
	}
	return nil
}

// Rows returns an empty CountRows that keeps the operator's own hosts.
func (l *HostLimiter) Rows() CountRows { return CountRows{sites: l.siteHosts()} }

// Host returns the name to count host (in lower case) under: host itself, or "" once the event's
// minute already counts MaxHostsPerMinute others.
func (l *HostLimiter) Host(at time.Time, kind engine.EventKind, host string) string {
	sites := l.siteHosts()
	if host == "" || sites[host] {
		return host
	}
	seen := l.seen(allowance{at.Unix() / 60, engine.IsIngestedEventKind(kind)})
	if _, ok := seen[host]; ok {
		return host
	}
	if len(seen) < MaxHostsPerMinute {
		seen[host] = struct{}{}
		return host
	}
	// One of the operator's hosts written another way, such as with a port.
	if bare := bareHost(host); sites[bare] {
		return bare
	}
	return ""
}

// bareHost drops a port and a trailing dot.
func bareHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

// seen returns the hosts already counted under key, forgetting the oldest minute to make room.
func (l *HostLimiter) seen(key allowance) map[string]struct{} {
	if hosts := l.minutes[key]; hosts != nil {
		return hosts
	}
	if l.minutes == nil {
		l.minutes = make(map[allowance]map[string]struct{})
	}
	if len(l.minutes) >= 2*limitedMinutes {
		l.forgetOldest()
	}
	hosts := make(map[string]struct{})
	l.minutes[key] = hosts
	return hosts
}

func (l *HostLimiter) forgetOldest() {
	var oldest allowance
	first := true
	for k := range l.minutes {
		if first || k.minute < oldest.minute {
			oldest, first = k, false
		}
	}
	delete(l.minutes, oldest)
}

type minuteKind struct {
	minute int64
	kind   engine.EventKind
}

// CountRows gathers the rows of a counts query in bounded memory. Add the newest rows first so they
// keep their host when there are too many. The zero value is ready.
type CountRows struct {
	sites    map[string]bool // the operator's hosts, which are never folded
	rows     []engine.EventCount
	unnamed  map[minuteKind]int // index of each minute and kind's empty-host row
	hostRows int
}

// Add includes one row.
func (c *CountRows) Add(row engine.EventCount) {
	if c.sites[row.Host] {
		c.rows = append(c.rows, row)
		return
	}
	if row.Host != "" && c.hostRows < MaxHostRows {
		c.hostRows++
		c.rows = append(c.rows, row)
		return
	}
	row.Host = ""
	key := minuteKind{row.Minute.Unix(), row.Kind}
	if i, ok := c.unnamed[key]; ok {
		c.rows[i].Count += row.Count
		return
	}
	if c.unnamed == nil {
		c.unnamed = make(map[minuteKind]int)
	}
	c.unnamed[key] = len(c.rows)
	c.rows = append(c.rows, row)
}

// Sorted returns the gathered rows, oldest first.
func (c *CountRows) Sorted() []engine.EventCount {
	engine.SortEventCounts(c.rows)
	return c.rows
}
