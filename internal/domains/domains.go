// Package domains builds the Domains report: every hostname Aegis knows of, from its sites, from the
// traffic it saw and from its Cloudflare settings, grouped by registered domain, each with a status.
// A domain is a view, not a setting: sites own their hostnames, so there is one source of truth.
package domains

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Status says whether a hostname is protected, and if not, what is missing.
type Status string

// Hostname statuses, from most to least in need of the operator.
const (
	StatusUnmatched Status = "unmatched"  // visits arrive, no site takes them (they get 404)
	StatusCatchAll  Status = "catch_all"  // visits arrive, only the catch-all site takes them
	StatusNotSetUp  Status = "not_set_up" // named in the Cloudflare settings, no site lists it
	StatusNoTraffic Status = "no_traffic" // a site lists it, no visits arrived in the window
	StatusWatchOnly Status = "watch_only" // a watch-only site lists it and visits arrive
	StatusProtected Status = "protected"  // a site lists it and visits arrive
)

var attention = map[Status]int{
	StatusUnmatched: 0, StatusCatchAll: 1, StatusNotSetUp: 2, StatusNoTraffic: 3, StatusWatchOnly: 4, StatusProtected: 5,
}

const maxHostLen = 253

// Site is one site in route order. A site listing "*" (or no hostnames) is the catch-all.
type Site struct {
	Name      string
	Hosts     []string
	WatchOnly bool
}

// Traffic is what one hostname received.
type Traffic struct {
	Requests   int64
	Challenged int64
	Blocked    int64
	LastSeen   time.Time
}

// Add returns the sum of t and o, keeping the later LastSeen.
func (t Traffic) Add(o Traffic) Traffic {
	t.Requests += o.Requests
	t.Challenged += o.Challenged
	t.Blocked += o.Blocked
	if o.LastSeen.After(t.LastSeen) {
		t.LastSeen = o.LastSeen
	}
	return t
}

// Input is everything the report is built from.
type Input struct {
	Sites           []Site
	Traffic         map[string]Traffic // hostnames that reached a site
	Unmatched       map[string]Traffic // hostnames that reached no site
	CloudflareZones []string           // cloudflare.zones[].name
	CloudflareHosts []string           // cloudflare.zones[].hosts (exact names; patterns are skipped)
	MaxHostnames    int                // <= 0: no limit
}

// Hostname is one name and its status.
type Hostname struct {
	Host       string    `json:"host"`
	Site       string    `json:"site,omitempty"`
	Status     Status    `json:"status"`
	Requests   int64     `json:"requests"`
	Challenged int64     `json:"challenged"`
	Blocked    int64     `json:"blocked"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
}

// Domain is a registered domain and its hostnames.
type Domain struct {
	Domain     string     `json:"domain"`     // registered domain; empty for IP addresses and names without a public suffix
	Status     Status     `json:"status"`     // the hostname status most in need of attention
	Cloudflare bool       `json:"cloudflare"` // listed in cloudflare.zones
	Hostnames  []Hostname `json:"hostnames"`
}

// Report is the Domains report.
type Report struct {
	CatchAll  string   `json:"catch_all,omitempty"` // the catch-all site's name
	Domains   []Domain `json:"domains"`
	Truncated int      `json:"truncated"` // hostnames left out past MaxHostnames (unlisted traffic first)
}

type entry struct {
	Hostname
	watchOnly, unmatched bool
}

// Build makes the report. It never fails: names it cannot place are grouped under an empty domain.
func Build(in Input) Report {
	hosts := map[string]*entry{}
	get := func(raw string) *entry {
		h := Normalize(raw)
		if h == "" {
			return nil
		}
		e, ok := hosts[h]
		if !ok {
			e = &entry{Hostname: Hostname{Host: h}}
			hosts[h] = e
		}
		return e
	}
	catchAll := placeSites(in.Sites, get)
	addTraffic(in, get)
	list := make([]*entry, 0, len(hosts))
	for _, e := range hosts {
		e.Status = e.status(catchAll)
		if e.Status == StatusCatchAll {
			e.Site = catchAll
		}
		list = append(list, e)
	}
	list, truncated := limit(list, in.MaxHostnames)
	return Report{CatchAll: catchAll, Domains: group(list, in.CloudflareZones), Truncated: truncated}
}

// addTraffic adds what each hostname received, and the exact hostnames named in the Cloudflare settings.
func addTraffic(in Input, get func(string) *entry) {
	for h, t := range in.Traffic {
		if e := get(h); e != nil {
			e.add(t)
		}
	}
	for h, t := range in.Unmatched {
		// Unmatched counts live in memory since start: once a site lists the name, they are old visits
		// from before it existed and must not make the new site look busy.
		if e := get(h); e != nil && e.Site == "" {
			e.add(t)
			e.unmatched = true
		}
	}
	for _, h := range in.CloudflareHosts {
		if !strings.Contains(h, "*") {
			get(h)
		}
	}
}

// placeSites gives each hostname the first site that lists it and returns the catch-all's name.
func placeSites(sites []Site, get func(string) *entry) string {
	catchAll := ""
	for _, s := range sites {
		if len(s.Hosts) == 0 || slices.Contains(s.Hosts, "*") {
			catchAll = cmp.Or(catchAll, s.Name)
		}
		for _, h := range s.Hosts {
			if h == "*" {
				continue // the catch-all is a site, not a hostname
			}
			if e := get(h); e != nil && e.Site == "" {
				e.Site, e.watchOnly = s.Name, s.WatchOnly
			}
		}
	}
	return catchAll
}

func (e *entry) add(t Traffic) {
	sum := Traffic{Requests: e.Requests, Challenged: e.Challenged, Blocked: e.Blocked, LastSeen: e.LastSeen}.Add(t)
	e.Requests, e.Challenged, e.Blocked, e.LastSeen = sum.Requests, sum.Challenged, sum.Blocked, sum.LastSeen
}

func (e *entry) status(catchAll string) Status {
	switch {
	case e.Site != "" && e.Requests == 0:
		return StatusNoTraffic
	case e.Site != "" && e.watchOnly:
		return StatusWatchOnly
	case e.Site != "":
		return StatusProtected
	case e.Requests == 0:
		return StatusNotSetUp
	case e.unmatched || catchAll == "":
		return StatusUnmatched
	default:
		return StatusCatchAll
	}
}

// named reports a hostname the operator set up somewhere: listed by a site or in the Cloudflare settings.
func named(e *entry) bool {
	return (e.Site != "" && e.Status != StatusCatchAll) || e.Status == StatusNotSetUp
}

// limit keeps hostnames a site lists or Cloudflare names first, then the busiest, up to max.
func limit(list []*entry, maxHosts int) ([]*entry, int) {
	if maxHosts <= 0 || len(list) <= maxHosts {
		return list, 0
	}
	slices.SortFunc(list, func(a, b *entry) int {
		ka, kb := named(a), named(b)
		if ka != kb {
			if ka {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), strings.Compare(a.Host, b.Host))
	})
	return list[:maxHosts], len(list) - maxHosts
}

func group(list []*entry, zones []string) []Domain {
	byDomain := map[string]*Domain{}
	for _, e := range list {
		key := Registered(e.Host)
		d, ok := byDomain[key]
		if !ok {
			d = &Domain{Domain: key, Status: StatusProtected, Cloudflare: inZones(key, zones)}
			byDomain[key] = d
		}
		d.Hostnames = append(d.Hostnames, e.Hostname)
		if attention[e.Status] < attention[d.Status] {
			d.Status = e.Status
		}
	}
	for _, z := range zones { // a zone with no hostname at all still shows, as not set up
		if z = Normalize(z); z != "" && !hasZoneDomain(byDomain, z) {
			byDomain[z] = &Domain{Domain: z, Status: StatusNotSetUp, Cloudflare: true, Hostnames: []Hostname{}}
		}
	}
	out := make([]Domain, 0, len(byDomain))
	for _, d := range byDomain {
		slices.SortFunc(d.Hostnames, func(a, b Hostname) int { return strings.Compare(a.Host, b.Host) })
		out = append(out, *d)
	}
	slices.SortFunc(out, func(a, b Domain) int {
		return cmp.Or(cmp.Compare(unnamed(a), unnamed(b)), cmp.Compare(attention[a.Status], attention[b.Status]), strings.Compare(a.Domain, b.Domain))
	})
	return out
}

// unnamed puts the group of IP addresses and odd names (mostly scanners) after the real domains.
func unnamed(d Domain) int {
	if d.Domain == "" {
		return 1
	}
	return 0
}

func inZones(domain string, zones []string) bool {
	return domain != "" && slices.ContainsFunc(zones, func(z string) bool {
		z = Normalize(z)
		return z == domain || strings.HasSuffix(domain, "."+z)
	})
}

func hasZoneDomain(byDomain map[string]*Domain, zone string) bool {
	for d := range byDomain {
		if d == zone || strings.HasSuffix(d, "."+zone) {
			return true
		}
	}
	return false
}

// Normalize lower-cases a hostname and drops a port and trailing dot. It returns "" for an empty or
// over-long name.
func Normalize(raw string) string {
	h := strings.TrimSpace(raw)
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if h == "" || len(h) > maxHostLen {
		return ""
	}
	return h
}

// Registered returns the registered domain of host by the Public Suffix List (www.example.co.uk ->
// example.co.uk), or "" for an IP address or a name with no public suffix.
func Registered(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
}
