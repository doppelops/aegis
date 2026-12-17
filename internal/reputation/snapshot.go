package reputation

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"github.com/doppelops/aegis/pkg/engine"
)

var _ engine.ReputationReader = (*Ledger)(nil)

// ReputationSnapshot implements engine.ReputationReader: every finding, highest score first.
func (l *Ledger) ReputationSnapshot() engine.ReputationSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	l.pruneLocked(now, false)
	var s engine.ReputationSnapshot
	for _, e := range l.ips {
		s.IPs = append(s.IPs, e.view())
	}
	for _, a := range l.asns {
		s.ASNs = append(s.ASNs, a.view())
	}
	for _, g := range slices.SortedFunc(maps.Keys(l.aside), netip.Prefix.Compare) {
		a := l.aside[g]
		s.SetAside = append(s.SetAside, engine.ReputationSetAside{Network: g, SharePercent: a.share, Solves: a.solves, Until: a.until})
	}
	slices.SortFunc(s.IPs, func(a, b engine.ReputationIP) int { return cmp.Or(b.Score-a.Score, b.LastSeen.Compare(a.LastSeen)) })
	slices.SortFunc(s.ASNs, func(a, b engine.ReputationASN) int { return cmp.Or(b.Score-a.Score, b.LastSeen.Compare(a.LastSeen)) })
	s.Push = l.push
	return s
}

// Changes lists the shareable clients whose hub-relevant evidence changed after seq, oldest first
// and at most limit, with their networks summed over shareable clients, and the seq to ask from next
// time (a sender keeps it once the hub has them). Only trap, proven-bot, fake-crawler and WAF
// evidence is in them: never router drops (forgeable) or bans (they may follow from reputation).
func (l *Ledger) Changes(seq uint64, limit int) (ips []engine.ReputationIP, asns []engine.ReputationASN, next uint64) {
	if limit <= 0 {
		return nil, nil, seq
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	next = l.seq
	var last uint64
	changed := map[uint32]bool{}
	for _, e := range slices.SortedFunc(maps.Values(l.ips), func(a, b *ipEntry) int { return cmp.Compare(a.seq, b.seq) }) {
		if e.seq <= seq || !e.shareable() {
			continue
		}
		if len(ips) == limit {
			next = last
			break
		}
		ips, last = append(ips, e.viewOf(hubCats)), e.seq
		changed[e.asn] = e.asn != 0
	}
	return ips, l.hubASNsLocked(changed), next
}

// hubASNsLocked sums each changed network's shareable clients as a hub may see them.
func (l *Ledger) hubASNsLocked(changed map[uint32]bool) []engine.ReputationASN {
	byASN := map[uint32]*asnEntry{}
	for _, e := range l.ips {
		if !changed[e.asn] || !e.shareable() {
			continue
		}
		a := byASN[e.asn]
		if a == nil {
			a = &asnEntry{asn: e.asn, org: e.org}
			byASN[e.asn] = a
		}
		a.datacenter = a.datacenter || e.datacenter
		a.cats |= e.cats & hubCats
		a.hits += e.viewOf(hubCats).Hits
		if e.last.After(a.last) {
			a.last = e.last
		}
		if len(a.ips) < maxIPsPerASN {
			a.ips = append(a.ips, e.key)
		} else {
			a.more = true
		}
	}
	out := make([]engine.ReputationASN, 0, len(byASN))
	for _, n := range slices.Sorted(maps.Keys(byASN)) {
		out = append(out, byASN[n].view())
	}
	return out
}

func (e *ipEntry) view() engine.ReputationIP { return e.viewOf(1<<nCategories - 1) }

// viewOf is the client as the evidence kinds in mask show it.
func (e *ipEntry) viewOf(mask uint8) engine.ReputationIP {
	n, cats := 0, e.cats&mask
	for c := range nCategories {
		if mask&(1<<c) != 0 {
			n += int(e.hits[c])
		}
	}
	return engine.ReputationIP{Prefix: e.key, ASN: e.asn, ASNOrg: e.org, Country: e.country, Datacenter: e.datacenter, Evidence: names(cats),
		Hits: n, Score: score(cats, n), Shareable: e.shareable(), FirstSeen: e.first, LastSeen: e.last}
}

func (a *asnEntry) view() engine.ReputationASN {
	return engine.ReputationASN{ASN: a.asn, ASNOrg: a.org, Datacenter: a.datacenter, BadIPs: len(a.ips), More: a.more,
		Evidence: names(a.cats), Hits: a.hits, Score: a.score(), LastSeen: a.last}
}

// score is the weight of each kind of evidence seen plus a point a counted hit, up to 20; at most 100.
func score(cats uint8, hits int) int {
	s := 0
	for c := range nCategories {
		if cats&(1<<c) != 0 {
			s += categories[c].weight
		}
	}
	return min(100, s+min(hits, 20))
}

// shareable: independent evidence, or WAF blocks counted at least twice.
func (e *ipEntry) shareable() bool {
	return e.cats&independent != 0 || e.cats&(1<<catWAF) != 0 && e.hits[catWAF] >= 2
}

// score is 10 a distinct bad client, plus 15 for a hosting network and 20 when a trap hit or a
// proven bot is among the evidence; at most 100.
func (a *asnEntry) score() int {
	s := 10 * len(a.ips)
	if a.datacenter {
		s += 15
	}
	if a.cats&(1<<catTrap|1<<catProven) != 0 {
		s += 20
	}
	return min(100, s)
}

func names(cats uint8) []string {
	var out []string
	for c := range nCategories {
		if cats&(1<<c) != 0 {
			out = append(out, categories[c].name)
		}
	}
	return out
}
