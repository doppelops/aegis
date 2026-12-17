package engine

import (
	"net/netip"
	"time"
)

// ReputationReader gives read-only access to what Aegis noted about the clients that proved
// themselves bad here (config section reputation): their addresses and networks, never URLs,
// headers, user agents or cookies. Plugins get it as plugin.Env.Reputation, nil when that is off.
type ReputationReader interface {
	ReputationSnapshot() ReputationSnapshot
}

// ReputationSnapshot is a copy of the findings at one moment, the caller's to keep.
type ReputationSnapshot struct {
	IPs      []ReputationIP
	ASNs     []ReputationASN
	SetAside []ReputationSetAside // networks ignored because they looked like a proxy
	Push     ReputationPush       // what was last sent to a central hub; zero when nothing is sent
}

// Evidence kinds of a finding. Ban and router_drop stay local: a ban may follow from reputation
// itself, and a dropped packet's sender can be forged.
const (
	EvidenceTrap          = "trap"
	EvidenceProven        = "proven"
	EvidenceImpersonation = "impersonation"
	EvidenceWAF           = "waf"
	EvidenceBan           = "ban"
	EvidenceRouterDrop    = "router_drop"
)

// ReputationIP is one client: an IPv4 address (/32) or an IPv6 /56.
type ReputationIP struct {
	Prefix     netip.Prefix
	ASN        uint32
	ASNOrg     string
	Country    string   // ISO 3166-1 alpha-2 from the GeoIP database, empty when unknown
	Datacenter bool     // a datacenter feed lists it (a hosting or cloud network)
	Evidence   []string // Evidence* kinds seen
	Hits       int      // sightings, counted at most once a minute per kind
	Score      int      // 0-100, from this server's evidence only
	Shareable  bool     // evidence strong and independent enough to share
	FirstSeen  time.Time
	LastSeen   time.Time
}

// ReputationASN is one network operator whose addresses proved themselves bad.
type ReputationASN struct {
	ASN        uint32
	ASNOrg     string
	Datacenter bool
	BadIPs     int  // distinct clients, at most 64
	More       bool // more distinct clients than BadIPs
	Evidence   []string
	Hits       int
	Score      int // 0-100
	LastSeen   time.Time
}

// ReputationSetAside is a network that carried much of the traffic and solved challenges like many
// visitors at once: most likely a proxy whose visitors' addresses are misread. It is not noted.
type ReputationSetAside struct {
	Network      netip.Prefix
	SharePercent int // of all events in the period it was found
	Solves       int
	Until        time.Time
}

// ReputationPush is how sending findings to a central hub last went.
type ReputationPush struct {
	LastAt    time.Time
	LastError string
	Sent      int64 // findings sent since start
}
