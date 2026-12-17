package admin

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultSummaryWindow = 24 * time.Hour
	// maxSummaryEvents bounds how many stored events one summary reads, web and router each.
	maxSummaryEvents = 50_000
	// maxSummaryRows bounds each "top" list.
	maxSummaryRows = 10
	// maxTimelineBuckets bounds the timeline; the bucket size is the smallest round one that fits.
	maxTimelineBuckets = 60
	// maxConcurrentSummaries bounds the memory spent when several dashboards refresh together.
	maxConcurrentSummaries = 2
)

var timelineSteps = []time.Duration{
	time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute,
	time.Hour, 2 * time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour,
}

type eventSummary struct {
	Since        time.Time        `json:"since"`
	Until        time.Time        `json:"until"`
	Truncated    bool             `json:"truncated"`
	Web          webSummary       `json:"web"`
	Router       routerSummary    `json:"router"`
	Methods      []methodSummary  `json:"methods"`
	TopASNs      []asnSummary     `json:"top_asns"`
	TopCountries []countrySummary `json:"top_countries"`
	TopHosts     []hostSummary    `json:"top_hosts"`
	TopPaths     []pathSummary    `json:"top_paths"`
	Timeline     []timelineBucket `json:"timeline"`
}

type webSummary struct {
	Total              int64   `json:"total"` // visits: allowed + challenged + denied
	Allowed            int64   `json:"allowed"`
	Challenged         int64   `json:"challenged"`
	ChallengeSolved    int64   `json:"challenge_solved"`
	ChallengeFailed    int64   `json:"challenge_failed"`
	Denied             int64   `json:"denied"`
	Replayed           int64   `json:"replayed"`
	ChallengeStopRate  float64 `json:"challenge_stop_rate"`
	DatacenterRequests int64   `json:"datacenter_requests"`
	DatacenterBlocked  int64   `json:"datacenter_blocked"`
}

type routerSummary struct {
	FirewallDrops int64 `json:"firewall_drops"`
	UniqueIPs     int   `json:"unique_ips"`
}

type methodSummary struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Blocked  int64  `json:"blocked"`
	Observed int64  `json:"observed"`
	Kind     string `json:"kind"`
}

// traffic counts one network's or country's visits. Allowed visits may be sampled in history, so
// total is a float until it is reported.
type traffic struct {
	total               float64
	blocked, challenged int64
}

type asnSummary struct {
	ASN        uint32 `json:"asn"`
	ASNOrg     string `json:"asn_org"`
	Datacenter bool   `json:"datacenter"`
	Total      int64  `json:"total"`
	Blocked    int64  `json:"blocked"`
	Challenged int64  `json:"challenged"`
}

type countrySummary struct {
	Country    string `json:"country"`
	Total      int64  `json:"total"`
	Blocked    int64  `json:"blocked"`
	Challenged int64  `json:"challenged"`
}

type hostSummary struct {
	Host       string `json:"host"`
	Allowed    int64  `json:"allowed"`
	Challenged int64  `json:"challenged"`
	Blocked    int64  `json:"blocked"`
}

type timelineBucket struct {
	Bucket      time.Time `json:"bucket"`
	Allowed     int64     `json:"allowed"`
	Challenged  int64     `json:"challenged"`
	Blocked     int64     `json:"blocked"`
	RouterDrops int64     `json:"router_drops"`
}

// handleEventSummary serves GET /api/v1/events/summary: what was stopped, how, and from where.
func (h *Handler) handleEventSummary(w http.ResponseWriter, r *http.Request, _ apiState) {
	since, until, err := h.parseSummaryRange(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	select {
	case h.summarySem <- struct{}{}:
		defer func() { <-h.summarySem }()
	case <-r.Context().Done():
		return
	}
	v := r.URL.Query()
	sum, err := summarize(r.Context(), h.history, since, until, strings.TrimSpace(v.Get("host")), strings.TrimSpace(v.Get("route")))
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "event history unavailable")
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (h *Handler) parseSummaryRange(r *http.Request) (since, until time.Time, err error) {
	v := r.URL.Query()
	if since, err = parseTime(v.Get("since"), "since"); err != nil {
		return since, until, err
	}
	if until, err = parseTime(v.Get("until"), "until"); err != nil {
		return since, until, err
	}
	if until.IsZero() {
		until = h.clock.Now()
	}
	if since.IsZero() {
		since = until.Add(-defaultSummaryWindow)
	}
	if !since.Before(until) || until.Sub(since) > maxCountsWindow {
		return since, until, errors.New("since must be before until, at most 31 days apart")
	}
	return since.UTC(), until.UTC(), nil
}

// newestEvents returns up to maxSummaryEvents of the newest events of the given kinds, oldest first,
// and whether older ones were left out.
func newestEvents(ctx context.Context, history engine.EventHistory, q engine.EventQuery) ([]engine.Event, bool, error) {
	q.Limit = maxSummaryEvents + 1
	events, err := history.QueryEvents(ctx, q)
	if len(events) > maxSummaryEvents {
		return events[len(events)-maxSummaryEvents:], true, err
	}
	return events, false, err
}

// summarize builds the report. Visit totals, sites and the timeline come from the per-minute counts,
// which are exact; how a visit was stopped and where it came from need the stored events. A route
// filter has no counts, so then everything comes from the events. host and route filter web traffic
// only: router drops belong to no site.
func summarize(ctx context.Context, history engine.EventHistory, since, until time.Time, host, route string) (eventSummary, error) {
	counts, err := history.QueryCounts(ctx, since, until)
	if err != nil {
		return eventSummary{}, err
	}
	webKinds := slices.DeleteFunc(engine.AllEventKinds(), engine.IsIngestedEventKind)
	web, webCut, err := newestEvents(ctx, history, engine.EventQuery{Since: since, Until: until, Host: host, Kinds: webKinds})
	if err != nil {
		return eventSummary{}, err
	}
	uniqueRouterIPs, dropsCut, err := countIngestedIPs(ctx, history, since, until)
	if err != nil {
		return eventSummary{}, err
	}
	b := newSummaryBuilder(since, until)
	b.out.Truncated = webCut || dropsCut
	hostCounts := filterCounts(counts, webKinds, host)
	if route == "" {
		for _, c := range hostCounts {
			b.tally(c.Kind, c.Host, c.Minute, float64(c.Count))
		}
	}
	weight := allowedWeight(hostCounts, web, webCut)
	for _, ev := range web {
		if route == "" || ev.Route == route {
			b.addEvent(ev, weight, route != "")
		}
	}
	for _, c := range filterCounts(counts, engine.IngestedEventKinds(), "") {
		b.out.Router.FirewallDrops += c.Count
		if t := b.bucket(c.Minute); t != nil {
			t.RouterDrops += c.Count
		}
	}
	b.out.Router.UniqueIPs = uniqueRouterIPs
	return b.finish(), nil
}

func countIngestedIPs(ctx context.Context, history engine.EventHistory, since, until time.Time) (int, bool, error) {
	if c, ok := history.(engine.IngestedIPCounter); ok {
		return c.CountIngestedIPs(ctx, since, until, maxSummaryEvents)
	}
	drops, cut, err := newestEvents(ctx, history, engine.EventQuery{Since: since, Until: until, Kinds: engine.IngestedEventKinds()})
	if err != nil {
		return 0, false, err
	}
	ips := make(map[netip.Addr]struct{})
	for _, ev := range drops {
		if ev.ClientIP.IsValid() {
			ips[ev.ClientIP] = struct{}{}
		}
	}
	return len(ips), cut, nil
}

// allowedWeight is how many allowed visits each sampled allowed event stands for: history may keep
// only a sample of routine allowed visits, while notable allowed visits (AlwaysRecordAllowed) are
// stored 1-for-1 and weighted as 1. With a truncated read, only the minutes the events cover are compared.
func allowedWeight(counts []engine.EventCount, events []engine.Event, truncated bool) float64 {
	var from time.Time
	if truncated && len(events) > 0 {
		from = events[0].Timestamp.Truncate(time.Minute)
	}
	var total, alwaysStored, sampledStored float64
	for _, c := range counts {
		if c.Kind == engine.EventRequestAllowed && !c.Minute.Before(from) {
			total += float64(c.Count)
		}
	}
	for _, ev := range events {
		if ev.Kind != engine.EventRequestAllowed {
			continue
		}
		if engine.AlwaysRecordAllowed(ev) {
			alwaysStored++
		} else {
			sampledStored++
		}
	}
	if sampledStored == 0 {
		return 1
	}
	return max(1, max(0, total-alwaysStored)/sampledStored)
}

type summaryBuilder struct {
	out               eventSummary
	step              time.Duration
	allowed, dcTotal  float64
	methods           map[string]*methodSummary
	hosts             map[string]*hostSummary
	asns              map[uint32]*traffic
	asnOrgs           map[uint32]string
	datacenterASNs    map[uint32]bool
	countries         map[string]*traffic
	paths             *pathTracker
	automationBlocked int64
	ladderBlocked     int64
}

// summaryMethods lists the defense layers in the order they are reported.
var summaryMethods = []methodSummary{
	{ID: "pow_wall", Label: "PoW Challenge Wall", Kind: "challenge"},
	{ID: "automation", Label: "Headless Browser Check", Kind: "scraper"},
	{ID: "interaction", Label: "Faked-input Check", Kind: "scraper"},
	{ID: "ladder", Label: "Press and Hold / Code", Kind: "challenge"},
	{ID: "waf", Label: "Web Firewall (WAF)", Kind: "waf"},
	{ID: "traps", Label: "Traps & Honeypots", Kind: "trap"},
	{ID: "threat_feeds", Label: "Threat Blocklists", Kind: "feed"},
	{ID: "datacenter", Label: "Datacenter / Cloud Risk", Kind: "datacenter"},
	{ID: "impersonation", Label: "Fake Crawler Check", Kind: "scraper"},
	{ID: "rate_limit", Label: "Rate Limits & Replay", Kind: "behavior"},
	{ID: "policy_scoring", Label: "Scoring & Policy Rules", Kind: "policy"},
}

func newSummaryBuilder(since, until time.Time) *summaryBuilder {
	b := &summaryBuilder{
		out:     eventSummary{Since: since, Until: until, Methods: slices.Clone(summaryMethods)},
		step:    timelineSteps[len(timelineSteps)-1],
		methods: map[string]*methodSummary{}, hosts: map[string]*hostSummary{},
		asns: map[uint32]*traffic{}, asnOrgs: map[uint32]string{}, datacenterASNs: map[uint32]bool{},
		countries: map[string]*traffic{},
		paths:     newPathTracker(),
	}
	for _, s := range timelineSteps {
		if until.Sub(since) <= s*maxTimelineBuckets {
			b.step = s
			break
		}
	}
	for t := since.Truncate(b.step); t.Before(until); t = t.Add(b.step) {
		b.out.Timeline = append(b.out.Timeline, timelineBucket{Bucket: t})
	}
	for i := range b.out.Methods {
		b.methods[b.out.Methods[i].ID] = &b.out.Methods[i]
	}
	return b
}

// bucket returns the timeline bucket holding t, or nil when t is outside the range.
func (b *summaryBuilder) bucket(t time.Time) *timelineBucket {
	first := b.out.Since.Truncate(b.step)
	// The per-minute count holding `since` starts just before it.
	i := int(max(t.Sub(first), 0) / b.step)
	if i >= len(b.out.Timeline) {
		return nil
	}
	return &b.out.Timeline[i]
}

func (b *summaryBuilder) host(name string) *hostSummary {
	name = strings.ToLower(name)
	h := b.hosts[name]
	if h == nil {
		h = &hostSummary{Host: name}
		b.hosts[name] = h
	}
	return h
}

// tally adds n web events of one kind to the totals, the site and the timeline.
func (b *summaryBuilder) tally(kind engine.EventKind, host string, at time.Time, n float64) {
	t := b.bucket(at)
	if t == nil {
		return
	}
	whole := int64(math.Round(n))
	w := &b.out.Web
	switch kind {
	case engine.EventRequestAllowed:
		b.allowed += n
		b.host(host).Allowed += whole
		t.Allowed += whole
	case engine.EventChallengeIssued:
		w.Challenged += whole
		b.host(host).Challenged += whole
		t.Challenged += whole
	case engine.EventRequestDenied:
		w.Denied += whole
		b.host(host).Blocked += whole
		t.Blocked += whole
	case engine.EventChallengeSolved:
		w.ChallengeSolved += whole
	case engine.EventChallengeFailed:
		w.ChallengeFailed += whole
	case engine.EventTokenReplayed:
		w.Replayed += whole
	case engine.EventTokenBindingMismatch, engine.EventVerifyProbe, engine.EventFirewallDrop:
		// not visits
	}
}

// addEvent attributes one stored web event. countIt also adds it to the totals (no counts to use).
func (b *summaryBuilder) addEvent(ev engine.Event, allowedWeight float64, countIt bool) {
	weight := 1.0
	if ev.Kind == engine.EventRequestAllowed && !engine.AlwaysRecordAllowed(ev) {
		weight = allowedWeight
	}
	// A watch-only block (shadow mode) was let through, and is also recorded as an allowed visit. A
	// ladder step is the same visitor's challenge going on, not a new one.
	watched := ev.Kind == engine.EventRequestDenied && ev.Mode == engine.ModeShadow
	notVisit := watched || ladderStep(ev)
	switch {
	case notVisit && !countIt:
		b.tally(ev.Kind, ev.Host, ev.Timestamp, -1) // the counts included it
	case !notVisit && countIt:
		b.tally(ev.Kind, ev.Host, ev.Timestamp, weight)
	}
	b.attribute(ev, watched)
	if !notVisit {
		b.addOrigin(ev, weight)
	}
}

// ladderStep reports a challenge.issued event that sent a visitor who had answered on to the
// press-and-hold or code step ("<check>-stepup:…", a failed hold, a wrong code).
func ladderStep(ev engine.Event) bool {
	return ev.Kind == engine.EventChallengeIssued &&
		(strings.Contains(ev.Reason, "-stepup") || ev.Reason == "hold:not_held" || ev.Reason == "code:wrong")
}

// ladderRefusal reports a refusal at the press-and-hold or code step.
func ladderRefusal(ev engine.Event) bool {
	return ev.Kind == engine.EventChallengeFailed &&
		(ev.Reason == "hold:not_held" || ev.Reason == "code:wrong" || strings.HasSuffix(ev.Reason, ":proven"))
}

// addOrigin counts a visit towards its network and country.
func (b *summaryBuilder) addOrigin(ev engine.Event, weight float64) {
	var blocked, challenged int64
	switch ev.Kind {
	case engine.EventRequestAllowed:
	case engine.EventRequestDenied:
		blocked = 1
	case engine.EventChallengeIssued:
		challenged = 1
	case engine.EventChallengeSolved, engine.EventChallengeFailed, engine.EventTokenReplayed,
		engine.EventTokenBindingMismatch, engine.EventVerifyProbe, engine.EventFirewallDrop:
		return // not a visit
	}
	add := func(t *traffic) {
		t.total, t.blocked, t.challenged = t.total+weight, t.blocked+blocked, t.challenged+challenged
	}
	if ev.Datacenter {
		b.dcTotal += weight
		b.out.Web.DatacenterBlocked += blocked + challenged
	}
	if ev.ASN != 0 {
		if b.asns[ev.ASN] == nil {
			b.asns[ev.ASN] = &traffic{}
		}
		add(b.asns[ev.ASN])
		b.asnOrgs[ev.ASN] = cmp.Or(ev.ASNOrg, b.asnOrgs[ev.ASN])
		b.datacenterASNs[ev.ASN] = b.datacenterASNs[ev.ASN] || ev.Datacenter
	}
	if ev.Country != "" {
		if b.countries[ev.Country] == nil {
			b.countries[ev.Country] = &traffic{}
		}
		add(b.countries[ev.Country])
	}
	b.paths.add(ev, weight, blocked, challenged)
}

// attribute credits the defense layer that stopped (or, watching only, would have stopped) ev.
// Unsolved challenges are credited to the challenge wall in finish.
func (b *summaryBuilder) attribute(ev engine.Event, watched bool) {
	// A pass can carry both sightings ("automation-observed:…; interaction-observed:…").
	if ev.Kind == engine.EventChallengeSolved && strings.Contains(ev.Reason, "interaction-observed:") {
		b.methods["interaction"].Observed++
	}
	switch {
	case ev.Kind == engine.EventChallengeIssued && strings.Contains(ev.Reason, "-stepup"):
		b.methods["ladder"].Observed++ // sent to press and hold
		if m := b.methods[strings.SplitN(ev.Reason, "-stepup", 2)[0]]; m != nil {
			m.Observed++ // the check that sent it
		}
	case ladderRefusal(ev):
		b.methods["ladder"].Blocked++
		b.ladderBlocked++
	case strings.Contains(ev.Reason, "automation-observed:"): // also after a ladder pass ("stepup:hold; …")
		b.methods["automation"].Observed++
	case ev.Kind == engine.EventChallengeFailed && strings.HasPrefix(ev.Reason, "automation:"):
		b.methods["automation"].Blocked++
		b.automationBlocked++
	case ev.Kind == engine.EventTokenReplayed:
		b.methods["rate_limit"].Blocked++
	case ev.Kind == engine.EventRequestDenied && watched:
		b.methods[denyMethod(ev)].Observed++
	case ev.Kind == engine.EventRequestDenied:
		b.methods[denyMethod(ev)].Blocked++
	}
}

// denyMethod names the layer behind a refused request from its reason.
func denyMethod(ev engine.Event) string {
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(ev.Reason, p) })
	}
	prefixed := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.HasPrefix(ev.Reason, p) })
	}
	switch {
	case prefixed("waf:"):
		return "waf"
	case prefixed("trap:", "honeypot:"):
		return "traps"
	case has("impersonation"):
		return "impersonation"
	case has("feed:blocklist", "feed:challengelist"):
		return "threat_feeds"
	case prefixed("behavior:", "replay"):
		return "rate_limit"
	case ev.Datacenter || has("feed:datacenter", "datacenter-challenge", "datacenter-deny"):
		return "datacenter"
	}
	return "policy_scoring"
}

// clampBlocked undoes subtracting a watch-only block from a count that had already been pruned.
func (b *summaryBuilder) clampBlocked() {
	b.out.Web.Denied = max(0, b.out.Web.Denied)
	for i := range b.out.Timeline {
		b.out.Timeline[i].Blocked = max(0, b.out.Timeline[i].Blocked)
	}
	for _, h := range b.hosts {
		h.Blocked = max(0, h.Blocked)
	}
}

func (b *summaryBuilder) finish() eventSummary {
	b.clampBlocked()
	w := &b.out.Web
	w.Allowed = int64(math.Round(b.allowed))
	w.Total = w.Allowed + w.Challenged + w.Denied
	w.DatacenterRequests = int64(math.Round(b.dcTotal))
	if w.Challenged > 0 {
		w.ChallengeStopRate = math.Round(1000*float64(max(0, w.Challenged-w.ChallengeSolved))/float64(w.Challenged)) / 1000
	}
	// A browser the automation check or a ladder step refused is already credited there.
	b.methods["pow_wall"].Blocked = max(0, w.Challenged-w.ChallengeSolved-b.automationBlocked-b.ladderBlocked)

	asns := make([]asnSummary, 0, len(b.asns))
	for n, t := range b.asns {
		asns = append(asns, asnSummary{ASN: n, ASNOrg: b.asnOrgs[n], Datacenter: b.datacenterASNs[n], Total: int64(math.Round(t.total)), Blocked: t.blocked, Challenged: t.challenged})
	}
	b.out.TopASNs = top(asns, func(r asnSummary) (int64, int64) { return r.Blocked + r.Challenged, r.Total },
		func(x, y asnSummary) int { return cmp.Compare(x.ASN, y.ASN) })
	countries := make([]countrySummary, 0, len(b.countries))
	for code, t := range b.countries {
		countries = append(countries, countrySummary{Country: code, Total: int64(math.Round(t.total)), Blocked: t.blocked, Challenged: t.challenged})
	}
	b.out.TopCountries = top(countries, func(r countrySummary) (int64, int64) { return r.Blocked + r.Challenged, r.Total },
		func(x, y countrySummary) int { return strings.Compare(x.Country, y.Country) })
	hosts := make([]hostSummary, 0, len(b.hosts))
	for name, h := range b.hosts {
		if name != "" {
			hosts = append(hosts, *h)
		}
	}
	b.out.TopHosts = top(hosts, func(r hostSummary) (int64, int64) {
		return r.Blocked + r.Challenged, r.Allowed + r.Blocked + r.Challenged
	},
		func(x, y hostSummary) int { return strings.Compare(x.Host, y.Host) })
	b.out.TopPaths = b.paths.top()
	return b.out
}

// top keeps the maxSummaryRows rows with the most stopped visits, then the most visits; name breaks
// ties so the order is stable between refreshes.
func top[T any](rows []T, rank func(T) (stopped, total int64), name func(T, T) int) []T {
	slices.SortFunc(rows, func(x, y T) int {
		xs, xt := rank(x)
		ys, yt := rank(y)
		return cmp.Or(cmp.Compare(ys, xs), cmp.Compare(yt, xt), name(x, y))
	})
	return rows[:min(len(rows), maxSummaryRows)]
}
