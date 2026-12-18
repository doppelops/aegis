// Command syslog is an optional standalone UDP syslog sidecar for Aegis. It parses standard Linux
// netfilter/iptables/nftables/OpenWrt firewall drop lines, records them as firewall.drop events in
// Aegis (POST /api/v1/events) so they appear in the Web Console, and auto-bans repeat external
// scanners via POST /api/v1/decisions. Zero external dependencies; never bundles any third-party app.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxPacketBytes = 8192
	maxTrackedIPs  = 20_000
	eventQueueSize = 512
	// banRetryDelay is how long to wait before trying again after Aegis did not accept a ban.
	banRetryDelay = time.Minute
	// ephemeralPortStart is the start of the standard Linux ephemeral client port range (32768-65535).
	// Unmatched inbound packets to ephemeral ports are almost always late return traffic from
	// outbound connections after conntrack expiry or a brief WAN blip, not inbound port scans.
	ephemeralPortStart = 32768
)

const (
	tcpFlagSYN uint8 = 1 << iota
	tcpFlagACK
	tcpFlagFIN
	tcpFlagRST
)

// defaultNeverBan protects well-known anycast public DNS resolvers from ever being auto-banned on
// stray late return packets.
var defaultNeverBan = []netip.Prefix{
	netip.MustParsePrefix("1.1.1.1/32"),
	netip.MustParsePrefix("1.0.0.1/32"),
	netip.MustParsePrefix("1.1.1.2/32"),
	netip.MustParsePrefix("1.0.0.2/32"),
	netip.MustParsePrefix("8.8.8.8/32"),
	netip.MustParsePrefix("8.8.4.4/32"),
	netip.MustParsePrefix("9.9.9.9/32"),
	netip.MustParsePrefix("9.9.9.10/32"),
	netip.MustParsePrefix("149.112.112.112/32"),
	netip.MustParsePrefix("94.140.14.14/32"),
	netip.MustParsePrefix("94.140.15.15/32"),
	netip.MustParsePrefix("2606:4700:4700::/48"),
	netip.MustParsePrefix("2001:4860:4860::/48"),
	netip.MustParsePrefix("2620:fe::/48"),
	netip.MustParsePrefix("2a10:50c0::/48"),
}

type config struct {
	listen         string
	adminURL       string
	tokenFile      string
	sourceHost     string
	sourceRoute    string
	banThreshold   int
	window         time.Duration
	banTTL         string
	banTTLDuration time.Duration
	allowedSenders []netip.Prefix
	neverBan       []netip.Prefix
	// maxEventsPerMin caps firewall.drop events sent to Aegis; 0 means no cap.
	maxEventsPerMin int
	// ipv6Bits is the IPv6 range counted and banned as one source. It must equal Aegis's
	// identity.ipv6_prefix_bits, which refuses range bans of any other size.
	ipv6Bits int
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		listen:      cmpOr(getenv("SYSLOG_LISTEN"), "0.0.0.0:5514"),
		adminURL:    cmpOr(getenv("SYSLOG_AEGIS_ADDR"), "http://127.0.0.1:9090"),
		tokenFile:   cmpOr(getenv("SYSLOG_TOKEN_FILE"), "/var/lib/aegis/admin.token"),
		sourceHost:  cmpOr(getenv("SYSLOG_SOURCE_HOST"), "router"),
		sourceRoute: cmpOr(getenv("SYSLOG_SOURCE_ROUTE"), "router-wan"),
		window:      5 * time.Minute,
		banTTL:      cmpOr(getenv("SYSLOG_BAN_TTL"), "24h"),
	}
	var err error
	if c.banThreshold, err = parseCount(getenv, "SYSLOG_BAN_THRESHOLD", 5); err != nil {
		return c, err
	}
	if c.maxEventsPerMin, err = parseCount(getenv, "SYSLOG_MAX_EVENTS_PER_MIN", 0); err != nil {
		return c, err
	}
	if c.ipv6Bits, err = parseIPv6Bits(getenv); err != nil {
		return c, err
	}
	if raw := strings.TrimSpace(getenv("SYSLOG_WINDOW")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return c, fmt.Errorf("SYSLOG_WINDOW: %q must be a positive duration", raw)
		}
		c.window = d
	}
	if c.banTTL != "0" && c.banTTL != "0s" {
		d, err := time.ParseDuration(c.banTTL)
		if err != nil || d <= 0 {
			return c, fmt.Errorf("SYSLOG_BAN_TTL: %q must be a positive duration or 0s", c.banTTL)
		}
		c.banTTLDuration = d
	}
	if c.allowedSenders, err = parsePrefixes("SYSLOG_ALLOWED_SENDERS", getenv("SYSLOG_ALLOWED_SENDERS")); err != nil {
		return c, err
	}
	if c.neverBan, err = parsePrefixes("SYSLOG_NEVER_BAN", getenv("SYSLOG_NEVER_BAN")); err != nil {
		return c, err
	}
	return c, nil
}

func parseIPv6Bits(getenv func(string) string) (int, error) {
	n, err := parseCount(getenv, "SYSLOG_IPV6_PREFIX_BITS", 56)
	if err == nil && (n < 16 || n > 64) {
		err = fmt.Errorf("SYSLOG_IPV6_PREFIX_BITS: %d must be between 16 and 64", n)
	}
	return n, err
}

// parseCount reads a whole number >= 0 from envName, or def when it is unset. 0 turns the feature off.
func parseCount(getenv func(string) string, envName string, def int) (int, error) {
	raw := strings.TrimSpace(getenv(envName))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: %q must be a whole number >= 0 (0 turns it off)", envName, raw)
	}
	return n, nil
}

func parsePrefixes(envName, raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				return nil, fmt.Errorf("%s: %q is not an IP or CIDR", envName, f)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func cmpOr(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

var (
	// rfc5424Header captures the program name of an RFC 5424 line.
	rfc5424Header = regexp.MustCompile(`^<\d{1,3}>1 \S+ \S+ (\S+) `)
	// syslogStamp matches the optional priority and timestamp that start an RFC 3164 line.
	syslogStamp = regexp.MustCompile(`^(?:<\d{1,3}>)?\s*(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+)?`)
)

// fromFirewall reports whether the syslog header says the kernel or ulogd wrote the line. Some
// routers send netfilter text with no program tag at all; that is accepted only when the netfilter
// text or its bracketed log prefix follows the header directly.
func fromFirewall(line string) bool {
	if m := rfc5424Header.FindStringSubmatch(line); m != nil {
		return isFirewallProgram(m[1])
	}
	for i, word := range strings.Fields(line[len(syslogStamp.FindString(line)):]) {
		switch {
		case strings.HasPrefix(word, "IN=") || strings.HasPrefix(word, "["):
			return true
		case strings.HasSuffix(word, ":"):
			return isFirewallProgram(strings.TrimSuffix(word, ":"))
		case i == 1: // past the host name and still no program tag
			return false
		}
	}
	return false
}

func isFirewallProgram(tag string) bool {
	name, _, _ := strings.Cut(tag, "[")
	return name == "kernel" || name == "ulogd"
}

// dropEvent holds the parsed fields from a netfilter/iptables/nftables/OpenWrt drop line.
type dropEvent struct {
	Src         netip.Addr
	InIf        string
	Proto       string
	Spt         string
	Dpt         string
	TCPFlags    uint8
	HasTCPFlags bool
}

// parseNetfilterDrop extracts SRC, IN, PROTO, SPT, DPT, and TCP flags from a Linux netfilter/OpenWrt
// syslog line. Non-firewall lines and non-public/private source IPs return ok=false.
//
// Other programs log text a stranger chose, such as the user name of a failed SSH login, which could
// spell out a fake drop line naming someone else. So only lines the firewall itself wrote count, and
// the fields netfilter always writes must all be there.
func parseNetfilterDrop(line string) (dropEvent, bool) {
	var d dropEvent
	if !fromFirewall(line) {
		return dropEvent{}, false
	}
	var out, dst bool
	for _, tok := range strings.Fields(line) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			if flag := parseTCPFlag(tok); flag != 0 {
				d.TCPFlags |= flag
				d.HasTCPFlags = true
			}
			continue
		}
		out = out || k == "OUT" // empty for incoming packets
		dst = dst || (k == "DST" && v != "")
		if v == "" {
			continue
		}
		switch k {
		case "IN":
			d.InIf = v
		case "SRC":
			if addr, err := netip.ParseAddr(v); err == nil {
				d.Src = addr.Unmap()
			}
		case "PROTO":
			d.Proto = strings.ToLower(v)
		case "SPT":
			d.Spt = v
		case "DPT":
			d.Dpt = v
		}
	}
	if d.InIf == "" || !d.Src.IsValid() || d.Proto == "" || !out || !dst {
		return dropEvent{}, false
	}
	if !d.Src.IsGlobalUnicast() || d.Src.IsPrivate() {
		return dropEvent{}, false
	}
	return d, true
}

func parseTCPFlag(tok string) uint8 {
	switch tok {
	case "SYN":
		return tcpFlagSYN
	case "ACK":
		return tcpFlagACK
	case "FIN":
		return tcpFlagFIN
	case "RST":
		return tcpFlagRST
	default:
		return 0
	}
}

// bannable reports whether d looks like an unsolicited inbound scan/probe rather than late return
// traffic from an outbound connection or ICMP chatter:
//   - ICMP / ICMPv6 are never auto-banned.
//   - Destination ports in the Linux ephemeral range (>= 32768) are never auto-banned (late replies
//     from outbound HTTPS, QUIC, DNS, or Tailscale/WireGuard sessions after conntrack expiry).
//   - TCP lines with parsed flags must be a bare SYN (SYN set, no ACK/FIN/RST).
func (d dropEvent) bannable() bool {
	if d.Proto == "icmp" || d.Proto == "icmpv6" {
		return false
	}
	if d.Dpt != "" {
		if port, err := strconv.Atoi(d.Dpt); err == nil && port >= ephemeralPortStart {
			return false
		}
	}
	if d.Proto == "tcp" && d.HasTCPFlags {
		return d.TCPFlags&tcpFlagSYN != 0 && d.TCPFlags&(tcpFlagACK|tcpFlagFIN|tcpFlagRST) == 0
	}
	return true
}

func (d dropEvent) reason() string {
	target := d.Proto
	if d.Dpt != "" {
		target = d.Proto + "/" + d.Dpt
	}
	return fmt.Sprintf("firewall drop %s (in=%s)", target, d.InIf)
}

type workItem struct {
	ip       string
	reason   string
	score    int
	at       time.Time
	ban      bool
	banCount int
	banScope string // "ip" for IPv4, "prefix" for IPv6
	banKey   string
}

type tracker struct {
	cfg config

	mu     sync.Mutex
	hits   map[string][]time.Time
	banned map[string]time.Time
}

func newTracker(cfg config) *tracker {
	return &tracker{
		cfg:    cfg,
		hits:   make(map[string][]time.Time),
		banned: make(map[string]time.Time),
	}
}

func (t *tracker) senderAllowed(addr netip.Addr) bool {
	if len(t.cfg.allowedSenders) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, p := range t.cfg.allowedSenders {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// banTarget is what a source is counted and banned as: an IPv4 address, or the whole IPv6 range
// one host can rotate through.
func (t *tracker) banTarget(addr netip.Addr) (scope, key string, covered netip.Prefix) {
	if addr.Is4() {
		return "ip", addr.String(), netip.PrefixFrom(addr, 32)
	}
	p := netip.PrefixFrom(addr.WithZone(""), t.cfg.ipv6Bits).Masked()
	return "prefix", p.String(), p
}

// isNeverBan reports whether banning covered would also ban an address that must never be banned.
func (t *tracker) isNeverBan(covered netip.Prefix) bool {
	for _, p := range defaultNeverBan {
		if p.Overlaps(covered) {
			return true
		}
	}
	for _, p := range t.cfg.neverBan {
		if p.Overlaps(covered) {
			return true
		}
	}
	return false
}

// makeRoom drops stale and one-off sources first, so a flood of new addresses does not reset the
// count of a repeat offender. It frees at least a tenth of the table.
func (t *tracker) makeRoom(cutoff time.Time) {
	for key, times := range t.hits {
		if len(times) < 2 || times[len(times)-1].Before(cutoff) {
			delete(t.hits, key)
		}
	}
	for key := range t.hits {
		if len(t.hits) <= maxTrackedIPs*9/10 {
			return
		}
		delete(t.hits, key)
	}
}

// record updates sliding-window drop counts for ev.Src and reports whether a ban should be issued.
func (t *tracker) record(ev dropEvent, now time.Time) workItem {
	scope, key, covered := t.banTarget(ev.Src)
	item := workItem{ip: ev.Src.String(), reason: ev.reason(), score: 50, at: now.UTC(), banScope: scope, banKey: key}
	if t.cfg.banThreshold <= 0 || t.cfg.banTTLDuration <= 0 || !ev.bannable() || t.isNeverBan(covered) {
		return item
	}
	cutoff := now.Add(-t.cfg.window)
	t.mu.Lock()
	defer t.mu.Unlock()
	prev, tracked := t.hits[key]
	if !tracked && len(t.hits) >= maxTrackedIPs {
		t.makeRoom(cutoff)
	}
	kept := prev[:0]
	for _, ts := range prev {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	// Only the newest banThreshold times can matter; keeping more makes a noisy address cost more on
	// every line.
	if extra := len(kept) - t.cfg.banThreshold; extra > 0 {
		kept = append(kept[:0], kept[extra:]...)
	}
	t.hits[key] = kept

	if len(kept) >= t.cfg.banThreshold {
		if until, ok := t.banned[key]; !ok || !now.Before(until) {
			if len(t.banned) >= maxTrackedIPs {
				clear(t.banned)
			}
			t.banned[key] = now.Add(t.cfg.banTTLDuration)
			item.ban = true
			item.banCount = len(kept)
			item.score = 100
		}
	}
	return item
}

func (t *tracker) clearBan(key string) {
	t.mu.Lock()
	delete(t.banned, key)
	t.mu.Unlock()
}

// retryBan lets key be banned again after a short wait.
func (t *tracker) retryBan(key string, now time.Time) {
	t.mu.Lock()
	t.banned[key] = now.Add(banRetryDelay)
	t.mu.Unlock()
}

// minuteGate lets up to max calls through in each one-minute window and counts the rest.
// It is not safe for concurrent use: only the UDP read loop calls it.
type minuteGate struct {
	max     int
	start   time.Time
	used    int
	refused int
}

// allow reports whether one more call fits in the current window. When a new window begins, missed
// is how many calls were refused since the last report.
func (g *minuteGate) allow(now time.Time) (ok bool, missed int) {
	if now.Sub(g.start) >= time.Minute {
		missed = g.refused
		g.start, g.used, g.refused = now, 0, 0
	}
	if g.used < g.max {
		g.used++
		return true, missed
	}
	g.refused++
	return false, missed
}

type forwarder struct {
	cfg    config
	client *http.Client
	queue  chan workItem
	log    *slog.Logger

	events     minuteGate // caps recorded events when cfg.maxEventsPerMin > 0
	senderWarn minuteGate // one rejected-sender warning per minute

	onBanFailed func(key string) // called when Aegis did not accept a ban
}

func newForwarder(cfg config, log *slog.Logger) *forwarder {
	return &forwarder{
		cfg:        cfg,
		client:     &http.Client{Timeout: 5 * time.Second},
		queue:      make(chan workItem, eventQueueSize),
		log:        log,
		events:     minuteGate{max: cfg.maxEventsPerMin},
		senderWarn: minuteGate{max: 1},
	}
}

func (f *forwarder) enqueue(item workItem) bool {
	select {
	case f.queue <- item:
		return true
	default:
		f.log.Warn("event queue full; dropped", "ip", item.ip)
		return false
	}
}

func (f *forwarder) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-f.queue:
			f.deliver(ctx, item)
		}
	}
}

// deliver records one drop in Aegis and, when it crossed the threshold, asks for the ban.
func (f *forwarder) deliver(ctx context.Context, item workItem) {
	if err := f.postEvent(ctx, item); err != nil {
		f.log.Warn("ingest event failed", "ip", item.ip, "err", err)
	}
	if !item.ban {
		return
	}
	if err := f.postDecision(ctx, item); err != nil {
		f.log.Warn("auto-ban failed; will retry", "key", item.banKey, "err", err)
		if f.onBanFailed != nil {
			f.onBanFailed(item.banKey)
		}
		return
	}
	f.log.Info("banned scanner", "key", item.banKey, "hits", item.banCount, "ttl", f.cfg.banTTL, "reason", item.reason)
}

func (f *forwarder) readToken() (string, error) {
	raw, err := os.ReadFile(f.cfg.tokenFile)
	if err != nil {
		return "", err
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(raw)), "\n")
	return strings.TrimSpace(first), nil
}

func (f *forwarder) postJSON(ctx context.Context, path string, payload any) error {
	tok, err := f.readToken()
	if err != nil {
		return err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cfg.adminURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("aegis %s answered %d: %s", path, resp.StatusCode, bytes.TrimSpace(msg))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func (f *forwarder) postEvent(ctx context.Context, item workItem) error {
	return f.postJSON(ctx, "/api/v1/events", map[string]any{
		"kind":      "firewall.drop",
		"client_ip": item.ip,
		"host":      f.cfg.sourceHost,
		"route":     f.cfg.sourceRoute,
		"reason":    item.reason,
		"score":     item.score,
		"timestamp": item.at.Format(time.RFC3339Nano),
	})
}

func (f *forwarder) postDecision(ctx context.Context, item workItem) error {
	reason := fmt.Sprintf("syslog: %d drops in %s (%s)", item.banCount, f.cfg.window, item.reason)
	// automated: anyone who can forge a packet's source address can cause one of these bans, so it must
	// rank below safelists and never replace a ban the operator made.
	return f.postJSON(ctx, "/api/v1/decisions", map[string]any{
		"scope":     cmpOr(item.banScope, "ip"),
		"key":       cmpOr(item.banKey, item.ip),
		"action":    "deny",
		"reason":    reason,
		"ttl":       f.cfg.banTTL,
		"automated": true,
	})
}

// admit applies the event cap. A drop that triggers a ban is always sent, so the cap never delays
// or loses a ban.
func (f *forwarder) admit(item workItem, now time.Time) bool {
	if f.cfg.maxEventsPerMin <= 0 {
		return true
	}
	ok, missed := f.events.allow(now)
	if missed > 0 {
		f.log.Warn("event cap reached; some drops were counted toward bans but not recorded",
			"not_recorded", missed, "max_events_per_min", f.cfg.maxEventsPerMin)
	}
	return ok || item.ban
}

func handlePacket(raw []byte, addr net.Addr, trk *tracker, fwd *forwarder, now time.Time) {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if senderIP, ok := netip.AddrFromSlice(udpAddr.IP); ok && !trk.senderAllowed(senderIP) {
			if warn, missed := fwd.senderWarn.allow(now); warn {
				fwd.log.Warn("packet rejected: sender not in SYSLOG_ALLOWED_SENDERS",
					"sender", senderIP.Unmap().String(), "rejected_since_last_warning", missed)
			}
			return
		}
	}
	ev, ok := parseNetfilterDrop(string(raw))
	if !ok {
		return
	}
	// record runs before the cap, so every drop counts toward SYSLOG_BAN_THRESHOLD.
	if item := trk.record(ev, now); fwd.admit(item, now) {
		if !fwd.enqueue(item) && item.ban {
			trk.clearBan(item.banKey)
		}
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pc, err := net.ListenPacket("udp", cfg.listen)
	if err != nil {
		log.Error("listen udp", "addr", cfg.listen, "err", err)
		os.Exit(1)
	}
	defer func() { _ = pc.Close() }()

	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	trk := newTracker(cfg)
	fwd := newForwarder(cfg, log)
	fwd.onBanFailed = func(key string) { trk.retryBan(key, time.Now()) }
	go fwd.run(ctx)

	log.Info("aegis-syslog listening", "addr", pc.LocalAddr().String(),
		"ban_threshold", cfg.banThreshold, "window", cfg.window.String(), "ban_ttl", cfg.banTTL,
		"allowed_senders", len(cfg.allowedSenders), "never_ban", len(cfg.neverBan),
		"max_events_per_min", cfg.maxEventsPerMin)

	buf := make([]byte, maxPacketBytes)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Warn("udp read", "err", err)
			continue
		}
		handlePacket(buf[:n], addr, trk, fwd, time.Now())
	}
}
