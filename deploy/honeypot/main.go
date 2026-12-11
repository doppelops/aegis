// Command honeypot is a test-only fake WordPress site for the Aegis test server. It is not part of
// Aegis. It serves static pages that look like WordPress, runs nothing a visitor sends, and bans
// any visitor who asks for a WordPress login or secret file by adding a ban through Aegis's admin
// API, the same call an operator makes with "aegisctl decisions add". See README.md.
package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed pages
var pages embed.FS

// traps are paths no visitor of a site that is not WordPress has a reason to ask for.
var traps = []string{
	"/wp-login.php", "/xmlrpc.php", "/wp-admin", "/wp-admin/", "/wp-config.php", "/.env", "/.git/",
}

func isTrap(path string) bool {
	for _, t := range traps {
		if path == t || (strings.HasSuffix(t, "/") && strings.HasPrefix(path, t)) ||
			(!strings.HasSuffix(t, "/") && strings.HasPrefix(path, t+"/")) {
			return true
		}
	}
	return false
}

type config struct {
	listen    string
	adminURL  string
	tokenFile string
	banTTL    string
	neverBan  []netip.Prefix // HONEYPOT_NEVER_BAN: comma-separated IPs or CIDRs, such as your own
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		listen:    cmpOr(getenv("HONEYPOT_LISTEN"), "127.0.0.1:8082"),
		adminURL:  cmpOr(getenv("HONEYPOT_AEGIS_ADDR"), "http://127.0.0.1:9090"),
		tokenFile: cmpOr(getenv("HONEYPOT_TOKEN_FILE"), "/var/lib/aegis/admin.token"),
		banTTL:    cmpOr(getenv("HONEYPOT_BAN_TTL"), "24h"),
	}
	if d, err := time.ParseDuration(c.banTTL); err != nil || d <= 0 {
		return c, fmt.Errorf("HONEYPOT_BAN_TTL: %q is not a positive duration", c.banTTL)
	}
	for _, f := range strings.Split(getenv("HONEYPOT_NEVER_BAN"), ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				return c, fmt.Errorf("HONEYPOT_NEVER_BAN: %q is not an IP or CIDR", f)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		c.neverBan = append(c.neverBan, p.Masked())
	}
	return c, nil
}

func cmpOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// banner sends bans to Aegis in the background so a slow admin API never slows the bait.
type banner struct {
	cfg    config
	client *http.Client
	queue  chan ban
	log    *slog.Logger

	mu     sync.Mutex
	recent map[string]time.Time // ip -> when its ban ends; skips repeat calls
}

type ban struct{ ip, reason string }

const maxRecent = 10_000

func newBanner(cfg config, log *slog.Logger) *banner {
	return &banner{
		cfg:    cfg,
		client: &http.Client{Timeout: 5 * time.Second},
		queue:  make(chan ban, 256),
		log:    log,
		recent: map[string]time.Time{},
	}
}

// offer queues a ban unless this IP was banned recently, is not a public address, or the queue is full.
func (b *banner) offer(ip, reason string, now time.Time) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	ip = addr.String()
	for _, p := range b.cfg.neverBan {
		if p.Contains(addr) {
			return false
		}
	}
	ttl, _ := time.ParseDuration(b.cfg.banTTL)
	b.mu.Lock()
	if until, ok := b.recent[ip]; ok && now.Before(until) {
		b.mu.Unlock()
		return false
	}
	if len(b.recent) >= maxRecent {
		clear(b.recent)
	}
	b.recent[ip] = now.Add(ttl)
	b.mu.Unlock()
	select {
	case b.queue <- ban{ip: ip, reason: reason}:
		return true
	default:
		b.log.Warn("ban queue full; dropped", "ip", ip)
		b.mu.Lock()
		delete(b.recent, ip) // try again on the next hit
		b.mu.Unlock()
		return false
	}
}

func (b *banner) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case bn := <-b.queue:
			if err := b.send(ctx, bn); err != nil {
				b.log.Error("ban failed", "ip", bn.ip, "err", err)
				b.mu.Lock()
				delete(b.recent, bn.ip) // try again on the next hit
				b.mu.Unlock()
				continue
			}
			b.log.Info("banned", "ip", bn.ip, "reason", bn.reason, "ttl", b.cfg.banTTL)
		}
	}
}

func (b *banner) send(ctx context.Context, bn ban) error {
	token, err := os.ReadFile(b.cfg.tokenFile)
	if err != nil {
		return err
	}
	// automated: the honeypot bans on its own, so the ban ranks below safelists and never replaces a
	// ban the operator made, and the console shows it as Auto.
	body, _ := json.Marshal(map[string]any{
		"scope": "ip", "key": bn.ip, "action": "deny", "reason": bn.reason, "ttl": b.cfg.banTTL, "automated": true,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.adminURL+"/api/v1/decisions", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	first, _, _ := strings.Cut(strings.TrimSpace(string(token)), "\n")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(first))
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("aegis answered %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) // lets the connection be reused
	return nil
}

// handler serves the bait. The visitor IP is X-Real-IP, which Aegis always overwrites; the
// honeypot listens on Aegis's loopback only, so nothing else can reach it.
func handler(b *banner, log *slog.Logger, now func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if isTrap(path) {
			ip := r.Header.Get("X-Real-IP")
			queued := b.offer(ip, "honeypot: "+r.Method+" "+truncate(path, 60), now())
			log.Info("trap", "ip", ip, "host", truncate(r.Host, 80), "method", r.Method, "path", truncate(path, 200),
				"ua", truncate(r.UserAgent(), 200), "ban_queued", queued)
		}
		serve(w, r, path)
	})
}

func serve(w http.ResponseWriter, r *http.Request, path string) {
	w.Header().Set("X-Powered-By", "PHP/8.2.24")
	switch {
	case path == "/":
		page(w, "pages/home.html", http.StatusOK)
	case path == "/wp-login.php" && r.Method == http.MethodPost:
		page(w, "pages/login-error.html", http.StatusOK)
	case path == "/wp-login.php":
		page(w, "pages/login.html", http.StatusOK)
	case path == "/xmlrpc.php" && r.Method == http.MethodPost:
		w.Header().Set("Content-Type", "text/xml; charset=UTF-8")
		_, _ = io.WriteString(w, xmlrpcFault)
	case path == "/xmlrpc.php":
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = io.WriteString(w, "XML-RPC server accepts POST requests only.")
	case path == "/wp-admin" || strings.HasPrefix(path, "/wp-admin/"):
		http.Redirect(w, r, "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1", http.StatusFound)
	case path == "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /wp-admin/\n")
	default:
		page(w, "pages/404.html", http.StatusNotFound)
	}
}

func page(w http.ResponseWriter, name string, code int) {
	body, err := pages.ReadFile(name)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

const xmlrpcFault = `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><fault><value><struct>
<member><name>faultCode</name><value><int>403</int></value></member>
<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>
</struct></value></fault></methodResponse>
`

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	ctx := context.Background()
	b := newBanner(cfg, log)
	go b.run(ctx)
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           http.MaxBytesHandler(handler(b, log, time.Now), 64<<10),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Info("honeypot listening", "addr", cfg.listen, "ban_ttl", cfg.banTTL, "never_ban", len(cfg.neverBan))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}
