package admin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
)

const (
	siteCheckTimeout    = 10 * time.Second
	maxSiteCheckBody    = 4 << 10
	maxConcurrentChecks = 2
	siteCheckUserAgent  = "aegis-site-check/1"
)

// SiteCheckResult reports whether a hostname's public traffic reaches this Aegis instance.
type SiteCheckResult struct {
	Host            string               `json:"host"`
	Route           string               `json:"route"`
	URL             string               `json:"url"`
	BehindAegis     bool                 `json:"behind_aegis"`
	HTTPStatus      int                  `json:"http_status,omitempty"`
	AnsweredByAegis bool                 `json:"answered_by_aegis"`
	ThisInstance    bool                 `json:"this_instance"`
	Seen            *ingress.CheckRecord `json:"seen,omitempty"`
	Mode            string               `json:"mode,omitempty"`
	Problems        []string             `json:"problems"`
}

type siteCheckReq struct {
	Host string `json:"host"`
}

// RouteStatus is one configured route's traffic in GET /api/v1/status.
type RouteStatus struct {
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
	Mode  string   `json:"mode"`
	ingress.RouteActivity
}

// checkClientFrom copies base (or a default client) so the site check never follows redirects and
// cannot probe loopback or link-local/cloud-metadata services (private LAN/Tailscale split-DNS stays allowed
// for hostnames explicitly listed in a route).
func checkClientFrom(base *http.Client) *http.Client {
	c := http.Client{Timeout: siteCheckTimeout, Transport: config.SafeTransport(config.DialAllowPrivate)}
	if base != nil {
		c = *base
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (h *Handler) routeStatuses(cfg config.Config) []RouteStatus {
	routes := cfg.Server.Proxy.Routes
	names := make([]string, len(routes))
	for i, rt := range routes {
		names[i] = rt.Name
	}
	act := h.monitor.RouteActivity(names)
	out := make([]RouteStatus, len(routes))
	for i, rt := range routes {
		out[i] = RouteStatus{Name: rt.Name, Hosts: append([]string{}, rt.Hosts...), Mode: cfg.RouteMode(rt.Name), RouteActivity: act[rt.Name]}
	}
	return out
}

func (h *Handler) handleSiteCheck(w http.ResponseWriter, r *http.Request, st apiState) {
	var req siteCheckReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Host), "."))
	route, ok := st.cfg.RouteForHost(host)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("%q is not listed in any route's hosts; only configured hostnames can be checked", req.Host))
		return
	}
	select {
	case h.checkSem <- struct{}{}:
		defer func() { <-h.checkSem }()
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "another site check is running; try again")
		return
	}
	nonce, err := newCheckNonce()
	if err != nil || !h.monitor.ExpectCheck(nonce) {
		writeJSONError(w, http.StatusServiceUnavailable, "site check unavailable")
		return
	}
	// The check request goes to the challenge path, so the route that should answer is the one that serves
	// that path, not necessarily the first route listing the host (a path-scoped /mcp/* route may come first).
	checkPath := st.cfg.Challenge.PathPrefix + "/check"
	if serving, ok := st.cfg.RouteForRequest(host, checkPath); ok {
		route = serving
	}
	res := SiteCheckResult{Host: host, Route: route, URL: h.checkURL(host, checkPath) + "?n=" + nonce, Problems: []string{}}
	ctx, cancel := context.WithTimeout(r.Context(), siteCheckTimeout)
	defer cancel()
	h.fetchCheck(ctx, &res, nonce)
	if rec, seen := h.monitor.TakeCheck(nonce); seen {
		res.ThisInstance, res.Seen = true, &rec
	}
	judgeSiteCheck(&res, st.cfg)
	writeJSON(w, http.StatusOK, res)
}

// fetchCheck requests the check address from outside and records what came back.
func (h *Handler) fetchCheck(ctx context.Context, res *SiteCheckResult, nonce string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, res.URL, nil)
	if err != nil {
		res.Problems = append(res.Problems, "could not build the request: "+err.Error())
		return
	}
	req.Header.Set("User-Agent", siteCheckUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := h.checkClient.Do(req)
	if err != nil {
		res.Problems = append(res.Problems, "could not reach "+res.Host+": "+err.Error())
		return
	}
	defer func() { _ = resp.Body.Close() }()
	res.HTTPStatus = resp.StatusCode
	if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 {
		res.Problems = append(res.Problems, fmt.Sprintf("%s redirects (HTTP %d to %s) before reaching Aegis", res.Host, resp.StatusCode, loc))
		return
	}
	var body ingress.CheckResponse
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxSiteCheckBody))
	if resp.StatusCode == http.StatusOK && json.Unmarshal(raw, &body) == nil && body.Aegis && body.Nonce == nonce {
		res.AnsweredByAegis = true
		return
	}
	res.Problems = append(res.Problems, fmt.Sprintf("the answer (HTTP %d) did not come from Aegis: something else serves %s, such as a Cloudflare Pages custom domain, a Worker route, or a DNS record that does not point at the tunnel", resp.StatusCode, res.Host))
}

// judgeSiteCheck sets BehindAegis and adds the problems found in what this instance saw.
func judgeSiteCheck(res *SiteCheckResult, cfg config.Config) {
	if res.AnsweredByAegis && !res.ThisInstance {
		res.Problems = append(res.Problems, "an Aegis answered, but not this one: the hostname reaches a different Aegis instance")
	}
	if res.Seen == nil {
		return
	}
	res.BehindAegis = res.AnsweredByAegis
	seen := res.Seen
	res.Mode = cfg.RouteMode(seen.Route)
	switch {
	case seen.Route == "":
		res.Problems = append(res.Problems, "Aegis received the request, but no route matches this host")
	case seen.Route != res.Route:
		res.Problems = append(res.Problems, fmt.Sprintf("the request matched route %q, not %q: an earlier route catches this host", seen.Route, res.Route))
	}
	if !seen.TrustedPeer && len(cfg.Identity.ClientIPHeaders) > 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("the sender %s is not in identity.trusted_proxies, so visitor IPs will be wrong: add its network to trusted_proxies", seen.Peer))
	}
}

func newCheckNonce() (string, error) {
	var b [18]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("site check: no randomness")
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func defaultCheckURL(host, path string) string {
	return (&url.URL{Scheme: "https", Host: host, Path: path}).String()
}
