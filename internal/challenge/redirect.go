package challenge

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type redirectConfig struct {
	baseURL, baseScheme, baseHost string
	allowedHosts                  []string
}

// SetRedirectConfig atomically updates the allowed challenge_base_url and post-challenge redirect hosts.
func (c *Challenger) SetRedirectConfig(baseURL string, allowedHosts []string) {
	rc := compileRedirectConfig(baseURL, allowedHosts)
	c.redirect.Store(&rc)
}

func compileRedirectConfig(baseURL string, allowedHosts []string) redirectConfig {
	normBase, err := config.ValidateChallengeBaseURL(baseURL)
	if err != nil || normBase == "" {
		return redirectConfig{}
	}
	scheme, host, _ := strings.Cut(normBase, "://")
	var allowed []string
	for _, raw := range allowedHosts {
		if h, herr := config.ValidateRedirectHost(raw); herr == nil && !slices.Contains(allowed, h) {
			allowed = append(allowed, h)
		}
	}
	return redirectConfig{baseURL: normBase, baseScheme: scheme, baseHost: host, allowedHosts: allowed}
}

// ChallengePath returns <path_prefix>/challenge.
func (c *Challenger) ChallengePath() string { return c.cfg.Load().PathPrefix + "/challenge" }

// RedirectChallenge writes a 302 redirect to the signed challenge page for browser GET/HEAD requests,
// non_browser_action for non-browsers, or 401 when the method or nextURL is ineligible for redirect.
func (c *Challenger) RedirectChallenge(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, nextURL string) (int, bool) {
	cfg := c.cfg.Load()
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return writeNonBrowser(w, cfg.NonBrowserAction), false
	}
	w.Header().Set("Cache-Control", noStore)
	rc, safeTarget, ok := c.redirect.Load(), "", false
	if rc != nil && rc.baseURL != "" && (meta.Method == http.MethodGet || meta.Method == http.MethodHead) {
		safeTarget, ok = safeRedirectNext(nextURL, *rc)
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", `Aegis realm="aegis"`)
		w.Header().Set("X-Aegis-Action", string(dec.Action))
		w.WriteHeader(http.StatusUnauthorized)
		return http.StatusUnauthorized, false
	}
	pg, pageOK := (*c.pages.Load())[dec.Action]
	tok, _, err := c.sealChallenge(cfg, meta, dec, safeTarget, c.pageScripts(pg, dec.Action).names)
	if !pageOK || err != nil {
		return writeStatusErr(w, http.StatusServiceUnavailable), false
	}
	w.Header().Set("Location", rc.baseURL+c.ChallengePath()+"?token="+url.QueryEscape(tok))
	w.WriteHeader(http.StatusFound)
	return http.StatusFound, true
}

// ServeChallengePage validates the signed ?token= query parameter and renders the challenge HTML page.
func (c *Challenger) ServeChallengePage(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) int {
	w.Header().Set("Cache-Control", noStore)
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return writeStatusErr(w, http.StatusMethodNotAllowed)
	}
	tok := r.URL.Query().Get("token")
	if tok == "" {
		return writeStatusErr(w, http.StatusBadRequest)
	}
	bind, _ := BindingKey(meta, c.cfg.Load().Token.BindFields)
	p, reason := c.openPayload(tok, bind, c.codec.clock.Now())
	pg, pageOK := (*c.pages.Load())[p.Kind]
	if reason != "" || !pageOK {
		return writeStatusErr(w, http.StatusForbidden)
	}
	host := siteName(p.Next, r.Host)
	pb := c.resolveBranding("", host)
	writeBrandHeader(w, pb)
	cs := c.pageScripts(pg, p.Kind)
	w.Header().Set("Content-Security-Policy", cspForNext(cs.csp(pg.csp), p.Next))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = pg.tmpl.Execute(w, c.pageData(pb, host, c.VerifyPath(), tok, p, cs))
	}
	return http.StatusOK
}

func writeStatusErr(w http.ResponseWriter, code int) int {
	http.Error(w, http.StatusText(code), code)
	return code
}

func (c *Challenger) isAllowedNext(next string) bool {
	if safeNext(next) == next && next[0] == '/' {
		return true
	}
	if rc := c.redirect.Load(); rc != nil && rc.baseURL != "" {
		got, ok := safeRedirectNext(next, *rc)
		return ok && got == next
	}
	return false
}

// SafeRedirectNext validates a post-challenge redirect target against challengeBaseURL and allowedHosts.
func SafeRedirectNext(rawNext, challengeBaseURL string, allowedHosts []string) (string, bool) {
	return safeRedirectNext(rawNext, compileRedirectConfig(challengeBaseURL, allowedHosts))
}

func safeRedirectNext(rawNext string, rc redirectConfig) (string, bool) {
	if len(rawNext) == 0 || len(rawNext) > maxNextBytes || strings.ContainsFunc(rawNext, isUnsafeRedirectRune) {
		return "", false
	}
	if rawNext[0] == '/' {
		pathPart, _, _ := strings.Cut(rawNext, "?")
		return rawNext, isValidRedirectPath(pathPart)
	}
	return safeAbsoluteRedirect(rawNext, rc)
}

func isUnsafeRedirectRune(r rune) bool {
	return r <= ' ' || r >= 0x7f || r == '\\' || r == '"' || r == '\'' || r == '#'
}

func isValidRedirectPath(p string) bool {
	_, err := engine.CanonicalizePath(p)
	return p != "" && p[0] == '/' && !strings.HasPrefix(p, "//") && err == nil
}

func safeAbsoluteRedirect(rawNext string, rc redirectConfig) (string, bool) {
	u, err := url.Parse(rawNext)
	if rc.baseURL == "" || err != nil {
		return "", false
	}
	scheme, normHost, ok := allowedAbsoluteOrigin(u, rc)
	prefixLen := len(u.Scheme) + len("://") + len(u.Host)
	if !ok || len(rawNext) < prefixLen {
		return "", false
	}
	rawPath, query, hasQ := strings.Cut(rawNext[prefixLen:], "?")
	if rawPath == "" {
		rawPath = "/"
	}
	if !isValidRedirectPath(rawPath) {
		return "", false
	}
	out := scheme + "://" + normHost + rawPath
	if hasQ {
		out += "?" + query
	}
	return out, len(out) <= maxNextBytes
}

func allowedAbsoluteOrigin(u *url.URL, rc redirectConfig) (string, string, bool) {
	scheme := strings.ToLower(u.Scheme)
	if u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Host == "" || (scheme != "https" && (scheme != "http" || rc.baseScheme != "http")) {
		return "", "", false
	}
	normHost, err := config.ValidateRedirectHost(u.Host)
	return scheme, normHost, err == nil && (normHost == rc.baseHost || slices.Contains(rc.allowedHosts, normHost))
}

func cspForNext(baseCSP, nextURL string) string {
	if u, err := url.Parse(nextURL); err == nil && nextURL != "" && nextURL[0] != '/' && u.Scheme != "" && u.Host != "" {
		return strings.Replace(baseCSP, "form-action 'self'", "form-action 'self' "+u.Scheme+"://"+u.Host, 1)
	}
	return baseCSP
}
