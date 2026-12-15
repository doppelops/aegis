package admin

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type explainReq struct {
	ClientIP  string            `json:"client_ip"`
	Host      string            `json:"host"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	UserAgent string            `json:"user_agent"`
	JA4       string            `json:"ja4"`
	HeaderFP  string            `json:"header_fp"`
	ASN       uint32            `json:"asn"`
	ASNOrg    string            `json:"asn_org"`
	Country   string            `json:"country"`
	Route     string            `json:"route"`
	Profile   string            `json:"profile"`
	Headers   map[string]string `json:"headers"`
}

// handleExplain dry-runs Engine.Evaluate on a synthetic request: it never contacts an upstream,
// publishes events, or writes state, so operators can probe rules safely.
func (h *Handler) handleExplain(w http.ResponseWriter, r *http.Request, st apiState) {
	if h.engine == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "engine unavailable")
		return
	}
	var req explainReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	meta, err := req.toMeta(st.cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, e := range h.enrichers {
		e.Enrich(&meta)
	}
	writeJSON(w, http.StatusOK, h.engine.Evaluate(engine.WithDryRun(r.Context()), meta))
}

func (req explainReq) toMeta(cfg config.Config) (engine.RequestMeta, error) {
	ip, err := netip.ParseAddr(req.ClientIP)
	if err != nil {
		return engine.RequestMeta{}, errors.New("client_ip must be a valid IP address")
	}
	ip = ip.Unmap()
	if req.Path == "" {
		req.Path = "/"
	}
	if !strings.HasPrefix(req.Path, "/") {
		return engine.RequestMeta{}, errors.New("path must start with /")
	}
	hdr := make(http.Header, len(req.Headers))
	for k, v := range req.Headers {
		hdr.Set(k, v)
	}
	if req.UserAgent == "" {
		req.UserAgent = hdr.Get("User-Agent")
	}
	if req.Profile == "" {
		req.Profile = routeProfile(cfg, req.Route)
	}
	bits := cfg.Identity.IPv6PrefixBits
	if ip.Is4() {
		bits = cfg.Identity.IPv4PrefixBits
	}
	prefix, _ := ip.Prefix(bits)
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	return engine.RequestMeta{
		Host: req.Host, Method: method, Path: req.Path, UserAgent: req.UserAgent, JA4: req.JA4, HeaderFP: req.HeaderFP, IsTLS: req.JA4 != "",
		ClientIP: ip, Prefix: prefix, ASN: req.ASN, ASNOrg: req.ASNOrg, Country: strings.ToUpper(req.Country), Headers: hdr,
		Route: req.Route, Profile: req.Profile,
	}, nil
}

func routeProfile(cfg config.Config, route string) string {
	for _, rt := range cfg.Server.Proxy.Routes {
		if rt.Name == route {
			return rt.Profile
		}
	}
	return ""
}
