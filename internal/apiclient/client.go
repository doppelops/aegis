// Package apiclient provides a thin HTTP/Unix-socket client for Aegis's /api/v1/* Control API.
package apiclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultBaseURL   = "http://127.0.0.1:9090"
	defaultTimeout   = 10 * time.Second
	maxResponseBytes = 32 << 20 // 32 MiB covers 100k decisions at server cap during an attack.
	maxSSELineBytes  = 64 << 10
	maxPEMBytes      = 1 << 20
)

// Config configures a Control API client over a Unix socket, loopback TCP URL, or remote TLS 1.3 mTLS URL.
type Config struct {
	Socket, BaseURL, Token            string
	TLSCACert, TLSCert, TLSKey        string
	TLSCACertPEM, TLSCertPEM, TLSKeyPEM string
}

// APIError is returned when the Control API responds with a non-2xx HTTP status.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("aegis API error (HTTP %d)", e.StatusCode)
	}
	return fmt.Sprintf("aegis API error (HTTP %d): %s", e.StatusCode, e.Message)
}

// Capabilities describes GET /api/v1/capabilities.
type Capabilities struct {
	APIVersion     string         `json:"api_version"`
	Writable       bool           `json:"writable"`
	ConfigWritable bool           `json:"config_writable"`
	Scopes         []engine.Scope `json:"scopes"`
	Endpoints      []string       `json:"endpoints"`
}

// ConfigValidationResult describes POST /api/v1/config/validate.
type ConfigValidationResult struct {
	Valid    bool     `json:"valid"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// ConfigApplyResult describes PUT /api/v1/config.
type ConfigApplyResult struct {
	Applied  bool     `json:"applied"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// Status describes GET /api/v1/status.
type Status struct {
	Ready         bool          `json:"ready"`
	Mode          string        `json:"mode"`
	Enforcement   string        `json:"enforcement"`
	Routes        int           `json:"routes"`
	UptimeSeconds int64         `json:"uptime_seconds"`
	RouteActivity []RouteStatus `json:"route_activity"`
	Unmatched     struct {
		Requests uint64          `json:"requests"`
		Hosts    []UnmatchedHost `json:"hosts"`
	} `json:"unmatched"`
	Integrations *engine.IntegrationsStatus `json:"integrations,omitempty"`
}

// RouteStatus is one configured route's mode and traffic in GET /api/v1/status.
type RouteStatus struct {
	Name          string    `json:"name"`
	Hosts         []string  `json:"hosts"`
	Mode          string    `json:"mode"`
	Requests      uint64    `json:"requests"`
	LastRequestAt time.Time `json:"last_request_at"`
}

// UnmatchedHost is a Host that reached Aegis without matching any route.
type UnmatchedHost struct {
	Host          string    `json:"host"`
	Requests      uint64    `json:"requests"`
	LastRequestAt time.Time `json:"last_request_at"`
}

// SiteCheck is the result of POST /api/v1/check: whether a hostname's public traffic reaches this Aegis.
type SiteCheck struct {
	Host            string `json:"host"`
	Route           string `json:"route"`
	URL             string `json:"url"`
	BehindAegis     bool   `json:"behind_aegis"`
	HTTPStatus      int    `json:"http_status"`
	AnsweredByAegis bool   `json:"answered_by_aegis"`
	ThisInstance    bool   `json:"this_instance"`
	Seen            *struct {
		Host        string    `json:"host"`
		Route       string    `json:"route"`
		Profile     string    `json:"profile"`
		Peer        string    `json:"peer"`
		TrustedPeer bool      `json:"trusted_peer"`
		ClientIP    string    `json:"client_ip"`
		At          time.Time `json:"at"`
	} `json:"seen"`
	Mode     string   `json:"mode"`
	Problems []string `json:"problems"`
}

// PutDecisionRequest is the JSON payload for POST /api/v1/decisions.
type PutDecisionRequest struct {
	Scope  engine.Scope  `json:"scope"`
	Key    string        `json:"key"`
	Action engine.Action `json:"action,omitempty"`
	Reason string        `json:"reason,omitempty"`
	TTL    string        `json:"ttl,omitempty"`
}

// ExplainRequest is the JSON payload for POST /api/v1/explain.
type ExplainRequest struct {
	ClientIP  string            `json:"client_ip"`
	Host      string            `json:"host,omitempty"`
	Method    string            `json:"method,omitempty"`
	Path      string            `json:"path,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	JA4       string            `json:"ja4,omitempty"`
	ASN       uint32            `json:"asn,omitempty"`
	Country   string            `json:"country,omitempty"`
	Route     string            `json:"route,omitempty"`
	Profile   string            `json:"profile,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
}

// Client talks to Aegis's /api/v1/* Control API over Unix socket, loopback TCP, or TLS 1.3 mTLS.
type Client struct {
	baseURL, token           string
	httpClient, streamClient *http.Client
}

// New constructs a Client validated for Unix socket, loopback TCP, or remote mTLS transport (ADR-0006).
func New(cfg Config) (*Client, error) {
	if cfg.Socket != "" && cfg.BaseURL != "" {
		return nil, errors.New("apiclient: cannot set both socket and base URL")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // Never forward admin bearer tokens or client certs through HTTP_PROXY.
	tr.ResponseHeaderTimeout = defaultTimeout
	baseURL, err := configureTransport(tr, cfg)
	if err != nil {
		return nil, err
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		baseURL:      baseURL,
		token:        strings.TrimSpace(cfg.Token),
		httpClient:   &http.Client{Transport: tr, Timeout: defaultTimeout, CheckRedirect: noRedirect},
		streamClient: &http.Client{Transport: tr, CheckRedirect: noRedirect},
	}, nil
}

func configureTransport(tr *http.Transport, cfg Config) (string, error) {
	anyMTLS := cfg.TLSCACert != "" || cfg.TLSCert != "" || cfg.TLSKey != "" ||
		cfg.TLSCACertPEM != "" || cfg.TLSCertPEM != "" || cfg.TLSKeyPEM != ""
	if cfg.Socket != "" {
		if anyMTLS {
			return "", errors.New("apiclient: cannot combine Unix socket with mTLS flags")
		}
		d := &net.Dialer{Timeout: defaultTimeout}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", cfg.Socket) }
		return "http://localhost", nil
	}
	if anyMTLS {
		tlsCfg, err := buildMTLSConfig(cfg)
		if err != nil {
			return "", err
		}
		tr.TLSClientConfig = tlsCfg
		return validateBaseURL(cfg.BaseURL, true)
	}
	baseURL, err := validateBaseURL(cfg.BaseURL, false)
	if err != nil {
		return "", err
	}
	// Enforce loopback on the resolved dial IP so hijacked localhost DNS cannot leak tokens.
	tr.DialContext = (&net.Dialer{Timeout: defaultTimeout, Control: requireLoopbackDial}).DialContext
	return baseURL, nil
}

func resolveClientPEM(filePath, rawPEM, label string) ([]byte, error) {
	switch {
	case filePath != "" && rawPEM != "":
		return nil, fmt.Errorf("apiclient: cannot set both file and PEM value for %s", label)
	case filePath != "":
		data, err := config.ReadBoundedRegularFile(filePath, maxPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("apiclient: read %s: %w", label, err)
		}
		return data, nil
	case rawPEM != "":
		data, err := config.DecodePEMValue(rawPEM, maxPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("apiclient: decode %s: %w", label, err)
		}
		return data, nil
	default:
		return nil, errors.New("apiclient: mTLS requires all three of ca-cert, client-cert, and client-key")
	}
}

func buildMTLSConfig(cfg Config) (*tls.Config, error) {
	hasCA := cfg.TLSCACert != "" || cfg.TLSCACertPEM != ""
	hasCert := cfg.TLSCert != "" || cfg.TLSCertPEM != ""
	hasKey := cfg.TLSKey != "" || cfg.TLSKeyPEM != ""
	if !hasCA || !hasCert || !hasKey {
		return nil, errors.New("apiclient: mTLS requires all three of ca-cert, client-cert, and client-key")
	}
	caPEM, err := resolveClientPEM(cfg.TLSCACert, cfg.TLSCACertPEM, "CA cert")
	if err != nil {
		return nil, err
	}
	certPEM, err := resolveClientPEM(cfg.TLSCert, cfg.TLSCertPEM, "client cert")
	if err != nil {
		return nil, err
	}
	keyPEM, err := resolveClientPEM(cfg.TLSKey, cfg.TLSKeyPEM, "client key")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("apiclient: CA cert contained no valid PEM certificates")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("apiclient: client keypair: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}}, nil
}

func requireLoopbackDial(_, address string, _ syscall.RawConn) error {
	if ap, err := netip.ParseAddrPort(address); err != nil || !ap.Addr().Unmap().IsLoopback() {
		return errors.New("apiclient: resolved peer is not loopback (ADR-0006)")
	}
	return nil
}

func validateBaseURL(raw string, mtls bool) (string, error) {
	if raw == "" {
		if mtls {
			return "", errors.New("apiclient: mTLS requires an explicit https:// base URL")
		}
		return defaultBaseURL, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("apiclient: base URL must be http:// or https:// with a host")
	}
	if mtls && u.Scheme != "https" {
		return "", errors.New("apiclient: mTLS requires https:// base URL")
	}
	if hasForbiddenURLParts(u) {
		return "", errors.New("apiclient: base URL must not contain userinfo, path, query, or fragment")
	}
	if !mtls {
		if err := validateLoopbackURL(u); err != nil {
			return "", err
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

func hasForbiddenURLParts(u *url.URL) bool {
	return u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/")
}

func validateLoopbackURL(u *url.URL) error {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if err := config.ValidateLoopbackAddr(net.JoinHostPort(strings.ToLower(u.Hostname()), port)); err != nil {
		return errors.New("apiclient: non-loopback Control API address rejected (ADR-0006)")
	}
	return nil
}

// ReadConfigFile reads a bounded regular YAML config file (<= 256 KiB, FIFO-safe) for config validate/apply.
func ReadConfigFile(path string) ([]byte, error) {
	return config.ReadBoundedRegularFile(path, 256<<10)
}

// ReadTokenFile reads the first non-empty bearer token line from path, matching admin.LoadBearerTokens.
func ReadTokenFile(path string) (string, error) {
	raw, err := config.ResolveSecret("", path)
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if tok := strings.TrimSpace(line); tok != "" {
			return tok, nil
		}
	}
	return "", errors.New("apiclient: token file contains no usable token")
}

// Capabilities queries GET /api/v1/capabilities.
func (c *Client) Capabilities(ctx context.Context) (Capabilities, error) {
	var out Capabilities
	return out, c.doJSON(ctx, http.MethodGet, "/api/v1/capabilities", nil, &out)
}

// Status queries GET /api/v1/status.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var out Status
	return out, c.doJSON(ctx, http.MethodGet, "/api/v1/status", nil, &out)
}

// ListDecisions queries GET /api/v1/decisions.
func (c *Client) ListDecisions(ctx context.Context) ([]engine.StoredDecision, error) {
	var w struct{ Decisions []engine.StoredDecision }
	return w.Decisions, c.doJSON(ctx, http.MethodGet, "/api/v1/decisions", nil, &w)
}

// PutDecision creates or updates a scoped decision via POST /api/v1/decisions.
func (c *Client) PutDecision(ctx context.Context, req PutDecisionRequest) (engine.StoredDecision, error) {
	var out engine.StoredDecision
	return out, c.doJSON(ctx, http.MethodPost, "/api/v1/decisions", req, &out)
}

// DeleteDecision deletes a scoped decision via DELETE /api/v1/decisions.
func (c *Client) DeleteDecision(ctx context.Context, scope engine.Scope, key string) error {
	q := url.Values{"scope": {string(scope)}, "key": {key}}.Encode()
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/decisions?"+q, nil, nil)
}

// SiteCheck asks Aegis to fetch host's check address from outside via POST /api/v1/check.
func (c *Client) SiteCheck(ctx context.Context, host string) (SiteCheck, error) {
	var out SiteCheck
	return out, c.doJSON(ctx, http.MethodPost, "/api/v1/check", map[string]string{"host": host}, &out)
}

// TestIntegration runs POST /api/v1/integrations/test for "cloudflare".
func (c *Client) TestIntegration(ctx context.Context, name string) (engine.IntegrationCheck, error) {
	var out engine.IntegrationCheck
	return out, c.doJSON(ctx, http.MethodPost, "/api/v1/integrations/test", map[string]string{"name": name}, &out)
}

// Config returns the redacted active configuration JSON from GET /api/v1/config.
func (c *Client) Config(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.doJSON(ctx, http.MethodGet, "/api/v1/config", nil, &out)
}

// ValidateConfig dry-runs a YAML configuration against POST /api/v1/config/validate.
func (c *Client) ValidateConfig(ctx context.Context, rawYAML []byte) (ConfigValidationResult, error) {
	var out ConfigValidationResult
	return out, c.doRequest(ctx, http.MethodPost, "/api/v1/config/validate", "application/yaml", bytes.NewReader(rawYAML), &out)
}

// ApplyConfig atomically writes and live-reloads a YAML configuration via PUT /api/v1/config.
func (c *Client) ApplyConfig(ctx context.Context, rawYAML []byte) (ConfigApplyResult, error) {
	var out ConfigApplyResult
	return out, c.doRequest(ctx, http.MethodPut, "/api/v1/config", "application/yaml", bytes.NewReader(rawYAML), &out)
}

// Explain dry-runs a synthetic request against POST /api/v1/explain.
func (c *Client) Explain(ctx context.Context, req ExplainRequest) (engine.Decision, error) {
	var out engine.Decision
	return out, c.doJSON(ctx, http.MethodPost, "/api/v1/explain", req, &out)
}

// RecentEvents fetches buffered recent events from GET /api/v1/events.
func (c *Client) RecentEvents(ctx context.Context, limit int) ([]engine.Event, error) {
	path := "/api/v1/events"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var w struct{ Events []engine.Event }
	return w.Events, c.doJSON(ctx, http.MethodGet, path, nil, &w)
}

// StreamEvents subscribes to live SSE events on GET /api/v1/events?stream=1 until ctx is canceled.
func (c *Client) StreamEvents(ctx context.Context, onEvent func(engine.Event) error) error {
	req, err := c.newRequest(ctx, http.MethodGet, "/api/v1/events?stream=1", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.streamClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 4096), maxSSELineBytes)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		var ev engine.Event
		if err := json.Unmarshal([]byte(strings.TrimSpace(data)), &ev); err != nil {
			return fmt.Errorf("apiclient: decode SSE event: %w", err)
		}
		if err := onEvent(ev); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("apiclient: event stream closed by server")
}

// CloudflareExport fetches GET /api/v1/export/cloudflare raw (format "json" or "csv").
func (c *Client) CloudflareExport(ctx context.Context, format string, manualOnly bool, listName string) ([]byte, error) {
	q := url.Values{"format": {format}}
	if manualOnly {
		q.Set("manual_only", "true")
	}
	if listName != "" {
		q.Set("list_name", listName)
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/api/v1/export/cloudflare?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeAPIError(resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("apiclient: response exceeds 32 MiB limit")
	}
	return raw, nil
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return req, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var body io.Reader
	var ct string
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body, ct = bytes.NewReader(raw), "application/json"
	}
	return c.doRequest(ctx, method, path, ct, body, respBody)
}

func (c *Client) doRequest(ctx context.Context, method, path, contentType string, body io.Reader, respBody any) error {
	req, err := c.newRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp)
	}
	if respBody == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponseBytes {
		return errors.New("apiclient: response exceeds 32 MiB limit")
	}
	return json.Unmarshal(raw, respBody)
}

func decodeAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	var p struct{ Error string }
	msg := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &p) == nil && p.Error != "" {
		msg = p.Error
	}
	return &APIError{StatusCode: resp.StatusCode, Message: msg}
}
