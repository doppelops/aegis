// Package cloudflare is Aegis's read-only Cloudflare API client.
//
// Aegis never writes to a Cloudflare account (ADR-0012): every request this package sends is a GET.
// Operators who want Aegis bans enforced at Cloudflare's edge apply Aegis exports themselves.
package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultAPIBaseURL  = "https://api.cloudflare.com/client/v4"
	defaultHTTPTimeout = 15 * time.Second
	maxRespBytes       = 1 << 20
	userAgent          = "aegis/0.5"
)

// Client reads from the Cloudflare API with the configured token. It is safe for concurrent use.
type Client struct {
	client *http.Client

	mu       sync.Mutex
	cfg      config.CloudflareConfig
	token    string
	tokenErr error
}

// New builds a Client from cfg without network I/O; base supplies the transport (nil for the default).
func New(cfg config.CloudflareConfig, base *http.Client) (*Client, error) {
	c := &Client{client: newHTTPClient(base)}
	commit, err := c.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return c, nil
}

// PrepareReload validates cfg and reads the API token, returning a hook that switches to them.
// A token that cannot be read is reported by Status and Test, not here: reading never blocks startup.
func (c *Client) PrepareReload(cfg config.CloudflareConfig) (func(), error) {
	if err := config.ValidateCloudflare(cfg); err != nil {
		return nil, err
	}
	var token string
	var tokenErr error
	if cfg.Enabled && (cfg.APITokenEnv != "" || cfg.APITokenFile != "") {
		token, tokenErr = loadToken(cfg.APITokenEnv, cfg.APITokenFile)
	}
	return func() {
		c.mu.Lock()
		c.cfg, c.token, c.tokenErr = cfg, token, tokenErr
		c.mu.Unlock()
	}, nil
}

type snapshot struct {
	cfg      config.CloudflareConfig
	token    string
	tokenErr error
	baseURL  string
}

func (c *Client) snapshot() snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	base := strings.TrimRight(c.cfg.APIBaseURL, "/")
	if base == "" {
		base = defaultAPIBaseURL
	}
	return snapshot{cfg: c.cfg, token: c.token, tokenErr: c.tokenErr, baseURL: base}
}

// Status reports the configuration in use, without I/O.
func (c *Client) Status() engine.CloudflareStatus {
	s := c.snapshot()
	st := engine.CloudflareStatus{Enabled: s.cfg.Enabled}
	if !s.cfg.Enabled {
		return st
	}
	st.TokenSet = s.token != ""
	for _, z := range s.cfg.Zones {
		hosts := []string{"*"}
		if len(z.Hosts) > 0 {
			hosts = slices.Clone([]string(z.Hosts))
		}
		st.Zones = append(st.Zones, engine.CloudflareZoneStatus{Name: z.Name, ZoneID: z.ZoneID, Hosts: hosts})
	}
	return st
}

// Test checks the token and that each configured zone can be read. It only sends GET requests.
func (c *Client) Test(ctx context.Context) engine.IntegrationCheck {
	check := engine.IntegrationCheck{Name: "cloudflare"}
	s := c.snapshot()
	switch {
	case !s.cfg.Enabled:
		check.Add("enabled", errors.New("the Cloudflare integration is off"), "")
		return check
	case s.tokenErr != nil:
		check.Add("token", s.tokenErr, "")
		return check
	case s.token == "":
		check.Add("token", errors.New("set cloudflare.api_token_env or api_token_file"), "")
		return check
	}
	check.Add("token", c.verifyToken(ctx, s), "token is active")
	for _, z := range s.cfg.Zones {
		check.Add("zone "+cmpOr(z.Name, z.ZoneID), c.readZone(ctx, s, z), "readable")
	}
	return check
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (c *Client) verifyToken(ctx context.Context, s snapshot) error {
	var res struct {
		Status string `json:"status"`
	}
	err := c.get(ctx, s, "/user/tokens/verify", &res)
	if err != nil && s.cfg.AccountID != "" {
		// Account-owned API tokens verify under the account, not the user.
		err = c.get(ctx, s, "/accounts/"+s.cfg.AccountID+"/tokens/verify", &res)
	}
	if err != nil {
		return err
	}
	if res.Status != "active" {
		return fmt.Errorf("cloudflare: token status is %q, want active", sanitizeAPIText(res.Status))
	}
	return nil
}

func (c *Client) readZone(ctx context.Context, s snapshot, z config.CloudflareZoneConfig) error {
	var res struct {
		Name string `json:"name"`
	}
	if err := c.get(ctx, s, "/zones/"+z.ZoneID, &res); err != nil {
		return err
	}
	if z.Name != "" && !strings.EqualFold(res.Name, z.Name) {
		return fmt.Errorf("cloudflare: zone %s is %q, not %q", z.ZoneID, sanitizeAPIText(res.Name), z.Name)
	}
	return nil
}

// get sends one bounded GET and decodes the Cloudflare v4 envelope's result into out.
func (c *Client) get(ctx context.Context, s snapshot, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+path, nil)
	if err != nil {
		return errors.New("cloudflare: build request failed")
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.client.Do(req)
	if err != nil {
		return redactURLErr("GET "+path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil || len(raw) > maxRespBytes {
		return errors.New("cloudflare: invalid API response size")
	}
	var env struct {
		Success bool            `json:"success"`
		Errors  []apiError      `json:"errors"`
		Result  json.RawMessage `json:"result"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return &APIError{Status: resp.StatusCode, msg: fmt.Sprintf("cloudflare: GET %s returned HTTP %d", path, resp.StatusCode)}
	}
	if !env.Success || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, msg: fmt.Sprintf("cloudflare: GET %s returned HTTP %d%s", path, resp.StatusCode, formatAPIErrors(env.Errors))}
	}
	if out != nil && len(env.Result) > 0 && json.Unmarshal(env.Result, out) != nil {
		return fmt.Errorf("cloudflare: GET %s: malformed result", path)
	}
	return nil
}

// APIError is a Cloudflare API answer that was not a success; Status is the HTTP status code.
type APIError struct {
	Status int
	msg    string
}

func (e *APIError) Error() string { return e.msg }

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func formatAPIErrors(errs []apiError) string {
	if len(errs) == 0 {
		return ""
	}
	parts := make([]string, 0, min(len(errs), 3))
	for _, e := range errs[:min(len(errs), 3)] {
		parts = append(parts, fmt.Sprintf("%d %s", e.Code, sanitizeAPIText(e.Message)))
	}
	return ": " + strings.Join(parts, "; ")
}

func sanitizeAPIText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func loadToken(envName, filePath string) (string, error) {
	raw, err := config.ResolveSecret(envName, filePath)
	if err != nil {
		return "", fmt.Errorf("cloudflare: %w", err)
	}
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return "", errors.New("cloudflare: API token must be non-empty printable ASCII without spaces")
	}
	return s, nil
}

func redactURLErr(op string, err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return fmt.Errorf("cloudflare: %s: %w", op, ue.Err)
	}
	return fmt.Errorf("cloudflare: %s failed", op)
}

func newHTTPClient(base *http.Client) *http.Client {
	c := &http.Client{
		Timeout: defaultHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never forward the API token across HTTP redirects.
			return errors.New("cloudflare: redirects are not allowed")
		},
	}
	if base != nil {
		c.Transport = base.Transport
		if base.Timeout > 0 {
			c.Timeout = base.Timeout
		}
	}
	return c
}
