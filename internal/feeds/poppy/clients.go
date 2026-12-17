package poppy

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

// An agent's keys are read from its Client ID Metadata Document (the JSON at its client_id URL, §4.1)
// and the JWKS it names (jwks_uri), only for the client_ids the operator allowed, off the hot path.
// Both are read over https from public addresses only, without following a redirect (CIMD §5), at
// most maxDoc bytes each.

const (
	maxDoc     = 64 << 10
	maxKeys    = 32
	refreshOK  = time.Hour        // a good copy is read again after this
	refreshBad = 5 * time.Minute  // a failed read is tried again after this
	rekeyGap   = 5 * time.Minute  // an unknown key ID reads the keys again at most this often
	fetchLimit = 20 * time.Second // one document
)

// safeClient reads public https addresses only and never follows a redirect.
func safeClient() *http.Client {
	return &http.Client{Transport: config.SafeTransport(config.DialPublicOnly), Timeout: fetchLimit,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// readClient reads id's metadata and keys.
func readClient(ctx context.Context, hc *http.Client, id string) (*client, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("client_id is not an https address")
	}
	var md struct {
		ClientID string `json:"client_id"`
		JWKSURI  string `json:"jwks_uri"`
	}
	if err := getJSON(ctx, hc, id, &md); err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	if md.ClientID != id {
		return nil, errors.New("metadata: client_id is not the address it was read from")
	}
	host := strings.ToLower(u.Hostname())
	ju, err := url.Parse(md.JWKSURI)
	if err != nil || ju.Scheme != "https" || ju.User != nil || !sameDomain(strings.ToLower(ju.Hostname()), host) {
		return nil, errors.New("metadata: jwks_uri is not an https address on the client_id's domain")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := getJSON(ctx, hc, md.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := publicKeys(set.Keys)
	if len(keys) == 0 {
		return nil, errors.New("jwks: no usable ES256 or PS384 public key with a kid")
	}
	return &client{id: id, host: host, keys: keys, tags: []string{TagVerified, TagClientPrefix + host}}, nil
}

// publicKeys are the usable keys of a JWKS by kid: EC P-256 or RSA, public only, at most maxKeys.
func publicKeys(raw []json.RawMessage) map[string]crypto.PublicKey {
	keys := map[string]crypto.PublicKey{}
	for _, r := range raw {
		k, err := parseJWK(r)
		if err != nil || k.Kid == "" || len(keys) >= maxKeys {
			continue
		}
		if pub, err := k.ecKey(); err == nil {
			keys[k.Kid] = pub
		} else if pub, err := k.rsaKey(); err == nil {
			keys[k.Kid] = pub
		}
	}
	return keys
}

// sameDomain reports whether host is domain or one of its subdomains.
func sameDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// getJSON reads the JSON document at addr into v: a 200 answer only (a redirect is not followed), at
// most maxDoc bytes.
func getJSON(ctx context.Context, hc *http.Client, addr string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, fetchLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d (redirects are not followed)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoc+1))
	switch {
	case err != nil:
		return err
	case len(body) > maxDoc:
		return fmt.Errorf("larger than %d bytes", maxDoc)
	}
	return json.Unmarshal(body, v)
}
