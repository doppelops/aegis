package engine

import "time"

// IntegrationsStatus is the runtime state of the integrations (GET /api/v1/status).
type IntegrationsStatus struct {
	Cloudflare CloudflareStatus `json:"cloudflare"`
}

// SyncState records the outcome of an integration's most recent background exchange with its remote API.
type SyncState struct {
	LastAttemptAt time.Time `json:"last_attempt_at,omitzero"`
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
	LastErrorAt   time.Time `json:"last_error_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"` // redacted: never holds keys, tokens or passwords
	OK            bool      `json:"ok"`                   // the most recent exchange succeeded
}

// Succeeded records a successful exchange at now.
func (s *SyncState) Succeeded(now time.Time) { s.LastAttemptAt, s.LastSuccessAt, s.OK = now, now, true }

// Failed records a failed exchange at now.
func (s *SyncState) Failed(now time.Time, err error) {
	s.LastAttemptAt, s.LastErrorAt, s.OK = now, now, false
	if err != nil {
		s.LastError = err.Error()
	}
}

// Healthy reports whether the most recent exchange succeeded (false before the first attempt).
func (s SyncState) Healthy() bool { return s.OK }

// CloudflareStatus describes the read-only Cloudflare integration (ADR-0012).
type CloudflareStatus struct {
	Enabled  bool                   `json:"enabled"`
	TokenSet bool                   `json:"token_set"` // a token was read; integrations test checks it works
	Zones    []CloudflareZoneStatus `json:"zones,omitempty"`
}

// CloudflareZoneStatus describes one configured Cloudflare zone.
type CloudflareZoneStatus struct {
	Name   string   `json:"name,omitempty"`
	ZoneID string   `json:"zone_id"`
	Hosts  []string `json:"hosts,omitempty"` // Aegis hosts served through this zone ("*" = all)
}

// IntegrationCheck is the result of a read-only connection test (POST /api/v1/integrations/test).
type IntegrationCheck struct {
	Name  string                 `json:"name"`
	OK    bool                   `json:"ok"`
	Steps []IntegrationCheckStep `json:"steps"`
}

// IntegrationCheckStep is one probe in an IntegrationCheck.
type IntegrationCheckStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Add appends a step and folds it into the overall result.
func (c *IntegrationCheck) Add(name string, err error, okDetail string) {
	step := IntegrationCheckStep{Name: name, OK: err == nil, Detail: okDetail}
	if err != nil {
		step.Detail = err.Error()
	}
	c.Steps = append(c.Steps, step)
	c.OK = c.allOK()
}

// Skip appends an informational step that does not affect the overall result.
func (c *IntegrationCheck) Skip(name, why string) {
	c.Steps = append(c.Steps, IntegrationCheckStep{Name: name, OK: true, Detail: "skipped: " + why})
	c.OK = c.allOK()
}

func (c *IntegrationCheck) allOK() bool {
	for _, s := range c.Steps {
		if !s.OK {
			return false
		}
	}
	return len(c.Steps) > 0
}
