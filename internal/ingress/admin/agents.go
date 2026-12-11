package admin

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/doppelops/aegis/internal/config"
)

// handleAgentsSummary answers GET /api/v1/agents/summary: MCP, A2A and agent traffic seen since start,
// who sends it, and the Signature-Agent values seen. Everything comes from memory and is bounded.
func (h *Handler) handleAgentsSummary(w http.ResponseWriter, _ *http.Request, st apiState) {
	trusted := trustedAgentOrigins(st.cfg.WebBotAuth)
	writeJSON(w, http.StatusOK, h.agents.Summary(func(origin string) bool { _, ok := trusted[origin]; return ok }))
}

// trustedAgentOrigins lists the https origins of the configured Web Bot Auth directories: each
// directory's agent, or the address it is fetched from.
func trustedAgentOrigins(c config.WebBotAuthConfig) map[string]struct{} {
	out := map[string]struct{}{}
	if !c.Enabled {
		return out
	}
	for _, d := range c.Directories {
		raw := d.Agent
		if raw == "" {
			raw = d.URL
		}
		if u, err := url.Parse(raw); err == nil && u.Scheme == "https" && u.Host != "" {
			out["https://"+strings.ToLower(u.Host)] = struct{}{}
		}
	}
	return out
}
