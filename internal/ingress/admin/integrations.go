package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

const integrationTestTimeout = 20 * time.Second

// IntegrationCloudflare is the integration name accepted by POST /api/v1/integrations/test.
const IntegrationCloudflare = "cloudflare"

type integrationTestReq struct {
	Name string `json:"name"`
}

// handleIntegrationTest runs one read-only connection test against the Cloudflare API.
func (h *Handler) handleIntegrationTest(w http.ResponseWriter, r *http.Request, _ apiState) {
	var req integrationTestReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name != IntegrationCloudflare {
		writeJSONError(w, http.StatusBadRequest, `name must be "cloudflare"`)
		return
	}
	if h.testIntegration == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "integration tests unavailable")
		return
	}
	select {
	case h.integrationSem <- struct{}{}:
		defer func() { <-h.integrationSem }()
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "another integration test is running; try again")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), integrationTestTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, h.testIntegration(ctx, req.Name))
}

func (h *Handler) integrationsStatus() *engine.IntegrationsStatus {
	if h.integrations == nil {
		return nil
	}
	st := h.integrations()
	return &st
}
