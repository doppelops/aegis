package aegiscmd

import (
	"context"

	"github.com/doppelops/aegis/pkg/engine"
)

// integrationsStatus collects Cloudflare runtime state for GET /api/v1/status.
func (rt *runtimeState) integrationsStatus() engine.IntegrationsStatus {
	var st engine.IntegrationsStatus
	if rt.cloudflare != nil {
		st.Cloudflare = rt.cloudflare.Status()
	}
	return st
}

// testIntegration runs the read-only connection test for POST /api/v1/integrations/test.
func (rt *runtimeState) testIntegration(ctx context.Context, name string) engine.IntegrationCheck {
	if rt.cloudflare == nil {
		return engine.IntegrationCheck{Name: name, Steps: []engine.IntegrationCheckStep{{Name: "enabled", Detail: "the Cloudflare exporter is not running"}}}
	}
	return rt.cloudflare.Test(ctx)
}
