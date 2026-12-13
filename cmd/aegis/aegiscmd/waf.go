package aegiscmd

import (
	"fmt"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/waf"
)

// prepareFirewall compiles the web application firewall rules, so a bad rule fails startup or reload
// before anything changes. The returned function puts the result into service.
func prepareFirewall(px *proxy.Handler, cfg config.Config) (func(), error) {
	if px == nil || !cfg.WAF.Enabled {
		return func() { px.SetFirewall(nil, "", nil) }, nil
	}
	fw, err := waf.New(cfg.WAF)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return func() { px.SetFirewall(fw, cfg.WAF.Mode, cfg.Server.Proxy.Routes) }, nil
}
