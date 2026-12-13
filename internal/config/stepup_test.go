package config_test

import (
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestStepUpFirst(t *testing.T) {
	for _, tc := range []struct {
		first, code string
		ok          bool
	}{{"hold", "off", true}, {"code", "digits", true}, {"", "digits", true}, {"code", "off", false}, {"captcha", "digits", false}} {
		c := config.Default()
		c.Server.Proxy.Routes = []config.RouteConfig{{Name: "web", Upstream: "http://127.0.0.1:8081"}}
		c.Challenge.StepUp.First, c.Challenge.StepUp.Code = tc.first, tc.code
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("first %q code %q: err %v, want ok %v", tc.first, tc.code, err, tc.ok)
		}
	}
}
