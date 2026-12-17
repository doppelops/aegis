package challenge

import (
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/doppelops/aegis/pkg/engine"
)

const denyPageCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var denyPage = template.Must(template.New("deny.html").Option("missingkey=error").ParseFS(assets, "assets/deny.html"))

// RenderDeny applies the configured protection response header and, when block_page is enabled and the
// request accepts HTML, writes a styled block/throttle page and returns true. Otherwise it returns false
// so the caller can write its plain-text status response.
func (c *Challenger) RenderDeny(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, status, retryAfter int) bool {
	host := siteName("", r.Host)
	pb := c.resolveBranding(meta.Route, host)
	writeBrandHeader(w, pb)
	if !pb.BlockPage || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return false
	}
	w.Header().Set("Content-Security-Policy", denyPageCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return true
	}
	data := brandingFields(pb)
	data["Host"] = host
	data["Status"] = status
	if status == http.StatusTooManyRequests {
		data["Heading"] = "Too many requests"
		if retryAfter > 0 {
			data["Message"] = fmt.Sprintf("This site is asking you to slow down. Please wait %d seconds and try again.", retryAfter)
		} else {
			data["Message"] = "This site is asking you to slow down. Please wait a moment and try again."
		}
	} else {
		data["Heading"] = "Access blocked"
		data["Message"] = "This request was blocked by the site\u2019s automated-traffic protection."
	}
	_ = denyPage.Execute(w, data)
	return true
}
