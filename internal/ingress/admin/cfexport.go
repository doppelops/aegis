package admin

import (
	"net/http"
	"strconv"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/integrations/cloudflare"
)

// handleCloudflareExport prepares the active bans for the operator to apply to Cloudflare
// themselves (ADR-0013). It only reads: Aegis never sends anything to Cloudflare.
func (h *Handler) handleCloudflareExport(w http.ResponseWriter, r *http.Request, st apiState) {
	q := r.URL.Query()
	format := q.Get("format")
	if format != "" && format != "json" && format != "csv" {
		writeJSONError(w, http.StatusBadRequest, "format must be json or csv")
		return
	}
	listName := q.Get("list_name")
	if listName != "" && !cloudflare.ValidListName(listName) {
		writeJSONError(w, http.StatusBadRequest, "list_name must match ^[a-z0-9_]{1,50}$ (Cloudflare's list name rules)")
		return
	}
	manualOnly, err := strconv.ParseBool(cmpOr(q.Get("manual_only"), "false"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "manual_only must be true or false")
		return
	}
	if h.store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "state store unavailable")
		return
	}
	decisions, err := h.store.ListDecisions(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	never := append(config.ExpandTrustedProxies(st.cfg.Identity.TrustedProxies), config.CloudflareRanges()...)
	ex := cloudflare.BuildExport(decisions, h.clock.Now(), cloudflare.ExportOptions{ListName: listName, ManualOnly: manualOnly, Never: never})
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+ex.ListName+`-`+ex.GeneratedAt.Format("20060102-1504")+`.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(ex.CSV())
		return
	}
	writeJSON(w, http.StatusOK, ex)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
