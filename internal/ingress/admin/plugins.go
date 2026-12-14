package admin

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/doppelops/aegis/pkg/plugin"
)

const (
	maxPluginBodyBytes  = 64 << 10
	maxPluginString     = 1024
	maxPluginList       = 256 // entries in a list field
	maxPluginListItem   = 256 // bytes in one list entry
	maxPluginTableRows  = 64  // rows in a table field
	pluginReadTimeout   = 5 * time.Second
	pluginChangeTimeout = 20 * time.Second // below the Console server's 25s wait for an answer
)

// readOnlyAdmin is shown on a panel that could take changes when this Aegis refuses API writes.
const readOnlyAdmin = "Changes from the Console are off: set server.admin.writable: true in aegis.yaml."

var categoryRank = map[plugin.PanelCategory]int{plugin.CategorySystem: 0, plugin.CategoryProtection: 1, plugin.CategoryIntegrations: 2}

func (h *Handler) panel(id string) (plugin.Panel, bool) {
	i := slices.IndexFunc(h.panels, func(p plugin.Panel) bool { return p.PanelID() == id })
	if i < 0 {
		return nil, false
	}
	return h.panels[i], true
}

// present fixes up what a panel reports: its own id, lists instead of null, and Writable only when the
// panel can apply changes and this Aegis takes API writes.
func present(s plugin.PanelState, p plugin.Panel, adminWritable bool) plugin.PanelState {
	s.ID = p.PanelID()
	s.Metrics, s.Fields, s.Actions = orEmpty(s.Metrics), orEmpty(s.Fields), orEmpty(s.Actions)
	if _, ok := p.(plugin.PanelWriter); !ok {
		s.Writable = false
	}
	if s.Writable && !adminWritable {
		s.Writable, s.ReadOnlyReason = false, readOnlyAdmin
	}
	return s
}

// orEmpty keeps a list a JSON array, never null.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (h *Handler) handleListPlugins(w http.ResponseWriter, r *http.Request, st apiState) {
	ctx, cancel := context.WithTimeout(r.Context(), pluginReadTimeout)
	defer cancel()
	out := make([]plugin.PanelState, 0, len(h.panels))
	for _, p := range h.panels {
		out = append(out, present(p.Snapshot(ctx), p, st.cfg.Server.Admin.Writable))
	}
	slices.SortStableFunc(out, func(a, b plugin.PanelState) int {
		return cmp.Or(cmp.Compare(rank(a.Category), rank(b.Category)), cmp.Compare(a.Order, b.Order), cmp.Compare(a.ID, b.ID))
	})
	writeJSON(w, http.StatusOK, map[string]any{"plugins": out})
}

func rank(c plugin.PanelCategory) int {
	if r, ok := categoryRank[c]; ok {
		return r
	}
	return len(categoryRank)
}

type pluginUpdateReq struct {
	Values map[string]any `json:"values"`
}

func (h *Handler) handleUpdatePlugin(w http.ResponseWriter, r *http.Request, _ apiState) {
	p, ok := h.panel(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "no plugin panel with that id")
		return
	}
	pw, ok := p.(plugin.PanelWriter)
	if !ok {
		writeJSONError(w, http.StatusForbidden, "this panel has no settings to change")
		return
	}
	var req pluginUpdateReq
	if err := decodePluginBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.pluginMu.Lock()
	defer h.pluginMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), pluginChangeTimeout)
	defer cancel()
	cur := p.Snapshot(ctx)
	if !cur.Writable {
		writeJSONError(w, http.StatusForbidden, cmp.Or(cur.ReadOnlyReason, "this panel cannot be changed now"))
		return
	}
	values, err := checkValues(cur.Fields, req.Values)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	next, err := pw.Apply(ctx, values)
	if err != nil {
		writePluginError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, present(next, p, true))
}

func (h *Handler) handlePluginAction(w http.ResponseWriter, r *http.Request, _ apiState) {
	p, ok := h.panel(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "no plugin panel with that id")
		return
	}
	pa, ok := p.(plugin.PanelActor)
	action := r.PathValue("action")
	h.pluginMu.Lock()
	defer h.pluginMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), pluginChangeTimeout)
	defer cancel()
	if !ok || !slices.ContainsFunc(p.Snapshot(ctx).Actions, func(a plugin.PanelAction) bool { return a.ID == action }) {
		writeJSONError(w, http.StatusNotFound, "this panel has no such action")
		return
	}
	res, err := pa.Invoke(ctx, action)
	if err != nil {
		writePluginError(w, err)
		return
	}
	if res.State != nil {
		s := present(*res.State, p, true)
		res.State = &s
	}
	writeJSON(w, http.StatusOK, res)
}

func writePluginError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, plugin.ErrPanelValidation):
		code = http.StatusBadRequest
	case errors.Is(err, plugin.ErrPanelReadOnly):
		code = http.StatusForbidden
	case errors.Is(err, plugin.ErrUnknownAction):
		code = http.StatusNotFound
	case errors.Is(err, context.DeadlineExceeded):
		code = http.StatusGatewayTimeout
	}
	writeJSONError(w, code, err.Error())
}

func decodePluginBody(w http.ResponseWriter, r *http.Request, dst *pluginUpdateReq) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPluginBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	if len(dst.Values) == 0 {
		return errors.New("values: nothing to change")
	}
	return nil
}

// checkValues lets through only fields the panel lists as changeable, each checked against its kind;
// whole numbers come out as int.
func checkValues(fields []plugin.PanelField, values map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(values))
	for k, v := range values {
		i := slices.IndexFunc(fields, func(f plugin.PanelField) bool { return f.Key == k && !f.ReadOnly })
		if i < 0 {
			return nil, fmt.Errorf("%q is not a setting this panel lets you change", k)
		}
		f := fields[i]
		nv, err := checkValue(f, v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cmp.Or(f.Label, f.Key), err)
		}
		out[k] = nv
	}
	return out, nil
}

func checkValue(f plugin.PanelField, v any) (any, error) {
	s, isString := v.(string)
	switch f.Kind {
	case plugin.KindMode:
		if !slices.Contains([]string{"off", "observe", "enforce"}, s) {
			return nil, errors.New("must be off, observe or enforce")
		}
	case plugin.KindBool:
		if _, ok := v.(bool); !ok {
			return nil, errors.New("must be true or false")
		}
	case plugin.KindInt:
		return checkInt(f, v)
	case plugin.KindSelect:
		if !isString || !slices.ContainsFunc(f.Options, func(o plugin.PanelOption) bool { return o.Value == s }) {
			return nil, errors.New("is not one of the choices")
		}
	case plugin.KindString:
		if !isString || !shortText(s) {
			return nil, fmt.Errorf("must be text of at most %d bytes", maxPluginString)
		}
	case plugin.KindMultiSelect, plugin.KindStringList:
		return checkList(f, v)
	case plugin.KindTable:
		return checkTable(f, v)
	default:
		return nil, errors.New("cannot be changed here")
	}
	return v, nil
}

func checkInt(f plugin.PanelField, v any) (any, error) {
	n, ok := v.(float64)
	if !ok || n != math.Trunc(n) || math.Abs(n) > 1<<53 {
		return nil, errors.New("must be a whole number")
	}
	i := int(n)
	if f.Min != nil && i < *f.Min {
		return nil, fmt.Errorf("must be at least %d", *f.Min)
	}
	if f.Max != nil && i > *f.Max {
		return nil, fmt.Errorf("must be at most %d", *f.Max)
	}
	return i, nil
}

func shortText(s string) bool { return len(s) <= maxPluginString && utf8.ValidString(s) }

// checkList takes a JSON list of distinct strings: options of a multi_select, or short texts.
func checkList(f plugin.PanelField, v any) (any, error) {
	items, ok := v.([]any)
	if !ok || len(items) > maxPluginList {
		return nil, fmt.Errorf("must be a list of at most %d entries", maxPluginList)
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := it.(string)
		switch {
		case !ok || len(s) > maxPluginListItem || !utf8.ValidString(s):
			return nil, fmt.Errorf("entries must be text of at most %d bytes", maxPluginListItem)
		case f.Kind == plugin.KindMultiSelect && !slices.ContainsFunc(f.Options, func(o plugin.PanelOption) bool { return o.Value == s }):
			return nil, fmt.Errorf("%q is not one of the choices", s)
		case slices.Contains(out, s):
			return nil, fmt.Errorf("%q is listed twice", s)
		}
		out = append(out, s)
	}
	return out, nil
}

// checkTable validates a JSON array of row objects against f.Columns (no nested tables).
func checkTable(f plugin.PanelField, v any) (any, error) {
	items, ok := v.([]any)
	if !ok || len(items) > maxPluginTableRows {
		return nil, fmt.Errorf("must be a list of at most %d rows", maxPluginTableRows)
	}
	out := make([]map[string]any, 0, len(items))
	for i, it := range items {
		raw, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("row %d: must be an object", i+1)
		}
		row, err := checkTableRow(f.Columns, raw)
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", i+1, err)
		}
		out = append(out, row)
	}
	return out, nil
}

func checkTableRow(cols []plugin.PanelColumn, raw map[string]any) (map[string]any, error) {
	row := make(map[string]any, len(raw))
	for k, val := range raw {
		idx := slices.IndexFunc(cols, func(c plugin.PanelColumn) bool { return c.Key == k && c.Kind != plugin.KindTable })
		if idx < 0 {
			return nil, fmt.Errorf("%q is not a column here", k)
		}
		c := cols[idx]
		asField := plugin.PanelField{Key: c.Key, Label: c.Label, Kind: c.Kind, Options: c.Options, Min: c.Min, Max: c.Max}
		nv, err := checkValue(asField, val)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cmp.Or(c.Label, c.Key), err)
		}
		row[k] = nv
	}
	return row, nil
}
