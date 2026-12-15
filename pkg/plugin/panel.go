package plugin

import (
	"context"
	"errors"
	"fmt"
	"regexp"
)

// Panel is a plugin's card in the Console: what it is doing, its counters, and the few safe settings
// an operator may change there. Any registered plugin (signal provider, outcome recorder, verify check
// or event writer) that implements Panel gets a card; RegisterPanel adds one that is nothing else.
// With no panels the Console shows no Add-ons page at all.
//
// Snapshot is called for every read of GET /api/v1/plugins, off the request path: keep it quick and
// do not block on the network. The ID it reports is replaced with PanelID.
type Panel interface {
	// PanelID names the panel in the API: 1-32 characters of a-z, 0-9, _ and -, starting with a letter or
	// digit, unique among all panels.
	PanelID() string
	Snapshot(ctx context.Context) PanelState
}

// PanelWriter is a Panel whose fields can be changed (PUT /api/v1/plugins/{id}). values holds only keys
// of fields the last Snapshot listed as writable, already checked against their kind, options and
// bounds. Apply makes the change take effect and returns the new state; it returns an error wrapping
// ErrPanelValidation for values it refuses, or ErrPanelReadOnly when it cannot change anything now.
type PanelWriter interface {
	Panel
	Apply(ctx context.Context, values map[string]any) (PanelState, error)
}

// PanelActor is a Panel with explicit actions (POST /api/v1/plugins/{id}/actions/{action}), such as
// "run now". Only actions the last Snapshot listed are invoked.
type PanelActor interface {
	Panel
	Invoke(ctx context.Context, actionID string) (PanelActionResult, error)
}

// Errors a PanelWriter or PanelActor wraps so the API answers 400, 403 or 404 instead of 500.
var (
	ErrPanelValidation = errors.New("invalid value")
	ErrPanelReadOnly   = errors.New("read-only")
	ErrUnknownAction   = errors.New("unknown action")
)

// PanelCategory groups panels in the Console, in this order: system, protection, integrations.
type PanelCategory string

// Panel categories.
const (
	CategorySystem       PanelCategory = "system"
	CategoryProtection   PanelCategory = "protection"
	CategoryIntegrations PanelCategory = "integrations"
)

// PanelStatus is the coloured badge of a panel.
type PanelStatus string

// Panel statuses. Observe is shown as "Watch": the plugin looks and reports but does not act.
const (
	StatusOK      PanelStatus = "ok"
	StatusObserve PanelStatus = "observe"
	StatusOff     PanelStatus = "off"
	StatusWarn    PanelStatus = "warn"
	StatusError   PanelStatus = "error"
)

// FieldKind says which control the Console draws for a field and what values it accepts.
type FieldKind string

// Field kinds. A mode field takes "off", "observe" or "enforce" (shown as Off, Watch, Enforce); an int
// field a whole number within Min and Max; a select field one of its Options; a string field at most
// 1024 bytes. A multi_select field takes a list of distinct Options values, a string_list field a list
// of at most 256 distinct strings of at most 256 bytes each; both reach Apply as []string. A table
// field takes up to 64 rows, each a map validated against Columns; it reaches Apply as []map[string]any.
const (
	KindMode        FieldKind = "mode"
	KindBool        FieldKind = "bool"
	KindInt         FieldKind = "int"
	KindSelect      FieldKind = "select"
	KindString      FieldKind = "string"
	KindMultiSelect FieldKind = "multi_select"
	KindStringList  FieldKind = "string_list"
	KindTable       FieldKind = "table"
)

// PanelState is what the Console shows for one panel.
type PanelState struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Summary  string        `json:"summary,omitempty"`
	Category PanelCategory `json:"category"`
	Order    int           `json:"order"` // within the category, lowest first
	Status   PanelStatus   `json:"status"`
	Badge    string        `json:"badge,omitempty"` // short text on the status badge, e.g. "3 errors"
	// EventsTag, when set, is the signal tag prefix (e.g. "detector:") the Console links to on Events.
	EventsTag string        `json:"events_tag,omitempty"`
	Metrics   []PanelMetric `json:"metrics"`
	Fields    []PanelField  `json:"fields"`
	Actions   []PanelAction `json:"actions"`
	// Writable says the fields can be changed now; ReadOnlyReason tells the operator why not.
	Writable       bool   `json:"writable"`
	ReadOnlyReason string `json:"read_only_reason,omitempty"`
}

// PanelMetric is one counter or reading.
type PanelMetric struct {
	Label  string `json:"label"`
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
	// EventsTag, when set, makes this metric open Events filtered to that signal tag or prefix.
	EventsTag string `json:"events_tag,omitempty"`
	// Secondary keeps breakdown or detail readings in the panel's detail drawer instead of the glance card.
	Secondary bool `json:"secondary,omitzero"`
}

// PanelField is one setting. Value is a string (mode, select, string), a bool, an int, a []string
// (multi_select, string_list) or a []map[string]any (table). Fields with the same Group are shown
// together under it, in order.
type PanelField struct {
	Key      string        `json:"key"`
	Label    string        `json:"label"`
	Help     string        `json:"help,omitempty"`
	Kind     FieldKind     `json:"kind"`
	Value    any           `json:"value"`
	Options  []PanelOption `json:"options,omitempty"`
	Columns  []PanelColumn `json:"columns,omitempty"` // for KindTable: schema of each row's keys
	Min      *int          `json:"min,omitempty"`
	Max      *int          `json:"max,omitempty"`
	Unit     string        `json:"unit,omitempty"` // shown after an int, e.g. "h" or "items"
	Group    string        `json:"group,omitempty"`
	ReadOnly bool          `json:"read_only,omitempty"`
}

// PanelOption is one choice of a select field.
type PanelOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// PanelColumn describes one editable key inside each row of a KindTable field.
type PanelColumn struct {
	Key     string        `json:"key"`
	Label   string        `json:"label"`
	Help    string        `json:"help,omitempty"`
	Kind    FieldKind     `json:"kind"`
	Default any           `json:"default,omitempty"`
	Options []PanelOption `json:"options,omitempty"`
	Min     *int          `json:"min,omitempty"`
	Max     *int          `json:"max,omitempty"`
	Unit    string        `json:"unit,omitempty"`
}

// PanelAction is a button. A non-empty Confirm is asked before the action runs.
type PanelAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Help    string `json:"help,omitempty"`
	Confirm string `json:"confirm,omitempty"`
}

// PanelActionResult is what an action did. State, when set, replaces the panel's card at once.
type PanelActionResult struct {
	OK      bool        `json:"ok"`
	Message string      `json:"message"`
	State   *PanelState `json:"state,omitempty"`
}

// RegisterPanel adds a plugin that is only a Console panel, such as a status card. It is built with
// the other plugins and closed at shutdown if it implements io.Closer.
func RegisterPanel[T Panel](name string, f func(Env) (T, error)) {
	register(name, kindPanel, func(e Env) (any, error) { return f(e) })
}

var panelID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// CollectPanels lists the panels of the built plugins and then of the event writers, and checks that
// every PanelID is well formed and unique. aegiscmd calls it once at start-up.
func CollectPanels(s *Set, writers []NamedEventWriter) ([]Panel, error) {
	var all []Panel
	if s != nil {
		all = append(all, s.Panels...)
	}
	for _, w := range writers {
		if p, ok := w.Writer.(Panel); ok {
			all = append(all, p)
		}
	}
	seen := make(map[string]bool, len(all))
	for _, p := range all {
		id := p.PanelID()
		if !panelID.MatchString(id) || seen[id] {
			return nil, fmt.Errorf("plugin panel id %q is invalid or taken", id)
		}
		seen[id] = true
	}
	return all, nil
}
