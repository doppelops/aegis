package challenge

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"html/template"
	"log/slog"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/doppelops/aegis/pkg/engine"
)

// checkSlotSample is what the {{.CheckScripts}} slot renders while a page is compiled. A page serves
// check scripts only when this appears exactly once in its HTML (not in an attribute or a branch) and
// its own script sends the answers back (it mentions data-aegis-check).
const checkSlotSample = `<i data-aegis-slot></i>`

// checkScripts is what a proof-of-work page serves for the checks that have a VerifyCheckScript: their
// <script> elements and the CSP sources that pin them. It is rebuilt only when a script's epoch changes.
type checkScripts struct {
	src   *[]engine.VerifyCheck // the check list it was built from
	keys  []scriptKey           // every script check's epoch and body length, in order
	names []string              // the checks whose scripts are served, in order
	html  string                // their <script> elements
	pins  string                // " 'sha256-…'" for each served script
	csps  sync.Map              // page CSP -> page CSP with pins, so no request rebuilds one
}

type scriptKey struct {
	epoch uint64
	n     int
}

var noCheckScripts = &checkScripts{}

// pageScripts returns the check scripts for a page of kind served from pg: none unless it is a
// proof-of-work page with the slot.
func (c *Challenger) pageScripts(pg page, kind engine.Action) *checkScripts {
	if kind != engine.ActionPoW {
		return noCheckScripts
	}
	cs := c.currentScripts()
	if len(cs.names) == 0 {
		return noCheckScripts
	}
	if !pg.checkSlot {
		if !c.warnedSlot.Swap(true) {
			slog.Warn("challenge: the proof-of-work template has no {{.CheckScripts}} slot, so add-on page checks do not run on it")
		}
		return noCheckScripts
	}
	return cs
}

func (c *Challenger) currentScripts() *checkScripts {
	checks := c.checks.Load()
	if cur := c.scripts.Load(); cur != nil && cur.src == checks && cur.current() {
		return cur
	}
	next := buildCheckScripts(checks)
	c.scripts.Store(next)
	return next
}

// current reports whether every script check still returns the epoch and body length it was built from.
func (cs *checkScripts) current() bool {
	i := 0
	for _, chk := range *cs.src {
		sc, ok := chk.(engine.VerifyCheckScript)
		if !ok {
			continue
		}
		epoch, js := sc.PageScript()
		if i >= len(cs.keys) || cs.keys[i] != (scriptKey{epoch, len(js)}) {
			return false
		}
		i++
	}
	return i == len(cs.keys)
}

func buildCheckScripts(checks *[]engine.VerifyCheck) *checkScripts {
	cs := &checkScripts{src: checks}
	var elems, pins strings.Builder
	total := 0
	for _, chk := range *checks {
		sc, ok := chk.(engine.VerifyCheckScript)
		if !ok {
			continue
		}
		epoch, js := sc.PageScript()
		cs.keys = append(cs.keys, scriptKey{epoch, len(js)})
		if js == "" {
			continue
		}
		body, err := servableScript(js)
		if err == nil && total+len(body) > engine.MaxVerifyCheckScriptTotal {
			err = errors.New("the page's check scripts together are too long")
		}
		if err != nil {
			slog.Warn("challenge: check script not served", "check", chk.Name(), "epoch", epoch, "err", err)
			continue
		}
		total += len(body)
		sum := sha256.Sum256([]byte(body))
		elems.WriteString("<script>" + body + "</script>\n")
		pins.WriteString(" 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'")
		cs.names = append(cs.names, chk.Name())
	}
	cs.html, cs.pins = elems.String(), pins.String()
	return cs
}

// servableScript returns js as the browser will hash it (line endings normalized), or why it cannot be
// served: too long, or something that would end the element early or change how HTML parses it.
func servableScript(js string) (string, error) {
	js = strings.ReplaceAll(strings.ReplaceAll(js, "\r\n", "\n"), "\r", "\n")
	lower := asciiLower([]byte(js))
	switch {
	case len(js) > engine.MaxVerifyCheckScriptBytes:
		return "", errors.New("script is too long")
	case !utf8.ValidString(js) || strings.IndexByte(js, 0) >= 0:
		return "", errors.New("script must be valid UTF-8 without NUL bytes")
	case bytes.Contains(lower, []byte("<script")), bytes.Contains(lower, []byte("</script")), bytes.Contains(lower, []byte("<!--")):
		return "", errors.New(`script must not contain "<script", "</script" or "<!--"`)
	}
	return js, nil
}

// csp returns the page's CSP with the scripts pinned, or base itself when none are served.
func (cs *checkScripts) csp(base string) string {
	if cs.pins == "" {
		return base
	}
	if v, ok := cs.csps.Load(base); ok {
		return v.(string)
	}
	v := strings.Replace(base, "; script-src", "; script-src"+cs.pins, 1)
	cs.csps.Store(base, v)
	return v
}

// page is what the {{.CheckScripts}} slot renders: this challenge's PageData values for the served
// checks, then their scripts. Empty when none are served.
func (cs *checkScripts) page(data map[string]string) template.HTML {
	if len(cs.names) == 0 {
		return ""
	}
	vals := make(map[string]string, len(cs.names))
	for _, n := range cs.names {
		if v, ok := data[n]; ok {
			vals[n] = v
		}
	}
	j, _ := json.Marshal(vals) // a map of strings always encodes
	//nolint:gosec // G203: the attribute value is escaped here, and the scripts were checked by servableScript
	return template.HTML(`<div id="aegis-checks" hidden data-checks="` + html.EscapeString(string(j)) + "\"></div>\n" + cs.html)
}
