package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/doppelops/aegis/internal/config"
)

// Category names, also the keys of allowlist.json.
const (
	catPolicy  = "policy_presets"
	catFeed    = "feed_presets"
	catTrap    = "trap_presets"
	catConfig  = "config_sections"
	catRoutes  = "api_routes"
	catProfile = "profile_default"
)

var categories = []string{catPolicy, catFeed, catTrap, catConfig, catRoutes, catProfile}

// allowlist maps category -> item -> why it is fine that the console has no control for it.
type allowlist map[string]map[string]string

// result is one row of the parity table.
type result struct {
	Category string
	Total    int
	InUI     int
	Allowed  int
	Missing  []string
	Unneeded []string // allowlisted but now in the console, or no longer in Go
	NoReason []string // allowlisted without a reason
}

type report struct{ rows []result }

// uiSource is the console source, per file path relative to ui/src.
type uiSource map[string]string

func (u uiSource) all() string {
	var b strings.Builder
	for _, name := range sortedKeys(u) {
		b.WriteString(u[name])
		b.WriteByte('\n')
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func check(root string) (report, error) {
	src, err := readUI(filepath.Join(root, "ui", "src"))
	if err != nil {
		return report{}, err
	}
	allow, err := readAllowlist(filepath.Join(root, "tests", "parity", "allowlist.json"))
	if err != nil {
		return report{}, err
	}
	sections, err := schemaSections(filepath.Join(root, "docs", "reference", "config.schema.json"))
	if err != nil {
		return report{}, err
	}
	routes, err := apiRoutes(filepath.Join(root, "internal", "ingress", "admin", "api.go"))
	if err != nil {
		return report{}, err
	}
	all := src.all()
	var rep report
	rep.add(catPolicy, config.PresetNames, allow, namedIn(all))
	rep.add(catFeed, config.FeedPresetNames, allow, namedIn(all))
	rep.add(catTrap, config.TrapPresetNames(), allow, namedIn(all))
	rep.add(catConfig, sections, allow, sectionIn(all))
	rep.add(catRoutes, routes, allow, func(r string) bool { return strings.Contains(all, routePrefix(r)) })
	rep.add(catProfile, profileDefaultFiles(src), allow, func(string) bool { return false })
	return rep, nil
}

// add compares items with the console using inUI and the allowlist; the profile_default category is
// special: every listed item is a violation unless allowlisted.
func (rep *report) add(cat string, items []string, allow allowlist, inUI func(string) bool) {
	res := result{Category: cat, Total: len(items)}
	have := map[string]bool{}
	for _, it := range items {
		have[it] = true
		reason, listed := allow[cat][it]
		switch {
		case cat != catProfile && inUI(it):
			res.InUI++
			if listed {
				res.Unneeded = append(res.Unneeded, it+" (now in the console)")
			}
		case listed && strings.TrimSpace(reason) != "":
			res.Allowed++
		case listed:
			res.NoReason = append(res.NoReason, it)
		default:
			res.Missing = append(res.Missing, it)
		}
	}
	for _, it := range sortedKeys(allow[cat]) {
		if !have[it] {
			res.Unneeded = append(res.Unneeded, it+" (no longer exists)")
		}
	}
	if cat == catProfile {
		res.InUI = 0
	}
	rep.rows = append(rep.rows, res)
}

func readUI(dir string) (uiSource, error) {
	src := uiSource{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if ext := filepath.Ext(path); ext != ".ts" && ext != ".tsx" {
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // reads the repository's own console source
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		src[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read console source: %w", err)
	}
	if len(src) == 0 {
		return nil, fmt.Errorf("no console source found under %s (run from the repository root or pass -root)", dir)
	}
	return src, nil
}

func readAllowlist(path string) (allowlist, error) {
	b, err := os.ReadFile(path) //nolint:gosec // repository file
	if err != nil {
		return nil, fmt.Errorf("read allowlist: %w", err)
	}
	var a allowlist
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for cat := range a {
		if !slices.Contains(categories, cat) {
			return nil, fmt.Errorf("%s: unknown category %q (use one of %v)", path, cat, categories)
		}
	}
	return a, nil
}

// schemaSections returns the top-level properties of config.schema.json.
func schemaSections(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // repository file
	if err != nil {
		return nil, fmt.Errorf("read config schema: %w", err)
	}
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return sortedKeys(s.Properties), nil
}

var routePattern = regexp.MustCompile(`HandleFunc\("[A-Z]+ (/api/v1/[^"]+)"`)

// apiRoutes returns the distinct /api/v1 route paths registered by the Control API.
func apiRoutes(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // repository file
	if err != nil {
		return nil, fmt.Errorf("read Control API routes: %w", err)
	}
	seen := map[string]bool{}
	for _, m := range routePattern.FindAllStringSubmatch(string(b), -1) {
		if p := strings.TrimSuffix(m[1], "/"); p != "/api/v1" {
			seen[p] = true
		}
	}
	return sortedKeys(seen), nil
}

// routePrefix is the part of a route before any {parameter}, as the console writes it.
func routePrefix(route string) string {
	if before, _, ok := strings.Cut(route, "{"); ok {
		return strings.TrimSuffix(before, "/") + "/"
	}
	return route
}

// namedIn reports whether the console source mentions name as a whole word (hyphens count as part of it).
func namedIn(src string) func(string) bool {
	return func(name string) bool {
		return regexp.MustCompile(`(^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(name) + `($|[^A-Za-z0-9_-])`).MatchString(src)
	}
}

// sectionIn reports whether the console reads or writes a top-level config section: as a property
// (x.section), a quoted key ('section') or an object key (section:).
func sectionIn(src string) func(string) bool {
	return func(name string) bool {
		q := regexp.QuoteMeta(name)
		return regexp.MustCompile(`\.` + q + `\b|['"` + "`" + `]` + q + `['"` + "`" + `]|\b` + q + `\s*\??:`).MatchString(src)
	}
}

var profileDefault = regexp.MustCompile(`profiles\??\.default\b|profiles\??\[\s*['"]default['"]\s*\]`)

// profileDefaultFiles lists the console files other than PoliciesPage.tsx that name profiles.default:
// a site can use any profile, so a control must work on the profile the site uses.
func profileDefaultFiles(src uiSource) []string {
	var files []string
	for _, name := range sortedKeys(src) {
		if filepath.Base(name) != "PoliciesPage.tsx" && profileDefault.MatchString(src[name]) {
			files = append(files, "ui/src/"+name)
		}
	}
	return files
}
