package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The repository itself must be in parity: nothing missing without a reason in allowlist.json.
func TestRepositoryIsInParity(t *testing.T) {
	var out bytes.Buffer
	if err := run("../..", &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Category") {
		t.Fatalf("no table printed:\n%s", out.String())
	}
}

// With an empty console and no allowlist every registry item is reported missing, so the check cannot pass vacuously.
func TestEmptyConsoleReportsEverythingMissing(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "ui", "src", "App.tsx"), "export const x = 1\n")
	mustWrite(t, filepath.Join(root, "tests", "parity", "allowlist.json"), "{}")
	copyFile(t, "../../docs/reference/config.schema.json", filepath.Join(root, "docs", "reference", "config.schema.json"))
	copyFile(t, "../../internal/ingress/admin/api.go", filepath.Join(root, "internal", "ingress", "admin", "api.go"))
	rep, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.rows {
		if r.Category != catProfile && (r.InUI != 0 || len(r.Missing) != r.Total) {
			t.Errorf("%s: in UI %d, missing %d of %d; want 0 in UI", r.Category, r.InUI, len(r.Missing), r.Total)
		}
	}
	if rep.failure() == nil {
		t.Fatal("an empty console passed")
	}
}

func TestAllowlistNeedsAReasonAndKnownCategory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	mustWrite(t, p, `{"nope": {"x": "y"}}`)
	if _, err := readAllowlist(p); err == nil {
		t.Error("unknown category accepted")
	}
	var rep report
	rep.add(catFeed, []string{"googlebot"}, allowlist{catFeed: {"googlebot": " "}}, func(string) bool { return false })
	if rep.failure() == nil {
		t.Error("an allowlist entry without a reason passed")
	}
	rep = report{}
	rep.add(catFeed, []string{"googlebot"}, allowlist{catFeed: {"googlebot": "yaml only"}}, func(string) bool { return false })
	if err := rep.failure(); err != nil {
		t.Errorf("an explained allowlist entry failed: %v", err)
	}
}

func TestMatchers(t *testing.T) {
	src := "a: ['ai-training', \"link-previews\"]; draft.policies.profiles[name]; scoring: {}; const v = 'store'"
	if !namedIn(src)("ai-training") || !namedIn(src)("link-previews") || namedIn(src)("ai") {
		t.Error("namedIn must match whole names only")
	}
	if namedIn("x applebot-extended y")("applebot") {
		t.Error("applebot must not match applebot-extended")
	}
	for _, name := range []string{"policies", "scoring", "store"} {
		if !sectionIn(src)(name) {
			t.Errorf("section %s not found", name)
		}
	}
	if sectionIn("const waffle = 1")("waf") {
		t.Error("waf matched inside another word")
	}
	if got := routePrefix("/api/v1/integrations/alerts/webhook/{name}"); got != "/api/v1/integrations/alerts/webhook/" {
		t.Errorf("routePrefix = %q", got)
	}
	files := profileDefaultFiles(uiSource{
		"pages/PoliciesPage.tsx": "c.policies.profiles.default = x",
		"pages/A.tsx":            "const p = c.policies?.profiles?.default?.presets",
		"pages/B.tsx":            "c.policies.profiles['default'] = p",
		"pages/C.tsx":            "c.policies.profiles[profileName] = p",
	})
	if strings.Join(files, ",") != "ui/src/pages/A.tsx,ui/src/pages/B.tsx" {
		t.Errorf("profileDefaultFiles = %v", files)
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil { //nolint:gosec // test writes under t.TempDir()
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from) //nolint:gosec // test fixture from the repository
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, to, string(b))
}
