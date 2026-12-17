package challenge

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/template/parse"
	"unicode/utf8"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxTemplateBytes = 256 << 10
	baseChallengeCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

type pageSet map[engine.Action]page

var defaultPages = pageSet{
	engine.ActionPoW:         mustLoadEmbeddedPage(engine.ActionPoW, "assets/pow.html"),
	engine.ActionMetaRefresh: mustLoadEmbeddedPage(engine.ActionMetaRefresh, "assets/metarefresh.html"),
}

func mustLoadEmbeddedPage(kind engine.Action, assetPath string) page {
	raw, err := assets.ReadFile(assetPath)
	if err != nil {
		panic(err)
	}
	pg, err := compilePage(kind, filepath.Base(assetPath), raw)
	if err != nil {
		panic(err)
	}
	return pg
}

// ValidateCustomTemplate compiles raw as a custom challenge page and returns its computed CSP header.
func ValidateCustomTemplate(kind engine.Action, raw []byte) (string, error) {
	pg, err := compilePage(kind, string(kind)+".html", raw)
	if err != nil {
		return "", err
	}
	return pg.csp, nil
}

// PrepareTemplates validates and compiles custom templates from dir (or resets to embedded defaults when dir == "")
// without disrupting live traffic until commit is invoked.
func (c *Challenger) PrepareTemplates(dir string) (func(), error) {
	if dir == "" {
		return func() { c.pages.Store(&defaultPages) }, nil
	}
	next, err := loadPagesFromDir(dir)
	if err != nil {
		return nil, err
	}
	return func() { c.pages.Store(&next) }, nil
}

func loadPagesFromDir(dir string) (pageSet, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("challenge templates_dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("challenge templates_dir %q is not a directory", dir)
	}
	next := pageSet{
		engine.ActionPoW:         defaultPages[engine.ActionPoW],
		engine.ActionMetaRefresh: defaultPages[engine.ActionMetaRefresh],
	}
	for _, spec := range []struct {
		kind engine.Action
		name string
	}{
		{engine.ActionPoW, "pow.html"},
		{engine.ActionMetaRefresh, "metarefresh.html"},
	} {
		path := filepath.Join(dir, spec.name)
		raw, err := config.ReadBoundedRegularFile(path, maxTemplateBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("challenge template %q: %w", path, err)
		}
		pg, err := compilePage(spec.kind, spec.name, raw)
		if err != nil {
			return nil, fmt.Errorf("challenge template %q: %w", path, err)
		}
		next[spec.kind] = pg
	}
	return next, nil
}

// slotSample is what the {{.CheckScripts}} slot renders while a page is compiled (hasCheckSlot).
var slotSample = template.HTML(checkSlotSample) //nolint:gosec // G203: a fixed string

func compilePage(kind engine.Action, name string, raw []byte) (page, error) {
	norm, err := normalizeTemplateBytes(raw)
	if err != nil {
		return page{}, err
	}
	tmpl, err := template.New(name).Option("missingkey=error").Parse(string(norm))
	if err != nil {
		return page{}, fmt.Errorf("parse html/template: %w", err)
	}
	if err := validateScriptAST(tmpl.Tree.Root); err != nil {
		return page{}, err
	}
	sampleA := map[string]any{"VerifyURL": "/.well-known/aegis/verify-a", "Token": "tok-sample-a", "Nonce": "nonce-sample-a", "Difficulty": 16931, "Host": "a.example.com",
		"Name": "Site A", "Logo": template.URL("data:image/png;base64,c2FtcGxlLWE="), "Footer": true, "ShowBadge": true,
		"ProductName": "Aegis", "ProductTagline": "open-source bot protection", "ProductURL": template.URL("https://github.com/doppelops/aegis"),
		"AccentColor": template.CSS("#13917f"), "NoticeText": "Notice A", "NoticeURL": template.URL("https://example.com/status"),
		"Alg": "pow-argon2id", "Argon2MemKiB": 4099, "Argon2Time": 3, "Argon2Parallelism": 2, "WasmFallback": "sha256", "FallbackDifficulty": 19, "WasmURL": "/aegis/pow.a.wasm", "HoldMS": 2000,
		"CheckScripts": slotSample}
	sampleB := map[string]any{"VerifyURL": "/.well-known/aegis/verify-b", "Token": "tok-sample-b", "Nonce": "nonce-sample-b", "Difficulty": 20947, "Host": "b.example.com",
		"Name": "b.example.com", "Logo": template.URL(""), "Footer": false, "ShowBadge": false,
		"ProductName": "Brand B", "ProductTagline": "", "ProductURL": template.URL("https://example.org"),
		"AccentColor": template.CSS(""), "NoticeText": "", "NoticeURL": template.URL(""),
		"Alg": "pow-sha256", "Argon2MemKiB": 0, "Argon2Time": 0, "Argon2Parallelism": 0, "WasmFallback": "", "FallbackDifficulty": 0, "WasmURL": "/aegis/pow.b.wasm", "HoldMS": 0,
		"CheckScripts": slotSample}
	outA, err := renderAndCheck(tmpl, kind, sampleA)
	if err != nil {
		return page{}, err
	}
	outB, err := renderAndCheck(tmpl, kind, sampleB)
	if err != nil {
		return page{}, err
	}
	csp, scripts, err := buildScriptCSP(outA, outB)
	if err != nil {
		return page{}, err
	}
	return page{tmpl: tmpl, csp: csp, checkSlot: hasCheckSlot(kind, outA, outB, scripts)}, nil
}

// hasCheckSlot reports whether a proof-of-work page serves check scripts: its {{.CheckScripts}} slot
// renders once as HTML whatever the request (not in an attribute or a branch), and its own script sends
// the answers back. Without both a check's script would run but its answers never arrive.
func hasCheckSlot(kind engine.Action, outA, outB []byte, scripts [][]byte) bool {
	slot := []byte(checkSlotSample)
	return kind == engine.ActionPoW && bytes.Count(outA, slot) == 1 && bytes.Count(outB, slot) == 1 &&
		scriptsUse(scripts, "data-aegis-check")
}

// normalizeTemplateBytes enforces size, UTF-8, and NUL invariants and normalizes CRLF/CR to LF
// so served bytes and CSP SHA-256 hashes match HTML5 §13.2.3.5 line-ending normalization.
func normalizeTemplateBytes(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("template is empty")
	}
	if len(raw) > maxTemplateBytes {
		return nil, fmt.Errorf("template exceeds %d-byte limit", maxTemplateBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("template must be valid UTF-8")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("template must not contain NUL bytes")
	}
	norm := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(norm, []byte("\r"), []byte("\n")), nil
}

// validateScriptAST forbids template actions inside <script> blocks and <script> tags inside
// conditional/loop branches so static CSP SHA-256 pins remain valid across all request values.
func validateScriptAST(root *parse.ListNode) error {
	inScript := false
	return walkScriptAST(root, false, &inScript)
}

func walkScriptAST(list *parse.ListNode, inBranch bool, inScript *bool) error {
	if list == nil {
		return nil
	}
	for _, node := range list.Nodes {
		if err := walkScriptNode(node, inBranch, inScript); err != nil {
			return err
		}
	}
	return nil
}

func walkScriptNode(node parse.Node, inBranch bool, inScript *bool) error {
	switch n := node.(type) {
	case *parse.TextNode:
		return scanTextNodeScript(n.Text, inBranch, inScript)
	case *parse.IfNode:
		return walkScriptBranch(n.BranchNode, inScript)
	case *parse.RangeNode:
		return walkScriptBranch(n.BranchNode, inScript)
	case *parse.WithNode:
		return walkScriptBranch(n.BranchNode, inScript)
	case *parse.TemplateNode:
		return errors.New("nested {{template}} invocations are not supported in challenge templates")
	default:
		if *inScript {
			return errors.New("template actions are not permitted inside <script> blocks")
		}
		return nil
	}
}

func walkScriptBranch(b parse.BranchNode, inScript *bool) error {
	if *inScript {
		return errors.New("template actions are not permitted inside <script> blocks")
	}
	if err := walkScriptAST(b.List, true, inScript); err != nil {
		return err
	}
	return walkScriptAST(b.ElseList, true, inScript)
}

func scanTextNodeScript(text []byte, inBranch bool, inScript *bool) error {
	lower := asciiLower(text)
	pos := 0
	for pos < len(lower) {
		if !*inScript {
			rel := bytes.Index(lower[pos:], []byte("<script"))
			if rel < 0 {
				return nil
			}
			if inBranch {
				return errors.New("<script> tags are not permitted inside conditional template branches")
			}
			*inScript = true
			pos += rel + len("<script")
			continue
		}
		endIdx, endLen, err := findScriptEnd(lower[pos:])
		if err != nil {
			return err
		}
		if endIdx < 0 {
			return nil
		}
		*inScript = false
		pos += endIdx + endLen
	}
	return nil
}

// buildScriptCSP returns the page's CSP and its inline scripts.
func buildScriptCSP(outA, outB []byte) (string, [][]byte, error) {
	scriptsA, err := extractScripts(outA)
	if err != nil {
		return "", nil, err
	}
	scriptsB, err := extractScripts(outB)
	if err != nil {
		return "", nil, err
	}
	if len(scriptsA) != len(scriptsB) {
		return "", nil, errors.New("inline <script> count must not depend on per-request template variables")
	}
	if len(scriptsA) == 0 {
		return baseChallengeCSP, nil, nil
	}
	for i := range scriptsA {
		if !bytes.Equal(scriptsA[i], scriptsB[i]) {
			return "", nil, errors.New("inline <script> content must be static (pass VerifyURL/Token/Nonce/Difficulty via HTML data attributes or form inputs)")
		}
	}
	var csp strings.Builder
	csp.WriteString(baseChallengeCSP + "; script-src")
	for _, pin := range scriptPins(scriptsA) {
		csp.WriteString(" " + pin)
	}
	if scriptsUse(scriptsA, "WebAssembly") {
		csp.WriteString(" 'wasm-unsafe-eval'")
	}
	if scriptsUse(scriptsA, "new Worker(") {
		csp.WriteString("; worker-src blob:")
	}
	if scriptsUse(scriptsA, "fetch(") {
		// Same-origin only: the page posts its solution to the verify path it was served with.
		csp.WriteString("; connect-src 'self'")
	}
	return csp.String(), scriptsA, nil
}

// scriptPins returns the distinct CSP SHA-256 sources for scripts, in order.
func scriptPins(scripts [][]byte) []string {
	var pins []string
	for _, script := range scripts {
		sum := sha256.Sum256(script)
		if pin := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !slices.Contains(pins, pin) {
			pins = append(pins, pin)
		}
	}
	return pins
}

// scriptsUse reports whether any script contains call, which widens the CSP for that capability.
func scriptsUse(scripts [][]byte, call string) bool {
	return slices.ContainsFunc(scripts, func(s []byte) bool { return bytes.Contains(s, []byte(call)) })
}

func renderAndCheck(tmpl *template.Template, kind engine.Action, data map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute html/template: %w", err)
	}
	out := buf.Bytes()
	required := []string{data["VerifyURL"].(string), data["Token"].(string)}
	if kind == engine.ActionPoW {
		required = append(required, data["Nonce"].(string), fmt.Sprintf("%d", data["Difficulty"]))
	}
	for _, needle := range required {
		if !bytes.Contains(out, []byte(needle)) {
			return nil, fmt.Errorf("rendered %s template missing required placeholder value", kind)
		}
	}
	return out, nil
}

// asciiLower lowercases ASCII A-Z only so len(out) == len(b) is strictly preserved for multi-byte UTF-8 input.
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// findScriptEnd locates the next HTML5 </script end-tag delimiter and fails closed unless it is exact </script>.
func findScriptEnd(lower []byte) (int, int, error) {
	pos := 0
	for {
		rel := bytes.Index(lower[pos:], []byte("</script"))
		if rel < 0 {
			return -1, 0, nil
		}
		idx := pos + rel
		after := idx + len("</script")
		if after >= len(lower) {
			return -1, 0, errors.New("malformed </script end tag")
		}
		switch lower[after] {
		case '>':
			return idx, len("</script>"), nil
		case '/', ' ', '\t', '\n', '\r', '\f':
			return -1, 0, errors.New("script end tag must be exact </script>")
		default:
			pos = after
		}
	}
}

// extractScripts extracts all plain <script>...</script> blocks and rejects attributed/external or unclosed script tags.
func extractScripts(doc []byte) ([][]byte, error) {
	lower := asciiLower(doc)
	var scripts [][]byte
	pos := 0
	for {
		rel := bytes.Index(lower[pos:], []byte("<script"))
		if rel < 0 {
			return scripts, nil
		}
		start := pos + rel
		afterTag := start + len("<script")
		if afterTag >= len(doc) || doc[afterTag] != '>' {
			return nil, errors.New("only plain inline <script>...</script> tags without attributes are permitted")
		}
		bodyStart := afterTag + 1
		endRel, endLen, err := findScriptEnd(lower[bodyStart:])
		if err != nil {
			return nil, err
		}
		if endRel < 0 {
			return nil, errors.New("unclosed <script> tag")
		}
		body := doc[bodyStart : bodyStart+endRel]
		if bytes.Contains(lower[bodyStart:bodyStart+endRel], []byte("<script")) {
			return nil, errors.New("nested <script> tag is not permitted")
		}
		scripts = append(scripts, body)
		pos = bodyStart + endRel + endLen
	}
}
