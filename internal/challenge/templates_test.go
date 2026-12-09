package challenge_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/pkg/engine"
)

const customPoWHTML = `<!doctype html>
<html><head><title>ExampleApp Check</title></head><body>
<h1>Welcome to ExampleApp</h1>
<form id="aegis-pow" method="POST" action="{{.VerifyURL}}" data-nonce="{{.Nonce}}" data-difficulty="{{.Difficulty}}">
<input type="hidden" name="token" value="{{.Token}}">
<input type="hidden" name="solution" value="">
</form>
<script>"use strict";console.log("custom-pow-ok");</script>
</body></html>`

const customMetaHTML = `<!doctype html>
<html><head><meta http-equiv="refresh" content="1; url={{.VerifyURL}}?token={{.Token}}"><title>ExampleApp Redirect</title></head>
<body><h1>Hold on</h1><a href="{{.VerifyURL}}?token={{.Token}}">Continue</a></body></html>`

func TestCustomTemplatesPartialFullAndReset(t *testing.T) {
	h := newHarness(t, 0, nil)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pow.html"), []byte(customPoWHTML), 0o600); err != nil {
		t.Fatalf("write pow.html: %v", err)
	}

	// Partial override: custom pow.html + built-in metarefresh.html fallback.
	commit, err := h.chal.PrepareTemplates(dir)
	if err != nil {
		t.Fatalf("PrepareTemplates partial: %v", err)
	}
	commit()

	rec, form := h.issue(t, "/flights", strongMeta, powDec)
	body := rec.Body.String()
	if !strings.Contains(body, "Welcome to ExampleApp") {
		t.Fatalf("expected custom pow.html, got:\n%s", body)
	}
	wantSum := sha256.Sum256([]byte(`"use strict";console.log("custom-pow-ok");`))
	wantPin := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(wantSum[:]) + "'"
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, wantPin) || strings.Contains(csp, "worker-src") {
		t.Fatalf("custom non-worker pow CSP = %q, want %q without worker-src", csp, wantPin)
	}
	if _, res := h.verify(http.MethodPost, form, strongMeta); !res.Solved {
		t.Fatalf("verify custom pow = %+v, want solved", res)
	}

	mRec, _ := h.issue(t, "/flights", strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	if !strings.Contains(mRec.Body.String(), "Protected by Aegis") {
		t.Fatalf("expected built-in metarefresh fallback, got:\n%s", mRec.Body.String())
	}

	// Add custom metarefresh.html and reload.
	if err := os.WriteFile(filepath.Join(dir, "metarefresh.html"), []byte(customMetaHTML), 0o600); err != nil {
		t.Fatalf("write metarefresh.html: %v", err)
	}
	commit2, err := h.chal.PrepareTemplates(dir)
	if err != nil {
		t.Fatalf("PrepareTemplates full: %v", err)
	}
	commit2()
	mRec2, _ := h.issue(t, "/flights", strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	if !strings.Contains(mRec2.Body.String(), "ExampleApp Redirect") {
		t.Fatalf("expected custom metarefresh.html, got:\n%s", mRec2.Body.String())
	}

	// Clearing templates_dir ("") atomically restores built-in defaults.
	commitReset, err := h.chal.PrepareTemplates("")
	if err != nil {
		t.Fatalf("PrepareTemplates reset: %v", err)
	}
	commitReset()
	resetRec, _ := h.issue(t, "/flights", strongMeta, powDec)
	if !strings.Contains(resetRec.Body.String(), "Protected by Aegis") {
		t.Fatalf("expected built-in pow after reset, got:\n%s", resetRec.Body.String())
	}
}

func TestCustomTemplatesFailClosedRejections(t *testing.T) {
	h := newHarness(t, 0, nil)
	if _, err := h.chal.PrepareTemplates(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing templates_dir")
	}
	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := h.chal.PrepareTemplates(notDir); err == nil {
		t.Fatal("expected error when templates_dir is a regular file")
	}

	cases := []struct {
		name string
		file string
		body string
	}{
		{"invalid template syntax", "pow.html", `<html>{{.Unclosed</html>`},
		{"unknown template key", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}{{.Typo}}</html>`},
		{"missing nonce placeholder", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Difficulty}}</html>`},
		{"missing difficulty placeholder despite 16px CSS", "pow.html", `<style>div{border-radius:16px;padding:20px}</style><html>{{.VerifyURL}}{{.Token}}{{.Nonce}}</html>`},
		{"missing token placeholder", "metarefresh.html", `<html>{{.VerifyURL}}</html>`},
		{"dynamic interpolation inside script", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script>var n="{{.Nonce}}";</script></html>`},
		{"conditional branch inside script", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script>{{if eq .Difficulty 12}}alert(1);{{end}}void 0;</script></html>`},
		{"script inside conditional branch", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}{{if eq .Difficulty 12}}<script>void 0;</script>{{end}}</html>`},
		{"external script attribute rejected", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script src="https://evil.example/x.js"></script></html>`},
		{"expanding UTF-8 rune cannot bypass attribute check", "pow.html", strings.Repeat("Ⱥ", 32) + `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script src="https://evil.example/x.js"></script></html>`},
		{"script end-tag whitespace variant rejected", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script>void 0;</script ></html>`},
		{"unclosed script tag", "pow.html", `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script>alert(1)</html>`},
		{"invalid utf-8", "pow.html", customPoWHTML + "\xff\xfe"},
		{"nul byte", "pow.html", customPoWHTML + "\x00"},
		{"oversized template", "pow.html", customPoWHTML + strings.Repeat(" ", 300<<10)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.WriteFile(filepath.Join(d, tc.file), []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.file, err)
			}
			if _, err := h.chal.PrepareTemplates(d); err == nil {
				t.Fatalf("PrepareTemplates(%s) succeeded, want fail-closed error", tc.name)
			}
		})
	}
	// Fuzz regression & security cases: Turkish İ, expanding Ⱥ, CRLF normalization, and redirect ServeChallengePage.
}

func TestCustomTemplatesUnicodeCRLFAndRedirect(t *testing.T) {
	h := newHarness(t, 0, nil)
	crlfTpl := strings.ReplaceAll("<!doctype html><html><body><h1>İstanbul Ⱥ</h1>\n"+
		`<form action="{{.VerifyURL}}" data-nonce="{{.Nonce}}" data-difficulty="{{.Difficulty}}"><input name="token" value="{{.Token}}"></form>`+"\n"+
		"<script>\n\"use strict\";\nconsole.log(\"Ⱥ\");\n</script></body></html>", "\n", "\r\n")
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "pow.html"), []byte(crlfTpl), 0o600); err != nil {
		t.Fatalf("write crlf pow.html: %v", err)
	}
	commit, err := h.chal.PrepareTemplates(d)
	if err != nil {
		t.Fatalf("PrepareTemplates unicode+CRLF: %v", err)
	}
	commit()
	rec, _ := h.issue(t, "/tr", strongMeta, powDec)
	if strings.Contains(rec.Body.String(), "\r") {
		t.Fatalf("expected CRLF normalized to LF in rendered output")
	}
	wantSum := sha256.Sum256([]byte("\n\"use strict\";\nconsole.log(\"Ⱥ\");\n"))
	wantPin := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(wantSum[:]) + "'"
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, wantPin) {
		t.Fatalf("unicode+CRLF CSP = %q, want %q", csp, wantPin)
	}
	// Redirect challenge ServeChallengePage must preserve custom script pin + form-action allowlist.
	h.chal.SetRedirectConfig("https://auth.example.com", []string{"app.example.com"})
	rRec := httptest.NewRecorder()
	rReq := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
	rReq.Header.Set("Accept", "text/html")
	m := strongMeta
	m.Method = http.MethodGet
	if st, issued := h.chal.RedirectChallenge(rRec, rReq, m, powDec, "https://app.example.com/deals"); st != http.StatusFound || !issued {
		t.Fatalf("RedirectChallenge = (%d, %v), want (302, true)", st, issued)
	}
	pRec := httptest.NewRecorder()
	pReq := httptest.NewRequest(http.MethodGet, rRec.Header().Get("Location"), nil)
	if st := h.chal.ServeChallengePage(pRec, pReq, m); st != http.StatusOK {
		t.Fatalf("ServeChallengePage = %d, want 200", st)
	}
	pCSP := pRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(pCSP, wantPin) || !strings.Contains(pCSP, "form-action 'self' https://app.example.com") {
		t.Fatalf("ServeChallengePage CSP = %q, want %q + form-action", pCSP, wantPin)
	}
}

func FuzzCompileChallengePage(f *testing.F) {
	f.Add(true, customPoWHTML)
	f.Add(false, customMetaHTML)
	f.Add(true, `<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script>var x="{{.Token}}";</script></html>`)
	f.Add(true, strings.Repeat("Ⱥ", 16)+`<html>{{.VerifyURL}}{{.Token}}{{.Nonce}}{{.Difficulty}}<script>console.log("Ⱥ");</script></html>`)
	f.Add(true, `<html><SCRIPT src="x"></SCRIPT></html>`)
	f.Fuzz(func(t *testing.T, isPoW bool, raw string) {
		kind := engine.ActionMetaRefresh
		if isPoW {
			kind = engine.ActionPoW
		}
		csp, err := challenge.ValidateCustomTemplate(kind, []byte(raw))
		if err != nil {
			return
		}
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("compiled template missing core CSP directives: %q", csp)
		}
		if strings.Contains(csp, "unsafe-eval") {
			t.Fatalf("compiled template CSP must never allow unsafe-eval: %q", csp)
		}
		// Smoke-check no panics on HTTP recorder header write.
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Security-Policy", csp)
	})
}
