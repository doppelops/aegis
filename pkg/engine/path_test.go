package engine_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestCanonicalizePath(t *testing.T) {
	valid := map[string]string{
		"":              "/",
		"/":             "/",
		"//":            "/",
		"/./":           "/",
		"/./api//items": "/api/items",
		"/api/":         "/api/",
		"/api/.":        "/api/",
		"/a%20b/%41":    "/a b/A",
		"/%2e/api":      "/api",
		"/...":          "/...",
		"/a/..b/c":      "/a/..b/c",
		"/caf%C3%A9":    "/café",
		"/100%25":       "/100%",
		"/a%252ename":   "/a%2ename",
		"/%252e":        "/%2e",
	}
	for in, want := range valid {
		got, err := engine.CanonicalizePath(in)
		if err != nil || got != want {
			t.Errorf("CanonicalizePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	invalid := []string{
		"*", "api", "/..", "/a/../b", "/%2e%2e/admin", "/a/%2E%2E/b", "/.%2e/x", "/%2e./x",
		"/admin;x/users", "/api%3Bjsessionid", "/api/..;/x", "/api/%2e%2e%3b/x", "/a/..;jsessionid=1/b", "/api/.;/x", "/api/;param/x",
		"/foo%00bar", "/foo\x00bar", "/foo%0abar", "/foo\nbar", "/a\\b", "/a%5cb", "/a%5Cb", "/a%2fb", "/a%2Fb", "/a%zz", "/a%2",
		// a second round of decoding would turn these into `..` or a separator
		"/public/%252e%252e/admin", "/public/.%252E/admin", "/public/%252E./admin", "/api%252fadmin", "/api%252Fadmin", "/a%255cb", "/public/..%253B/admin", "/a%253bx", "/a%2500b",
	}
	for _, in := range invalid {
		if got, err := engine.CanonicalizePath(in); !errors.Is(err, engine.ErrInvalidPath) {
			t.Errorf("CanonicalizePath(%q) = %q, %v; want ErrInvalidPath", in, got, err)
		}
	}
}

func FuzzCanonicalizePath(f *testing.F) {
	for _, s := range []string{"/", "/./api//items", "/%2e%2e/admin", "/a%2fb", "/a%5cb", "/foo%00bar", "/a/b/", "/%zz", "*", "/%252e%252e/admin", "/a%252fb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := engine.CanonicalizePath(raw)
		if err != nil {
			if !errors.Is(err, engine.ErrInvalidPath) || got != "" {
				t.Fatalf("unexpected error result %q, %v", got, err)
			}
			return
		}
		assertCanonicalPath(t, raw, got)
	})
}

func assertCanonicalPath(t *testing.T, raw, got string) {
	t.Helper()
	if !strings.HasPrefix(got, "/") || strings.Contains(got, "//") || strings.ContainsAny(got, "\x00\r\n\\;") {
		t.Fatalf("CanonicalizePath(%q) = %q is not canonical", raw, got)
	}
	for seg := range strings.SplitSeq(got[1:], "/") {
		if seg == "." || seg == ".." {
			t.Fatalf("CanonicalizePath(%q) = %q retains dot segment", raw, got)
		}
	}
}
