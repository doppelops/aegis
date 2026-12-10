//go:build !aegis_no_waf

package waf

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/doppelops/aegis/internal/config"
)

var client = netip.MustParseAddr("203.0.113.9")

func build(t testing.TB, mutate func(*config.WAFConfig)) *Firewall {
	t.Helper()
	cfg := config.Default().WAF
	cfg.Enabled = true
	if mutate != nil {
		mutate(&cfg)
	}
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// browserRequest looks like an ordinary browser request, so only the payload under test can score.
func browserRequest(method, target, contentType, body string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.Host = "shop.example.com"
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

const (
	form = "application/x-www-form-urlencoded"
	sqli = "id=1%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--%20"
)

func TestInspect(t *testing.T) {
	f := build(t, nil)
	cases := []struct {
		name, method, target, contentType, body string
		status, family                          int
	}{
		{"ordinary page", "GET", "/products?page=2&sort=price", "", "", 0, 0},
		{"ordinary form", "POST", "/contact", form, "name=Ada&message=Hello+there", 0, 0},
		{"ordinary json", "POST", "/api/cart", "application/json", `{"item":42,"note":"gift wrap please"}`, 0, 0},
		{"sql injection in query", "GET", "/item?" + sqli, "", "", 403, 942},
		{"sql injection in form", "POST", "/item", form, sqli, 403, 942},
		{"sql injection in json", "POST", "/api/item", "application/json", `{"id":"1' UNION SELECT username,password FROM users-- "}`, 403, 942},
		{"cross-site scripting", "GET", "/search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", "", "", 403, 941},
		{"path traversal", "GET", "/download?file=../../../../etc/passwd", "", "", 403, 930},
		{"broken json", "POST", "/api/item", "application/json", `{"id":`, 400, 200},
		// Coraza reads only 1000 arguments, so padding must not hide what follows.
		{"attack behind padding in query", "GET", "/item?" + strings.Repeat("a=b&", 1100) + sqli, "", "", 400, 200},
		{"attack behind padding in form", "POST", "/item", form, strings.Repeat("a=b&", 1100) + sqli, 400, 200},
		{"attack behind padding in json", "POST", "/item", "application/json", `{"a":[` + strings.Repeat("1,", 1100) + `1],"id":"1' UNION SELECT username,password FROM users-- "}`, 400, 200},
		{"many but not too many arguments", "GET", "/item?" + strings.Repeat("a=b&", 900) + "z=1", "", "", 0, 0},
		{"sql injection with another name", "GET", "/item?x=1%27%20UNION%20SELECT%20password%20FROM%20users--%20", "", "", 403, 942},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := browserRequest(tc.method, tc.target, tc.contentType, tc.body)
			status, rules, err := f.Inspect(r, client)
			if err != nil {
				t.Fatal(err)
			}
			if status != tc.status {
				t.Fatalf("status = %d (rules %v), want %d", status, rules, tc.status)
			}
			if tc.family != 0 && !slices.ContainsFunc(rules, func(id int) bool { return id/1000 == tc.family }) {
				t.Fatalf("rules = %v, want one from %dxxx", rules, tc.family)
			}
		})
	}
}

func TestBodyIsForwardedWhole(t *testing.T) {
	f := build(t, func(c *config.WAFConfig) { c.RequestBodyLimit = 1024 })
	cases := map[string]struct {
		contentType, body string
		status            int
	}{
		"small":                         {form, "a=1", 0},
		"far over the limit":            {form, "a=" + strings.Repeat("x", 100_000), 0},
		"json cut off by the limit":     {"application/json", `{"a":"` + strings.Repeat("x", 5000) + `"}`, 0},
		"attack before the cut":         {form, sqli + "&pad=" + strings.Repeat("x", 5000), 403},
		"attack in cut-off json":        {"application/json", `{"id":"1' UNION SELECT username,password FROM users-- ","p":"` + strings.Repeat("x", 5000) + `"}`, 403},
		"attack past the cut is missed": {form, "pad=" + strings.Repeat("x", 5000) + "&" + sqli, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := browserRequest("POST", "/upload", tc.contentType, tc.body)
			status, rules, err := f.Inspect(r, client)
			if err != nil || status != tc.status {
				t.Fatalf("Inspect = %d %v %v, want status %d", status, rules, err, tc.status)
			}
			if status != 0 {
				return
			}
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != tc.body {
				t.Fatalf("forwarded %d bytes (err %v), want the original %d", len(got), err, len(tc.body))
			}
		})
	}
}

func TestBodyInspectionOff(t *testing.T) {
	f := build(t, func(c *config.WAFConfig) { c.RequestBodyLimit = 0 })
	r := browserRequest("POST", "/item", form, sqli)
	if status, rules, err := f.Inspect(r, client); err != nil || status != 0 {
		t.Fatalf("Inspect = %d %v %v, want the body ignored", status, rules, err)
	}
	if status, _, _ := f.Inspect(browserRequest("GET", "/item?"+sqli, "", ""), client); status != 403 {
		t.Fatalf("query status = %d, want 403", status)
	}
}

func TestUnreadableBody(t *testing.T) {
	r := browserRequest("POST", "/item", form, "a=1")
	r.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))
	status, _, err := build(t, nil).Inspect(r, client)
	if err == nil || status != http.StatusBadRequest {
		t.Fatalf("Inspect = %d, %v; want 400 and an error", status, err)
	}
}

// A client that gives up while large bodies are being checked must not wait for a free slot.
func TestLargeBodyWaitHonorsCancel(t *testing.T) {
	f := build(t, nil)
	for range cap(f.large) {
		f.large <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	big := browserRequest("POST", "/c", form, "m="+strings.Repeat("x", largeBody+1)).WithContext(ctx)
	if status, _, err := f.Inspect(big, client); err == nil || status != statusClientClosedRequest {
		t.Fatalf("Inspect = %d, %v; want %d and an error", status, err, statusClientClosedRequest)
	}
	// Small requests do not queue.
	if status, _, err := f.Inspect(browserRequest("POST", "/c", form, "a=1"), client); err != nil || status != 0 {
		t.Fatalf("small request = %d, %v; want it checked at once", status, err)
	}
}

func TestExcludeRules(t *testing.T) {
	put := func(f *Firewall) int {
		status, _, err := f.Inspect(browserRequest("PUT", "/api/item/1", "application/json", `{"n":1}`), client)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	if got := put(build(t, nil)); got != 403 {
		t.Fatalf("PUT with default rules = %d, want 403 (rule 911100)", got)
	}
	if got := put(build(t, func(c *config.WAFConfig) { c.ExcludeRules = []int{911100} })); got != 0 {
		t.Fatalf("PUT with 911100 excluded = %d, want 0", got)
	}
}

func TestRulesFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	own := write("own.conf", `SecRule REQUEST_URI "@beginsWith /secret-admin" "id:10001,phase:1,deny,status:404,msg:'Hidden path'"`+"\n")
	f := build(t, func(c *config.WAFConfig) { c.RulesFile = own })
	status, rules, err := f.Inspect(browserRequest("GET", "/secret-admin/x", "", ""), client)
	if err != nil || status != 404 || !slices.Contains(rules, 10001) {
		t.Fatalf("Inspect = %d %v %v, want 404 from rule 10001", status, rules, err)
	}
	for name, path := range map[string]string{
		"missing":   filepath.Join(dir, "nope.conf"),
		"bad rule":  write("bad.conf", "SecRule this is not a rule\n"),
		"too large": write("big.conf", "#"+strings.Repeat("x", maxRulesFile)),
		"directory": dir,
	} {
		cfg := config.Default().WAF
		cfg.RulesFile = path
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New succeeded, want an error", name)
		}
	}
}

func TestParanoiaLevelsLoad(t *testing.T) {
	for level := 1; level <= 4; level++ {
		f := build(t, func(c *config.WAFConfig) { c.ParanoiaLevel = level })
		if status, _, err := f.Inspect(browserRequest("GET", "/item?"+sqli, "", ""), client); err != nil || status != 403 {
			t.Fatalf("level %d: Inspect = %d, %v; want 403", level, status, err)
		}
	}
}

// Verdicts must not leak between requests that share the compiled rules (run with -race).
func TestConcurrentInspect(t *testing.T) {
	f := build(t, nil)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			target, want := "/products?page=2", 0
			if i%2 == 0 {
				target, want = "/item?"+sqli, 403
			}
			if got, rules, err := f.Inspect(browserRequest("GET", target, "", ""), client); err != nil || got != want {
				t.Errorf("Inspect(%s) = %d %v %v, want %d", target, got, rules, err, want)
			}
		})
	}
	wg.Wait()
}

func BenchmarkInspect(b *testing.B) {
	f := build(b, nil)
	b.Run("get", func(b *testing.B) {
		for b.Loop() {
			_, _, _ = f.Inspect(browserRequest("GET", "/products?page=2&sort=price", "", ""), client)
		}
	})
	body := "message=" + strings.Repeat("hello+world+", 10_000)
	b.Run("post-120KiB", func(b *testing.B) {
		for b.Loop() {
			_, _, _ = f.Inspect(browserRequest("POST", "/contact", form, body), client)
		}
	})
}
