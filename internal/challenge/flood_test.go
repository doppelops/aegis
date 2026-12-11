package challenge_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

var refreshTokenRe = regexp.MustCompile(`token=([^"&']+)`)

func (h harness) metaRefreshForm(t *testing.T) url.Values {
	t.Helper()
	rec, _ := h.issue(t, "/free", strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	m := refreshTokenRe.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("no token in refresh page:\n%s", rec.Body.String())
	}
	tok, err := url.QueryUnescape(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{"token": {tok}}
}

// A metarefresh challenge costs the sender nothing, so a flood of them must not use up the room that
// keeps solved challenges single-use.
func TestFreeSubmissionsDoNotBlockSolvedOnes(t *testing.T) {
	h := newHarness(t, 2, nil)
	for range 10 {
		form := h.metaRefreshForm(t)
		if _, res := h.verify(http.MethodGet, form, strongMeta); !res.Solved {
			t.Fatalf("metarefresh submission refused: %+v", res)
		}
		if _, res := h.verify(http.MethodGet, form, strongMeta); res.Status != http.StatusForbidden || res.Reason != "replayed" {
			t.Fatalf("replayed metarefresh = %+v, want 403 replayed", res)
		}
	}
	_, solved := h.issue(t, "/work", strongMeta, powDec)
	if _, res := h.verify(http.MethodPost, solved, strongMeta); !res.Solved {
		t.Fatalf("solved challenge after a flood of free ones: %+v", res)
	}
}
