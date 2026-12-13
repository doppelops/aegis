package ingress_test

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

func newCanonicalEvent(meta engine.RequestMeta, tags ...string) engine.Event {
	return ingress.NewEvent(engine.EventRequestAllowed, meta, decisionWithTags(tags...), "")
}

func TestEventKeepsHowTheRequestWasJudgedAndRouted(t *testing.T) {
	meta := engine.RequestMeta{Route: "shop", Profile: "shop-profile", Protocol: "mcp", PassTier: engine.ActionPoW, UserAgent: "Mozilla/5.0"}
	ev := newCanonicalEvent(meta, "feed:datacenter", "crawler_verified:applebot", "feed:datacenter", "web_bot_auth:invalid")
	if ev.Profile != "shop-profile" || ev.Protocol != "mcp" || ev.PassTier != engine.ActionPoW {
		t.Errorf("route fields = %q %q %q", ev.Profile, ev.Protocol, ev.PassTier)
	}
	if !ev.Verified || ev.VerifiedCaller != "applebot" {
		t.Errorf("verified = %v caller %q; want the verified crawler (a failed signature proves nothing)", ev.Verified, ev.VerifiedCaller)
	}
	if want := []string{"feed:datacenter", "crawler_verified:applebot", "web_bot_auth:invalid"}; !reflect.DeepEqual(ev.Tags, want) {
		t.Errorf("tags = %v, want distinct in firing order %v", ev.Tags, want)
	}
	// A route that names no profile or protocol runs the default profile over web; no route says nothing.
	if ev := newCanonicalEvent(engine.RequestMeta{Route: "r"}); ev.Profile != "default" || ev.Protocol != "web" {
		t.Errorf("unnamed profile/protocol = %q/%q, want default/web", ev.Profile, ev.Protocol)
	}
	if ev := newCanonicalEvent(engine.RequestMeta{}); ev.Profile != "" || ev.Protocol != "" || ev.Verified || ev.Tags != nil {
		t.Errorf("a request with no route and no tags = %+v", ev)
	}
}

func TestEventTagsAreBounded(t *testing.T) {
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("feed:list-%d", i%30)) // 30 distinct, some repeated
	}
	many = append(many, "behavior:"+strings.Repeat("x", 200))
	ev := newCanonicalEvent(engine.RequestMeta{}, many...)
	if len(ev.Tags) != engine.MaxEventTags {
		t.Fatalf("%d tags kept, want at most %d", len(ev.Tags), engine.MaxEventTags)
	}
	if ev.Tags[0] != "feed:list-0" || ev.Tags[15] != "feed:list-15" {
		t.Errorf("tags lost their order: %v", ev.Tags)
	}
	long := newCanonicalEvent(engine.RequestMeta{}, "behavior:"+strings.Repeat("x", 200))
	if len(long.Tags) != 1 || len(long.Tags[0]) != engine.MaxEventTagLen {
		t.Errorf("a long tag = %d bytes, want it cut at %d", len(long.Tags[0]), engine.MaxEventTagLen)
	}
}

func TestEventRequestDetailsAreCleaned(t *testing.T) {
	h := http.Header{}
	h.Set("Accept-Language", "en-US,en;q=0.9,fr;q=0.8")
	h.Set("Sec-Fetch-Site", "Cross-Site")
	h.Set("Sec-Fetch-Mode", "navigate")
	meta := engine.RequestMeta{
		Headers: h, HTTPProto: "HTTP/2.0", RequestBytes: 1234, TLSServerName: "app.example.com",
		MCPMethod: "tools/call", MCPTool: "search\x1b[31m_deals\n",
	}
	ev := newCanonicalEvent(meta)
	got := []string{ev.AcceptLanguage, ev.SecFetchSite, ev.SecFetchMode, ev.HTTPProto, ev.TLSSNI, ev.MCPMethod, ev.MCPTool}
	// The language list is cut to its primary tag, and control characters are removed from the MCP call.
	if want := []string{"en-US", "cross-site", "navigate", "HTTP/2.0", "app.example.com", "tools/call", "search[31m_deals"}; !reflect.DeepEqual(got, want) || ev.RequestBytes != 1234 {
		t.Errorf("details = %v (%d bytes), want %v", got, ev.RequestBytes, want)
	}
}

func TestEventAcceptLanguageKeepsOnlyThePrimaryTag(t *testing.T) {
	for in, want := range map[string]string{
		"en-US,en;q=0.9,fr;q=0.8": "en-US",
		"fr-CA":                   "fr-CA",
		"  de ; q=0.5":            "de",
		"*":                       "*",
		"":                        "",
		";q=0.5":                  "",
		"en US":                   "", // not a language tag
		"<script>alert(1)":        "", // anything but a language tag is dropped
		strings.Repeat("a", 40):   "", // too long to be one
	} {
		h := http.Header{}
		h.Set("Accept-Language", in)
		if got := newCanonicalEvent(engine.RequestMeta{Headers: h}).AcceptLanguage; got != want {
			t.Errorf("Accept-Language %q kept as %q, want %q", in, got, want)
		}
	}
}

func TestEventDropsValuesTheStandardsDoNotDefine(t *testing.T) {
	h := http.Header{}
	h.Set("Sec-Fetch-Site", "totally-made-up")
	h.Set("Sec-Fetch-Mode", strings.Repeat("m", 100))
	ev := newCanonicalEvent(engine.RequestMeta{Headers: h, HTTPProto: "HTTP/9.9", RequestBytes: -5})
	if ev.SecFetchSite != "" || ev.SecFetchMode != "" || ev.HTTPProto != "" || ev.RequestBytes != 0 {
		t.Errorf("undefined values must be dropped: %+v", ev)
	}
	long := newCanonicalEvent(engine.RequestMeta{MCPMethod: strings.Repeat("m", 500), MCPTool: strings.Repeat("t", 500), TLSServerName: strings.Repeat("s", 500)})
	if len(long.MCPMethod) != engine.MaxEventMCPLen || len(long.MCPTool) != engine.MaxEventMCPLen || len(long.TLSSNI) != engine.MaxEventSNILen {
		t.Errorf("bounds: method %d tool %d sni %d", len(long.MCPMethod), len(long.MCPTool), len(long.TLSSNI))
	}
}
