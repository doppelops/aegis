package ingress

import (
	"slices"
	"strings"
	"unicode"

	"github.com/doppelops/aegis/pkg/engine"
)

// withCanonicalFields adds to an event how the request was judged and routed, and the request details that
// events.record_requests gates (EventBus.Publish drops those when it is off). Everything is bounded and
// cleaned: a request can send any value, so each is only ever shown as text.
func withCanonicalFields(ev engine.Event, meta engine.RequestMeta, dec engine.Decision, verified bool) engine.Event {
	ev.Profile, ev.Protocol = eventRouteName(meta.Profile, meta.Route, "default"), eventRouteName(meta.Protocol, meta.Route, "web")
	ev.Verified, ev.PassTier = verified, meta.PassTier
	if caller, _ := VerifiedCaller(dec); caller != "" {
		ev.VerifiedCaller = eventLineN(caller, engine.MaxEventCallerLen)
	}
	ev.Tags = eventTags(dec)
	ev.HTTPProto = eventHTTPProto(meta.HTTPProto)
	ev.MCPMethod, ev.MCPTool = eventLineN(meta.MCPMethod, engine.MaxEventMCPLen), eventLineN(meta.MCPTool, engine.MaxEventMCPLen)
	if h := meta.Headers; h != nil {
		ev.AcceptLanguage = eventLanguage(h.Get("Accept-Language"))
		ev.SecFetchSite = eventFetchHint(h.Get("Sec-Fetch-Site"), fetchSites)
		ev.SecFetchMode = eventFetchHint(h.Get("Sec-Fetch-Mode"), fetchModes)
	}
	ev.RequestBytes = max(meta.RequestBytes, 0)
	ev.TLSSNI = eventLineN(meta.TLSServerName, engine.MaxEventSNILen)
	return ev
}

// eventRouteName names the route's profile or protocol: "" means the default one, but only for a request
// that matched a route (an event with no route says nothing about either).
func eventRouteName(name, route, def string) string {
	if name == "" && route != "" {
		return def
	}
	if len(name) > engine.MaxEventProfileNameLen { // these come from configuration, so only a bound, no copy
		return eventText(name, engine.MaxEventProfileNameLen)
	}
	return name
}

// eventTags is the distinct signal tags the request fired, in the order they fired, at most MaxEventTags.
// They come from configuration (feed, directory and bucket names), never from request text.
func eventTags(dec engine.Decision) []string {
	var out []string
	for _, a := range dec.Audit {
		for _, t := range a.Tags {
			if t == "" || slices.Contains(out, t) {
				continue
			}
			if len(out) == engine.MaxEventTags {
				return out
			}
			if len(t) > engine.MaxEventTagLen {
				t = eventText(t, engine.MaxEventTagLen)
			}
			out = append(out, t)
		}
	}
	return out
}

// eventHTTPProto keeps only a real protocol version, as the constant itself (no copy of request text).
func eventHTTPProto(p string) string {
	for _, known := range [...]string{"HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"} {
		if p == known {
			return known
		}
	}
	return ""
}

var (
	fetchSites = []string{"cross-site", "same-origin", "same-site", "none"}
	fetchModes = []string{"cors", "navigate", "no-cors", "same-origin", "websocket"}
)

// eventFetchHint keeps a Sec-Fetch-* value only if the Fetch standard defines it.
func eventFetchHint(v string, known []string) string {
	for _, k := range known {
		if strings.EqualFold(v, k) {
			return k
		}
	}
	return ""
}

// eventLanguage keeps only the primary language tag of Accept-Language ("en-US" from "en-US,en;q=0.9,fr"):
// the whole list is a fingerprint of the visitor. Anything that is not a language tag is dropped.
func eventLanguage(v string) string {
	if i := strings.IndexAny(v, ",;"); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(v)
	if v == "" || len(v) > engine.MaxEventLanguageLen {
		return ""
	}
	for _, r := range v {
		if r > unicode.MaxASCII || (!unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '*') {
			return ""
		}
	}
	return strings.Clone(v)
}
