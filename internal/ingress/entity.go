package ingress

import (
	"bytes"
	"strings"
	"sync/atomic"

	"github.com/doppelops/aegis/pkg/engine"
)

// entityResolvers are the plugin EntityResolvers events consult, set once at start-up.
var entityResolvers atomic.Pointer[[]engine.EntityResolver]

// SetEntityResolvers installs the plugin entity resolvers (aegiscmd passes plugin.Set.Entities).
func SetEntityResolvers(rs []engine.EntityResolver) {
	clean := make([]engine.EntityResolver, 0, len(rs))
	for _, r := range rs {
		if r != nil {
			clean = append(clean, r)
		}
	}
	entityResolvers.Store(&clean)
}

// ResolveEntity names who a request came from, first match wins:
//  1. a verified crawler (its published address), signed bot (Web Bot Auth) or personal agent (a Poppy
//     session that checked out, named by its client_id host): crawler:<name>, agent:<name>;
//  2. a crawler or AI assistant its User-Agent names: crawler:<name>:unverified, agent:<name>:unverified,
//     kept apart from the verified one because anyone can send that User-Agent;
//  3. a plugin EntityResolver (a campaign of many addresses, say);
//  4. the visitor: visitor:<IPv4 address>, or visitor:<IPv6 prefix> so address rotation stays one visitor.
//
// Browsers are never merged by fingerprint here. class and verified are Classify's answer.
func ResolveEntity(meta engine.RequestMeta, dec engine.Decision, class TrafficClass, verified bool) engine.Entity {
	if name, ok := VerifiedCaller(dec); ok && verified {
		name = strings.TrimPrefix(name, "web_bot_auth:")
		return namedEntity(class, strings.ToLower(name), cmpLabel(meta.UserAgent, name), "")
	}
	if slug, label, c, ok := namedBot(meta.UserAgent); ok {
		return namedEntity(c, slug, label+" (not verified)", ":unverified")
	}
	if rs := entityResolvers.Load(); rs != nil {
		for _, r := range *rs {
			if e, ok := r.ResolveEntity(meta, dec); ok {
				if e, ok = cleanEntity(e); ok {
					return e
				}
			}
		}
	}
	return visitorEntity(meta)
}

func namedEntity(c TrafficClass, slug, label, suffix string) engine.Entity {
	kind := engine.EntityCrawler
	if c == ClassAIAssistant || c == ClassSignedBot || c == ClassAgent {
		kind = engine.EntityAgent
	}
	slug = CleanAgentText(slug, engine.MaxEventEntityIDLen-len(kind)-len(suffix)-1)
	return engine.Entity{ID: string(kind) + ":" + slug + suffix, Kind: kind, Label: eventLineN(label, engine.MaxEventEntityLabelLen)}
}

// cmpLabel is the crawler's name as its User-Agent spells it (Applebot, GPTBot), else name.
func cmpLabel(ua, name string) string {
	if _, label, _, ok := namedBot(ua); ok {
		return label
	}
	return name
}

// namedBot finds the first named crawler or assistant token in ua (the uaClasses that name one
// product): its lowercase slug and its spelling in ua.
func namedBot(ua string) (slug, label string, class TrafficClass, ok bool) {
	var buf [maxClassifiedUA]byte
	b := buf[:min(len(ua), maxClassifiedUA)]
	for i := range b {
		c := ua[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	for _, g := range uaClasses {
		if g.class != ClassAIAssistant && g.class != ClassAITraining && g.class != ClassSearchCrawl && g.class != ClassLinkPreview {
			continue
		}
		for _, s := range g.subs {
			if i := bytes.Index(b, s); i >= 0 {
				return string(s), ua[i : i+len(s)], g.class, true
			}
		}
	}
	return "", "", ClassUnknown, false
}

// cleanEntity bounds a plugin's answer and refuses one whose ID does not start with its kind.
func cleanEntity(e engine.Entity) (engine.Entity, bool) {
	name, ok := strings.CutPrefix(e.ID, string(e.Kind)+":")
	if !e.Kind.Valid() || !ok || name == "" || len(e.ID) > engine.MaxEventEntityIDLen {
		return engine.Entity{}, false
	}
	e.ID = eventLineN(e.ID, engine.MaxEventEntityIDLen)
	if e.Label == "" {
		e.Label = name
	}
	e.Label = eventLineN(e.Label, engine.MaxEventEntityLabelLen)
	return e, true
}

// visitorEntity is one client: its IPv4 address, or its IPv6 prefix (as identity grouped it).
func visitorEntity(meta engine.RequestMeta) engine.Entity {
	ip := meta.ClientIP.Unmap()
	var name string
	switch {
	case ip.Is6() && meta.Prefix.IsValid():
		name = meta.Prefix.Masked().String()
	case ip.IsValid():
		name = ip.String()
	default:
		return engine.Entity{}
	}
	return engine.Entity{ID: string(engine.EntityVisitor) + ":" + name, Kind: engine.EntityVisitor, Label: name}
}
