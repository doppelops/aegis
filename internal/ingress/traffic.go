package ingress

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/doppelops/aegis/pkg/engine"
)

// TrafficClass says what kind of client a request most likely came from. It is a label for people
// reading events and counts, not a decision: nothing in Aegis blocks or allows by it.
type TrafficClass uint8

// The traffic classes, most specific first. A User-Agent can be claimed by anyone, so a class is
// only as good as its claim; verified (see Classify) says the address or signature backed it up.
const (
	ClassUnknown     TrafficClass = iota // no User-Agent, or none we recognise
	ClassBrowser                         // looks like a person's browser
	ClassSignedBot                       // a bot whose HTTP message signature checked out
	ClassAgent                           // any client of a site marked mcp, a2a or agent
	ClassAIAssistant                     // an AI assistant fetching a page because a person asked
	ClassAITraining                      // a crawler collecting content to train AI models
	ClassSearchCrawl                     // a search engine or AI search index crawler
	ClassLinkPreview                     // a chat or social app building a link preview
	ClassScript                          // a command-line tool or HTTP library
	ClassAutomation                      // a scraping framework or headless browser
	ClassBot                             // calls itself a bot, crawler or spider; not one we know
	numTrafficClasses
)

var trafficNames = [numTrafficClasses]string{
	"unknown", "browser", "signed-bot", "agent", "ai-assistant", "ai-training", "search-crawler",
	"link-preview", "script", "automation", "bot",
}

func (c TrafficClass) String() string { return trafficNames[c] }

// TrafficClassNames lists every class name in display order.
func TrafficClassNames() []string { return trafficNames[:] }

// uaClasses are matched against the lowercased User-Agent in this order, so a more specific class wins
// ("claude-user" is an assistant although "claude" also appears in "claudebot").
var uaClasses = []struct {
	class TrafficClass
	subs  [][]byte
}{
	{ClassAIAssistant, subs("chatgpt-user", "claude-user", "claude-web", "perplexity-user", "meta-externalfetcher", "mistralai-user", "duckassistbot", "muse-personalagent")},
	{ClassAITraining, subs("gptbot", "claudebot", "anthropic-ai", "ccbot", "bytespider", "amazonbot", "meta-externalagent", "diffbot", "imagesiftbot", "omgilibot", "petalbot", "cohere-ai", "youbot", "facebookbot")},
	{ClassSearchCrawl, subs("googlebot", "bingbot", "applebot", "oai-searchbot", "claude-searchbot", "perplexitybot", "duckduckbot", "yandexbot", "baiduspider", "seznambot", "meta-webindexer")},
	{ClassLinkPreview, subs("slackbot", "discordbot", "twitterbot", "linkedinbot", "facebookexternalhit", "facebot", "whatsapp", "telegrambot", "bluesky", "mastodon", "hatchfeed")},
	{ClassAutomation, subs("headlesschrome", "scrapy", "puppeteer", "playwright", "phantomjs", "selenium")},
	{ClassScript, subs("curl/", "python-requests", "python-urllib", "python-httpx", "aiohttp", "go-http-client", "libwww-perl", "wget/", "axios/", "node-fetch", "okhttp", "java/", "apache-httpclient")},
	// "bot" alone would catch phone models such as Cubot, so it must end the word.
	{ClassBot, subs("bot/", "bot;", "bot)", "bot ", "bot+", "spider", "crawler", "scraper")},
}

func subs(list ...string) [][]byte {
	out := make([][]byte, len(list))
	for i, s := range list {
		out[i] = []byte(s)
	}
	return out
}

// feedClasses names the class of a built-in crawler feed whose address list matched the request.
var feedClasses = map[string]TrafficClass{
	"googlebot": ClassSearchCrawl, "bingbot": ClassSearchCrawl, "applebot": ClassSearchCrawl,
	"openai-searchbot": ClassSearchCrawl, "perplexitybot": ClassSearchCrawl,
	"openai-chatgpt-user": ClassAIAssistant, "perplexity-user": ClassAIAssistant, "openai-gptbot": ClassAITraining,
}

// maxClassifiedUA bounds how much of a User-Agent is looked at, so the match never allocates.
const maxClassifiedUA = 256

// Classify labels a request. verified is true when something other than the User-Agent backs the label:
// a valid Web Bot Auth signature, a valid Poppy session (an AI assistant acting for a person), or an
// address on a crawler's published list.
func Classify(meta engine.RequestMeta, dec engine.Decision) (class TrafficClass, verified bool) {
	if _, ok := poppyAgent(dec); ok {
		return ClassAIAssistant, true
	}
	for _, a := range dec.Audit {
		for _, t := range a.Tags {
			switch {
			case t == webBotAuthVerified:
				return ClassSignedBot, true // invalid, expired and unknown signatures prove nothing: classify by User-Agent
			case strings.HasPrefix(t, engine.CrawlerVerifiedTagPrefix):
				if c, ok := feedClasses[t[len(engine.CrawlerVerifiedTagPrefix):]]; ok && class == ClassUnknown {
					class, verified = c, true
				}
			}
		}
	}
	switch {
	case verified:
		return class, true
	case engine.ProtocolIsAgent(meta.Protocol):
		return ClassAgent, false
	}
	return classifyUA(meta.UserAgent), false
}

func classifyUA(ua string) TrafficClass {
	if ua == "" {
		return ClassUnknown
	}
	var buf [maxClassifiedUA]byte
	b := buf[:0]
	for i := 0; i < len(ua) && i < maxClassifiedUA; i++ {
		c := ua[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b = append(b, c)
	}
	for _, g := range uaClasses {
		for _, s := range g.subs {
			if bytes.Contains(b, s) {
				return g.class
			}
		}
	}
	if bytes.HasSuffix(b, []byte("bot")) {
		return ClassBot
	}
	if bytes.Contains(b, []byte("mozilla/")) || bytes.Contains(b, []byte("opera/")) {
		return ClassBrowser
	}
	return ClassUnknown
}

// VerifiedCaller names the verified bot behind a request: a Web Bot Auth directory that verified its
// signature, else the agent (its client_id host) whose Poppy session checked out, else a built-in
// crawler whose User-Agent and published address the request matched.
func VerifiedCaller(dec engine.Decision) (string, bool) {
	if host, ok := poppyAgent(dec); ok && !slices.ContainsFunc(dec.Audit, func(a engine.AuditEntry) bool { return slices.Contains(a.Tags, webBotAuthVerified) }) {
		return CleanAgentText(host, AgentCallerLen), true
	}
	var crawler, directory string
	var signed bool
	for _, a := range dec.Audit {
		for _, t := range a.Tags {
			switch {
			case t == webBotAuthVerified:
				signed = true
			case isWebBotAuthDirectory(t):
				if directory == "" {
					directory = t
				}
			case crawler == "" && strings.HasPrefix(t, engine.CrawlerVerifiedTagPrefix):
				crawler = CleanAgentText(t[len(engine.CrawlerVerifiedTagPrefix):], AgentCallerLen)
			}
		}
	}
	if signed { // only a verified signature names a caller; a failed one is not one
		return CleanAgentText(cmp.Or(directory, webBotAuthVerified), AgentCallerLen), true
	}
	return crawler, crawler != ""
}

const webBotAuthVerified = "web_bot_auth:verified"

// poppyAgent is the client_id host of the agent whose Poppy session the built-in poppy provider
// verified: its tags count only in that provider's audit entry, so no other provider can claim one.
func poppyAgent(dec engine.Decision) (string, bool) {
	for _, a := range dec.Audit {
		if a.Provider != "poppy" || !slices.Contains(a.Tags, "poppy:verified") {
			continue
		}
		for _, t := range a.Tags {
			if host, ok := strings.CutPrefix(t, "poppy:client:"); ok && host != "" {
				return host, true
			}
		}
	}
	return "", false
}

// isWebBotAuthDirectory reports whether a tag is "web_bot_auth:<directory name>" rather than one of the
// result labels the verifier sets (verified, invalid, expired, unknown) or the datacenter opt-in.
func isWebBotAuthDirectory(t string) bool {
	name, ok := strings.CutPrefix(t, "web_bot_auth:")
	return ok && name != "" && !slices.Contains([]string{"verified", "invalid", "expired", "unknown", "skip_datacenter"}, name)
}

// trafficCounts counts requests per class since start, without a lock on the request path.
type trafficCounts [numTrafficClasses]struct{ requests, verified atomic.Uint64 }

// TrafficRow is the count for one class in the summary.
type TrafficRow struct {
	Class    string `json:"class"`
	Requests uint64 `json:"requests"`
	Verified uint64 `json:"verified"`
}

// CountTraffic adds one request of a class. A nil monitor ignores it.
func (m *AgentMonitor) CountTraffic(c TrafficClass, verified bool) {
	if m == nil {
		return
	}
	m.traffic[c].requests.Add(1)
	if verified {
		m.traffic[c].verified.Add(1)
	}
}

func (m *AgentMonitor) trafficRows() []TrafficRow {
	rows := make([]TrafficRow, numTrafficClasses)
	for i := range rows {
		rows[i] = TrafficRow{Class: trafficNames[i]}
		if m != nil {
			rows[i].Requests, rows[i].Verified = m.traffic[i].requests.Load(), m.traffic[i].verified.Load()
		}
	}
	return rows
}
