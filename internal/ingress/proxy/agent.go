package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

// agentPeekLimit is how much of a request body is read to find the JSON-RPC method and tool name.
const agentPeekLimit = 16 << 10

// agentWriter records the status a handler answered with.
type agentWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (a *agentWriter) WriteHeader(code int) {
	if !a.wrote && (code < 100 || code > 199) {
		a.status, a.wrote = code, true
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *agentWriter) Write(p []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	return a.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach Flusher, Hijacker and deadlines (streaming, upgrades).
func (a *agentWriter) Unwrap() http.ResponseWriter { return a.ResponseWriter }

var noAgentDone = func() {}

// observeAgent records agent traffic: requests on mcp, a2a and agent routes, requests for agent
// discovery files on any route, verified bots on any route, and Signature-Agent values on any route.
// It returns the writer to use and a function to call when the request is done (one that does
// nothing when there is nothing to record (an ordinary web request costs a path check and a header lookup).
func (h *Handler) observeAgent(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision, proto string) (http.ResponseWriter, func()) {
	disc, isDisc := ingress.IsAgentDiscoveryPath(meta.Path)
	var sig string
	if v := r.Header.Get("Signature-Agent"); v != "" {
		sig, _ = ingress.ParseSignatureAgent(v)
	}
	name, verified := ingress.VerifiedCaller(dec)
	onAgentRoute := engine.ProtocolIsAgent(proto)
	if !onAgentRoute && !isDisc && sig == "" && !verified {
		return w, noAgentDone
	}
	obs := ingress.AgentObservation{SignatureAgent: sig, Verified: verified, ASN: meta.ASN, ASNOrg: meta.ASNOrg}
	switch {
	case isDisc:
		obs.Protocol, obs.Method, obs.Tool = ingress.AgentProtocolDiscovery, ingress.AgentProtocolDiscovery, disc
	case onAgentRoute:
		obs.Protocol = proto
		obs.Method, obs.Tool = meta.MCPMethod, meta.MCPTool // read before the policy ran, by agentCall
		if obs.Method == "" {
			obs.Method = "(none)"
		}
	}
	switch {
	case verified:
		obs.Caller = name
	case obs.Protocol != "":
		if obs.Caller = ingress.CleanAgentText(meta.UserAgent, ingress.AgentCallerLen); obs.Caller == "" {
			obs.Caller = "(none)"
		}
	}
	aw := &agentWriter{ResponseWriter: w, status: http.StatusOK}
	start := h.clock.Now()
	return aw, func() {
		obs.Status, obs.Duration = aw.status, h.clock.Now().Sub(start)
		h.agents.Observe(obs)
		if obs.Protocol != "" {
			h.metrics.ObserveAgentRequest(obs.Protocol, ingress.AgentMethodLabel(obs.Method), obs.Status)
		}
	}
}

// agentCallWait bounds how long the start of a body may take to arrive when the call is read ahead
// of the policy, so a client that stalls cannot hold the request before it is refused.
const agentCallWait = 2 * time.Second

var sessionSalt = func() []byte { b := make([]byte, 16); _, _ = rand.Read(b); return b }()

// agentCall tells the policy what an agent route request asks for: the protocol, the JSON-RPC method
// and tool, and a salted hash of Mcp-Session-Id (never the raw value). A client that already has a ban
// has no body read at all.
func (h *Handler) agentCall(r *http.Request, meta *engine.RequestMeta, proto string) {
	if !engine.ProtocolIsAgent(proto) {
		return
	}
	meta.Protocol = proto
	if id := r.Header.Get("Mcp-Session-Id"); id != "" && len(id) <= 256 {
		sum := sha256.Sum256(append(slices.Clip(sessionSalt), id...))
		meta.MCPSessionHash = hex.EncodeToString(sum[:8])
	}
	meta.MCPMethod, meta.MCPTool = peekAgentCall(r, h.hasBan(r.Context(), meta))
}

// hasBan reports whether the client's address or prefix is under a stored deny decision.
func (h *Handler) hasBan(ctx context.Context, meta *engine.RequestMeta) bool {
	if h.banStore == nil {
		return false
	}
	denied := func(scope engine.Scope, key string, valid bool) bool {
		d, ok, err := h.banStore.GetDecision(ctx, scope, key)
		return valid && err == nil && ok && d.Action == engine.ActionDeny
	}
	return denied(engine.ScopeIP, meta.ClientIP.Unmap().String(), meta.ClientIP.IsValid()) ||
		denied(engine.ScopePrefix, meta.Prefix.Masked().String(), meta.Prefix.IsValid())
}

// peekAgentCall finds the JSON-RPC method and tool name of an MCP or A2A request. It prefers the
// Mcp-Method and Mcp-Name headers; without them, and unless noBody, it reads the start of a JSON POST
// body (for at most agentCallWait) and puts every byte back, so the upstream still receives the whole
// body. Arguments are never kept.
func peekAgentCall(r *http.Request, noBody bool) (method, tool string) {
	method = ingress.CleanAgentText(r.Header.Get("Mcp-Method"), ingress.AgentNameLen)
	tool = ingress.CleanAgentText(r.Header.Get("Mcp-Name"), ingress.AgentNameLen)
	if method == "" && !noBody && r.Method == http.MethodPost && r.Body != nil && r.Body != http.NoBody && isJSONContent(r.Header.Get("Content-Type")) {
		limiter, _ := r.Body.(interface{ LimitRead(time.Time) })
		if limiter != nil {
			limiter.LimitRead(time.Now().Add(agentCallWait))
		}
		peeked, _ := io.ReadAll(io.LimitReader(r.Body, agentPeekLimit))
		if limiter != nil {
			limiter.LimitRead(time.Time{})
		}
		r.Body = &restoredBody{Reader: io.MultiReader(bytes.NewReader(peeked), r.Body), closer: r.Body}
		method, tool = scanJSONRPC(peeked)
		method, tool = ingress.CleanAgentText(method, ingress.AgentNameLen), ingress.CleanAgentText(tool, ingress.AgentNameLen)
	}
	if method != "tools/call" && method != "prompts/get" {
		tool = ""
	}
	return method, tool
}

func isJSONContent(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/json"
}

// restoredBody replays a peeked prefix and then the rest of the original body.
type restoredBody struct {
	io.Reader
	closer io.Closer
}

func (b *restoredBody) Close() error { return b.closer.Close() }

// maxScanDepth bounds how deep scanJSONRPC follows nested JSON, so 16 KiB of brackets stays small.
const maxScanDepth = 32

// jsonFrame is one open object or array while scanning.
type jsonFrame struct {
	obj, wantKey bool
	key          string
}

// scanJSONRPC reads "method" and "params"."name" from the start of a JSON-RPC object. The input may
// be cut short; whatever was complete before the cut is still returned. Other fields, such as the
// arguments, are walked past and not kept.
func scanJSONRPC(b []byte) (method, name string) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", ""
	}
	stack := []jsonFrame{{obj: true, wantKey: true}}
	for {
		t, err := dec.Token()
		if err != nil {
			return method, name
		}
		d, isDelim := t.(json.Delim)
		opens := isDelim && (d == '{' || d == '[')
		top := &stack[len(stack)-1]
		switch {
		case opens && len(stack) >= maxScanDepth:
			return method, name
		case opens:
			stack = append(stack, jsonFrame{obj: d == '{', wantKey: d == '{'})
			continue
		case isDelim: // a container ended, which finishes a value of its parent
			if stack = stack[:len(stack)-1]; len(stack) == 0 {
				return method, name
			}
			top = &stack[len(stack)-1]
		case top.wantKey: // an object key
			top.key, _ = t.(string)
			top.wantKey = false
			continue
		default: // a plain value
			method, name = pickRPCField(stack, t, method, name)
		}
		top.wantKey = top.obj
	}
}

// pickRPCField returns method and name updated for a value found at the top of stack.
func pickRPCField(stack []jsonFrame, v any, method, name string) (string, string) {
	top, s := stack[len(stack)-1], ""
	if str, ok := v.(string); ok {
		s = str
	}
	switch {
	case s == "" || !top.obj:
	case len(stack) == 1 && top.key == "method":
		method = s
	case len(stack) == 2 && top.key == "name" && stack[0].key == "params":
		name = s
	}
	return method, name
}

const (
	rejectRateLimited = http.StatusTooManyRequests
	rejectForbidden   = http.StatusForbidden
	agentRetryAfter   = "30"
)

// rejectAgent answers an mcp, a2a or agent request that Aegis refuses with JSON, never an HTML page:
// 429 with Retry-After (retryAfter seconds) where a browser would have been challenged or the block
// asked the client to wait, 403 for a block. MCP and A2A get a JSON-RPC 2.0 error body.
func rejectAgent(w http.ResponseWriter, proto string, status int, retryAfter string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store, private")
	var code int
	var msg, short string
	if status == rejectRateLimited {
		h.Set("Retry-After", retryAfter)
		code, msg, short = -32029, "rate limited", "rate_limited"
	} else {
		code, msg, short = -32003, "forbidden", "forbidden"
	}
	w.WriteHeader(status)
	if proto == "agent" {
		_, _ = io.WriteString(w, `{"error":"`+short+`"}`)
		return
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": code, "message": msg}})
	_, _ = w.Write(body)
}
