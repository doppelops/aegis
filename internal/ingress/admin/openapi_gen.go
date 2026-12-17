//go:build ignore

// Command openapi_gen emits the frozen Aegis Control API v1 OpenAPI 3.1 specification to docs/reference/openapi.yaml.
package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type m = map[string]any
type s = []any

// decisionScopes mirrors engine.Scopes().
var decisionScopes = s{"ip", "prefix", "asn", "ja4", "header_fp", "ua", "country"}

func jsonBody(ref string) m {
	return m{"required": true, "content": m{"application/json": m{"schema": m{"$ref": "#/components/schemas/" + ref}}}}
}

func yamlBody() m {
	return m{"required": true, "content": m{"application/yaml": m{"schema": m{"type": "string", "description": "aegis.yaml document (<= 256 KiB)"}}}}
}

func jsonResp(desc, ref string) m {
	return m{"description": desc, "content": m{"application/json": m{"schema": m{"$ref": "#/components/schemas/" + ref}}}}
}

func errResp(desc string) m { return jsonResp(desc, "Error") }

func main() {
	spec := m{
		"openapi": "3.1.0",
		"info": m{
			"title":       "Aegis Control API",
			"version":     "v1",
			"description": "Frozen v1 internal Control API for Aegis edge bot mitigation. Served over 0660 Unix socket, loopback TCP, or TLS 1.3 mTLS.",
		},
		"security": s{m{"bearerAuth": s{}}, m{"mutualTLS": s{}}},
		"paths": m{
			"/healthz":             m{"get": m{"summary": "Liveness probe", "security": s{}, "responses": m{"200": jsonResp("OK", "ProbeStatus")}}},
			"/readyz":              m{"get": m{"summary": "Readiness probe", "security": s{}, "responses": m{"200": jsonResp("Ready", "ProbeStatus"), "503": jsonResp("Draining", "ProbeStatus")}}},
			"/metrics":             m{"get": m{"summary": "Prometheus metrics", "security": s{}, "responses": m{"200": m{"description": "Prometheus exposition text", "content": m{"text/plain": m{"schema": m{"type": "string"}}}}}}},
			"/api/v1/capabilities": m{"get": m{"summary": "Discover Control API version, write mode, scopes, and endpoints", "responses": m{"200": jsonResp("Capabilities", "Capabilities"), "401": errResp("Unauthorized"), "403": errResp("Forbidden Host")}}},
			"/api/v1/status":       m{"get": m{"summary": "Runtime readiness, mode, enforcement, routes, and uptime", "responses": m{"200": jsonResp("Status", "Status"), "401": errResp("Unauthorized")}}},
			"/api/v1/decisions": m{
				"get":    m{"summary": "List active decisions", "responses": m{"200": jsonResp("Decision list", "DecisionList"), "401": errResp("Unauthorized")}},
				"post":   m{"summary": "Create or update a scoped decision (requires writable: true)", "requestBody": jsonBody("PutDecisionRequest"), "responses": m{"201": jsonResp("Stored decision", "StoredDecision"), "400": errResp("Invalid decision"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "503": errResp("Store unavailable or full")}},
				"delete": m{"summary": "Remove a scoped decision and drain matching behavioral buckets (requires writable: true)", "parameters": s{m{"name": "scope", "in": "query", "required": true, "schema": m{"type": "string", "enum": decisionScopes}}, m{"name": "key", "in": "query", "required": true, "schema": m{"type": "string"}}}, "responses": m{"204": m{"description": "Deleted"}, "400": errResp("Invalid scope/key"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "503": errResp("Store unavailable")}},
			},
			"/api/v1/config": m{
				"get": m{"summary": "Get redacted active configuration as JSON", "responses": m{"200": m{"description": "Redacted Config JSON", "content": m{"application/json": m{"schema": m{"type": "object"}}}}, "401": errResp("Unauthorized")}},
				"put": m{"summary": "Validate, atomically write, and live-reload aegis.yaml (requires writable: true)", "requestBody": yamlBody(), "responses": m{"200": jsonResp("Applied", "ApplyConfigResponse"), "400": jsonResp("Invalid or reload-incompatible config", "ApplyConfigResponse"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "413": jsonResp("Payload exceeds 256 KiB", "ApplyConfigResponse"), "415": jsonResp("Unsupported Media Type", "ApplyConfigResponse"), "503": jsonResp("Config file unavailable or read-only", "ApplyConfigResponse")}},
			},
			"/api/v1/config/validate": m{"post": m{"summary": "Dry-run validate aegis.yaml without disk I/O or mutation", "requestBody": yamlBody(), "responses": m{"200": jsonResp("Valid", "ValidateConfigResponse"), "400": jsonResp("Invalid config", "ValidateConfigResponse"), "401": errResp("Unauthorized"), "413": jsonResp("Payload exceeds 256 KiB", "ValidateConfigResponse"), "415": jsonResp("Unsupported Media Type", "ValidateConfigResponse"), "503": jsonResp("Validator unavailable or busy", "ValidateConfigResponse")}}},
			"/api/v1/events": m{
				"get":  m{"summary": "Recent lifecycle events, a time range from events.history (since, until, kind, host, datacenter, outcome, tag, ip, header_fp, entity, path), or an SSE stream (?stream=1)", "parameters": s{m{"name": "limit", "in": "query", "description": "0 or omitted: all recent events, or 1000 for a filtered query", "schema": m{"type": "integer", "minimum": 0, "maximum": 10000}}, m{"name": "since", "in": "query", "description": "RFC 3339 start (inclusive)", "schema": m{"type": "string", "format": "date-time"}}, m{"name": "until", "in": "query", "description": "RFC 3339 end (exclusive)", "schema": m{"type": "string", "format": "date-time"}}, m{"name": "kind", "in": "query", "description": "Comma-separated event kinds", "schema": m{"type": "string"}}, m{"name": "host", "in": "query", "description": "Domain (case-insensitive)", "schema": m{"type": "string"}}, m{"name": "datacenter", "in": "query", "description": "true: only events from addresses a datacenter list holds", "schema": m{"type": "boolean"}}, m{"name": "outcome", "in": "query", "description": "stopped (enforced blocks and challenges issued: the Overview's web threats stopped), challenged, blocked (enforced denies only), dropped (firewall drops), watched (shadow/observe-only detections) or allowed. Combines with kind (events must match both)", "schema": m{"type": "string", "enum": s{"stopped", "challenged", "blocked", "dropped", "watched", "allowed"}}}, m{"name": "tag", "in": "query", "description": "Signal tag prefix (case-insensitive), e.g. behavior: or feed:datacenter", "schema": m{"type": "string", "maxLength": 64}}, m{"name": "ip", "in": "query", "description": "Client IP address or CIDR prefix (e.g. 203.0.113.10 or 2600:6c67:80::/56)", "schema": m{"type": "string", "maxLength": 64}}, m{"name": "header_fp", "in": "query", "description": "HTTP header-shape fingerprint prefix (case-insensitive)", "schema": m{"type": "string", "maxLength": 64}}, m{"name": "entity", "in": "query", "description": "Who the events came from, as Event entity_id: <kind>:<name> with kind crawler, agent, cluster or visitor (e.g. crawler:applebot, visitor:203.0.113.9, visitor:2001:db8::/56)", "schema": m{"type": "string", "maxLength": 96}}, m{"name": "path", "in": "query", "description": "Request path or prefix starting with / (e.g. /sign-in, /fare-trends/*, or / for exact root)", "schema": m{"type": "string", "maxLength": 256}}, m{"name": "stream", "in": "query", "schema": m{"type": "string", "enum": s{"1"}}}}, "responses": m{"200": m{"description": "Events oldest first (the newest matches when limited), or text/event-stream SSE", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"events"}, "properties": m{"events": m{"type": "array", "items": m{"$ref": "#/components/schemas/Event"}}}}}, "text/event-stream": m{"schema": m{"type": "string"}}}}, "400": errResp("Invalid limit, time, kind, datacenter, outcome, tag, ip, header_fp, entity or path"), "401": errResp("Unauthorized"), "503": errResp("SSE subscriber cap reached or event history unavailable")}},
				"post": m{"summary": "Ingest an external firewall.drop event from a local sidecar (requires writable: true)", "requestBody": jsonBody("IngestEventRequest"), "responses": m{"202": jsonResp("Accepted event", "Event"), "400": errResp("Invalid event"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "503": errResp("Event bus saturated")}},
			},
			"/api/v1/events/summary": m{"get": m{"summary": "What was stopped, how, and from where (default: the last 24 hours; at most 31 days)", "parameters": s{m{"name": "since", "in": "query", "schema": m{"type": "string", "format": "date-time"}}, m{"name": "until", "in": "query", "schema": m{"type": "string", "format": "date-time"}}, m{"name": "host", "in": "query", "description": "Domain (case-insensitive); web traffic only", "schema": m{"type": "string"}}, m{"name": "route", "in": "query", "description": "Site name; web traffic only", "schema": m{"type": "string"}}}, "responses": m{"200": m{"description": "Totals, defense layers, top networks, countries, sites and paths, and a timeline. truncated: more than 50,000 events matched, so breakdowns cover the newest", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"since", "until", "truncated", "web", "router", "methods", "top_asns", "top_countries", "top_hosts", "top_paths", "timeline"}, "properties": m{"since": m{"type": "string", "format": "date-time"}, "until": m{"type": "string", "format": "date-time"}, "truncated": m{"type": "boolean"}, "web": m{"type": "object"}, "router": m{"type": "object"}, "methods": m{"type": "array", "items": m{"type": "object"}}, "top_asns": m{"type": "array", "items": m{"type": "object"}}, "top_countries": m{"type": "array", "items": m{"type": "object"}}, "top_hosts": m{"type": "array", "items": m{"type": "object"}}, "top_paths": m{"type": "array", "items": m{"type": "object"}}, "timeline": m{"type": "array", "items": m{"type": "object"}}}}}}}, "400": errResp("Invalid time range"), "401": errResp("Unauthorized"), "503": errResp("Event history unavailable")}}},
			"/api/v1/events/counts":  m{"get": m{"summary": "Per-minute event counts by kind and domain (default: the last hour; at most 31 days)", "parameters": s{m{"name": "since", "in": "query", "schema": m{"type": "string", "format": "date-time"}}, m{"name": "until", "in": "query", "description": "A partial last minute is included", "schema": m{"type": "string", "format": "date-time"}}, m{"name": "kind", "in": "query", "description": "Comma-separated event kinds", "schema": m{"type": "string"}}, m{"name": "host", "in": "query", "description": "Domain (case-insensitive)", "schema": m{"type": "string"}}}, "responses": m{"200": m{"description": "Counts oldest minute first", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"since", "until", "counts"}, "properties": m{"since": m{"type": "string", "format": "date-time"}, "until": m{"type": "string", "format": "date-time"}, "counts": m{"type": "array", "items": m{"type": "object", "required": s{"minute", "kind", "count"}, "properties": m{"minute": m{"type": "string", "format": "date-time"}, "kind": m{"type": "string"}, "host": m{"type": "string"}, "count": m{"type": "integer"}}}}}}}}}, "400": errResp("Invalid time range or kind"), "401": errResp("Unauthorized"), "503": errResp("Event history unavailable")}}},
			"/api/v1/events/stats":   m{"get": m{"summary": "How much event history is stored, split between web events and ingested logs", "responses": m{"200": m{"description": "Stored history; limits, sizes and times that do not apply are left out", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"backend", "web_events", "ingested_events", "ingested_enabled"}, "properties": m{"backend": m{"type": "string"}, "disk_bytes": m{"type": "integer"}, "web_events": m{"type": "integer"}, "web_max_events": m{"type": "integer", "description": "Shared with ingested events when ingested_max_events is absent"}, "ingested_events": m{"type": "integer"}, "ingested_max_events": m{"type": "integer"}, "ingested_enabled": m{"type": "boolean"}, "oldest_web": m{"type": "string", "format": "date-time"}, "oldest_ingested": m{"type": "string", "format": "date-time"}}}}}}, "401": errResp("Unauthorized"), "503": errResp("Event history unavailable")}}},
			"/api/v1/events/prune":   m{"post": m{"summary": "Delete stored events now (requires writable: true). Cannot be undone.", "requestBody": m{"required": true, "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"scope"}, "properties": m{"scope": m{"type": "string", "enum": s{"ingested", "all"}}, "older_than": m{"type": "string", "description": "A duration such as 24h; omitted: everything"}, "include_counts": m{"type": "boolean", "description": "Also delete the per-minute counts behind the charts"}, "compact": m{"type": "boolean", "description": "Give freed space back to the disk (backends file and sqlite)"}}}}}}, "responses": m{"200": m{"description": "What was deleted. A failed compaction is reported in compact_error; the deletes stand.", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"backend", "deleted_events", "deleted_counts", "bytes_before", "bytes_after", "compacted", "compact_error"}, "properties": m{"backend": m{"type": "string"}, "deleted_events": m{"type": "integer"}, "deleted_counts": m{"type": "integer"}, "bytes_before": m{"type": "integer"}, "bytes_after": m{"type": "integer"}, "compacted": m{"type": "boolean"}, "compact_error": m{"type": "string"}}}}}}, "400": errResp("Invalid scope or older_than"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "409": errResp("Backend cannot delete on demand"), "503": errResp("Event history unavailable")}}},
			"/api/v1/check":          m{"post": m{"summary": "Fetch a route hostname's check address (<path_prefix>/check) from outside and report whether it reaches this Aegis", "requestBody": jsonBody("SiteCheckRequest"), "responses": m{"200": jsonResp("Check result", "SiteCheck"), "400": errResp("Host not listed in any route"), "401": errResp("Unauthorized"), "503": errResp("Another check is running")}}},
			"/api/v1/explain":        m{"post": m{"summary": "Dry-run policy and signal evaluation for a synthetic request", "requestBody": jsonBody("ExplainRequest"), "responses": m{"200": jsonResp("Decision trace", "Decision"), "400": errResp("Invalid request"), "401": errResp("Unauthorized"), "503": errResp("Engine unavailable")}}},
		},
		"components": m{
			"securitySchemes": m{
				"bearerAuth": m{"type": "http", "scheme": "bearer"},
				"mutualTLS":  m{"type": "mutualTLS"},
			},
			"schemas": m{
				"Error":                  m{"type": "object", "required": s{"error"}, "properties": m{"error": m{"type": "string"}}},
				"ProbeStatus":            m{"type": "object", "required": s{"status"}, "properties": m{"status": m{"type": "string"}}},
				"Capabilities":           m{"type": "object", "required": s{"api_version", "writable", "config_writable", "scopes", "endpoints"}, "properties": m{"api_version": m{"type": "string", "const": "v1"}, "writable": m{"type": "boolean"}, "config_writable": m{"type": "boolean"}, "scopes": m{"type": "array", "items": m{"type": "string"}}, "endpoints": m{"type": "array", "items": m{"type": "string"}}, "code_steps": m{"type": "array", "description": "Code steps challenge.step_up.code accepts: digits first, then by id", "items": m{"type": "object", "required": s{"id", "label"}, "properties": m{"id": m{"type": "string"}, "label": m{"type": "string"}, "summary": m{"type": "string"}}}}}},
				"Status":                 m{"type": "object", "required": s{"ready", "mode", "enforcement", "routes", "uptime_seconds", "route_activity", "unmatched"}, "properties": m{"ready": m{"type": "boolean"}, "version": m{"type": "string"}, "commit": m{"type": "string"}, "mode": m{"type": "string"}, "enforcement": m{"type": "string"}, "routes": m{"type": "integer"}, "uptime_seconds": m{"type": "integer"}, "route_activity": m{"type": "array", "items": m{"$ref": "#/components/schemas/RouteStatus"}}, "unmatched": m{"type": "object", "required": s{"requests", "hosts"}, "properties": m{"requests": m{"type": "integer"}, "hosts": m{"type": "array", "items": m{"$ref": "#/components/schemas/UnmatchedHost"}}}}}},
				"RouteStatus":            m{"type": "object", "required": s{"name", "hosts", "mode", "requests"}, "properties": m{"name": m{"type": "string"}, "hosts": m{"type": "array", "items": m{"type": "string"}}, "mode": m{"type": "string", "enum": s{"enforce", "shadow"}}, "requests": m{"type": "integer"}, "last_request_at": m{"type": "string", "format": "date-time"}}},
				"UnmatchedHost":          m{"type": "object", "required": s{"host", "requests", "last_request_at"}, "properties": m{"host": m{"type": "string"}, "requests": m{"type": "integer"}, "last_request_at": m{"type": "string", "format": "date-time"}}},
				"SiteCheckRequest":       m{"type": "object", "required": s{"host"}, "properties": m{"host": m{"type": "string", "description": "A hostname listed in a route's hosts"}}},
				"SiteCheck":              m{"type": "object", "required": s{"host", "route", "url", "behind_aegis", "answered_by_aegis", "this_instance", "problems"}, "properties": m{"host": m{"type": "string"}, "route": m{"type": "string"}, "url": m{"type": "string"}, "behind_aegis": m{"type": "boolean"}, "http_status": m{"type": "integer"}, "answered_by_aegis": m{"type": "boolean"}, "this_instance": m{"type": "boolean"}, "mode": m{"type": "string"}, "problems": m{"type": "array", "items": m{"type": "string"}}, "seen": m{"type": "object", "properties": m{"host": m{"type": "string"}, "route": m{"type": "string"}, "profile": m{"type": "string"}, "peer": m{"type": "string"}, "trusted_peer": m{"type": "boolean"}, "client_ip": m{"type": "string"}, "at": m{"type": "string", "format": "date-time"}}}}},
				"PutDecisionRequest":     m{"type": "object", "required": s{"scope", "key"}, "properties": m{"scope": m{"type": "string", "enum": decisionScopes}, "key": m{"type": "string"}, "action": m{"type": "string", "enum": s{"deny", "pow", "allow"}, "description": "deny (default), pow (challenge) or allow; allow only on ip, prefix, asn or header_fp, and automated decisions deny only"}, "reason": m{"type": "string"}, "ttl": m{"type": "string"}, "automated": m{"type": "boolean"}}},
				"StoredDecision":         m{"type": "object", "required": s{"scope", "key", "action", "created_at"}, "properties": m{"scope": m{"type": "string"}, "key": m{"type": "string"}, "action": m{"type": "string"}, "reason": m{"type": "string"}, "automated": m{"type": "boolean"}, "created_at": m{"type": "string", "format": "date-time"}, "expires_at": m{"type": "string", "format": "date-time"}}},
				"DecisionList":           m{"type": "object", "required": s{"decisions"}, "properties": m{"decisions": m{"type": "array", "items": m{"$ref": "#/components/schemas/StoredDecision"}}}},
				"ValidateConfigResponse": m{"type": "object", "required": s{"valid"}, "properties": m{"valid": m{"type": "boolean"}, "warnings": m{"type": "array", "items": m{"type": "string"}}, "error": m{"type": "string"}}},
				"ApplyConfigResponse":    m{"type": "object", "required": s{"applied"}, "properties": m{"applied": m{"type": "boolean"}, "warnings": m{"type": "array", "items": m{"type": "string"}}, "error": m{"type": "string"}}},
				"Event":                  m{"type": "object", "required": s{"kind", "timestamp", "score"}, "properties": m{"kind": m{"type": "string"}, "timestamp": m{"type": "string", "format": "date-time"}, "client_ip": m{"type": "string"}, "prefix": m{"type": "string"}, "asn": m{"type": "integer"}, "asn_org": m{"type": "string"}, "datacenter": m{"type": "boolean"}, "traffic": m{"type": "string"}, "country": m{"type": "string"}, "ja4": m{"type": "string"}, "header_fp": m{"type": "string", "description": "Optional HTTP header-shape fingerprint populated by a registered enricher"}, "route": m{"type": "string"}, "method": m{"type": "string"}, "path": m{"type": "string"}, "user_agent": m{"type": "string"}, "referer": m{"type": "string"}, "status_code": m{"type": "integer"}, "latency_ms": m{"type": "integer"}, "response_bytes": m{"type": "integer"}, "content_type": m{"type": "string"}, "action": m{"type": "string"}, "mode": m{"type": "string"}, "score": m{"type": "integer"}, "reason": m{"type": "string"}, "token_id": m{"type": "string"}, "profile": m{"type": "string", "description": "Policy profile of the matched route"}, "protocol": m{"type": "string", "description": "Route protocol: web, mcp, a2a or agent"}, "verified": m{"type": "boolean", "description": "The request proved what it is (a crawler's published address or a verified Web Bot Auth signature)"}, "verified_caller": m{"type": "string"}, "tags": m{"type": "array", "items": m{"type": "string"}, "description": "Distinct signal tags that fired, at most 16"}, "pass_tier": m{"type": "string", "description": "Challenge tier a valid pass cookie had already cleared"}, "http_proto": m{"type": "string", "description": "Only when events.record_requests is on, like the fields below it"}, "mcp_method": m{"type": "string"}, "mcp_tool": m{"type": "string"}, "accept_language": m{"type": "string", "description": "Primary language tag only"}, "sec_fetch_site": m{"type": "string"}, "sec_fetch_mode": m{"type": "string"}, "request_bytes": m{"type": "integer"}, "tls_sni": m{"type": "string"}, "entity_id": m{"type": "string", "description": "Who the request came from: <kind>:<name>, e.g. crawler:applebot or visitor:203.0.113.9"}, "entity_kind": m{"type": "string", "enum": s{"crawler", "agent", "cluster", "visitor"}}, "entity_label": m{"type": "string", "description": "A name for people, e.g. Applebot"}}},
				"IngestEventRequest":     m{"type": "object", "required": s{"client_ip"}, "properties": m{"kind": m{"type": "string", "enum": s{"firewall.drop"}}, "client_ip": m{"type": "string"}, "host": m{"type": "string"}, "route": m{"type": "string"}, "reason": m{"type": "string"}, "score": m{"type": "integer"}, "timestamp": m{"type": "string", "format": "date-time"}}},
				"ExplainRequest":         m{"type": "object", "required": s{"client_ip"}, "properties": m{"client_ip": m{"type": "string"}, "host": m{"type": "string"}, "method": m{"type": "string"}, "path": m{"type": "string"}, "user_agent": m{"type": "string"}, "ja4": m{"type": "string"}, "header_fp": m{"type": "string"}, "asn": m{"type": "integer"}, "asn_org": m{"type": "string"}, "country": m{"type": "string"}, "route": m{"type": "string"}, "profile": m{"type": "string"}, "headers": m{"type": "object", "additionalProperties": m{"type": "string"}}}},
				"Decision":               m{"type": "object", "required": s{"action", "mode", "score"}, "properties": m{"action": m{"type": "string"}, "mode": m{"type": "string"}, "score": m{"type": "integer"}, "reason": m{"type": "string"}, "difficulty": m{"type": "integer"}, "evaluated_at": m{"type": "string", "format": "date-time"}, "audit": m{"type": s{"array", "null"}, "items": m{"type": "object"}}}},
			},
		},
	}

	addIntegrationSchemas(spec)
	addDomainSchemas(spec)
	addAgentSchemas(spec)
	addPluginSchemas(spec)

	var buf bytes.Buffer
	buf.WriteString("# Code generated by internal/ingress/admin/openapi_gen.go; DO NOT EDIT.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(spec); err != nil {
		fmt.Fprintf(os.Stderr, "encode openapi: %v\n", err)
		os.Exit(1)
	}
	_ = enc.Close()
	outPath := filepath.Join("..", "..", "..", "docs", "reference", "openapi.yaml")
	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
		os.Exit(1)
	}
}

func ref(name string) m { return m{"$ref": "#/components/schemas/" + name} }

func str() m     { return m{"type": "string"} }
func integer() m { return m{"type": "integer"} }
func boolean() m { return m{"type": "boolean"} }
func ts() m      { return m{"type": "string", "format": "date-time"} }
func strs() m    { return m{"type": "array", "items": str()} }
func counts() m  { return m{"type": "object", "additionalProperties": m{"type": "integer"}} }

// withSync adds the SyncState fields that the Go types embed.
func withSync(props m) m {
	props["last_attempt_at"], props["last_success_at"], props["last_error_at"], props["last_error"], props["ok"] = ts(), ts(), ts(), str(), boolean()
	return props
}

// addDomainSchemas documents GET /api/v1/domains.
func addDomainSchemas(spec m) {
	spec["paths"].(m)["/api/v1/domains"] = m{"get": m{
		"summary": "Every hostname from the sites, the traffic and the Cloudflare settings, grouped by registered domain, each with a status",
		"description": "A domain is a view, not a setting: sites own their hostnames. Traffic comes from event history in [since, until) " +
			"(default the last 7 days); hostnames that reached no site come from memory since start. At most 500 hostnames.",
		"parameters": s{
			m{"name": "since", "in": "query", "description": "RFC 3339 start (default until minus 7 days)", "schema": ts()},
			m{"name": "until", "in": "query", "description": "RFC 3339 end, exclusive (default now); at most 31 days after since", "schema": ts()},
		},
		"responses": m{
			"200": jsonResp("The Domains report", "DomainsReport"), "400": errResp("Invalid time range"),
			"401": errResp("Unauthorized"), "503": errResp("Event history unavailable"),
		},
	}}
	status := m{"type": "string", "enum": s{"unmatched", "catch_all", "not_set_up", "no_traffic", "watch_only", "protected"},
		"description": "unmatched: visits reach no site (404). catch_all: only the catch-all site takes them. not_set_up: named in the " +
			"Cloudflare settings, no site lists it. no_traffic: a site lists it, no visits in the window. watch_only: a watch-only " +
			"site takes it. protected: a site takes it and visits arrive."}
	schemas := spec["components"].(m)["schemas"].(m)
	schemas["DomainsReport"] = m{"type": "object", "required": s{"since", "until", "domains", "truncated"}, "properties": m{
		"since": ts(), "until": ts(), "catch_all": str(), "truncated": integer(),
		"domains": m{"type": "array", "items": m{"type": "object", "required": s{"domain", "status", "cloudflare", "hostnames"}, "properties": m{
			"domain":     m{"type": "string", "description": "Registered domain (Public Suffix List); empty for IP addresses and names without a public suffix"},
			"status":     status,
			"cloudflare": boolean(),
			"hostnames": m{"type": "array", "items": m{"type": "object", "required": s{"host", "status", "requests", "challenged", "blocked"}, "properties": m{
				"host": str(), "site": str(), "status": status, "requests": integer(), "challenged": integer(), "blocked": integer(), "last_seen": ts(),
			}}},
		}}},
	}}
}

// addAgentSchemas documents GET /api/v1/agents/summary.
func addAgentSchemas(spec m) {
	spec["paths"].(m)["/api/v1/agents/summary"] = m{"get": m{
		"summary": "MCP, A2A and agent traffic since start: methods and tools, callers, and Signature-Agent values seen",
		"description": "Memory only, bounded (256 methods, 256 callers, 64 Signature-Agent values; the rest are folded into \"(other)\" " +
			"or dropped), reset on restart. Arguments and session ids are never kept. Signature-Agent values are never fetched. " +
			"Methods and callers are the 50 busiest. trusted: a configured web_bot_auth directory matches the origin.",
		"responses": m{"200": jsonResp("The agents summary", "AgentsSummary"), "401": errResp("Unauthorized")},
	}}
	str, num, flag, when := m{"type": "string"}, m{"type": "integer"}, m{"type": "boolean"}, m{"type": "string", "format": "date-time"}
	rows := func(required s, props m) m {
		return m{"type": "array", "items": m{"type": "object", "required": required, "properties": props}}
	}
	spec["components"].(m)["schemas"].(m)["AgentsSummary"] = m{"type": "object", "required": s{"since", "protocols", "methods", "callers", "signature_agents", "traffic"}, "properties": m{
		"since":     when,
		"protocols": m{"type": "object", "description": "Requests since start: mcp, a2a and agent (by route protocol) and discovery (agent discovery files on any route)", "additionalProperties": num},
		"methods": rows(s{"protocol", "method", "requests", "errors", "denied", "avg_ms", "last_seen"}, m{
			"protocol": str, "method": str, "tool": str, "requests": num, "errors": num, "denied": num, "avg_ms": num, "last_seen": when}),
		"callers": rows(s{"name", "signature_agent", "verified", "asn", "asn_org", "requests", "denied", "last_seen"}, m{
			"name": str, "signature_agent": str, "verified": flag, "asn": num, "asn_org": str, "requests": num, "denied": num, "last_seen": when}),
		"signature_agents": rows(s{"agent", "trusted", "verified", "unverified", "first_seen", "last_seen"}, m{
			"agent": str, "trusted": flag, "verified": num, "unverified": num, "first_seen": when, "last_seen": when}),
		"traffic": rows(s{"class", "requests", "verified"}, m{"class": m{"type": "string", "description": "browser, search-crawler, ai-assistant, ai-training, signed-bot, agent, link-preview, script, automation, bot or unknown"}, "requests": num, "verified": m{"type": "integer", "description": "Of those requests, how many a signature or a published crawler address list backed up"}}),
	}}
}

// addConnectionPaths documents the endpoints that set up Cloudflare and alert webhooks.
// Secrets in their requests are write-only: saved to files only Aegis reads, never returned.
func addConnectionPaths(paths m) {
	str, flag := m{"type": "string"}, m{"type": "boolean"}
	secret := m{"type": "string", "writeOnly": true, "maxLength": 4096}
	responses := func(extra m) m {
		r := m{"200": jsonResp("Saved and applied", "ApplyConfigResponse"), "400": jsonResp("Invalid request or config", "ApplyConfigResponse"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "503": jsonResp("Config or secret file cannot be written", "ApplyConfigResponse")}
		maps.Copy(r, extra)
		return r
	}
	put := func(summary string, required s, properties m) m {
		return m{"put": m{"summary": summary, "requestBody": m{"required": true, "content": m{"application/json": m{"schema": m{"type": "object", "required": required, "additionalProperties": false, "properties": properties}}}}, "responses": responses(nil)}}
	}
	paths["/api/v1/integrations/cloudflare/connection"] = put("Set up the read-only Cloudflare integration (requires writable: true)", s{"enabled"},
		m{"enabled": flag, "api_token": secret, "clear_api_token": flag, "account_id": str})
	paths["/api/v1/integrations/alerts/webhook"] = put("Add or update an alert webhook (requires writable: true). url is required for a new one; leave it out to keep the saved address.", s{"name"},
		m{"name": m{"type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$"}, "url": secret, "format": m{"type": "string", "enum": s{"", "json", "slack", "discord"}}, "triggers": m{"type": "array", "items": str}, "threshold": m{"type": "integer"}, "window": str, "cooldown": str, "allow_insecure_http": flag})
	paths["/api/v1/integrations/alerts/webhook/{name}"] = m{"delete": m{"summary": "Remove an alert webhook and its saved address (requires writable: true)", "parameters": s{m{"name": "name", "in": "path", "required": true, "schema": str}}, "responses": responses(m{"404": jsonResp("No webhook with that name", "ApplyConfigResponse")})}}
}

// addIntegrationSchemas documents GET /api/v1/status integrations, POST /api/v1/integrations/test
// and GET /api/v1/export/cloudflare.
func addIntegrationSchemas(spec m) {
	paths := spec["paths"].(m)
	paths["/api/v1/integrations/test"] = m{"post": m{
		"summary":     "Run a read-only connection test against the Cloudflare API",
		"requestBody": jsonBody("IntegrationTestRequest"),
		"responses": m{
			"200": jsonResp("Test result (ok false when a step failed)", "IntegrationCheck"), "400": errResp("Unknown integration"),
			"401": errResp("Unauthorized"), "503": errResp("Another test is running"),
		},
	}}
	addConnectionPaths(paths)
	paths["/api/v1/export/cloudflare"] = m{"get": m{
		"summary": "Prepare the active bans for the operator to apply to Cloudflare themselves (Aegis never writes to Cloudflare)",
		"parameters": s{
			m{"name": "format", "in": "query", "description": "json (default) or csv (Cloudflare's IP list upload format)", "schema": m{"type": "string", "enum": s{"json", "csv"}}},
			m{"name": "manual_only", "in": "query", "description": "Only operator bans", "schema": m{"type": "boolean"}},
			m{"name": "list_name", "in": "query", "description": "Cloudflare list name for the suggested rule (default aegis_blocklist)", "schema": m{"type": "string", "pattern": "^[a-z0-9_]{1,50}$"}},
		},
		"responses": m{
			"200": m{"description": "The export", "content": m{
				"application/json": m{"schema": ref("CloudflareExport")},
				"text/csv":         m{"schema": m{"type": "string"}},
			}},
			"400": errResp("Invalid format, manual_only or list_name"), "401": errResp("Unauthorized"), "503": errResp("Store unavailable"),
		},
	}}
	schemas := spec["components"].(m)["schemas"].(m)
	schemas["CloudflareExport"] = m{"type": "object", "required": s{"generated_at", "list_name", "items", "rules", "truncated"}, "properties": m{
		"generated_at": ts(), "list_name": str(), "truncated": integer(),
		"items": m{"type": "array", "items": m{"type": "object", "required": s{"ip"}, "properties": m{"ip": str(), "comment": str()}}},
		"asns":  m{"type": "array", "items": integer()},
		"rules": m{"type": "array", "items": m{"type": "object", "required": s{"description", "expression", "action"}, "properties": m{
			"description": str(), "expression": str(), "action": str(),
		}}},
		"skipped": m{"type": "array", "items": m{"type": "object", "required": s{"key", "reason"}, "properties": m{"key": str(), "reason": str()}}},
	}}
	schemas["Status"].(m)["properties"].(m)["integrations"] = ref("IntegrationsStatus")
	schemas["Event"].(m)["properties"].(m)["host"] = str()
	schemas["IntegrationTestRequest"] = m{"type": "object", "required": s{"name"}, "properties": m{"name": m{"type": "string", "enum": s{"cloudflare"}}}}
	schemas["IntegrationCheck"] = m{"type": "object", "required": s{"name", "ok", "steps"}, "properties": m{
		"name": str(), "ok": boolean(),
		"steps": m{"type": "array", "items": m{"type": "object", "required": s{"name", "ok"}, "properties": m{"name": str(), "ok": boolean(), "detail": str()}}},
	}}
	schemas["IntegrationsStatus"] = m{"type": "object", "required": s{"cloudflare"}, "properties": m{
		"cloudflare": m{"type": "object", "required": s{"enabled", "token_set"}, "properties": m{
			"enabled": boolean(), "token_set": boolean(),
			"zones": m{"type": "array", "items": m{"type": "object", "required": s{"zone_id"}, "properties": m{
				"name": str(), "zone_id": str(), "hosts": strs(),
			}}},
		}},
	}}
}

// addPluginSchemas documents the plugin panel endpoints. With no plugins the list is empty.
func addPluginSchemas(spec m) {
	paths := spec["paths"].(m)
	id := m{"name": "id", "in": "path", "required": true, "schema": m{"type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$"}}
	paths["/api/v1/plugins"] = m{"get": m{
		"summary":   "The plugins' Console panels: status, counters, settings and actions, by category (system, protection, integrations), then order, then id",
		"responses": m{"200": m{"description": "Panels (an empty list when no plugin has one)", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"plugins"}, "properties": m{"plugins": m{"type": "array", "items": ref("PluginPanel")}}}}}}, "401": errResp("Unauthorized")},
	}}
	paths["/api/v1/plugins/{id}"] = m{"put": m{
		"summary":     "Change a panel's settings (requires writable: true). Only fields the panel lists as changeable, each checked against its kind.",
		"parameters":  s{id},
		"requestBody": m{"required": true, "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"values"}, "additionalProperties": false, "properties": m{"values": m{"type": "object", "minProperties": 1, "description": "Field key to new value (<= 64 KiB)"}}}}}},
		"responses":   m{"200": jsonResp("The panel after the change", "PluginPanel"), "400": errResp("Invalid value"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled or the panel is read-only"), "404": errResp("No such panel"), "504": errResp("The plugin did not answer in time")},
	}}
	paths["/api/v1/plugins/{id}/actions/{action}"] = m{"post": m{
		"summary":    "Run one of a panel's actions (requires writable: true)",
		"parameters": s{id, m{"name": "action", "in": "path", "required": true, "schema": str()}},
		"responses": m{"200": m{"description": "What the action did", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"ok", "message"}, "properties": m{
			"ok": boolean(), "message": str(), "state": ref("PluginPanel")}}}}},
			"400": errResp("Refused"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "404": errResp("No such panel or action"), "504": errResp("The plugin did not answer in time")},
	}}
	num := m{"type": "integer"}
	spec["components"].(m)["schemas"].(m)["PluginPanel"] = m{"type": "object", "required": s{"id", "title", "category", "order", "status", "metrics", "fields", "actions", "writable"}, "properties": m{
		"id": str(), "title": str(), "summary": str(), "order": num, "badge": str(), "events_tag": str(), "writable": boolean(), "read_only_reason": str(),
		"category": m{"type": "string", "enum": s{"system", "protection", "integrations"}},
		"status":   m{"type": "string", "enum": s{"ok", "observe", "off", "warn", "error"}},
		"metrics":  m{"type": "array", "items": m{"type": "object", "required": s{"label", "value"}, "properties": m{"label": str(), "value": str(), "detail": str(), "events_tag": str(), "secondary": boolean()}}},
		"fields": m{"type": "array", "items": m{"type": "object", "required": s{"key", "label", "kind", "value"}, "properties": m{
			"key": str(), "label": str(), "help": str(), "kind": m{"type": "string", "enum": s{"mode", "bool", "int", "select", "string", "multi_select", "string_list"}},
			"value": m{"description": "mode: off, observe or enforce; bool; int; select: an option value; string; multi_select: a list of option values; string_list: a list of texts"},
			"min":   num, "max": num, "unit": str(), "group": str(), "read_only": boolean(),
			"options": m{"type": "array", "items": m{"type": "object", "required": s{"value", "label"}, "properties": m{"value": str(), "label": str()}}},
		}}},
		"actions": m{"type": "array", "items": m{"type": "object", "required": s{"id", "label"}, "properties": m{"id": str(), "label": str(), "help": str(), "confirm": str()}}},
	}}
}
