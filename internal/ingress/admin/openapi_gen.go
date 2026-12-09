//go:build ignore

// Command openapi_gen emits the frozen Aegis Control API v1 OpenAPI 3.1 specification to docs/reference/openapi.yaml.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type m = map[string]any
type s = []any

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
			"/healthz": m{"get": m{"summary": "Liveness probe", "security": s{}, "responses": m{"200": jsonResp("OK", "ProbeStatus")}}},
			"/readyz":  m{"get": m{"summary": "Readiness probe", "security": s{}, "responses": m{"200": jsonResp("Ready", "ProbeStatus"), "503": jsonResp("Draining", "ProbeStatus")}}},
			"/metrics": m{"get": m{"summary": "Prometheus metrics", "security": s{}, "responses": m{"200": m{"description": "Prometheus exposition text", "content": m{"text/plain": m{"schema": m{"type": "string"}}}}}}},
			"/api/v1/capabilities": m{"get": m{"summary": "Discover Control API version, write mode, scopes, and endpoints", "responses": m{"200": jsonResp("Capabilities", "Capabilities"), "401": errResp("Unauthorized"), "403": errResp("Forbidden Host")}}},
			"/api/v1/status":       m{"get": m{"summary": "Runtime readiness, mode, enforcement, routes, and uptime", "responses": m{"200": jsonResp("Status", "Status"), "401": errResp("Unauthorized")}}},
			"/api/v1/decisions": m{
				"get":    m{"summary": "List active decisions", "responses": m{"200": jsonResp("Decision list", "DecisionList"), "401": errResp("Unauthorized")}},
				"post":   m{"summary": "Create or update a scoped decision (requires writable: true)", "requestBody": jsonBody("PutDecisionRequest"), "responses": m{"201": jsonResp("Stored decision", "StoredDecision"), "400": errResp("Invalid decision"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "503": errResp("Store unavailable or full")}},
				"delete": m{"summary": "Remove a scoped decision and drain matching behavioral buckets (requires writable: true)", "parameters": s{m{"name": "scope", "in": "query", "required": true, "schema": m{"type": "string", "enum": s{"ip", "prefix", "asn", "ja4"}}}, m{"name": "key", "in": "query", "required": true, "schema": m{"type": "string"}}}, "responses": m{"204": m{"description": "Deleted"}, "400": errResp("Invalid scope/key"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "503": errResp("Store unavailable")}},
			},
			"/api/v1/config": m{
				"get": m{"summary": "Get redacted active configuration as JSON", "responses": m{"200": m{"description": "Redacted Config JSON", "content": m{"application/json": m{"schema": m{"type": "object"}}}}, "401": errResp("Unauthorized")}},
				"put": m{"summary": "Validate, atomically write, and live-reload aegis.yaml (requires writable: true)", "requestBody": yamlBody(), "responses": m{"200": jsonResp("Applied", "ApplyConfigResponse"), "400": jsonResp("Invalid or reload-incompatible config", "ApplyConfigResponse"), "401": errResp("Unauthorized"), "403": errResp("Writes disabled"), "413": jsonResp("Payload exceeds 256 KiB", "ApplyConfigResponse"), "415": jsonResp("Unsupported Media Type", "ApplyConfigResponse"), "503": jsonResp("Config file unavailable or read-only", "ApplyConfigResponse")}},
			},
			"/api/v1/config/validate": m{"post": m{"summary": "Dry-run validate aegis.yaml without disk I/O or mutation", "requestBody": yamlBody(), "responses": m{"200": jsonResp("Valid", "ValidateConfigResponse"), "400": jsonResp("Invalid config", "ValidateConfigResponse"), "401": errResp("Unauthorized"), "413": jsonResp("Payload exceeds 256 KiB", "ValidateConfigResponse"), "415": jsonResp("Unsupported Media Type", "ValidateConfigResponse"), "503": jsonResp("Validator unavailable or busy", "ValidateConfigResponse")}}},
			"/api/v1/events":          m{"get": m{"summary": "Fetch recent buffered lifecycle events or stream SSE (?stream=1)", "parameters": s{m{"name": "limit", "in": "query", "schema": m{"type": "integer", "minimum": 0}}, m{"name": "stream", "in": "query", "schema": m{"type": "string", "enum": s{"1"}}}}, "responses": m{"200": m{"description": "Recent events JSON or text/event-stream SSE", "content": m{"application/json": m{"schema": m{"type": "object", "required": s{"events"}, "properties": m{"events": m{"type": "array", "items": m{"$ref": "#/components/schemas/Event"}}}}}, "text/event-stream": m{"schema": m{"type": "string"}}}}, "400": errResp("Invalid limit"), "401": errResp("Unauthorized"), "503": errResp("SSE subscriber cap reached")}}},
			"/api/v1/explain":         m{"post": m{"summary": "Dry-run policy and signal evaluation for a synthetic request", "requestBody": jsonBody("ExplainRequest"), "responses": m{"200": jsonResp("Decision trace", "Decision"), "400": errResp("Invalid request"), "401": errResp("Unauthorized"), "503": errResp("Engine unavailable")}}},
		},
		"components": m{
			"securitySchemes": m{
				"bearerAuth": m{"type": "http", "scheme": "bearer"},
				"mutualTLS":  m{"type": "mutualTLS"},
			},
			"schemas": m{
				"Error":                  m{"type": "object", "required": s{"error"}, "properties": m{"error": m{"type": "string"}}},
				"ProbeStatus":            m{"type": "object", "required": s{"status"}, "properties": m{"status": m{"type": "string"}}},
				"Capabilities":           m{"type": "object", "required": s{"api_version", "writable", "config_writable", "scopes", "endpoints"}, "properties": m{"api_version": m{"type": "string", "const": "v1"}, "writable": m{"type": "boolean"}, "config_writable": m{"type": "boolean"}, "scopes": m{"type": "array", "items": m{"type": "string"}}, "endpoints": m{"type": "array", "items": m{"type": "string"}}}},
				"Status":                 m{"type": "object", "required": s{"ready", "mode", "enforcement", "routes", "uptime_seconds"}, "properties": m{"ready": m{"type": "boolean"}, "mode": m{"type": "string"}, "enforcement": m{"type": "string"}, "routes": m{"type": "integer"}, "uptime_seconds": m{"type": "integer"}}},
				"PutDecisionRequest":     m{"type": "object", "required": s{"scope", "key"}, "properties": m{"scope": m{"type": "string", "enum": s{"ip", "prefix", "asn", "ja4"}}, "key": m{"type": "string"}, "action": m{"type": "string", "enum": s{"deny"}}, "reason": m{"type": "string"}, "ttl": m{"type": "string"}}},
				"StoredDecision":         m{"type": "object", "required": s{"scope", "key", "action", "created_at"}, "properties": m{"scope": m{"type": "string"}, "key": m{"type": "string"}, "action": m{"type": "string"}, "reason": m{"type": "string"}, "automated": m{"type": "boolean"}, "created_at": m{"type": "string", "format": "date-time"}, "expires_at": m{"type": "string", "format": "date-time"}}},
				"DecisionList":           m{"type": "object", "required": s{"decisions"}, "properties": m{"decisions": m{"type": "array", "items": m{"$ref": "#/components/schemas/StoredDecision"}}}},
				"ValidateConfigResponse": m{"type": "object", "required": s{"valid"}, "properties": m{"valid": m{"type": "boolean"}, "warnings": m{"type": "array", "items": m{"type": "string"}}, "error": m{"type": "string"}}},
				"ApplyConfigResponse":    m{"type": "object", "required": s{"applied"}, "properties": m{"applied": m{"type": "boolean"}, "warnings": m{"type": "array", "items": m{"type": "string"}}, "error": m{"type": "string"}}},
				"Event":                  m{"type": "object", "required": s{"kind", "timestamp", "score"}, "properties": m{"kind": m{"type": "string"}, "timestamp": m{"type": "string", "format": "date-time"}, "client_ip": m{"type": "string"}, "prefix": m{"type": "string"}, "asn": m{"type": "integer"}, "country": m{"type": "string"}, "ja4": m{"type": "string"}, "route": m{"type": "string"}, "action": m{"type": "string"}, "mode": m{"type": "string"}, "score": m{"type": "integer"}, "reason": m{"type": "string"}, "token_id": m{"type": "string"}}},
				"ExplainRequest":         m{"type": "object", "required": s{"client_ip"}, "properties": m{"client_ip": m{"type": "string"}, "host": m{"type": "string"}, "method": m{"type": "string"}, "path": m{"type": "string"}, "user_agent": m{"type": "string"}, "ja4": m{"type": "string"}, "asn": m{"type": "integer"}, "country": m{"type": "string"}, "route": m{"type": "string"}, "profile": m{"type": "string"}, "headers": m{"type": "object", "additionalProperties": m{"type": "string"}}}},
				"Decision":               m{"type": "object", "required": s{"action", "mode", "score"}, "properties": m{"action": m{"type": "string"}, "mode": m{"type": "string"}, "score": m{"type": "integer"}, "reason": m{"type": "string"}, "difficulty": m{"type": "integer"}, "evaluated_at": m{"type": "string", "format": "date-time"}, "audit": m{"type": s{"array", "null"}, "items": m{"type": "object"}}}},
			},
		},
	}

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
