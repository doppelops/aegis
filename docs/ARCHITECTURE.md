# Aegis Architecture

> Related: [CONFIG.md](CONFIG.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ENGINEERING.md](ENGINEERING.md)
> Generated References: [config.md](reference/config.md) · [openapi.yaml](reference/openapi.yaml) · [metrics.md](reference/metrics.md) · [cli.md](reference/cli.md)

## 1. Repository & Package Layout

```text
aegis/
├── cmd/
│   ├── aegis/                  # Minimal pure-Go edge binary (thin composition root; zero UI/TUI deps)
│   └── aegisctl/               # Standalone OSS CLI & live ANSI `top` TUI consuming /api/v1/*
├── pkg/
│   ├── engine/                 # Embeddable decision engine, core interfaces & bounded EventBus (stdlib only)
│   └── ja4/                    # Pure-Go JA4 fingerprinter over stdlib tls.ClientHelloInfo (ADR-0007)
├── internal/
│   ├── apiclient/              # Control API client shared by cmd/aegisctl and internal/tui
│   ├── behavior/               # Sharded GCRA leaky buckets, jti replay tracker & origin latency backpressure
│   ├── challenge/              # metarefresh & WebWorker pow-sha256 challengers, HS256 TokenCodec, nonce cache
│   ├── config/                 # Strict YAML loader (KnownFields), defaults, validation, secret resolver, schema gen
│   ├── exporters/
│   │   ├── crowdsec/           # Outbound CrowdSec LAPI challenge-abuse alert reporter
│   │   └── cloudflare/         # Optional Cloudflare Custom IP List, ASN WAF rule & Under Attack exporter (ADR-0009)
│   ├── feeds/                  # Lock-free CIDR interval table, inline/file/HTTP feeds & verified-crawler presets
│   │   ├── crowdsec/           # Inbound CrowdSec LAPI decision stream poller
│   │   └── webbotauth/         # RFC 9421 Ed25519 Web Bot Auth verifier & background JWK directory syncer
│   ├── identity/               # Trusted-proxy IP extraction, path canonicalization & GeoIP MMDB enrichment
│   ├── ingress/
│   │   ├── listener/           # PROXY protocol v2 wrapper & direct TLS GetConfigForClient JA4 hook
│   │   ├── proxy/              # Inline reverse proxy handler
│   │   ├── forwardauth/        # auth_request / forwardAuth verifier & signed redirect challenge flow
│   │   └── admin/              # Internal /healthz, /readyz, /metrics & frozen /api/v1/* Control API
│   ├── policy/                 # Structured YAML + canonical cel-go evaluator, starter presets & Anubis importer
│   ├── store/                  # Bounded in-memory StateStore & DecisionProvider
│   │   ├── bbolt/              # Pure-Go embedded bbolt persistence mirrored in memory
│   │   └── redis/              # Zero-dep RESP2 Redis/Valkey HA StateStore with local mirror fallback (ADR-0010)
│   ├── telemetry/              # log/slog setup, bounded-cardinality Prometheus metrics & metrics doc gen
│   └── tui/                    # Zero-dep ANSI terminal UI for aegisctl top
├── ui/                         # Optional Mantine v7 companion Web Console + zero-dep Go BFF (ui/server)
├── tests/acceptance/           # Black-box httptest + real StateStore acceptance suite
├── examples/                   # Validated YAML configs & full Docker Compose stack
├── deploy/                     # Grafana dashboard JSON & hardened systemd unit
└── docs/                       # Guides, generated references (docs/reference/) & ADRs (docs/adr/)
```

### Enforced Dependency Direction (`depguard` in CI)

```mermaid
flowchart TD
    CMD["cmd/aegis"] --> ING["internal/ingress/*"]
    CMD --> CFG["internal/config"]
    CMD --> ADP["internal adapters (identity, feeds, exporters, policy, behavior, challenge, store)"]
    ING --> ENG["pkg/engine"]
    ING --> JA4["pkg/ja4 (listener only)"]
    ING --> CFG
    ING --> TEL["internal/telemetry"]
    ADP --> ENG
    ADP --> CFG
    ADP --> TEL
    ENG --> STD["Go Standard Library Only"]
    JA4 --> STD
    UI["ui/ (Mantine + BFF)"] -. "/api/v1/*" .-> ING
    CTL["cmd/aegisctl"] -. "/api/v1/*" .-> ING
```

1. **`pkg/engine` and `pkg/ja4` depend only on the Go standard library.** Neither imports config loaders, CLI flags, HTTP routers, or storage drivers.
2. **Peer adapters never import one another.** `internal/*` packages communicate strictly through `pkg/engine` contracts (with explicit exceptions for `internal/config`, `internal/telemetry`, and parent-package helpers).
3. **`cmd/aegis` stays minimal and headless.** Both `cmd/aegisctl` and the companion Web Console (`ui/`) are completely decoupled clients consuming `/api/v1/*` ([ADR-0006](adr/0006-crypto-agility-pq-readiness-and-admin-auth.md)).

---

## 2. Request & Event Lifecycle

```mermaid
flowchart LR
    REQ["HTTP Request"] --> ID["Identity Extraction\n(Trusted Proxies / TLS JA4 / MMDB)"]
    ID --> MAN{"Manual Ban\n(StateStore)"}
    MAN -- "Deny" --> OUT["403 / Shadow Log"]
    MAN -- "None" --> SAFE{"Global Safelist\nor Web Bot Auth"}
    SAFE -- "Allow" --> UP["Upstream / 200"]
    SAFE -- "None" --> TOK{"Pass Cookie\n(HS256 + Binding)"}
    TOK -- "Valid & Bound" --> FAST["Check Hard Bans &\nBypass-Pass Bursts"]
    TOK -- "Mismatch / Absent" --> PIPE["Signal Pipeline\n(Feeds → Auto Bans → Behavior → Load → Policy)"]
    FAST -- "Clear" --> UP
    FAST -- "Tripped" --> PIPE
    PIPE --> ACT{"Score / Action Ladder"}
    ACT -- "Allow" --> UP
    ACT -- "MetaRefresh / PoW" --> CHAL["Inline or Redirect\nChallenge (no-store)"]
    ACT -- "Deny" --> OUT
```

* **Hot path (lock-free, bounded memory):** Reads immutable snapshots via `atomic.Pointer` (CIDR interval tables, compiled CEL policies, routes) and sharded bounded maps (behavioral GCRA buckets). Hot-path decision lookups hit local in-memory mirrors (`MemoryStore`) with zero disk or network I/O even when backed by `bbolt` or Redis/Valkey.
* **Control plane (async, off hot path):** A bounded non-blocking `EventBus` delivers events (`request.allowed`, `request.denied`, `challenge.issued/solved/failed/abandoned`, `token.binding_mismatch`, `token.replayed`) to `/api/v1/events` (SSE), CrowdSec outbound alerts, and the Cloudflare edge exporter. If saturated under flood, telemetry events drop with `aegis_events_dropped_total` rather than stalling HTTP workers; security-critical behavioral counters update inline ([ADR-0001](adr/0001-event-bus-backpressure-and-inline-counters.md)).

---

## 3. Concurrency, Memory & Reload Invariants

1. **Zero unbounded maps keyed by client input:** Behavioral buckets, `jti` replay tracking, spent challenge nonces, `StateStore` entries, and the `/api/v1/events` ring buffer all enforce hard caps with deterministic eviction or fail-closed rejection.
2. **Atomic reload with zero dropped connections:** `SIGHUP`, `server.watch_reload`, and `PUT /api/v1/config` stage every reloadable component (routes, policies/CEL, feeds, TLS certs, keys, admin tokens) before swapping any pointer. Any validation or compile error aborts the reload and preserves the active configuration.
3. **Graceful shutdown:** On `SIGTERM`/`SIGINT`, `/readyz` flips to `503`, Aegis waits `server.drain_delay`, closes SSE streams, drains in-flight requests up to `server.shutdown_timeout`, flushes queued auto-bans, and closes the `StateStore`.
