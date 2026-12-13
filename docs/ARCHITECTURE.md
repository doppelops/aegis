# Aegis Architecture

> Related: [CONFIG.md](CONFIG.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ENGINEERING.md](ENGINEERING.md)
> Generated references: [config.md](reference/config.md), [openapi.yaml](reference/openapi.yaml), [metrics.md](reference/metrics.md), [cli.md](reference/cli.md)

## 1. Repository and package layout

```text
aegis/
├── cmd/
│   ├── aegis/                  # Pure-Go edge binary: a thin main around aegis/aegiscmd
│   │   └── aegiscmd/           # The whole command (composition root; no UI/TUI deps), importable (§4)
│   └── aegisctl/               # Standalone CLI and live ANSI `top` TUI for /api/v1/*
├── pkg/
│   ├── engine/                 # Embeddable decision engine, core interfaces, and EventBus (stdlib only)
│   ├── plugin/                 # Registry for detectors, outcome recorders and challenge checks (§4)
│   └── ja4/                    # Pure-Go JA4 fingerprinter over stdlib tls.ClientHelloInfo (ADR-0007)
├── internal/
│   ├── apiclient/              # Control API client shared by cmd/aegisctl and internal/tui
│   ├── behavior/               # Sharded GCRA leaky buckets, jti replay tracker, and origin latency backpressure
│   ├── challenge/              # metarefresh and WebWorker pow-sha256 challengers, HS256 TokenCodec, nonce cache
│   ├── config/                 # Strict YAML loader (KnownFields), defaults, validation, secret resolver, schema gen
│   ├── feeds/                  # Lock-free CIDR interval table, inline/file/HTTP feeds, and verified-crawler presets
│   │   └── webbotauth/         # RFC 9421 Ed25519 Web Bot Auth verifier and background JWK directory syncer
│   ├── identity/               # Trusted-proxy IP extraction, path canonicalization, and GeoIP MMDB enrichment
│   ├── integrations/
│   │   └── cloudflare/         # Read-only Cloudflare API client: token and zone checks (ADR-0012)
│   ├── ingress/
│   │   ├── listener/           # PROXY protocol v2 wrapper and direct TLS GetConfigForClient JA4 hook
│   │   ├── proxy/              # Inline reverse proxy handler
│   │   ├── forwardauth/        # auth_request / forwardAuth verifier and signed redirect challenge flow
│   │   └── admin/              # Internal /healthz, /readyz, /metrics, and /api/v1/* Control API
│   ├── policy/                 # Structured YAML + canonical cel-go evaluator, presets, and Anubis importer
│   ├── store/                  # Bounded in-memory StateStore and DecisionProvider
│   │   ├── bbolt/              # Pure-Go embedded bbolt persistence mirrored in memory
│   │   └── redis/              # Zero-dep RESP2 Redis/Valkey HA StateStore with local mirror fallback (ADR-0010)
│   ├── telemetry/              # log/slog setup, bounded-cardinality Prometheus metrics, and metrics doc gen
│   └── tui/                    # Zero-dep ANSI terminal UI for aegisctl top
├── ui/                         # Optional Mantine v7 Web Console and zero-dep Go BFF (ui/server)
├── tests/acceptance/           # Black-box httptest + real StateStore acceptance suite
├── examples/                   # Validated YAML configs and Docker Compose stack
├── deploy/                     # Grafana dashboard JSON and hardened systemd unit
└── docs/                       # Guides, generated references (docs/reference/), and ADRs (docs/adr/)
```

### Enforced dependency direction (`depguard` in CI)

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

1. **`pkg/engine`, `pkg/ja4` and `pkg/plugin` import the Go standard library only** (`pkg/plugin` also uses `pkg/engine`). Neither imports config loaders, CLI flags, HTTP routers, or storage drivers.
2. **Peer adapters do not import one another.** `internal/*` packages communicate through `pkg/engine` contracts, with explicit exceptions for `internal/config`, `internal/telemetry`, and parent-package helpers.
3. **`cmd/aegis` stays headless.** Both `cmd/aegisctl` and the Web Console (`ui/`) are separate processes talking to `/api/v1/*` ([ADR-0006](adr/0006-crypto-agility-pq-readiness-and-admin-auth.md)).

---

## 2. Request and event lifecycle

```mermaid
flowchart LR
    REQ["HTTP Request"] --> ID["Identity Extraction\n(Trusted Proxies / TLS JA4 / MMDB)"]
    ID --> MAN{"Manual Ban\n(StateStore)"}
    MAN -- "Deny" --> OUT["403 / Shadow Log"]
    MAN -- "None" --> SAFE{"Global Safelist\nor Web Bot Auth"}
    SAFE -- "Allow" --> UP["Upstream / 200"]
    SAFE -- "None" --> TOK{"Pass Cookie\n(HS256 + Binding)"}
    TOK -- "Valid & Bound" --> FAST["Check Hard Bans &\nBypass-Pass Bursts"]
    TOK -- "Mismatch / Absent" --> PIPE["Signal Pipeline\n(Feeds -> Auto Bans -> Behavior -> plugins -> Load -> Policy)"]
    FAST -- "Clear" --> UP
    FAST -- "Tripped" --> PIPE
    PIPE --> ACT{"Score / Action Ladder"}
    ACT -- "Allow" --> UP
    ACT -- "MetaRefresh / PoW" --> CHAL["Inline or Redirect\nChallenge (no-store)"]
    ACT -- "Deny" --> OUT
```

- **Hot path:** Reads immutable snapshots through `atomic.Pointer` (CIDR interval tables, compiled CEL policies, routes) and sharded bounded maps (behavioral GCRA buckets). Decision lookups always read from the local in-memory mirror (`MemoryStore`) with zero disk or network I/O, even when backed by `bbolt` or Redis/Valkey.
- **Control plane (async):** A bounded non-blocking `EventBus` sends events (`request.allowed`, `request.denied`, `challenge.issued/solved/failed/abandoned`, `token.binding_mismatch`, `token.replayed`) to `/api/v1/events` (SSE) and external exporters. Under saturation, async events drop and increment `aegis_events_dropped_total` instead of blocking HTTP handlers; behavioral detection counters update inline ([ADR-0001](adr/0001-event-bus-backpressure-and-inline-counters.md)).

---

## 3. Concurrency, memory, and reload invariants

1. **No unbounded maps keyed by client input:** Behavioral buckets, `jti` replay tracking, spent challenge nonces, `StateStore` entries, and the `/api/v1/events` ring buffer all enforce hard caps with deterministic eviction or fail-closed rejection.
2. **Atomic reload with zero dropped connections:** `SIGHUP`, `server.watch_reload`, and `PUT /api/v1/config` stage every reloadable component (routes, policies/CEL, feeds, TLS certs, keys, admin tokens) before swapping any pointer. Any validation or compile error aborts the reload and keeps the active configuration.
3. **Graceful shutdown:** On `SIGTERM` or `SIGINT`, `/readyz` returns `503`, Aegis waits `server.drain_delay`, closes SSE streams, drains in-flight requests up to `server.shutdown_timeout`, flushes queued auto-bans, and closes the `StateStore`.

---

## 4. Building Aegis with plugins

A program can add its own detectors and challenge checks without a copy of Aegis's code, the way Caddy
plugins work: `cmd/aegis` is only a `main` around `aegiscmd.Main`, so another program can be built the
same way with extra packages imported for their `init` side effect.

```go
package main

import (
	"os"

	"github.com/doppelops/aegis/cmd/aegis/aegiscmd"
	_ "example.com/myaegis/probes" // registers its plugins in init
)

func main() { os.Exit(aegiscmd.Main(os.Args[1:], aegiscmd.Build{})) }
```

A plugin package registers with `github.com/doppelops/aegis/pkg/plugin`:

| Register | What it is | Where it runs |
| --- | --- | --- |
| `RegisterSignalProvider` | an `engine.SignalProvider`; if it is also an `engine.OutcomeRecorder` it is wired as both | after Behavior, before Load and Policy, in registration order |
| `RegisterOutcomeRecorder` | an `engine.OutcomeRecorder` | beside Behavior: sees every outcome; any one can report a token replay or refuse a `/verify` |
| `RegisterVerifyCheck` | an `engine.VerifyCheck` | on every accepted challenge answer, after the built-in `challenge.automation` check; a check can seal a value into the challenge (`engine.VerifyCheckPageData`) and get it back at `/verify` |

`engine.RegisterChallengeKind` adds a name `challenge.default_kind` accepts (the program must then serve
that kind itself). `engine.RegisterChallengeStep` adds a code step for the challenge ladder (an
`engine.ChallengeStep`, named by `challenge.step_up.code`): the step only makes a code (answer, optional
decoys, a picture and a recording); Aegis seals keyed hashes of the answers, serves its own page and checks
the answer. An answer matching a decoy is reported as proof of automation (`<step>:proven`), apart from a
wrong answer. The built-in step is `digits`; its building blocks are public in `pkg/codestep` (random
codes, the distorted picture, `DrawLayer` to paint an additional layer of digits, the spoken recording), so a
step of your own can reuse them. Plugins are built once at start-up, kept across reloads, closed at shutdown if they
implement `io.Closer`, and keep their own settings (the Aegis config file does not configure them).
Not yet pluggable: replacing the built-in Challenger, and remote feed sources.
