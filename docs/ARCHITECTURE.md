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
│   ├── plugin/                 # Registry for detectors, outcome recorders, challenge checks and Console panels (§4)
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

1. **`pkg/engine`, `pkg/ja4`, `pkg/netguard` and `pkg/plugin` import the Go standard library only** (`pkg/plugin` also uses `pkg/engine`). Neither imports config loaders, CLI flags, HTTP routers, or storage drivers.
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
    TOK -- "Mismatch / Absent" --> PIPE["Signal Pipeline\n(Feeds -> Auto Bans -> Behavior -> Load -> plugins -> Policy)"]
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
| `RegisterSignalProvider` | an `engine.SignalProvider`; if it is also an `engine.OutcomeRecorder` it is wired as both | after Behavior and Load (so it sees `load:backpressure`), before Policy, in registration order; its `ExtraBits` asks for a harder proof of work; a deny with `RetryAfter` is answered `429` + `Retry-After`; as an `engine.PostAllowProvider` it also runs after an earlier allow (safelist, Web Bot Auth) and may deny it, never after a deny; as an `engine.PostPolicyProvider` it runs after Policy instead (and before the score is mapped to an action), so it sees the score and `emit_tag` tags rules added, only when no provider or rule allowed or denied the request (a provider implementing both `PostAllowProvider` and `PostPolicyProvider` runs once — after an allow short-circuit, or after Policy when undecided — never after a deny); its post-policy allow is ignored |
| `RegisterOutcomeRecorder` | an `engine.OutcomeRecorder` | beside Behavior: sees every outcome; any one can report a token replay or refuse a `/verify` |
| `RegisterEventWriters` | zero or more named `plugin.EventWriter`s (optionally `plugin.EventHolder`s, which hold events and send them later) | on every event on the bus, in batches, each behind its own bounded queue (sink `plugin-<name>` in the event sink metrics); built before the other plugins, without `Env.Store` |
| `RegisterVerifyCheck` | an `engine.VerifyCheck` | on every accepted challenge answer, after the built-in `challenge.automation` check; a check can seal a value into the challenge (`engine.VerifyCheckPageData`) and get it back at `/verify`, and run its own script on the proof-of-work page (`engine.VerifyCheckScript`: pinned by SHA-256 in the page's CSP per epoch, answers sent back as `data-aegis-check` form inputs); a check that steps up may ask for the code step (`StepTo: engine.StepToCode`) |
| `RegisterRequestEnricher` | an `engine.RequestEnricher` | immediately after identity extraction, before signal providers, policy rules, and challenge verification run; populates derived metadata such as `RequestMeta.HeaderFP` |
| `RegisterDecisionObserver` | an `engine.DecisionObserver` | once at the end of `Engine.Evaluate`, with the request metadata and final `Decision` (read-only); any plugin that implements `engine.DecisionObserver` (a detector, say) is wired as one |
| `RegisterResponseObserver` | an `engine.ResponseObserver` (optionally also `engine.TrailerObserver`) | inline proxy only, when an origin's response arrives and before its headers reach the client; may delete headers meant only for Aegis. A `TrailerObserver` is called once when a streamed body ends and carries trailers; a trailer it deletes is not forwarded. The body is never read or held back. Never called for responses Aegis makes itself (challenge, block, 502) or in forward-auth mode, where the origin answers the client directly. Any plugin that implements `engine.ResponseObserver` is wired as one; with none, the proxy sets no response hook at all |
| `RegisterEntityResolver` | an `engine.EntityResolver` | when an event is built, off the decision path: names the entity behind a request (for example `cluster:<fingerprint>` for a campaign of many addresses) after verified and User-Agent-named crawlers and before the built-in visitor-by-address rule; an answer whose ID does not start with its kind is ignored, and it must never merge ordinary browsers by a shared fingerprint alone |
| `RegisterPanel` | a `plugin.Panel` that is nothing else (a status card, say) | in the Console's Add-ons page (see below) |

`engine.RegisterChallengeKind` adds a name `challenge.default_kind` accepts (the program must then serve
that kind itself). `engine.RegisterChallengeStep` adds a code step for the challenge ladder (an
`engine.ChallengeStep`, named by `challenge.step_up.code`): the step only makes a code (answer, optional
decoys, a picture and a recording); Aegis seals keyed hashes of the answers, serves its own page and checks
the answer. A step that also implements `engine.DescribedStep` (`Label`, `Summary`) is named that way in
the Console: `GET /api/v1/capabilities` lists every step in `code_steps` (`digits` first), and when there
is more than one, Protection > Scoring & challenges offers a "Code challenge style" picker. An answer matching a decoy is reported as proof of automation (`<step>:proven`), apart from a
wrong answer. The built-in step is `digits`; its building blocks are public in `pkg/codestep` (random
codes, the distorted picture, `DrawLayer` to paint an additional layer of digits, the spoken recording, and
for a recording of your own the spoken digit clips, `DigitClips`, and `EncodeWAV`), so a
step of your own can reuse them. A step that also implements `engine.SeededStep` makes its code from a
seed (a keyed hash of the page's nonce under the signing key, never sent to the visitor): its page then
links the recording (`<path_prefix>/verify?audio=<page token>`, CSP `media-src 'self'`) instead of
carrying it. Aegis makes the recording again only when the player asks, with `NewAudio` (no picture),
for the same client while the code is unanswered, within `challenge.pow.verify_rate_limit` and a heavy
slot, and serves it only if its answer matches the page's (keyed hash) and it is a WAV of at most 1 MiB.
Steps without it keep the recording inside the page, as `digits` does. Plugins are built once at start-up, kept across reloads, closed at shutdown if they
implement `io.Closer`, and keep their own settings (the Aegis config file does not configure them).
A plugin that connects out can use `pkg/netguard`, the client Aegis's own outputs use: it refuses
link-local and metadata addresses (and loopback and private networks unless allowed) at dial time, and
never follows redirects. A factory gets `plugin.Env`: a logger, the clock, `Store`, Aegis's decision store, where a ban the
plugin writes (off the request path) is enforced, listed and lifted like any other, and `Reputation`, a
read-only `engine.ReputationReader` over the addresses and networks (ASNs) Aegis noted as bad
(`internal/reputation`, config `reputation`; nil when off).
Any plugin of the kinds above, and any event writer, that also implements `plugin.Panel` gets a card on
the Console's **Add-ons** page (`GET /api/v1/plugins`): its status, counters, settings and buttons,
described by `plugin.PanelState`. A `plugin.PanelWriter` takes changes to the fields it lists
(`PUT /api/v1/plugins/{id}`) and a `plugin.PanelActor` runs the actions it lists
(`POST /api/v1/plugins/{id}/actions/{action}`); both need `server.admin.writable: true` and, in the
Console, the admin role. Aegis lets a change through only for fields the panel's current state lists
as changeable, each checked against its kind (mode `off`/`observe`/`enforce`, bool, whole number within
`min`/`max`, one of a select's options, text up to 1 KiB, and the lists `multi_select` (distinct options)
and `string_list` (up to 256 distinct texts of up to 256 bytes), which reach `Apply` as `[]string`), one change or action at
a time, within 20 s. A field's optional `group` puts it under a heading in its card; `unit` is shown after
a number.
Panel ids must be unique (start-up fails otherwise). With no panels the list is empty and the Console
shows no Add-ons page.
Not yet pluggable: replacing the built-in Challenger, and remote feed sources.
