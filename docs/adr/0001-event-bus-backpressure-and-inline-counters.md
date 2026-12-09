# ADR-0001: Flood-resilient behavioral counters under event-bus saturation

- **Status:** Accepted
- **Related:** [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../THREAT_MODEL.md)

## Context

Aegis uses a non-blocking bounded async event bus so slow downstream consumers (structured logging, SSE streams, external exporters) never stall HTTP worker goroutines. Under saturation, the bus drops incoming events and increments `aegis_events_dropped_total`.

If behavioral leaky-bucket detection relied only on that lossy async queue, a high-volume flood would saturate the queue, drop events, and blind behavioral detection when it is needed most.

## Decision

Separate observability and export telemetry from security-critical detection state:

1. **Telemetry and external exporters stay on the non-blocking async bus.** Dropping audit or export events under extreme flood is acceptable and visible via `aegis_events_dropped_total`.
2. **Hot-path behavioral counters update inline** against sharded, memory-bounded maps (64 shards, `behavior.max_entries` cap, O(1) sampled eviction) rather than waiting on the telemetry queue.
3. **High-signal abuse events (`token.replayed`, `challenge.failed`)** update local behavioral state synchronously in O(1) before best-effort bus publish.

## Consequences

- **Easier / safer:** Floods or slow downstream exporters cannot blind local leaky-bucket detection or bypass replay escalation.
- **Harder / trade-offs:** Inline sharded updates add a small bounded cost on the hot path (one hash and a per-shard lock) that must stay within allocation budgets.
