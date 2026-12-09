# ADR-0001: Flood-Resilient Behavioral Counters Under Event-Bus Saturation

- **Status:** Accepted
- **Related:** [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../THREAT_MODEL.md)

## Context

Aegis uses a non-blocking bounded async event bus so slow downstream consumers (structured logging, Prometheus exporters, external LAPI/edge batchers) can never stall HTTP worker goroutines. Under saturation, the bus drops incoming events and increments `aegis_events_dropped_total`.

If behavioral leaky-bucket detection relies exclusively on that same lossy async queue, a high-volume flood will saturate the queue, cause events to be dropped, and blind behavioral detection at the exact moment it is needed most.

## Decision

Separate **observability/export telemetry** from **security-critical detection state**:

1. **Telemetry & external exporters remain on the non-blocking async bus.** Dropping audit logs or export batches under extreme DDoS is acceptable and observable via `aegis_events_dropped_total`.
2. **Hot-path behavioral counters update inline** against sharded, memory-bounded lock-free/fine-grained buckets (fixed shard count, `max_entries` cap, O(1) clock/LRU eviction) rather than waiting on the telemetry queue.
3. **High-signal abuse events (`token.replayed`, `challenge.failed`)** either mutate local behavioral state synchronously in O(1) or flow through a dedicated, prioritized security-event lane isolated from high-volume `origin.status` / `challenge.issued` telemetry.

## Consequences

- **Easier / Safer:** DDoS floods or slow log/LAPI consumers cannot blind local leaky-bucket detection or bypass replay escalation.
- **Harder / Trade-offs:** Inline sharded updates add a tiny bounded cost on the hot path (one hash + per-shard lock or atomic increment), which must stay within the hot-path allocation and latency budgets verified in benchmarks.
