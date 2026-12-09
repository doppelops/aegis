# ADR-0003: Startup Warning, Empty `ja4_header` Default & Runtime Gauge for Weak Token Binding

- **Status:** Accepted
- **Related:** [CONFIG.md](../CONFIG.md), [THREAT_MODEL.md](../THREAT_MODEL.md)

## Context

Pass tokens bind an `HS256` (HMAC-SHA256) MAC to `binding_hash`, computed from `challenge.token.bind_fields` (default `["ja4", "asn", "ua"]`). Because direct TLS/JA4 and GeoIP ASN MMDB / trusted ASN headers are optional, `bind_fields` falls back cleanly when a field is empty.

Two pitfalls arise if handled naively:
1. Behind an upstream TLS proxy that does not forward JA4 and without an ASN MMDB/header, both `ja4` and `asn` are empty, silently degrading binding to `User-Agent` alone.
2. If `identity.ja4_header` defaults to `"X-JA4"`, a static startup check falsely assumes JA4 is available even when no upstream proxy actually sends `X-JA4`.

## Decision

1. **Default `identity.ja4_header` to `""` (empty string):** Operators must explicitly configure `ja4_header` only when their upstream proxy actually populates it (or enable direct TLS for native JA4).
2. **Startup/reload static check:** Inspect `server.tls.enabled`, non-empty `identity.ja4_header`, `identity.geoip_asn_mmdb`, `identity.asn_header`, and `challenge.token.bind_fields`. If no strong network/TLS signal (`ja4`, `asn`, or `ip_prefix`) is configured, log a structured `WARN` recommending `ip_prefix` fallback and set `aegis_token_binding_weak = 1`.
3. **Runtime observation metric:** Also increment `aegis_token_weak_bindings_total` whenever a minted token at runtime actually contains zero non-empty network/TLS signals (catching misconfigured proxies that fail to send `ja4_header` or `asn_header`).
4. **Strict fail-closed toggle:** Support `challenge.token.require_strong_binding` (default `false`); when `true`, startup and reload fail if static config degrades to header-only binding.

## Consequences

- **Easier / Safer:** Both static misconfiguration and silent upstream proxy omissions surface immediately via logs and Prometheus metrics.
- **Harder / Trade-offs:** Operators behind a proxy that *does* send `X-JA4` must explicitly set `identity.ja4_header: "X-JA4"` in `aegis.yaml`.
