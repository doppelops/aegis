# ADR-0003: Startup warning, empty `ja4_header` default, and runtime gauge for weak token binding

- **Status:** Accepted
- **Related:** [CONFIG.md](../CONFIG.md), [THREAT_MODEL.md](../THREAT_MODEL.md)

## Context

Pass tokens bind an `HS256` (HMAC-SHA256) MAC to `binding_hash`, computed from `challenge.token.bind_fields` (default `["ja4", "asn", "ua"]`). Because direct TLS/JA4 and GeoIP ASN MMDB or trusted ASN headers are optional, `bind_fields` skips empty signals.

Two failure modes occur if handled naively:

1. Behind an upstream TLS proxy that does not forward JA4 and without an ASN MMDB or header, both `ja4` and `asn` are empty, degrading binding to `User-Agent` alone without warning.
2. If `identity.ja4_header` defaulted to `"X-JA4"`, a static startup check would assume JA4 is available even when no upstream proxy sends `X-JA4`.

## Decision

1. **Default `identity.ja4_header` to `""`:** Operators configure `ja4_header` explicitly only when an upstream proxy populates it, or terminate TLS directly for native JA4.
2. **Static check on startup and reload:** Inspect `server.tls.enabled`, `identity.ja4_header`, `identity.geoip_asn_mmdb`, `identity.asn_header`, and `challenge.token.bind_fields`. If no network or TLS signal (`ja4`, `asn`, or `ip_prefix`) is configured, log a `WARN` recommending `ip_prefix` fallback and set `aegis_token_binding_weak = 1`.
3. **Runtime counter:** Increment `aegis_token_weak_bindings_total` whenever a minted token contains zero non-empty network or TLS signals, catching upstream proxies that fail to send configured headers.
4. **Fail-closed option:** Support `challenge.token.require_strong_binding` (default `false`); when `true`, startup and reload reject configs that degrade to header-only binding.

## Consequences

- **Easier / safer:** Static misconfiguration and missing upstream proxy headers surface immediately in logs and Prometheus metrics.
- **Harder / trade-offs:** Operators behind a proxy that sends `X-JA4` must set `identity.ja4_header: "X-JA4"` in `aegis.yaml`.
