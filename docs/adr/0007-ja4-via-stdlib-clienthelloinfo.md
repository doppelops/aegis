# ADR-0007: Native JA4 Computation via Go `1.26` `crypto/tls.ClientHelloInfo`

- **Status:** Accepted
- **Related:** [ARCHITECTURE.md](../ARCHITECTURE.md)

## Context

Earlier drafts planned a custom `net.Listener` wrapper (`internal/ingress/listener`) that buffered raw TCP bytes, looped over multi-segment TLS records up to 16 KB (for large post-quantum `ClientHello` key shares), and ran a hand-written TLS `ClientHello` wire parser in `pkg/ja4` (plus a mandatory `testing.F` fuzz target).

However, Go `1.24+` (and our pinned Go `1.26+` toolchain) exposes **all fields required for JA4** directly on `crypto/tls.ClientHelloInfo` inside `tls.Config.GetConfigForClient`:
- `CipherSuites []uint16`
- `ServerName string`
- `SupportedProtos []string` (ALPN)
- `SupportedVersions []uint16`
- `Extensions []uint16` (exact extension IDs presented in the `ClientHello`)
- `SignatureSchemes []tls.SignatureScheme` (in original wire order)

## Decision

1. **Compute JA4 directly from `*tls.ClientHelloInfo` in `pkg/ja4` (`ja4.FromClientHello(chi *tls.ClientHelloInfo) string`):**
   - Pure Go stdlib only (`crypto/tls`, `crypto/sha256`, `slices`, `fmt`).
   - Filters GREASE values, computes the JA4 `a` (protocol, max non-GREASE version, SNI `d`/`i`, non-GREASE cipher/extension counts, ALPN first/last), `b` (sorted cipher hash), and `c` (sorted extension hash excluding SNI `0x0000`/ALPN `0x0010` + original-order signature schemes).
   - Tested with comprehensive table-driven unit tests against known Chrome/Firefox/curl/bot `ClientHelloInfo` vectors.
2. **Eliminate the custom raw TLS peek `net.Conn` wrapper and raw wire parser:**
   - Wire JA4 into HTTP requests using standard `tls.Config.GetConfigForClient` (recording the computed JA4 on a connection-scoped metadata slot attached via `http.Server.ConnContext`).
   - Go stdlib `crypto/tls` handles multi-segment TCP framing, PQ key shares (`X25519MLKEM768`, `SecP384r1MLKEM1024`), and TLS record fuzzing natively.

## Consequences

- **Easier / Safer:** Removes ~400–600 LOC, eliminates an entire untrusted binary-protocol parser and its TCP framing/buffering edge cases, and works seamlessly with arbitrarily large post-quantum `ClientHello` handshakes.
- **Harder / Trade-offs:** `pkg/ja4` takes `*tls.ClientHelloInfo` rather than raw TLS record bytes (a raw byte parser is unnecessary for Aegis's direct-TLS listener and can be added later only if a non-`crypto/tls` embedder requires it).
