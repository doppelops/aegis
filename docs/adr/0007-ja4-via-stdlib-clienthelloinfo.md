# ADR-0007: Native JA4 computation via Go `1.26` `crypto/tls.ClientHelloInfo`

- **Status:** Accepted
- **Related:** [ARCHITECTURE.md](../ARCHITECTURE.md)

## Context

Hand-writing a raw TLS `ClientHello` peek `net.Listener` wrapper requires buffering raw TCP segments up to 16 KiB (for large post-quantum `ClientHello` key shares), maintaining a custom binary TLS wire parser, and fuzzing all framing edge cases.

Go `1.24+` (and Aegis's Go `1.26+` toolchain) exposes every field needed for JA4 on `crypto/tls.ClientHelloInfo` inside `tls.Config.GetConfigForClient`:

- `CipherSuites []uint16`
- `ServerName string`
- `SupportedProtos []string` (ALPN)
- `SupportedVersions []uint16`
- `Extensions []uint16`
- `SignatureSchemes []tls.SignatureScheme` (in wire order)

## Decision

1. **Compute JA4 from `*tls.ClientHelloInfo` in `pkg/ja4` (`ja4.FromClientHello(chi *tls.ClientHelloInfo) string`):**
   - Uses Go stdlib only (`crypto/tls`, `crypto/sha256`, `slices`, `fmt`).
   - Filters GREASE values and computes JA4 `a` (protocol, max non-GREASE version, SNI `d`/`i`, non-GREASE cipher and extension counts, ALPN first/last), `b` (sorted cipher hash), and `c` (sorted extension hash excluding SNI `0x0000` and ALPN `0x0010`, plus original-order signature schemes).
   - Covered by table-driven unit tests against browser, `curl`, and bot `ClientHelloInfo` vectors.
2. **No custom raw TLS peek wrapper:**
   - Wire JA4 into HTTP requests through `tls.Config.GetConfigForClient`, storing the computed fingerprint on connection metadata attached via `http.Server.ConnContext`.
   - Go stdlib `crypto/tls` handles multi-segment TCP framing and post-quantum key shares (`X25519MLKEM768`, `SecP384r1MLKEM1024`).

## Consequences

- **Easier / safer:** Avoids ~400 to 600 lines of custom binary protocol parsing and TCP buffering edge cases, and works with large post-quantum `ClientHello` handshakes out of the box.
- **Harder / trade-offs:** `pkg/ja4` accepts `*tls.ClientHelloInfo` rather than raw TLS record bytes (a raw byte parser is not needed for Aegis's direct-TLS listener).
