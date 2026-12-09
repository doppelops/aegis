# ADR-0006: Crypto-Agility, PQ Readiness, `HS256` Pass Tokens & Machine-Only `/api/v1/*` Auth

- **Status:** Accepted
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [CONFIG.md](../CONFIG.md), [ADR-0007](0007-ja4-via-stdlib-clienthelloinfo.md)

## Context

Three architectural realities shape Aegis's cryptography and control-plane design:

1. **Unnecessary asymmetric crypto on `aegis_pass` cookies:** Because Aegis is both issuer and verifier (including across HA replicas sharing `keys.json`) and no external verifier exists, asymmetric signatures add ECC exposure, ~40 µs hot-path latency, and larger cookies for no benefit.
2. **Evolving TLS / PQC landscape (Go `1.26+`):**
   - Go `1.26` stdlib `crypto/tls` enables hybrid post-quantum key exchange (`X25519MLKEM768` by default, plus `SecP384r1MLKEM1024`) via stdlib `crypto/mlkem`.
   - CA/Browser Forum Ballot SC-081v3 cuts public TLS certificate lifetimes to 100 days, and Chrome Root Program policy phases out trust in P-256 CA keys in favor of CNSA 1.0 algorithms (`P-384` / `RSA-3072+`). *(Note: `P-384` provides greater classical margin and CNSA 1.0 alignment—it is not quantum-resistant; true post-quantum signatures require `ML-DSA` / `SLH-DSA`.)*
3. **Minimal core binary with decoupled CLI/TUI & Web Console:** `cmd/aegis` must stay small and focused—zero embedded Web UI assets, zero TUI library dependencies, and zero human login/session/RBAC database—while serving a clean machine Control API consumed by `cmd/aegisctl` and the companion Web Console (`ui/`).

## Decision

1. **`aegis_pass` cookies default to `HMAC-SHA256` (`alg: "HS256"` + `kid` + `jti`, 256-bit symmetric key):**
   - Uses Go stdlib `crypto/hmac` + `crypto/sha256` with 256-bit keys in `keys.json` (dual-key rotation via `kid`).
   - Eliminates ECC from the hot path, retains 128-bit post-quantum security, verifies in `< 2 µs`, and shrinks cookies to a 32-byte MAC.
   - Includes a random `jti` token ID to distinguish benign single-user binding changes (Wi-Fi→cellular ASN shift, browser auto-update → discard & re-challenge) from true multi-binding solve-farm replay (`≥ 3` distinct bindings for the same `jti` within a window → `token.replayed`).
   - Keeps `alg` + `kid` in the token envelope and `keys.json` for crypto-agility.
2. **TLS defaults:**
   - Pin Go `1.26+` and rely on stdlib `crypto/tls` hybrid PQ key exchange (`X25519MLKEM768` / `SecP384r1MLKEM1024`).
   - Recommend `P-384` for private mTLS and future ACME key generation, adopting `ML-DSA` once supported by Go stdlib `crypto/x509`/`crypto/tls` and CAs.
3. **Asymmetric signatures only where public-key verification is required:**
   - Web Bot Auth (RFC 9421) uses stdlib `crypto/ed25519` with explicit `alg` + `kid` key directory envelopes.
4. **Minimal `aegis` binary + machine-only `/api/v1/*` auth:**
   - Core `cmd/aegis` ships zero embedded Web UI or TUI dependencies.
   - CLI & live TUI ship as a separate binary (`cmd/aegisctl`); the companion Web Console (`ui/`) runs as a separate container/process behind its own Backend-for-Frontend (BFF) consuming `/api/v1/*`.
   - `/api/v1/*` uses machine auth only:
     - Unix domain socket (`0660`) or loopback TCP (`127.0.0.1` / `[::1]`) with a 256-bit Bearer token (SHA-256 digest compare via `crypto/subtle.ConstantTimeCompare`, mandatory for writes).
     - Non-loopback TCP requires stdlib `crypto/tls` **TLS 1.3 mTLS** (`mtls_client_ca_file` + `tls_cert_file` + `tls_key_file`) — cleartext non-loopback TCP fails closed at startup so bearer tokens never traverse untrusted networks.
     - No cookies on `/api/v1/*`; strict `Host` check (blocks DNS rebinding); CORS denied unless explicitly configured.

## Consequences

- **Easier / Safer:** Hot-path token verification is ~50× faster and ECC-free; benign mobile/browser changes never trigger false bans; admin tokens never travel over cleartext non-loopback TCP; the core proxy binary stays lean and auditable.
- **Harder / Trade-offs:** Remote control-plane access requires either TLS 1.3 mTLS on `admin_listen` or a private tunnel (`cloudflared`, SSH, VPN).
