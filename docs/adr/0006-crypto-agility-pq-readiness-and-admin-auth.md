# ADR-0006: Crypto-agility, PQ readiness, `HS256` pass tokens, and machine-only `/api/v1/*` auth

- **Status:** Accepted
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [CONFIG.md](../CONFIG.md), [ADR-0007](0007-ja4-via-stdlib-clienthelloinfo.md)

## Context

Three design constraints shape Aegis's cryptography and control plane:

1. **Symmetric verification on `aegis_pass` cookies:** Aegis is both issuer and verifier (including across HA replicas sharing `keys.json`). No external party verifies pass cookies, so asymmetric signatures add ECC exposure, higher hot-path CPU cost, and larger cookies for no benefit.
2. **Go `1.26+` TLS and post-quantum key exchange:** Go `1.26` stdlib `crypto/tls` enables hybrid post-quantum key exchange (`X25519MLKEM768` by default, plus `SecP384r1MLKEM1024`) via stdlib `crypto/mlkem`. For classical private CA and mTLS keys, `P-384` aligns with CNSA 1.0 classical margin (not quantum-resistant; post-quantum signatures wait on stdlib `ML-DSA` support).
3. **Headless core binary:** `cmd/aegis` keeps zero embedded Web UI assets, zero TUI library dependencies, and no human login or RBAC database. Both `cmd/aegisctl` and the separate Web Console (`ui/`) talk to `/api/v1/*`.

## Decision

1. **`aegis_pass` cookies use `HMAC-SHA256` (`alg: "HS256"`, `kid`, `jti`, 256-bit symmetric key):**
   - Uses Go stdlib `crypto/hmac` and `crypto/sha256` with 256-bit keys in `keys.json` (dual-key rotation via `kid`).
   - Removes ECC from the hot path, retains 128-bit post-quantum security margin, verifies in microseconds, and uses a 32-byte MAC.
   - Includes a random `jti` token ID to distinguish single-user binding changes (ASN shifts, browser updates -> discard and re-evaluate) from multi-binding solve-farm replay (`>= 3` distinct bindings for the same `jti` within a window -> `token.replayed`).
   - Keeps `alg` and `kid` in the token envelope and `keys.json` for algorithm migration.
2. **Stdlib TLS defaults:**
   - Pin Go `1.26+` and use stdlib `crypto/tls` hybrid PQ key exchange (`X25519MLKEM768` and `SecP384r1MLKEM1024`).
   - Recommend `P-384` for private mTLS certs.
3. **Asymmetric signatures only where public-key verification is required:**
   - Web Bot Auth (RFC 9421) uses stdlib `crypto/ed25519` with `alg` and `kid` JWK directory envelopes.
4. **Machine-only `/api/v1/*` auth in `cmd/aegis`:**
   - `cmd/aegis` ships without embedded UI or TUI dependencies; `cmd/aegisctl` and `ui/` are separate processes.
   - `/api/v1/*` accepts a Unix domain socket (`0660`), loopback TCP (`127.0.0.1` or `[::1]`) with a 256-bit Bearer token (SHA-256 digest compared with `crypto/subtle.ConstantTimeCompare`, required for writes), or non-loopback TCP with TLS 1.3 mTLS (`mtls_client_ca_file`/`_env`, `tls_cert_file`/`_env`, `tls_key_file`/`_env`) plus Bearer auth, enabling `aegis`, `aegis-ui`, and `aegisctl` to run on separate hosts without cleartext admin traffic where a direct TCP path to `admin_listen` exists (Render's private network on paid services, or platforms that pass raw TCP such as Fly or Railway TCP proxy). Remote admin mTLS does not work through Render's public HTTPS edge (Render terminates TLS at its edge and exposes one public port per service, so client certificates never reach Aegis) or on Render's free plan (free web services cannot receive private network traffic, per `render.com/docs/private-network`). `aegis keygen --mtls` generates a dedicated P-384 CA, server, and client bundle in one command. Cleartext non-loopback TCP fails closed at startup.
   - Rejects cookies on `/api/v1/*`, enforces strict `Host` checks against DNS rebinding, and denies CORS unless `cors_allowed_origins` is set.

## Consequences

- **Easier / safer:** Hot-path token verification is fast and ECC-free, mobile or browser shifts do not trigger false bans, admin tokens never travel over cleartext non-loopback TCP, and the core proxy binary stays small.
- **Harder / trade-offs:** Remote control-plane access requires either TLS 1.3 mTLS on `admin_listen` or a private tunnel (`cloudflared`, SSH, or VPN).
