# ADR-0015: Optional Argon2id proof of work

## Status

Accepted (server verifier + browser WebAssembly solver, 2026-12-10). `challenge.default_kind` remains `pow-sha256` by default; `challenge.pow.wasm_fallback` defaults to `reject`.

## Context

`pow-sha256` is cheap for anyone with a GPU or native code: the work that slows a browser costs a
scraper almost nothing. A memory-hard hash narrows that gap. It also makes checking an answer
expensive for Aegis (milliseconds and megabytes instead of about 50 ns), so `/verify` becomes
something worth flooding.

## Decision

- Add `challenge.default_kind: pow-argon2id`. `pow-sha256` stays the default.
- Use Argon2id as specified in RFC 9106, from `golang.org/x/crypto/argon2`: maintained by the Go
  team, pure Go (`CGO_ENABLED=0` still holds). Equi-X, HashX and HashWX were considered; we found no
  pure-Go verifier for them.
- The hash is: password `nonce ":" solution`, salt `SHA-256("aegis-pow-v1:" nonce)[:16]`, 32-byte
  output, which must start with `argon2_bits` zero bits.
- Algorithm and parameters are signed into the challenge token. `pow-sha256` tokens are unchanged.
- `scoring.pow_difficulty` is on the SHA-256 scale and does not apply to Argon2id.

Limits on `/verify`, in order:

1. Signature, expiry, algorithm and client binding are checked before anything is counted or hashed.
2. Each client IP (IPv6 /64) may send `verify_rate_limit` answers a minute; more get 429. This is not
   recorded as a failed challenge.
3. At most `argon2_max_concurrent` hashes run at once (default: CPU count, at most 4); more get 503.
4. The challenge is spent before hashing, so each signed challenge costs the server at most one hash.

Fallback for browsers that cannot run WebAssembly (`wasm_fallback`):

- Defaults to `reject` so scrapers cannot silently bypass Argon2id by sending `fallback=1`.
- Optional `sha256` (decision difficulty, 16 bits if none) and `sha256_harder` (two bits more, up to 24) sign the fallback policy and difficulty into the challenge. A refused fallback does not spend the challenge.

Browser solver (`wasm/argon2id`, Phase A2):

- Compiled from Rust (`argon2` + `sha2` crates) to `wasm32-unknown-unknown` and committed as `internal/challenge/assets/pow-argon2id.wasm` with a SHA-256 checksum (`make wasm-check`), so Go builds remain `CGO_ENABLED=0` with no Rust dependency.
- Served content-addressed at `<path_prefix>/pow.<hash>.wasm` with `Cache-Control: public, max-age=31536000, immutable`, `Content-Type: application/wasm`, `X-Content-Type-Options: nosniff`, and `Cross-Origin-Resource-Policy: same-origin`.
- `'wasm-unsafe-eval'` is added to `script-src` only for challenge templates whose inline `<script>` uses `WebAssembly` (never on `metarefresh.html`).

## Consequences

- With `wasm_fallback: reject` (default), browsers with WebAssembly disabled (such as strict iOS Lockdown Mode) see an explicit message unless the operator opts into `sha256_harder` or `sha256`.
- Opting into `sha256` / `sha256_harder` lets any client downgrade a challenge to SHA-256 by sending `fallback=1`.
- With the defaults (4 MiB, 1 pass) one server check took about 2 ms on a desktop CPU with 2 threads.
- Challenges are free to request and a wrong answer now occupies a nonce cache slot until it expires. The rate limit bounds this per address; a flood from many addresses can still fill the cache, which makes `/verify` answer 503 until entries expire.
