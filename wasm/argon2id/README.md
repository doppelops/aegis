# Aegis Argon2id PoW WebAssembly Solver

Browser-side RFC 9106 Argon2id proof-of-work module for Aegis (`pow-argon2id`).

Normal Go builds (`go build`, `make build`, `make check`) embed the prebuilt
`internal/challenge/assets/pow-argon2id.wasm` binary directly and do **not** require
a Rust toolchain.

To rebuild the embedded `.wasm` binary from source:

```bash
rustup target add wasm32-unknown-unknown
make wasm-build
```

To verify the checked-in `.wasm` matches its SHA-256 checksum without Rust:

```bash
make wasm-check
```
