#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/wasm/argon2id"
OUT="$ROOT/internal/challenge/assets/pow-argon2id.wasm"
SUM="$ROOT/internal/challenge/assets/pow-argon2id.wasm.sha256"

# rustup picks the toolchain from the current directory, so run inside the crate to get the version
# pinned in its rust-toolchain.toml.
(cd "$CRATE" && cargo test --locked)
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$ROOT=/src"
(cd "$CRATE" && cargo build --locked --target wasm32-unknown-unknown --release)

cp "$CRATE/target/wasm32-unknown-unknown/release/aegis_pow_argon2id.wasm" "$OUT"
if grep -a -q "/home/" "$OUT"; then
  echo "ERROR: $OUT still contains /home/ path strings" >&2
  exit 1
fi
(cd "$ROOT" && sha256sum "internal/challenge/assets/pow-argon2id.wasm" > "$SUM")

SIZE=$(wc -c < "$OUT")
echo "Built $OUT (${SIZE} bytes)"
(cd "$ROOT" && sha256sum -c "internal/challenge/assets/pow-argon2id.wasm.sha256")
