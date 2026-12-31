#!/usr/bin/env bash
#
# This script assumes a linux environment
#
# Requires: cargo with the wasm32-unknown-unknown target, wasm-bindgen, wasm-opt

set -e

PATH="$PATH:$HOME/.cargo/bin:$HOME/.local/opt/wasm-bindgen:$HOME/.local/opt/binaryen/bin"
DES=dist/build/wasm
TARGET=wasm32-unknown-unknown

for tool in cargo wasm-bindgen wasm-opt wasm-dis; do
    if ! command -v $tool > /dev/null; then
        echo "*** wasm: $tool is required, see rust/README.md" >&2
        exit 1
    fi
done

echo "*** wasm: Compiling"
cargo build --quiet --manifest-path rust/Cargo.toml --release --locked --target $TARGET -p ubo-wasm

mkdir -p $DES
wasm-bindgen --target web --no-typescript --out-name ubo --out-dir $DES \
    rust/target/$TARGET/release/ubo_wasm.wasm
# Only what rustc enables by default: anything newer might not be supported by
# the oldest browsers we need to work with.
wasm-opt -O3 --enable-bulk-memory --enable-multivalue --enable-mutable-globals \
    --enable-nontrapping-float-to-int --enable-reference-types --enable-sign-ext \
    $DES/ubo_bg.wasm -o $DES/ubo_bg.wasm

# See `rust/crates/ubo-wasm/src/lib.rs`
if wasm-dis --all-features $DES/ubo_bg.wasm | grep -E '^ \(func .*\(result externref\)' > /dev/null; then
    echo "*** wasm: No function should return externref, V8 might crash" >&2
    rm $DES/ubo_bg.wasm
    exit 1
fi

echo "*** wasm: Package done, $(stat -c %s $DES/ubo_bg.wasm) bytes."
