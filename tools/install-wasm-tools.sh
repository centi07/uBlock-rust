#!/usr/bin/env bash
#
# This script assumes a linux environment, x86-64
#
# Install the tools which tools/make-wasm.sh needs besides Rust in ~/.local/opt

set -e

DES="$HOME/.local/opt"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Usage: install name url sha256
install() {
    if [ -e "$DES/$1" ]; then
        echo "*** wasm: $DES/$1 already exists, skipped"
        return
    fi
    echo "*** wasm: Installing $1"
    curl -fsSL -o "$TMP/$1.tar.gz" "$2"
    echo "$3  $TMP/$1.tar.gz" | sha256sum --check --quiet
    mkdir -p "$TMP/$1" "$DES"
    tar xzf "$TMP/$1.tar.gz" -C "$TMP/$1" --strip-components=1
    mv "$TMP/$1" "$DES/$1"
}

# Must be the version named in rust/crates/ubo-wasm/Cargo.toml
install wasm-bindgen \
    https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.132/wasm-bindgen-0.2.132-x86_64-unknown-linux-musl.tar.gz \
    b541dbefbab6f8aa68dd86bc0f52a3877bd5ef042bc851639616536ead9bc630
install binaryen \
    https://github.com/WebAssembly/binaryen/releases/download/version_134.a/binaryen-version_134.a-x86_64-linux.tar.gz \
    1d36402f83ccef82f7d53ed5cc4a1f55b73b4e9e141e469397cdcdc33d46f6dd
