# Filtering logic in Rust

- `crates/ubo-core`: the logic itself, without any dependency on a browser
- `crates/ubo-wasm`: the bindings used by the extension
- `crates/ubo-cli`: command line access, used to compare results with the
  JavaScript version

## Requirements

- Rust, with `rustup target add wasm32-unknown-unknown`
- [`wasm-bindgen`](https://github.com/wasm-bindgen/wasm-bindgen/releases) 0.2.132,
  which must be the version named in `crates/ubo-wasm/Cargo.toml`
- `wasm-opt`, from [Binaryen](https://github.com/WebAssembly/binaryen/releases)

`tools/make-wasm.sh` looks for these in `PATH`, then in `~/.cargo/bin`,
`~/.local/opt/wasm-bindgen` and `~/.local/opt/binaryen/bin`.

## Usage

- `make wasm`: build the WebAssembly module in `dist/build/wasm`
- `make test-rust`: run the tests and the linter
- `make firefox`: build the extension, including the module

`SELFIE_VERSION` in `crates/ubo-core/src/snfe/mod.rs` must be increased whenever
the layout of a serialized type changes.
