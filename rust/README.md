# Filtering logic in Rust

- `crates/ubo-core`: the logic itself, without any dependency on a browser
- `crates/ubo-wasm`: the bindings used by the extension
- `crates/ubo-cli`: command line access, used to compare results with the
  JavaScript version

## Requirements

- Rust, with `rustup target add wasm32-unknown-unknown`
- [`wasm-bindgen`](https://github.com/wasm-bindgen/wasm-bindgen/releases) 0.2.132,
  which must be the version named in `crates/ubo-wasm/Cargo.toml`
- `wasm-opt` and `wasm-dis`, from [Binaryen](https://github.com/WebAssembly/binaryen/releases)

`tools/make-wasm.sh` looks for these in `PATH`, then in `~/.cargo/bin`,
`~/.local/opt/wasm-bindgen` and `~/.local/opt/binaryen/bin`.

## Usage

- `make wasm`: build the WebAssembly module in `dist/build/wasm`
- `make test-rust`: run the tests and the linter
- `make firefox`: build the extension, including the module

`SELFIE_VERSION` in `crates/ubo-core/src/snfe/mod.rs` and in
`crates/ubo-core/src/ext/mod.rs` must be increased whenever the layout of a
serialized type changes.

`compare/` holds the scripts used to compare with the original JavaScript, a
package of which is created with `tools/make-nodejs.sh`:

- `parse.mjs`: syntax tree and compiled output of each line of a list
- `mutate.mjs`: create odd and invalid filters out of a list, for the above
- `match.mjs`, `facade.mjs`: outcome of network requests
- `ext.mjs`: compilation and lookup of cosmetic, scriptlet, HTML and header
  filters
- `rules.mjs`: dynamic rules, and their precedence over static filters
- `rulesets.mjs`: `declarativeNetRequest` rulesets created out of filter lists
- `custom.mjs`: rules and scripts for custom filters in the MV3 extension
- `firefox-e2e.mjs`, `chrome-e2e.mjs`: the extension in an actual browser

## Differences with the original

`ext.mjs` and `rules.mjs` patch the original for the bugs below, which the Rust
version does not have:

- `#@#^responseheader(name)`, an exception for all sites, causes an exception to
  be thrown whenever response headers are filtered
- `.ad:matches-media(print)` loses its selector
- `*#@#.ad` hides elements instead of being an exception
- Changing a temporary URL rule can change the permanent one

Those are not patched for `rulesets.mjs` and `custom.mjs`, which report or skip
the affected filters:

- `$important,header=` results in a rule which allows instead of blocking
- `@@...$uritransform=` results in a rule which transforms
- `|||$doc` prevents the creation of the whole ruleset
- Custom filters: some subdomains are kept where the domain is listed
