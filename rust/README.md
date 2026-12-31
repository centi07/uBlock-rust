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

`tools/install-wasm-tools.sh` installs the last two in `~/.local/opt`.

`tools/make-wasm.sh` looks for these in `PATH`, then in `~/.cargo/bin`,
`~/.local/opt/wasm-bindgen` and `~/.local/opt/binaryen/bin`.

## Usage

- `make wasm`: build the WebAssembly module in `dist/build/wasm`
- `make test-rust`: run the tests and the linter
- `make firefox`: build the extension, including the module
- `make mv3-chromium`: same for the version which works in current Chromium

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
- `misc.mjs`: which lists a filter comes from, registrable domains, literals in
  regexes, LZ4 decompression
- `firefox-e2e.mjs`, `chrome-e2e.mjs`: the extension in an actual browser

## Releases

1. Increase the version in `dist/version`, then commit and push
2. Push the matching tag: `rust-1.78.3b6` for version `1.78.3.6`
3. `.github/workflows/main.yml` builds the four packages and creates a draft
   release with these, to be published by hand

The workflow can also be started by hand from the Actions page: the packages are
then only attached to the run. `tools/make-release-packages.py` creates the same
packages out of a local build.

## What is still in JavaScript

Everything which mostly consists of calls to the browser, such as listeners,
tabs and storage, the user interface, and what runs in web pages. Besides:

- `s14e-serializer.js`: it walks through JavaScript objects, each step of which
  would be a call from WebAssembly to JavaScript
- `urlskip.js`, and `uritransform=` in `static-net-filtering.js`: these are
  nothing but `URL`, `RegExp` and `String.replace()`. The former is also used
  in a page of the MV3 extension which does not need the filtering engine.
- `redirect-engine.js`: it stores resources. The one to use is selected in Rust.
- `uri-utils.js`: called with strings from all over the place, for which
  crossing the boundary would cost more than what is done with them

## Differences with the original

`ext.mjs` and `rules.mjs` patch the original for the bugs below, which the Rust
version does not have:

- `#@#^responseheader(name)`, an exception for all sites, causes an exception to
  be thrown whenever response headers are filtered
- `.ad:matches-media(print)` loses its selector
- `*#@#.ad` hides elements instead of being an exception
- Changing a temporary URL rule can change the permanent one

`misc.mjs` does the same for these, which are about the lists reported in the
logger:

- Response header filters are not found if there is a dash in the name
- Regex-based targets with a path lose their first and last characters
- IPv6 addresses are used as regexes
- There is no answer if the filter has no alphanumeric character

Those are not patched for `rulesets.mjs` and `custom.mjs`, which report or skip
the affected filters:

- `$important,header=` results in a rule which allows instead of blocking
- `@@...$uritransform=` results in a rule which transforms
- `|||$doc` prevents the creation of the whole ruleset
- Custom filters: some subdomains are kept where the domain is listed
