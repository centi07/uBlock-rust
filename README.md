<h1 align="center">
<img src="src/img/ublock.svg" height="38" width="38" alt="">
uBlock Rust
</h1>

An unofficial fork of [uBlock Origin](https://github.com/gorhill/uBlock) (uBO) 1.78, a content blocker for Chromium and Firefox. Its filtering logic is written in Rust and runs as WebAssembly, and its user interface has a new look.

It blocks ads, trackers, malware sites and other annoyances with the same filter lists and the same filter syntax as uBO.

> [!IMPORTANT]
> This fork is not made or supported by the authors of uBlock Origin. Please do not report problems with it to them. If you want the original, get it from [its own page](https://github.com/gorhill/uBlock#ublock-origin-ubo).

![Popup of the full version and of Lite](docs/img/popup.png)

![Filter lists and settings, in the light and dark themes](docs/img/dashboard.png)

* [Download](#download)
* [Installation](#installation)
* [What differs from uBlock Origin](#what-differs-from-ublock-origin)
* [Building](#building)
* [Credits and license](#credits-and-license)

## Download

All files are on the [releases page](https://github.com/centi07/uBlock-rust/releases/latest).

| Browser | Version | File |
| ------- | ------- | ---- |
| Brave | Full (Manifest V2) | `uBlock0-rust-brave.zip` |
| Chrome, Brave | Lite (Manifest V3) | `uBOLite-rust-brave.zip` |
| Firefox 128 or later | Full (Manifest V2) | `uBlock0-rust-firefox.xpi` |
| Firefox 128 or later | Lite (Manifest V3) | `uBOLite-rust-firefox.xpi` |

**Which one to choose:** take the full version if your browser can run it. It has dynamic filtering, the logger and all filter types. Current versions of Chrome no longer load Manifest V2 extensions, so only Lite works there.

Do not use both versions at once, or together with another content blocker.

## Installation

#### Chrome and Brave

1. Unpack the zip into a folder you will keep. The browser runs the extension from there.
2. Open `chrome://extensions` or `brave://extensions` and turn on developer mode.
3. Click "Load unpacked" and select the folder which contains `manifest.json`.

#### Firefox

The files are not signed by Mozilla, so regular Firefox only accepts them temporarily:

1. Open `about:debugging#/runtime/this-firefox`.
2. Click "Load Temporary Add-on" and select the `.xpi` file. It is removed when Firefox closes.

Developer Edition, Nightly and ESR can install the file permanently after `xpinstall.signatures.required` is set to `false` in `about:config`.

#### Updating

The extension does not update itself, although its filter lists do in the full version. In Chrome and Brave, replace the files in the folder and click the reload icon on the extensions page. Your settings are kept.

## What differs from uBlock Origin

- **Rust engine.** Parsing and compiling filters, matching network requests, cosmetic filters, dynamic rules and the creation of `declarativeNetRequest` rules are done in Rust. Calls to the browser, the user interface and what runs in web pages are still in JavaScript.
- **New look.** The popup, dashboard, logger and element picker have been restyled, in light and dark themes.
- **Fixes.** Pages stay protected while filter lists are being reloaded, and some bugs of the original are gone. They are listed in [`rust/README.md`](rust/README.md#differences-with-the-original).

The results of the Rust code were compared with those of the original JavaScript on full filter lists. The scripts for this are in [`rust/compare`](rust/compare).

For how to use the extension and write filters, see the [uBO wiki](https://github.com/gorhill/uBlock/wiki).

## Building

This assumes Linux on x86-64, with Rust, Node.js 22, `make`, `git`, `curl`, `jq` and `zip`.

```sh
git clone --recurse-submodules --branch rust-port https://github.com/centi07/uBlock-rust.git
cd uBlock-rust
rustup target add wasm32-unknown-unknown
tools/install-wasm-tools.sh
```

| Command | Result in `dist/build` |
| ------- | ---------------------- |
| `make chromium` | `uBlock0.chromium`, the full version for Brave |
| `make firefox` | `uBlock0.firefox`, the full version for Firefox |
| `make mv3-chromium` | `uBOLite.chromium`, Lite for Chrome and Brave |
| `make mv3-firefox` | `uBOLite.firefox`, Lite for Firefox |
| `make test-rust` | Runs the tests and the linter |

The structure of the Rust code, its requirements and its tests are described in [`rust/README.md`](rust/README.md).

## Credits and license

uBlock Origin is the work of [Raymond Hill](https://github.com/gorhill) and its [contributors](https://github.com/gorhill/uBlock/graphs/contributors). The filter lists are maintained by [uAssets](https://github.com/uBlockOrigin/uAssets), [EasyList](https://easylist.to/), [Peter Lowe](https://pgl.yoyo.org/adservers/) and many others.

Like the original, this fork is released under the [GPLv3](LICENSE.txt). See also the [manifesto](MANIFESTO.md) and the [privacy policy](https://github.com/gorhill/uBlock/wiki/Privacy-policy) of uBO.
