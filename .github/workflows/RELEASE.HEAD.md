## Which file to download

| Browser | Version | File |
|---|---|---|
| Brave | Full (Manifest V2) | `uBlock0-rust-brave.zip` |
| Chrome, Brave | Lite (Manifest V3) | `uBOLite-rust-brave.zip` |
| Firefox 128 or later | Full (Manifest V2) | `uBlock0-rust-firefox.xpi` |
| Firefox 128 or later | Lite (Manifest V3) | `uBOLite-rust-firefox.xpi` |

Current versions of Chrome no longer load Manifest V2 extensions, so only Lite works there. Use one of the two versions at a time.

## Installation

**Chrome and Brave:** unpack the zip into a folder you will keep, open `chrome://extensions` or `brave://extensions`, turn on developer mode, click "Load unpacked" and select the folder. To update, replace the files in that folder and click the reload icon.

**Firefox:** the files are not signed. Open `about:debugging#/runtime/this-firefox`, click "Load Temporary Add-on" and select the `.xpi` file. The add-on is removed when Firefox closes. In Developer Edition, Nightly and ESR it can be installed permanently after setting `xpinstall.signatures.required` to `false` in `about:config`.

The extension does not update itself.

## About

Unofficial fork of [uBlock Origin](https://github.com/gorhill/uBlock) 1.78 whose filtering logic is written in Rust and runs as WebAssembly. It is not made or supported by the authors of uBlock Origin. Please report problems with it here, not to them.

## License

GPLv3, like uBlock Origin. The source code is that of the tag of this release.
