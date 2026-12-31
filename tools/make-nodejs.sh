#!/usr/bin/env bash
#
# This script assumes a linux environment

set -e

DES=$1

mkdir -p "$DES/js"
cp src/js/arglist-parser.js          "$DES/js"
cp src/js/base64-custom.js           "$DES/js"
cp src/js/dynamic-net-filtering.js   "$DES/js"
cp src/js/filtering-context.js       "$DES/js"
cp src/js/hnswitches.js              "$DES/js"
cp src/js/jsonpath.js                "$DES/js"
cp src/js/redirect-resources.js      "$DES/js"
cp src/js/publicsuffix.js             "$DES/js"
cp src/js/s14e-serializer.js         "$DES/js"
cp src/js/static-dnr-filtering.js    "$DES/js"
cp src/js/static-filtering-parser.js "$DES/js"
cp src/js/static-net-filtering.js    "$DES/js"
cp src/js/static-filtering-io.js     "$DES/js"
cp src/js/tasks.js                   "$DES/js"
cp src/js/text-utils.js              "$DES/js"
cp src/js/urlskip.js                 "$DES/js"
cp src/js/uri-utils.js               "$DES/js"
cp src/js/url-net-filtering.js       "$DES/js"
cp src/js/wasm-loader.js             "$DES/js"

mkdir -p "$DES/lib/"
cp -R src/lib/punycode.js      "$DES/lib/"

mkdir -p "$DES/js/wasm"
[ -f dist/build/wasm/ubo_bg.wasm ] || bash ./tools/make-wasm.sh
cp dist/build/wasm/* "$DES/js/wasm"

cp platform/nodejs/*.js      "$DES/"
cp LICENSE.txt               "$DES/"
