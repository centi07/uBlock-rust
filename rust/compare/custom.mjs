/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2014-present Raymond Hill

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see {http://www.gnu.org/licenses/}.

    Home: https://github.com/gorhill/uBlock
*/

// Compiles filters the way custom filters are in the MV3 extension, and prints
// the outcome. Meant to be used with two versions of the extension, to compare
// the outputs.
//
// Usage: node custom.mjs <extension dir> <list> <lines at once> [max lines] [seed]

import { existsSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const [ dir, listPath, size, max = '0', seedArg = '1' ] = process.argv.slice(2);
const load = async name => import(pathToFileURL(resolve(dir, name)));

const resourceTypes = [
    'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font',
    'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket',
    'webtransport', 'webbundle', 'other',
];

globalThis.self = globalThis;
globalThis.browser = { runtime: { sendMessage: async msg =>
    msg.what === 'compileFilters:getResourceTypes' ? resourceTypes : undefined
} };

const wasmPath = resolve(dir, 'js/wasm/ubo_bg.wasm');
if ( existsSync(wasmPath) ) {
    const { initWasm } = await load('js/wasm-loader.js');
    await initWasm(readFileSync(wasmPath));
} else {
    await load('lib/regexanalyzer/regex.js');
}
const uboParser = await load('js/ubo-parser.js');
const compile = uboParser.compileCustomFilters ??
    (await load('js/offscreen/compile-filters.js')).compileFilters.bind(null, 'id');
const { getTrustedTokens } = await load('js/trusted-tokens.js');

// The original leaves some subdomains where the domain is present.
const withoutSubdomains = list => list.filter(hn => {
    for ( let pos = hn.indexOf('.'); pos !== -1; pos = hn.indexOf('.', pos+1) ) {
        if ( list.includes(hn.slice(pos+1)) ) { return false; }
    }
    return true;
});

const domainLists = new Set([
    'requestDomains', 'excludedRequestDomains', 'initiatorDomains', 'excludedInitiatorDomains',
]);

const replacer = (k, v) => {
    if ( v instanceof Map ) { return Array.from(v); }
    if ( v === false && k === 'trustedSource' ) { return; }
    if ( domainLists.has(k) ) { return withoutSubdomains(v); }
    if ( v instanceof Object === false || Array.isArray(v) ) { return v; }
    return Object.fromEntries(Object.entries(v).sort((a, b) => a[0] < b[0] ? -1 : 1));
};

// The original does not support exceptions to `uritransform=`.
let lines = readFileSync(listPath, 'utf8').split('\n').filter(line =>
    line !== '' && /^@@.*uritransform/.test(line) === false
);
if ( max !== '0' ) {
    let seed = parseInt(seedArg, 10);
    const random = ( ) => (seed = Math.imul(seed, 1103515245) + 12345 >>> 0) / 0x1_0000_0000;
    lines = Array.from({ length: parseInt(max, 10) }, ( ) => lines[Math.floor(random() * lines.length)]);
}

const step = parseInt(size, 10);
const out = [];
let elapsed = 0;
for ( let i = 0; i < lines.length; i += step ) {
    const text = lines.slice(i, i + step).join('\n');
    const t0 = performance.now();
    const trusted = compile(text, { nativeCssHas: true, trustedSource: true, resourceTypes });
    const untrusted = compile(text, { nativeCssHas: true, trustedTokens: getTrustedTokens(), resourceTypes });
    const parsed = uboParser.parseFilters(text, { resourceTypes });
    elapsed += performance.now() - t0;
    if ( step === 1 ) { out.push(text); }
    out.push(...[ trusted, untrusted, parsed ].map(v => JSON.stringify(v, replacer) ?? 'undefined'));
}
process.stdout.write(out.join('\n') + '\n');
console.error(`${lines.length} lines, ${Math.round(elapsed)} ms`);
