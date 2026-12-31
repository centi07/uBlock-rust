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

// Creates rulesets out of a list, and prints these. Meant to be used with two
// versions of the modules, to compare the outputs.
//
// Usage: node rulesets.mjs <package dir> <list> <lines at once> <max lines>

import { existsSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const [ dir, listPath, size, max ] = process.argv.slice(2);
const load = async name => import(pathToFileURL(resolve(dir, name)));

globalThis.vAPI = undefined;
const wasmPath = resolve(dir, 'js/wasm/ubo_bg.wasm');
if ( existsSync(wasmPath) ) {
    const { initWasm } = await load('js/wasm-loader.js');
    await initWasm(readFileSync(wasmPath));
} else {
    await load('lib/regexanalyzer/regex.js');
}
const { dnrRulesetFromRawLists } = await load('js/static-dnr-filtering.js');
const { default: resources } = await load('js/redirect-resources.js');

const replacer = (k, v) => {
    if ( v instanceof Map || v instanceof Set ) { return Array.from(v); }
    if ( v instanceof Object === false || Array.isArray(v) ) { return v; }
    const entries = Object.entries(v).filter(([ k, v ]) =>
        k !== 'condition' || Object.values(v).some(v => v !== undefined)
    );
    return Object.fromEntries(entries.sort((a, b) => a[0] < b[0] ? -1 : 1));
};

const extensionPaths = Array.from(resources).flatMap(([ name, { alias } ]) =>
    [ name, alias ?? [] ].flat().map(s => [ s, `/web_accessible_resources/${name}` ])
);
const lines = readFileSync(listPath, 'utf8').split('\n').slice(0, parseInt(max, 10));
const step = parseInt(size, 10);
let networkBad = new Set();
let elapsed = 0;
for ( let i = 0; i < lines.length; i += step ) {
    const text = [ '!#trusted on secret', ...lines.slice(i, i + step), '!#trusted off secret' ].join('\n');
    const t0 = performance.now();
    const result = await dnrRulesetFromRawLists([ { name: 'test', text } ], {
        env: [ 'chromium', 'native_css_has', 'mv3', 'ublock', 'ubol' ],
        secret: 'secret', extensionPaths, networkBad,
    });
    elapsed += performance.now() - t0;
    networkBad = result.networkBad;
    if ( step === 1 ) { console.log(lines[i]); }
    for ( const name of [ 'genericCosmeticFilters', 'genericCosmeticExceptions', 'specificCosmetic', 'scriptlet' ] ) {
        console.log(JSON.stringify(result[name] ?? [], replacer));
    }
    const { ruleset, ...rest } = result.network;
    console.log(JSON.stringify([ rest, networkBad.size ], replacer));
    for ( const rule of ruleset ) { console.log(JSON.stringify(rule, replacer)); }
}
console.error(`${lines.length} lines, ${Math.round(elapsed)} ms`);
