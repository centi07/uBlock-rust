/*******************************************************************************

    uBlock Origin Lite - a comprehensive, MV3-compliant content blocker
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

// Rules are created in Rust, see `rust/crates/ubo-core/src/dnr`. The module must
// be ready, see `initWasm()`.

import * as wasm from './wasm-loader.js';
import redirectResourceMap from './redirect-resources.js';

/******************************************************************************/

const validRedirectResources = (( ) => {
    const out = new Map();
    for ( const [ name, resource ] of redirectResourceMap ) {
        out.set(name, name);
        if ( resource.alias === undefined ) { continue; }
        if ( typeof resource.alias === 'string' ) {
            out.set(resource.alias, name);
            continue;
        }
        if ( Array.isArray(resource.alias) ) {
            for ( const alias of resource.alias ) {
                out.set(alias, name);
            }
        }
    }
    return out;
})();

const redirects = Array.from(validRedirectResources).flat();

/******************************************************************************/

function transformRules(fn, rules) {
    const result = fn(JSON.stringify(rules));
    if ( result === undefined ) { throw new TypeError('Invalid rules'); }
    return JSON.parse(result);
}

// Merge rules where possible
export function minimizeRuleset(rules) {
    return transformRules(wasm.minimizeRules, rules);
}

// Merge rules where possible, and discard those which are not valid
export function finalizeRules(rules) {
    return transformRules(wasm.finalizeRules, rules);
}

// https://github.com/uBlockOrigin/uBOL-home/discussions/736
export function expandRemoveparamsRules(rules) {
    return transformRules(wasm.expandRemoveParamsRules, rules);
}

/******************************************************************************/

export function compileCustomFilters(text, details = {}) {
    const compiled = JSON.parse(wasm.compileCustomFilters(
        text,
        Boolean(details.trustedSource),
        details.trustedTokens && Array.from(details.trustedTokens),
        Boolean(details.nativeCssHas),
        details.resourceTypes ?? [],
        redirects
    ));
    compiled.specificCosmeticDetails = new Map(compiled.specificCosmeticDetails);
    compiled.scriptletDetails = new Map(compiled.scriptletDetails);
    return compiled;
}

/******************************************************************************/

export function parseFilters(text, details = {}) {
    if ( text.startsWith('---') ) { return; }
    if ( text.endsWith('---') ) { return; }
    if ( /^ /m.test(text) ) { return; }
    return JSON.parse(wasm.rulesFromNetworkFilters(
        text,
        details.resourceTypes ?? [],
        redirects
    ));
}

/******************************************************************************/
