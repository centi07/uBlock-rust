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

import { ExtEngine, wasmReady } from './wasm-loader.js';
import { entityFromHostname } from './uri-utils.js';

/******************************************************************************/

// All extended filters are held in a single object implemented in Rust, see
// `rust/crates/ubo-core/src/ext`. It is undefined until the module is ready.

let engine;

export function getExtEngine() {
    if ( engine === undefined && wasmReady ) {
        engine = new ExtEngine();
    }
    return engine;
}

// The former one stays in use until then, so that there is never a moment
// without filters.
export function replaceExtEngine(replacement) {
    const former = engine;
    engine = replacement;
    former?.free();
}

/******************************************************************************/

const NO_COUNTS = [ 0, 0, 0, 0, 0, 0, 0, 0 ];

const countOffsets = {
    cosmetic: 0,
    scriptlet: 2,
    header: 4,
    html: 6,
};

export function getAcceptedCount(type) {
    return (getExtEngine()?.counts() ?? NO_COUNTS)[countOffsets[type]];
}

export function getDiscardedCount(type) {
    return (getExtEngine()?.counts() ?? NO_COUNTS)[countOffsets[type]+1];
}

/******************************************************************************/

// The arguments with which most lookups are done
export function siteArgs(hostname, domain, url) {
    return [ hostname, entityFromHostname(hostname, domain), url ?? '' ];
}

/******************************************************************************/
