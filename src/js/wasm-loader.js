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

// The filtering logic implemented in Rust, see `rust/crates/ubo-wasm`.
//
// Nothing exported by the module can be used before initWasm() is fulfilled.
//
// The module is imported statically because dynamic imports are not available
// in service workers.

import init from './wasm/ubo.js';

let loading;

// To be used where there is a sensible answer to give while not ready.
export let wasmReady = false;

// The content of the module needs to be provided only where it can't be
// fetched, i.e. Node.
export function initWasm(source) {
    loading ??= init(source && { module_or_path: source }).then(( ) => {
        wasmReady = true;
    });
    return loading;
}

export * from './wasm/ubo.js';
