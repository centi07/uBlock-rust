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

// Rules are created in Rust, see `rust/crates/ubo-core/src/dnr`

import { RulesetBuilder, initWasm } from './wasm-loader.js';
import { getTrustedTokens } from './trusted-tokens.js';

/******************************************************************************/

export async function dnrRulesetFromRawLists(lists, options = {}) {
    await initWasm();
    const builder = new RulesetBuilder(
        Array.from(options.env ?? []),
        options.secret,
        Array.from(getTrustedTokens()),
        Array.from(options.networkBad ?? [])
    );
    const addList = ({ name, text, trustedSource }) => {
        builder.addList(name || '?', text || '', Boolean(trustedSource));
    };
    await Promise.all(lists.map(async list => addList(await list)));
    const result = JSON.parse(
        builder.finish(Array.from(options.extensionPaths ?? []).flat())
    );
    const networkBad = new Set(builder.badFilters());
    builder.free();
    const { network } = result;
    for ( const invalid of result.invalid ) {
        network.ruleset.push({ _error: [ invalid ] });
    }
    return {
        network,
        networkBad,
        genericCosmeticFilters: result.genericCosmeticFilters,
        genericCosmeticExceptions: result.genericCosmeticExceptions,
        specificCosmetic: new Map(result.specificCosmetic),
        scriptlet: new Map(result.scriptlet),
    };
}

/******************************************************************************/
