/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2017-present Raymond Hill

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

import { getExtEngine, replaceExtEngine } from './ext-engine.js';

import { ExtEngine } from './wasm-loader.js';
import cosmeticFilteringEngine from './cosmetic-filtering.js';
import htmlFilteringEngine from './html-filtering.js';
import httpheaderFilteringEngine from './httpheader-filtering.js';
import scriptletFilteringEngine from './scriptlet-filtering.js';

/*******************************************************************************

  All static extended filters are of the form:

  field 1: one hostname, or a list of comma-separated hostnames
  field 2: `##` or `#@#`
  field 3: selector

  All filters are held in a single object implemented in Rust, from which the
  specialized filtering engines retrieve what they need to enforce:

  - cosmetic filtering (aka "element hiding" in Adblock Plus)
  - scriptlet injection: selector starts with `script:inject`
    - New shorter syntax (1.15.12): `example.com##+js(bab-defuser.js)`
  - response header filtering: selector is `^responseheader(...)`
  - html filtering: selector starts with `^`

  Depending on the specialized filtering engine, field 1 may or may not be
  optional.

**/

//--------------------------------------------------------------------------
// Public API
//--------------------------------------------------------------------------

const staticExtFilteringEngine = {
    get acceptedCount() {
        return cosmeticFilteringEngine.acceptedCount +
               scriptletFilteringEngine.acceptedCount +
               httpheaderFilteringEngine.acceptedCount +
               htmlFilteringEngine.acceptedCount;
    },
    get discardedCount() {
        return cosmeticFilteringEngine.discardedCount +
               scriptletFilteringEngine.discardedCount +
               httpheaderFilteringEngine.discardedCount +
               htmlFilteringEngine.discardedCount;
    },
};

//--------------------------------------------------------------------------
// Public methods
//--------------------------------------------------------------------------

staticExtFilteringEngine.reset = function() {
    getExtEngine()?.reset();
    cosmeticFilteringEngine.reset();
    scriptletFilteringEngine.reset();
    htmlFilteringEngine.reset();
};

const addCompiled = (engine, compiled, options) => {
    engine?.addCompiled(
        compiled,
        options.skipCosmetic !== true,
        options.skipGenericCosmetic !== true,
        options.skipHTML !== true
    );
};

// To add to the filters currently enforced, `compiled` is the whole content of
// a compiled list
staticExtFilteringEngine.fromCompiledContent = function(compiled, options) {
    addCompiled(getExtEngine(), compiled, options);
};

staticExtFilteringEngine.freeze = function() {
    getExtEngine()?.freeze();
    scriptletFilteringEngine.freeze();
};

// Load lists while the current filters are still enforced. These are replaced
// all at once with commit().
staticExtFilteringEngine.createLoader = function() {
    const engine = new ExtEngine();
    const sumCounts = offset =>
        engine.counts().reduce((sum, n, i) => i % 2 === offset ? sum + n : sum, 0);
    return {
        get acceptedCount() { return sumCounts(0); },
        get discardedCount() { return sumCounts(1); },
        fromCompiledContent(compiled, options) {
            addCompiled(engine, compiled, options);
        },
        commit() {
            engine.freeze();
            staticExtFilteringEngine.reset();
            replaceExtEngine(engine);
            scriptletFilteringEngine.freeze();
        },
    };
};

staticExtFilteringEngine.toSelfie = async function() {
    return { data: getExtEngine().toSelfie() };
};

staticExtFilteringEngine.fromSelfie = async function(selfie) {
    if ( selfie?.data instanceof Uint8Array === false ) { return false; }
    this.reset();
    if ( getExtEngine().fromSelfie(selfie.data) === false ) { return false; }
    scriptletFilteringEngine.freeze();
    return true;
};

/******************************************************************************/

export default staticExtFilteringEngine;

/******************************************************************************/
