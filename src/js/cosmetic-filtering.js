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

// Filters and the cache of selectors are implemented in Rust, see
// `rust/crates/ubo-core/src/ext`.

import {
    getAcceptedCount,
    getDiscardedCount,
    getExtEngine,
    siteArgs,
} from './ext-engine.js';

/******************************************************************************/

class CosmeticFilteringEngine {
    #cachePruneDelay = 10; // 10 minutes
    #cacheTimer = vAPI.defer.create(( ) => {
        getExtEngine()?.pruneCache();
    });

    get acceptedCount() {
        return getAcceptedCount('cosmetic');
    }

    get discardedCount() {
        return getDiscardedCount('cosmetic');
    }

    getFilterCount() {
        return this.acceptedCount - this.discardedCount;
    }

    reset() {
        this.#cacheTimer.off();
    }

    #pruneCacheIfNeeded() {
        if ( getExtEngine().needsPruning() === false ) { return; }
        this.#cacheTimer.on({ min: this.#cachePruneDelay });
    }

    // Selectors in use on a site, to be injected early the next time
    addToSelectorCache(details) {
        const { hostname, selectors } = details;
        if ( typeof hostname !== 'string' || hostname === '' ) { return; }
        if ( Array.isArray(selectors) === false ) { return; }
        const engine = getExtEngine();
        if ( engine === undefined ) { return; }
        if ( details.type === 'cosmetic' ) {
            engine.cacheCosmeticSelectors(hostname, selectors, details.hashes);
        } else {
            engine.cacheNetSelectors(hostname, selectors);
        }
        this.#pruneCacheIfNeeded();
    }

    // https://github.com/chrisaljoudi/uBlock/issues/420
    removeFromSelectorCache(targetHostname = '*', type = undefined) {
        getExtEngine()?.removeFromCache(
            targetHostname !== '*' ? targetHostname : undefined,
            type
        );
    }

    disableSurveyor(details) {
        const { hostname } = details;
        if ( typeof hostname !== 'string' || hostname === '' ) { return; }
        getExtEngine()?.disableSurveyor(hostname);
    }

    // It is the responsibility of the caller to provide the exceptions to be
    // applied.
    retrieveGenericSelectors(request) {
        const { hashes, hostname, exceptions } = request;
        if ( Array.isArray(hashes) === false ) { return; }
        if ( hashes.length === 0 ) { return; }
        const result = getExtEngine()?.cosmeticForHashes(
            typeof hostname === 'string' ? hostname : '',
            hashes,
            Array.isArray(exceptions) ? exceptions : [],
            request.safeOnly === true
        );
        if ( result === undefined ) { return; }
        // Selectors found for a hostname are added to the cache
        this.#pruneCacheIfNeeded();
        const [ injectedCSS, ...excepted ] = result;
        const out = { injectedCSS, excepted };
        if ( injectedCSS === '' ) { return out; }
        vAPI.tabs.insertCSS(request.tabId, {
            code: injectedCSS,
            frameId: request.frameId,
            matchAboutBlank: true,
            runAt: 'document_start',
        });
        return out;
    }

    retrieveSpecificSelectors(request, options) {
        const { hostname, domain, tabId, frameId } = request;

        // https://github.com/chrisaljoudi/uBlock/issues/587
        // out.ready will tell the content script the cosmetic filtering engine
        // is up and ready.
        const engine = getExtEngine();
        if ( engine === undefined ) {
            return {
                ready: false,
                hostname,
                domain,
                exceptionFilters: [],
                exceptedFilters: [],
                proceduralFilters: [],
                convertedProceduralFilters: [],
                disableSurveyor: true,
            };
        }

        const out = {
            hostname,
            domain,
            ...JSON.parse(engine.cosmeticForSite(
                ...siteArgs(hostname, domain, request.url),
                options.noSpecificCosmeticFiltering === true,
                options.noGenericCosmeticFiltering === true
            )),
        };

        const canInject = tabId !== undefined && options.dontInject !== true;
        const insertCSS = code => {
            if ( canInject === false ) { return; }
            vAPI.tabs.insertCSS(tabId, {
                code,
                frameId,
                matchAboutBlank: true,
                runAt: 'document_start',
            });
        };

        // Inject all declarative-based filters as a single stylesheet.
        const injectedCSS = engine.takeCosmeticCss();
        if ( injectedCSS !== '' ) {
            out.injectedCSS = injectedCSS;
            insertCSS(injectedCSS);
        }

        // CSS selectors for collapsible blocked elements
        const networkCSS = engine.takeNetCss();
        if ( networkCSS !== '' ) {
            insertCSS(networkCSS);
        }

        return out;
    }

    dump() {
        return getExtEngine()?.cosmeticDump() ?? '';
    }
}

/******************************************************************************/

const cosmeticFilteringEngine = new CosmeticFilteringEngine();

export default cosmeticFilteringEngine;

/******************************************************************************/
