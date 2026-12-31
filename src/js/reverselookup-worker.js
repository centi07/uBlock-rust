/******************************************************************************/

// Filters are looked up in Rust, see `rust/crates/ubo-core/src/reverse.rs`

import { ReverseLookup, initWasm } from './wasm-loader.js';

const lists = new Map();
let lookup;

/******************************************************************************/

const listDetails = assetKey => {
    const { title, supportURL } = lists.get(assetKey);
    return { assetKey, title, supportURL };
};

const fromNetFilter = details => ({
    [details.rawFilter]:
        lookup.fromNetFilter(details.compiledFilter).map(listDetails),
});

const fromExtendedFilter = details => {
    const { hostname, pathname } = new URL(details.url || 'about:blank');
    const found = lookup.fromExtendedFilter(
        details.rawFilter,
        details.needle,
        hostname,
        details.domain,
        pathname,
        details.ignoreGeneric,
        details.ignoreSpecific
    );
    const response = Object.create(null);
    for ( let i = 0; i < found.length; i += 2 ) {
        response[found[i]] ??= [];
        response[found[i]].push(listDetails(found[i+1]));
    }
    return response;
};

/******************************************************************************/

self.onmessage = async function(e) {
    const msg = e.data;

    // Messages are still processed in order
    await initWasm();
    lookup ??= new ReverseLookup();

    switch ( msg.what ) {
    case 'resetLists':
        lists.clear();
        lookup.free();
        lookup = undefined;
        break;

    case 'setList': {
        const { assetKey, title, supportURL, content } = msg.details;
        lists.set(assetKey, { title, supportURL });
        lookup.setList(assetKey, content);
        break;
    }

    case 'fromNetFilter':
        self.postMessage({ id: msg.id, response: fromNetFilter(msg) });
        break;

    case 'fromExtendedFilter':
        self.postMessage({ id: msg.id, response: fromExtendedFilter(msg) });
        break;
    }
};

/******************************************************************************/
