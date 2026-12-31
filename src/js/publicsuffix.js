/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2026-present Raymond Hill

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

/******************************************************************************/

import { SuffixList, wasmReady } from './wasm-loader.js';

/******************************************************************************/

// Browsers without the API need to be provided with the list.

const publicSuffix = globalThis.browser?.publicSuffix;

let list;

const setList = text => {
    list?.free();
    list = new SuffixList(text);
};

export default publicSuffix ? {
    getDomain(hostname) {
        if ( hostname === '' ) { return ''; }
        try {
            return publicSuffix.getDomain(hostname, { allowUnknownSuffix: true }) ?? '';
        } catch {
        }
        return '';
    },
} : {
    getDomain(hostname) {
        return list?.getDomain(hostname) ?? '';
    },
    parse(text) {
        setList(text);
    },
    toSelfie() {
        return list?.toText();
    },
    fromSelfie(selfie) {
        if ( typeof selfie !== 'string' || selfie === '' ) { return false; }
        if ( wasmReady === false ) { return false; }
        setList(selfie);
        return true;
    },
};
