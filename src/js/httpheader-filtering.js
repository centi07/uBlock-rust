/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2021-present Raymond Hill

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

import {
    getAcceptedCount,
    getDiscardedCount,
    getExtEngine,
    siteArgs,
} from './ext-engine.js';
import logger from './logger.js';
import { sessionFirewall } from './filtering-engines.js';
import µb from './background.js';

/******************************************************************************/

const headerIndexFromName = function(name, headers, start = 0) {
    for ( let i = start; i < headers.length; i++ ) {
        if ( headers[i].name.toLowerCase() !== name ) { continue; }
        return i;
    }
    return -1;
};

const logOne = function(isException, token, fctxt) {
    fctxt.duplicate()
        .setRealm('extended')
        .setType('header')
        .setFilter({
            modifier: true,
            result: isException ? 2 : 1,
            source: 'extended',
            raw: `${(isException ? '#@#' : '##')}^responseheader(${token})`,
        })
        .toLogger();
};

const httpheaderFilteringEngine = {
    get acceptedCount() {
        return getAcceptedCount('header');
    },
    get discardedCount() {
        return getDiscardedCount('header');
    }
};

httpheaderFilteringEngine.apply = function(fctxt, headers) {
    const hostname = fctxt.getHostname();
    if ( hostname === '' ) { return; }

    // Prefix: '+' for headers to remove, '-' for exceptions
    const names = getExtEngine()?.headers(
        ...siteArgs(hostname, fctxt.getDomain(), fctxt.url)
    ) ?? [];
    if ( names.length === 0 ) { return; }

    // https://github.com/gorhill/uBlock/issues/2835
    //   Do not filter response headers if the site is under an `allow` rule.
    if ( µb.userSettings.advancedUserEnabled ) {
        if ( sessionFirewall.evaluateCellZY(hostname, hostname, '*') === 2 ) { return; }
    }

    let modified = false;

    for ( const entry of names ) {
        const name = entry.slice(1);
        if ( entry.startsWith('-') ) {
            if ( logger.enabled ) {
                logOne(true, name, fctxt);
            }
            continue;
        }
        let i = 0;
        for (;;) {
            i = headerIndexFromName(name, headers, i);
            if ( i === -1 ) { break; }
            headers.splice(i, 1);
            if ( logger.enabled ) {
                logOne(false, name, fctxt);
            }
            modified = true;
        }
    }

    return modified;
};

/******************************************************************************/

export default httpheaderFilteringEngine;

/******************************************************************************/
