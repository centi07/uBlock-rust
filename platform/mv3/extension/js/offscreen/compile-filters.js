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

import * as makeScriptlets from './make-scriptlets.js';
import * as s14e from '../../lib/s14e-serializer.js';
import { compileCustomFilters, finalizeRules } from '../ubo-parser.js';
import { builtinScriptlets } from '../resources/scriptlets.js';
import { fetchList } from './fetch-list.js';
import { getTrustedTokens } from '../trusted-tokens.js';
import { initWasm } from '../wasm-loader.js';
import { makeCosmeticScripts } from './make-cosmetic-filters.js';
import { safeReplace } from './safe-replace.js';

/******************************************************************************/

const browser = (self.browser || self.chrome);

const resourceTypes = await browser.runtime.sendMessage({
    what: 'compileFilters:getResourceTypes'
});

const fetchText = url => fetch(url).then(response => response.text());

/******************************************************************************/

function parseExpires(s) {
    const matches = s.match(/(\d+)\s*([wdhm]?)/i);
    if ( matches === null ) { return; }
    let updateAfter = parseInt(matches[1], 10);
    if ( updateAfter === 0 ) { return; }
    if ( matches[2] === 'w' ) {
        updateAfter *= 7 * 24;
    } else if ( matches[2] === 'h' ) {
        updateAfter = Math.max(updateAfter, 4) / 24;
    } else if ( matches[2] === 'm' ) {
        updateAfter = Math.max(updateAfter, 240) / 1440;
    }
    return updateAfter;
}

/******************************************************************************/

function extractMetadataFromList(content, fields) {
    const out = {};
    const head = content.slice(0, 1024);
    for ( let field of fields ) {
        field = field.replace(/\s+/g, '-');
        const re = new RegExp(`^(?:! *|# +)${field.replace(/-/g, '(?: +|-)')}: *(.+)$`, 'im');
        const match = re.exec(head);
        let value = match && match[1].trim() || undefined;
        if ( value !== undefined && value.startsWith('%') ) {
            value = undefined;
        }
        field = field.toLowerCase().replace(
            /-[a-z]/g, s => s.charAt(1).toUpperCase()
        );
        out[field] = value;
    }
    // Pre-process known fields
    if ( out.lastModified ) {
        out.lastModified = (new Date(out.lastModified)).getTime() || 0;
    }
    if ( out.expires ) {
        out.expires = parseExpires(out.expires);
    }
    return out;
}

/******************************************************************************/

export async function toMv3Data(rulesetid, compiledData) {
    const isolated = [];
    const main = [];

    if ( Boolean(compiledData) === false ) { return; }

    if ( compiledData.scriptletDetails.size !== 0 ) {
        makeScriptlets.resetFramework();
        const secret = self.crypto.randomUUID();
        for ( const details of compiledData.scriptletDetails.values() ) {
            makeScriptlets.compile(rulesetid, details);
        }
        const [
            templateBegin,
            templateCore,
            templateEnd,
        ] = await Promise.all([
            fetchText('./scriptlet-begin.template.js'),
            fetchText('./scriptlet.template.js'),
            fetchText('./scriptlet-end.template.js'),
        ]);
        const resultCore = makeScriptlets.commit(rulesetid, templateCore, secret);
        const resultFramework = makeScriptlets.commitFramework(templateBegin, templateEnd, secret);
        if ( resultCore.ISOLATED ) {
            const { hasRegexes, hasAncestors, hasEntities } = resultCore.ISOLATED;
            const hostnames = hasRegexes || hasAncestors || hasEntities ||
                resultCore.ISOLATED.hostnames.includes('*')
                ? '*'
                : resultCore.ISOLATED.hostnames;
            isolated.push({
                id: `${rulesetid}-isolated-scriptlets`,
                code: [
                    resultFramework.ISOLATED.beginCode,
                    resultCore.ISOLATED.code,
                    resultFramework.ISOLATED.endCode,
                ].join('\n'),
                hostnames,
            });
        }
        if ( resultCore.MAIN ) {
            const { hasRegexes, hasAncestors, hasEntities } = resultCore.MAIN;
            const hostnames = hasRegexes || hasAncestors || hasEntities ||
                resultCore.MAIN.hostnames.includes('*')
                ? '*'
                : resultCore.MAIN.hostnames;
            main.push({
                id: `${rulesetid}-main-scriptlets`,
                code: [
                    resultFramework.MAIN.beginCode,
                    resultCore.MAIN.code,
                    resultFramework.MAIN.endCode,
                ].join('\n'),
                hostnames,
            });
        }
    }

    if ( compiledData.specificCosmeticDetails.size ) {
        const result = makeCosmeticScripts(rulesetid, compiledData.specificCosmeticDetails);
        if ( result ) {
            const [
                cssAPI,
                isolatedAPI,
                proceduralAPI,
                template,
            ] = await Promise.all([
                fetchText('../scripting/css-api.js'),
                fetchText('../scripting/isolated-api.js'),
                fetchText('../scripting/css-procedural-api.js'),
                fetchText('./css-compiled.template.js'),
            ]);
            const code = [
                cssAPI,
                isolatedAPI,
                proceduralAPI,
                safeReplace(template, 'self.$cssSpecificData$', JSON.stringify(result.data)),
            ].join('\n');
            const hostnames = result.data.hasEntities || result.data.regexes.length
                ? '*'
                : result.data.hostnames;
            isolated.push({
                id: `${rulesetid}-css-specific`,
                code,
                hostnames,
            });
        }
    }

    const output = {}
    if ( compiledData.dnrRules.length ) {
        output.dnrRules = finalizeRules(compiledData.dnrRules);
    }
    if ( isolated.length ) {
        output.isolated = isolated;
    }
    if ( main.length ) {
        output.main = main;
    }

    return output;
}

/******************************************************************************/

async function updateList(list) {
    const context = {
        env: [
            'chromium',
            'native_css_has',
            'mv3',
            'ublock',
            'ubol',
        ],
    };
    const asset = { urls: [ list.id ] };
    const text = await fetchList(context, asset, ( ) => {
        browser.runtime.sendMessage({ what: 'keepAlive' });
    });
    if ( Boolean(text) === false ) { return; }

    const metadata = extractMetadataFromList(text, [
        'Expires',
        'Homepage',
        'Title',
    ])
    if ( /^https?:\/\/\S+/.test(metadata.homepage) === false ) {
        metadata.homepage = undefined;
    }

    const compiled = compileCustomFilters(text, {
        nativeCssHas: true,
        resourceTypes,
        trustedTokens: getTrustedTokens(),
    });
    await browser.runtime.sendMessage({
        what: 'compileFilters:updateImportedListData',
        listid: list.id,
        compiled: s14e.serialize(compiled, { compress: true }),
        title: metadata.title,
        homeURL: metadata.homepage,
        expires: metadata.expires || 7,
        filterStats: compiled.filterStats,
        ruleStats: compiled.ruleStats,
    });

    return compiled;
}

/******************************************************************************/

async function getCompiledListData(list) {
    const result = await browser.runtime.sendMessage({
        what: 'compileFilters:getImportedListCompiledData',
        listid: list.id,
    });
    if ( Boolean(result?.serialized) === false ) {
        return updateList(list);
    }
    return s14e.deserialize(result.serialized);
}

/******************************************************************************/

function mergeCompiledData(to, from) {
    if ( from.dnrRules ) {
        if ( to.dnrRules ) {
            to.dnrRules = to.dnrRules.concat(from.dnrRules);
        } else {
            to.dnrRules = from.dnrRules;
        }
    }
    if ( from.specificCosmeticDetails ) {
        if ( to.specificCosmeticDetails ) {
            for ( const [ fromSelector, fromDetails ] of from.specificCosmeticDetails ) {
                const toDetails = to.specificCosmeticDetails.get(fromSelector);
                if ( toDetails ) {
                    if ( toDetails.matches?.length ) {
                        toDetails.matches = toDetails.matches.concat(fromDetails.matches);
                    } else {
                        toDetails.matches = fromDetails.matches;
                    }
                    if ( toDetails.excludeMatches?.length ) {
                        toDetails.excludeMatches = toDetails.excludeMatches.concat(fromDetails.excludeMatches);
                    } else {
                        toDetails.excludeMatches = fromDetails.excludeMatches;
                    }
                } else {
                    to.specificCosmeticDetails.set(fromSelector, fromDetails);
                }
            }
        } else {
            to.specificCosmeticDetails = from.specificCosmeticDetails;
        }
    }
    if ( from.scriptletDetails ) {
        if ( to.scriptletDetails ) {
            for ( const [ fromKey, fromDetails ] of from.scriptletDetails ) {
                const toDetails = to.scriptletDetails.get(fromKey);
                if ( toDetails ) {
                    toDetails.trustedSource ||= fromDetails.trustedSource;
                    if ( toDetails.matches?.length ) {
                        toDetails.matches = toDetails.matches.concat(fromDetails.matches);
                    } else {
                        toDetails.matches = fromDetails.matches;
                    }
                    if ( toDetails.excludeMatches?.length ) {
                        toDetails.excludeMatches = toDetails.excludeMatches.concat(fromDetails.excludeMatches);
                    } else {
                        toDetails.excludeMatches = fromDetails.excludeMatches;
                    }
                } else {
                    to.scriptletDetails.set(fromKey, fromDetails);
                }
            }
        } else {
            to.scriptletDetails = from.scriptletDetails;
        }
    }
}

/******************************************************************************/

async function compileImportedList() {
    const lists = await browser.runtime.sendMessage({
        what: 'compileFilters:getEnabledImportedLists'
    });
    if ( Boolean(lists?.length) === false ) { return; }
    const promises = [];
    for ( const list of lists ) {
        if ( list.enabled !== true ) { continue; }
        promises.push(getCompiledListData(list));
    }
    const compiledData = await Promise.all(promises);
    const toMerge = compiledData.filter(a => a);
    if ( toMerge.length === 0 ) { return; }
    const merged = toMerge[0];
    while ( toMerge.length > 1 ) {
        mergeCompiledData(merged, toMerge.pop());
    }
    return merged;
}

/******************************************************************************/

async function compileSandboxFilters() {
    const text = await browser.runtime.sendMessage({
        what: 'compileFilters:getUserList'
    });
    if ( Boolean(text) === false ) { return; }
    return compileCustomFilters(text, {
        nativeCssHas: true,
        resourceTypes,
        trustedSource: true,
    });
}

/******************************************************************************/

(async ( ) => {
    await initWasm();
    makeScriptlets.init(builtinScriptlets);
    const [
        sandboxResult,
        importedResult,
    ] = await Promise.all([
        compileSandboxFilters(),
        compileImportedList(),
    ]);
    const sandboxCompiled = await toMv3Data('sandbox', sandboxResult) ?? {};
    const importedCompiled = await toMv3Data('imported', importedResult) ?? {};
    const msg = {
        what: 'compileFilters:result',
        sandbox: {},
        imported: {},
    };
    if ( sandboxCompiled.isolated?.length ) {
        msg.sandbox.ISOLATED = sandboxCompiled.isolated;
    }
    if ( sandboxCompiled.main?.length ) {
        msg.sandbox.MAIN = sandboxCompiled.main;
    }
    if ( sandboxCompiled.dnrRules?.length ) {
        msg.sandbox.dnrRules = sandboxCompiled.dnrRules;
    }
    if ( importedCompiled.isolated?.length ) {
        msg.imported.ISOLATED = importedCompiled.isolated;
    }
    if ( importedCompiled.main?.length ) {
        msg.imported.MAIN = importedCompiled.main;
    }
    if ( importedCompiled.dnrRules?.length ) {
        msg.imported.dnrRules = importedCompiled.dnrRules;
    }
    browser.runtime.sendMessage(msg);
})();

/******************************************************************************/
