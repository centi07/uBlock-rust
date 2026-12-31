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

import * as sfp from './static-filtering-parser.js';

import { NetEngine, initWasm, typeIdFromName } from './wasm-loader.js';
import { dropTask, queueTask } from './tasks.js';

import { FilteringContext } from './filtering-context.js';
import { domainFromHostname } from './uri-utils.js';
import { urlSkip } from './urlskip.js';

/******************************************************************************/

// Bits which describe the action of a filter, see
// `rust/crates/ubo-core/src/snfe/consts.rs`
const ALLOW_REALM = 0b01;
const IMPORTANT_REALM = 0b10;

// Do not change order. Compiled filter lists rely on this order being
// consistent across sessions.
const MODIFIER_TYPE_REDIRECT = 1;
const MODIFIER_TYPE_REDIRECTRULE = 2;
const MODIFIER_TYPE_REMOVEPARAM = 3;
const MODIFIER_TYPE_CSP = 4;
const MODIFIER_TYPE_PERMISSIONS = 5;
const MODIFIER_TYPE_URLTRANSFORM = 6;
const MODIFIER_TYPE_REPLACE = 7;
const MODIFIER_TYPE_URLSKIP = 8;

const modifierTypeFromName = new Map([
    [ 'redirect', MODIFIER_TYPE_REDIRECT ],
    [ 'redirect-rule', MODIFIER_TYPE_REDIRECTRULE ],
    [ 'removeparam', MODIFIER_TYPE_REMOVEPARAM ],
    [ 'csp', MODIFIER_TYPE_CSP ],
    [ 'permissions', MODIFIER_TYPE_PERMISSIONS ],
    [ 'uritransform', MODIFIER_TYPE_URLTRANSFORM ],
    [ 'replace', MODIFIER_TYPE_REPLACE ],
    [ 'urlskip', MODIFIER_TYPE_URLSKIP ],
]);

export const MAX_TOKEN_LENGTH = 7;

// Reserved token hashes, see `rust/crates/ubo-core/src/snfe/consts.rs`
const NO_TOKEN_HASH = 0x5000_0000;
const DOT_TOKEN_HASH = 0x1000_0000;

/******************************************************************************/

// Filters are compiled in Rust, see `rust/crates/ubo-core/src/snfe/compiler.rs`

export class FilterCompiler {
    constructor() {
        this.error = undefined;
    }

    start(/* writer */) {
    }

    compile(parser, writer) {
        this.error = undefined;
        const compiled = parser.compileNetworkFilter();
        if ( compiled === undefined ) { return false; }
        if ( compiled.length === 0 ) {
            const name = writer.properties.get('name') || '?';
            this.error = `Invalid network filter in ${name}: ${parser.raw}`;
            return false;
        }
        for ( let i = 0; i < compiled.length; i += 2 ) {
            writer.select(`NETWORK_FILTERS:${compiled[i+0]}`);
            writer.pushSerialized(compiled[i+1]);
        }
        return true;
    }

    finish(/* writer */) {
    }
}

/******************************************************************************/
/******************************************************************************/

// The matching engine is implemented in Rust, see `rust/crates/ubo-core`.

class EngineLogData {
    constructor([ result, raw, regex, tokenHash, reason ]) {
        this.result = result;
        this.source = 'static';
        this.tokenHash = tokenHash;
        this.raw = raw;
        this.regex = regex;
        if ( reason ) {
            this.reason = reason;
        }
    }
    isUntokenized() {
        return this.tokenHash === NO_TOKEN_HASH;
    }
    isPureHostname() {
        return this.tokenHash === DOT_TOKEN_HASH;
    }
}

// A modifier filter found to be a match. `refs` is shared by all the results
// originating from the same filter.

class ModifierResult {
    constructor(engine, refs, iunit, ireported, th, bits) {
        this.engine = engine;
        this.refs = refs;
        this.iunit = iunit;
        this.ireported = ireported;
        this.th = th;
        this.bits = bits;
    }

    get result() {
        return (this.bits & ALLOW_REALM) === 0 ? 1 : 2;
    }

    get value() {
        return this.refs.value;
    }

    get cache() {
        return this.refs.$cache;
    }

    set cache(a) {
        this.refs.$cache = a;
    }

    logData() {
        const r = new EngineLogData(
            this.engine.modifierLogData(this.iunit, this.ireported, this.th, this.bits)
        );
        r.modifier = true;
        return r;
    }
}

// Origin of the outcome of a request, see filterRequest()
export const BY_URL_RULE = 1 << 3;
export const BY_HOST_RULE = 1 << 4;
export const BY_STATIC_FILTER = 1 << 5;

function flattenHeaders(headers) {
    const out = [];
    for ( const { name, value } of headers.flat() ) {
        if ( typeof value !== 'string' ) { continue; }
        out.push(name, value);
    }
    return out;
}

export class StaticNetFilteringEngine {
    #engine;
    #isBlockImportant = false;
    #modifierRefs = new Map();
    #optimizeTaskId;

    constructor() {
        this.selfieVersion = '12';
        this.MAX_TOKEN_LENGTH = MAX_TOKEN_LENGTH;
        this.requestHeaderHostnames = new Set();
    }

    // Nothing is matched until this is done. The compiled module needs to be
    // provided only where it can't be fetched.
    async init(source) {
        await initWasm(source);
        this.#engine ??= new NetEngine(domainFromHostname);
    }

    get acceptedCount() {
        return this.#engine?.acceptedCount ?? 0;
    }

    get discardedCount() {
        return this.#engine?.discardedCount ?? 0;
    }

    reset() {
        this.#cancelOptimize();
        this.#modifierRefs.clear();
        this.requestHeaderHostnames.clear();
        this.#engine?.reset();
    }

    freeze() {
        this.#engine.freeze();
        this.#modifierRefs.clear();
        // Optimizing is not critical for the static network filtering engine to
        // work properly, so defer this until later to allow for reduced delay to
        // readiness when no valid selfie is available.
        this.#optimizeLater(2000);
    }

    optimize() {
        this.#cancelOptimize();
        this.#engine.optimize(0xFFFFFFFF);
    }

    #optimizeLater(delay) {
        this.#cancelOptimize();
        this.#optimizeTaskId = queueTask(( ) => {
            this.#optimizeTaskId = undefined;
            const t0 = Date.now();
            while ( this.#engine.optimize(64) === false ) {
                if ( (Date.now() - t0) < 40 ) { continue; }
                return this.#optimizeLater(1000);
            }
        }, delay);
    }

    #cancelOptimize() {
        if ( this.#optimizeTaskId === undefined ) { return; }
        dropTask(this.#optimizeTaskId);
        this.#optimizeTaskId = undefined;
    }

    async toSelfie() {
        this.#cancelOptimize();
        return {
            version: this.selfieVersion,
            data: this.#engine.toSelfie(),
        };
    }

    async fromSelfie(selfie) {
        if ( typeof selfie !== 'object' || selfie === null ) { return false; }
        if ( selfie.version !== this.selfieVersion ) { return false; }
        if ( selfie.data instanceof Uint8Array === false ) { return false; }
        this.reset();
        if ( this.#engine.fromSelfie(selfie.data) === false ) { return false; }
        this.requestHeaderHostnames = new Set(this.#engine.requestHeaderHostnames());
        return true;
    }

    // Either the content of a compiled list, or an instance of
    // CompiledListReader
    fromCompiled(reader) {
        if ( typeof reader === 'string' ) {
            this.#engine.addCompiled(reader);
            this.requestHeaderHostnames = new Set(this.#engine.requestHeaderHostnames());
            return;
        }
        const parts = [];
        for ( const id of [ 'GOOD', 'BAD', 'REQUESTHEADER' ] ) {
            const block = reader.blocks.get(`NETWORK_FILTERS:${id}`);
            if ( block === undefined ) { continue; }
            parts.push(
                `#block-start-NETWORK_FILTERS:${id}\n${block}#block-end-NETWORK_FILTERS:${id}\n`
            );
        }
        if ( parts.length === 0 ) { return; }
        this.#engine.addCompiled(parts.join(''));
        this.requestHeaderHostnames = new Set(this.#engine.requestHeaderHostnames());
    }

    #setRequest(fctxt) {
        let typeId = typeIds.get(fctxt.type);
        if ( typeId === undefined ) {
            typeId = typeIdFromName(`${fctxt.type}`);
            typeIds.set(fctxt.type, typeId);
        }
        this.#engine.setRequest(
            fctxt.url,
            fctxt.getHostname(),
            fctxt.getDocHostname(),
            fctxt.getTabHostname(),
            fctxt.getIPAddress(),
            typeId,
            fctxt.method || 0,
            fctxt.is3rdPartyToDoc()
        );
    }

    #toVerdict(result) {
        this.#isBlockImportant = (result & 0b100) !== 0;
        return result & 0b011;
    }

    // Returns the modifiers to apply, along with the exception filters which
    // caused some modifiers to be discarded.
    matchAndFetchModifiers(fctxt, modifierName) {
        if ( this.#engine === undefined ) { return; }
        this.#setRequest(fctxt);
        this.#isBlockImportant = false;
        const found = this.#engine.matchModifiers(modifierTypeFromName.get(modifierName));
        if ( found.length === 0 ) { return; }
        const out = [];
        for ( let i = 0; i < found.length; i += 4 ) {
            const iunit = found[i+0];
            let refs = this.#modifierRefs.get(iunit);
            if ( refs === undefined ) {
                refs = { value: this.#engine.modifierValue(iunit), $cache: null };
                this.#modifierRefs.set(iunit, refs);
            }
            out.push(new ModifierResult(
                this.#engine, refs, iunit, found[i+1], found[i+2], found[i+3]
            ));
        }
        return out;
    }

    /**
     * Matches a URL string using filtering context.
     * @param {FilteringContext} fctxt - The filtering context
     * @param {integer} [modifier=0] - A bit vector modifying the behavior of the
     *   matching algorithm:
     *   Bit 0: match exact type.
     *   Bit 1: lookup allow realm regardless of whether there was a match in
     *          block realm.
     *
     * @returns {integer} 0=no match, 1=block, 2=allow (exception)
     */
    matchRequest(fctxt, modifiers = 0) {
        if ( this.#engine === undefined ) { return 0; }
        this.#setRequest(fctxt);
        return this.#toVerdict(
            this.#engine.matchRequest((modifiers & 0b01) !== 0, (modifiers & 0b10) !== 0)
        );
    }

    matchHeaders(fctxt, ...headers) {
        if ( this.#engine === undefined ) { return 0; }
        this.#setRequest(fctxt);
        return this.#toVerdict(this.#engine.matchHeaders(flattenHeaders(headers)));
    }

    /**
     * Evaluates dynamic rules, then static filters where no rule applies.
     * @param {FilteringContext} fctxt - The filtering context
     * @param {DynamicURLRuleFiltering} urlRules
     * @param {DynamicHostRuleFiltering} hostRules
     * @param {boolean} useHostRules
     *
     * @returns {integer} Bits 0-1: 0=no match, 1=block, 2=allow. Other bits
     *   tell which engines have log data about the result, see `BY_...`.
     */
    filterRequest(fctxt, urlRules, hostRules, useHostRules) {
        if ( this.#engine === undefined ) { return 0; }
        this.#setRequest(fctxt);
        return this.#toOutcome(this.#engine.filterRequest(
            fctxt.type,
            urlRules.rules,
            hostRules.rules,
            useHostRules
        ));
    }

    // Same as above for static filters which depend on response headers. These
    // are evaluated first, and only `allow` rules can override them.
    filterHeaders(fctxt, headers, urlRules, hostRules, useHostRules) {
        if ( this.#engine === undefined ) { return 0; }
        this.#setRequest(fctxt);
        return this.#toOutcome(this.#engine.filterHeaders(
            fctxt.type,
            flattenHeaders(headers),
            urlRules.rules,
            hostRules.rules,
            useHostRules
        ));
    }

    #toOutcome(result) {
        this.#isBlockImportant = (result & 0b100) !== 0;
        return result & ~0b100;
    }

    redirectRequest(redirectEngine, fctxt) {
        const directives = this.matchAndFetchModifiers(fctxt, 'redirect-rule');
        // No directive is the most common occurrence.
        if ( directives === undefined ) { return; }
        const highest = directives.length - 1;
        // More than a single directive means more work.
        if ( highest !== 0 ) {
            directives.sort((a, b) => compareRedirectRequests(redirectEngine, a, b));
        }
        // Redirect to highest-ranked directive
        const directive = directives[highest];
        if ( (directive.bits & ALLOW_REALM) !== 0 ) { return directives; }
        const { token } = parseRedirectRequestValue(directive);
        fctxt.redirectURL = redirectEngine.tokenToURL(fctxt, token);
        if ( fctxt.redirectURL === undefined ) { return; }
        return directives;
    }

    transformURL(fctxt, out = []) {
        const directives = this.matchAndFetchModifiers(fctxt, 'uritransform');
        if ( directives === undefined ) { return; }
        const redirectURL = new URL(fctxt.url);
        for ( const directive of directives ) {
            if ( (directive.bits & ALLOW_REALM) !== 0 ) {
                out.push(directive);
                continue;
            }
            if ( directive.cache === null ) {
                directive.cache = sfp.parseReplaceByRegexValue(directive.value);
            }
            const cache = directive.cache;
            if ( cache === undefined ) { continue; }
            let { re } = cache;
            const before = redirectURL.href;
            if ( re === undefined ) {
                const logdata = directive.logData();
                if ( logdata === undefined ) { continue; }
                try { re = new RegExp(logdata.regex, cache.flags); }
                catch { continue; }
            }
            if ( re.test(before) !== true ) { continue; }
            const after = before.replace(re, cache.replacement);
            try { void new URL(after); } catch { continue; }
            if ( after === before ) { continue; }
            redirectURL.href = after;
            out.push(directive);
            break;
        }
        if ( out.length === 0 ) { return; }
        if ( redirectURL.href !== fctxt.url ) {
            fctxt.redirectURL = redirectURL.href;
        }
        return out;
    }

    urlSkip(fctxt, blocked, out = []) {
        if ( fctxt.redirectURL !== undefined ) { return; }
        const directives = this.matchAndFetchModifiers(fctxt, 'urlskip');
        if ( directives === undefined ) { return; }
        for ( const directive of directives ) {
            if ( (directive.bits & ALLOW_REALM) !== 0 ) {
                out.push(directive);
                continue;
            }
            const urlin = fctxt.url;
            const value = directive.value;
            const steps = value.includes(' ') && value.split(/ +/) || [ value ];
            const urlout = urlSkip(urlin, blocked, steps, directive);
            if ( urlout === undefined ) { continue; }
            if ( urlout === urlin ) { continue; }
            fctxt.redirectURL = urlout;
            out.push(directive);
            break;
        }
        if ( out.length === 0 ) { return; }
        return out;
    }

    // https://github.com/uBlockOrigin/uBlock-issues/issues/1626
    //   Do not redirect when the number of query parameters does not change.

    filterQuery(fctxt, out = []) {
        if ( fctxt.redirectURL !== undefined ) { return; }
        const directives = this.matchAndFetchModifiers(fctxt, 'removeparam');
        if ( directives === undefined ) { return; }
        const url = fctxt.url;
        const qpos = url.indexOf('?');
        if ( qpos === -1 ) { return; }
        let hpos = url.indexOf('#', qpos + 1);
        if ( hpos === -1 ) { hpos = url.length; }
        const params = [];
        const query = url.slice(qpos + 1, hpos);
        for ( let i = 0; i < query.length; ) {
            let pos = query.indexOf('&', i);
            if ( pos === -1 ) { pos = query.length; }
            const kv = query.slice(i, pos);
            i = pos + 1;
            pos = kv.indexOf('=');
            if ( pos !== -1 ) {
                params.push(kv.slice(0, pos), kv.slice(pos + 1));
            } else {
                params.push(kv, '');
            }
        }
        const beforeParamCount = params.length;
        for ( const directive of directives ) {
            if ( params.length === 0 ) { break; }
            const isException = (directive.bits & ALLOW_REALM) !== 0;
            if ( isException && directive.value === '' ) {
                out.push(directive);
                break;
            }
            const { all, bad, name, not, re } = parseQueryPruneValue(directive);
            if ( bad ) { continue; }
            if ( all ) {
                if ( isException === false ) { params.length = 0; }
                out.push(directive);
                break;
            }
            let filtered = false;
            let matched = false;
            let i = params.length;
            while ( i > 0 ) {
                i -= 2;
                if ( name !== undefined ) {
                    matched = params[i] === name;
                } else if ( re !== undefined ) {
                    const key = params[i+0];
                    const raw = params[i+1];
                    let value = raw;
                    try { value = decodeURIComponent(value); }
                    catch { }
                    matched = re.test(`${key}=${value}`);
                }
                if ( matched === not ) { continue; }
                if ( isException === false ) {
                    params.splice(i, 2);
                }
                filtered = true;
            }
            if ( filtered ) {
                out.push(directive);
            }
        }
        if ( out.length === 0 ) { return; }
        if ( params.length !== beforeParamCount ) {
            fctxt.redirectURL = url.slice(0, qpos);
            if ( params.length !== 0 ) {
                const queryParts = [];
                for ( let i = 0; i < params.length; i += 2 ) {
                    const key = params[i+0];
                    const val = params[i+1];
                    queryParts.push(val !== '' ? `${key}=${val}` : key);
                }
                fctxt.redirectURL += '?' + queryParts.join('&');
            }
            if ( hpos !== url.length ) {
                fctxt.redirectURL += url.slice(hpos);
            }
        }
        return out;
    }

    hasQuery(fctxt) {
        return fctxt.url.includes('?');
    }

    toLogData() {
        const data = this.#engine?.logData();
        if ( data !== undefined ) { return new EngineLogData(data); }
    }

    isBlockImportant() {
        return this.#isBlockImportant;
    }

    getFilterCount() {
        return this.acceptedCount - this.discardedCount;
    }

    test(details) {
        const { url, type, from, redirectEngine } = details;
        if ( url === undefined ) { return; }
        const fctxt = new FilteringContext();
        fctxt.setURL(url);
        fctxt.setType(type || '');
        fctxt.setDocOriginFromURL(from || '');
        const r = this.matchRequest(fctxt);
        const out = [ `url: ${url}` ];
        if ( type ) {
            out.push(`type: ${type}`);
        }
        if ( from ) {
            out.push(`context: ${from}`);
        }
        if ( r !== 0 ) {
            const logdata = this.toLogData();
            if ( r === 1 ) {
                out.push(`blocked: ${logdata.raw}`);
            } else if ( r === 2 ) {
                out.push(`unblocked: ${logdata.raw}`);
            }
        } else {
            out.push('not blocked');
        }
        if ( r !== 1 ) {
            const entries = this.transformURL(fctxt);
            if ( entries ) {
                for ( const entry of entries ) {
                    out.push(`modified: ${entry.logData().raw}`);
                }
            }
            if ( fctxt.redirectURL !== undefined && this.hasQuery(fctxt) ) {
                const entries = this.filterQuery(fctxt, 'removeparam');
                if ( entries ) {
                    for ( const entry of entries ) {
                        out.push(`modified: ${entry.logData().raw}`);
                    }
                }
            }
            if ( fctxt.type === 'main_frame' || fctxt.type === 'sub_frame' ) {
                const csps = this.matchAndFetchModifiers(fctxt, 'csp');
                if ( csps ) {
                    for ( const csp of csps ) {
                        out.push(`modified: ${csp.logData().raw}`);
                    }
                }
                const pps = this.matchAndFetchModifiers(fctxt, 'permissions');
                if ( pps ) {
                    for ( const pp of pps ) {
                        out.push(`modified: ${pp.logData().raw}`);
                    }
                }
            }
        } else if ( redirectEngine ) {
            const redirects = this.redirectRequest(redirectEngine, fctxt);
            if ( redirects ) {
                for ( const redirect of redirects ) {
                    out.push(`modified: ${redirect.logData().raw}`);
                }
            }
        }
        const urlskips = this.matchAndFetchModifiers(fctxt, 'urlskip');
        if ( urlskips ) {
            for ( const urlskip of urlskips ) {
                out.push(`modified: ${urlskip.logData().raw}`);
            }
        }
        return out.join('\n');
    }

    dump() {
        return [
            'Static Network Filtering Engine internals:',
            `  Accepted: ${this.acceptedCount.toLocaleString('en')}`,
            `  Discarded: ${this.discardedCount.toLocaleString('en')}`,
        ].join('\n');
    }
}

const typeIds = new Map();

/******************************************************************************/

function parseRedirectRequestValue(directive) {
    if ( directive.cache === null ) {
        directive.cache = sfp.parseRedirectValue(directive.value);
    }
    return directive.cache;
}

function compareRedirectRequests(redirectEngine, a, b) {
    const { token: atok, priority: aint, bits: abits } =
        parseRedirectRequestValue(a);
    if ( redirectEngine.hasToken(atok) === false ) { return -1; }
    const { token: btok, priority: bint, bits: bbits } =
        parseRedirectRequestValue(b);
    if ( redirectEngine.hasToken(btok) === false ) { return 1; }
    if ( abits !== bbits ) {
        if ( (abits & IMPORTANT_REALM) !== 0 ) { return 1; }
        if ( (bbits & IMPORTANT_REALM) !== 0 ) { return -1; }
        if ( (abits & ALLOW_REALM) !== 0 ) { return -1; }
        if ( (bbits & ALLOW_REALM) !== 0 ) { return 1; }
    }
    return aint - bint;
}

function parseQueryPruneValue(directive) {
    if ( directive.cache === null ) {
        directive.cache =
            sfp.parseQueryPruneValue(directive.value);
    }
    return directive.cache;
}

/******************************************************************************/
