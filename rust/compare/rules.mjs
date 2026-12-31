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

// Applies random operations to dynamic rules, and prints the outcomes. Meant
// to be used with two versions of the modules, to compare the outputs. Also
// compares the evaluation of requests by static filters and dynamic rules.
//
// Usage: node rules.mjs <package dir> <original|rust> <psl> <list> <count> <seed>

import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const [ dir, version, pslPath, listPath, count, seedArg ] = process.argv.slice(2);
const isRust = version === 'rust';
const load = async name => import(pathToFileURL(resolve(dir, name)));

globalThis.vAPI = undefined;
if ( isRust === false ) { await load('lib/regexanalyzer/regex.js'); }
const wasm = isRust ? readFileSync(resolve(dir, 'js/wasm/ubo_bg.wasm')) : undefined;
const flags = await load('js/static-net-filtering.js');
const snfe = new flags.StaticNetFilteringEngine();
if ( isRust ) { await snfe.init(wasm); }
const { default: publicSuffixList } = await load('js/publicsuffix.js');
const { default: punycode } = await load('lib/punycode.js');
publicSuffixList.parse(readFileSync(pslPath, 'utf8'), punycode.toASCII);
const { default: HostRules } = await load('js/dynamic-net-filtering.js');
const { default: URLRules } = await load('js/url-net-filtering.js');
if ( isRust === false ) {
    // Fix a bug of the original: entries were shared by both sets of rules
    // afterward, so changing a temporary rule could change a permanent one.
    const { assign } = URLRules.prototype;
    URLRules.prototype.assign = function(other) {
        assign.call(this, other);
        for ( const [ key, entries ] of this.rules ) {
            this.rules.set(key, entries.map(({ url, action }) => ({ url, action })));
        }
    };
}
const { default: Switches } = await load('js/hnswitches.js');
const { FilteringContext } = await load('js/filtering-context.js');
const sfp = await load('js/static-filtering-parser.js');
const io = await load('js/static-filtering-io.js');
const { FilterCompiler } = flags;

let seed = parseInt(seedArg, 10);
const random = n => {
    seed = seed + 0x6D2B79F5 | 0;
    let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) % n;
};
const pick = a => a[random(a.length)];

const hostnames = [
    '*', 'example.com', 'www.example.com', 'a.www.example.com', 'anotherexample.com', 'example.net',
    'cdn.example.net', 'foo.co.uk', 'www.foo.co.uk', 'co.uk', 'com', 'localhost', '127.0.0.1', '10.0.0.7',
    '[::1]', 'xn--bcher-kva.example', 'bücher.example', 'www.пример.рф', '例え。テスト', 'behind-the-scene',
    'file-scheme', 'EXAMPLE.com', 'bad!host', 'a@ü.example', 'xn--a',
];
const plain = hostnames.filter(s => /^[\w.[\]:-]+$/.test(s));
const hostTypes = [ '*', 'image', '3p', 'inline-script', '1p-script', '3p-script', '3p-frame', 'script', 'sub_frame', 'object', 'csp', 'popup', 'main_frame', 'xmlhttprequest' ];
const actions = [ 'block', 'allow', 'noop', 'nope' ];
const urls = [];
for ( const hn of plain.filter(s => s !== '*') ) {
    urls.push(`https://${hn}/`, `https://${hn}/a`, `https://${hn}/a/b.js`, `https://${hn}/ü`, `http://${hn}/a`);
}
// A few which are used often enough for rules to apply
const commonURLs = urls.slice(0, 10);
const pickURL = ( ) => pick(random(3) ? commonURLs : urls);
const switches = [
    'no-strict-blocking', 'no-popups', 'no-cosmetic-filtering', 'no-remote-fonts', 'no-large-media',
    'no-csp-reports', 'no-scripting', 'nope',
];

const randomRule = ( ) => pick([
    ( ) => [ pick(hostnames), pick(hostnames), pick(hostTypes), pick(actions) ],
    ( ) => [ pick(hostnames), '*', pick(hostTypes), pick(actions), 'extra' ].slice(0, 3 + random(3)),
    ( ) => [ pick(hostnames), pick(hostnames), '*', pick(actions) ],
    ( ) => [ pick(hostnames), pick(urls), pick(hostTypes), pick(actions) ],
    ( ) => [ `${pick(switches)}:`, pick(hostnames), pick([ 'true', 'false', 'on', 'off', 'x' ]) ],
])();
const randomRules = n => Array.from({ length: n }, ( ) =>
    randomRule().join(pick([ ' ', '  ', '\t' ]))
).join(pick([ '\n', '\r\n', '\n\n' ])) + pick([ '', '\n' ]);

const out = [];
const print = (...args) => { out.push(JSON.stringify(args)); };

const hosts = [ new HostRules(), new HostRules() ];
const urlRules = [ new URLRules(), new URLRules() ];
const sw = [ new Switches(), new Switches() ];
// Details of a failed evaluation are of no use
const registers = a => a.r === 0 ? 0 : [ a.r, a.n, a.z, a.y, a.context, a.url, a.type ];

const compiled = ( ) => {
    const writer = new io.CompiledListWriter();
    const parser = new sfp.AstFilterParser({ trustedSource: true, maxTokenLength: 7 });
    const compiler = new FilterCompiler();
    compiler.start(writer);
    for ( const line of readFileSync(listPath, 'utf8').split('\n') ) {
        parser.parse(line);
        if ( parser.isNetworkFilter() ) { compiler.compile(parser, writer); }
    }
    compiler.finish(writer);
    return writer.toString();
};
snfe.fromCompiled(new io.CompiledListReader(compiled()));
snfe.freeze();

// Same as in the original `pagestore.js`
const filterRequest = (fctxt, advanced) => {
    if ( isRust ) {
        const outcome = snfe.filterRequest(fctxt, urlRules[0], hosts[0], advanced);
        const log = (outcome & flags.BY_STATIC_FILTER) !== 0 ? snfe.toLogData().raw
            : (outcome & flags.BY_URL_RULE) !== 0 ? urlRules[0].toLogData()
                : (outcome & flags.BY_HOST_RULE) !== 0 ? hosts[0].toLogData()
                    : undefined;
        const important = (outcome & flags.BY_STATIC_FILTER) !== 0 && snfe.isBlockImportant();
        return [ outcome & 0b11, log, important ];
    }
    let log, important = false;
    let result = urlRules[0].evaluateZ(fctxt.getTabHostname(), fctxt.url, fctxt.type);
    if ( result !== 0 ) { log = urlRules[0].toLogData(); }
    if ( result === 0 && advanced ) {
        result = hosts[0].evaluateCellZY(fctxt.getTabHostname(), fctxt.getHostname(), fctxt.type);
        if ( result !== 0 && result !== 3 ) { log = hosts[0].toLogData(); }
    }
    if ( result === 0 || result === 3 ) {
        result = snfe.matchRequest(fctxt);
        if ( result !== 0 ) {
            log = snfe.toLogData().raw;
            important = snfe.isBlockImportant();
        }
    }
    return [ result, log, important ];
};

const filterHeaders = (fctxt, headers, advanced) => {
    if ( isRust ) {
        const outcome = snfe.filterHeaders(fctxt, [ headers ], urlRules[0], hosts[0], advanced);
        const log = (outcome & flags.BY_STATIC_FILTER) !== 0 ? snfe.toLogData().raw
            : (outcome & flags.BY_URL_RULE) !== 0 ? urlRules[0].toLogData()
                : (outcome & flags.BY_HOST_RULE) !== 0 ? hosts[0].toLogData()
                    : undefined;
        return [ outcome & 0b11, log ];
    }
    let result = snfe.matchHeaders(fctxt, headers);
    if ( result === 0 ) { return [ 0, undefined ]; }
    let log = snfe.toLogData().raw;
    if ( result === 1 && urlRules[0].evaluateZ(fctxt.getTabHostname(), fctxt.url, fctxt.type) === 2 ) {
        result = 2;
        log = urlRules[0].toLogData();
    }
    if ( result === 1 && advanced && hosts[0].evaluateCellZY(fctxt.getTabHostname(), fctxt.getHostname(), fctxt.type) === 2 ) {
        result = 2;
        log = hosts[0].toLogData();
    }
    return [ result, log ];
};

const requestTypes = [ 'image', 'script', 'sub_frame', 'xmlhttprequest', 'stylesheet', 'object', 'media' ];
const origins = plain.filter(s => s !== '*').map(s => `https://${s}/`);

const operations = [
    ( ) => { const i = random(2); const s = randomRules(random(30)); const append = random(3) !== 0;
        hosts[i].fromString(s, append); if ( random(8) === 0 ) { urlRules[i].fromString(s); } sw[i].fromString(s, append); return [ 'fromString', s ]; },
    ( ) => { const i = random(2); const parts = randomRule();
        return [ 'add', parts.join(' '), hosts[i].addFromRuleParts(parts.slice()), sw[i].addFromRuleParts(parts.slice()), urlRules[i].addFromRuleParts(parts.slice()) ]; },
    ( ) => { const i = random(2);
        const rules = [ ...hosts[i].toArray(), ...urlRules[i].toArray(), ...sw[i].toArray() ];
        const parts = rules.length ? pick(rules).split(' ') : randomRule();
        return [ 'remove', parts.join(' '), hosts[i].removeFromRuleParts(parts.slice()), sw[i].removeFromRuleParts(parts.slice()), urlRules[i].removeFromRuleParts(parts.slice()) ]; },
    ( ) => { const i = random(2); const args = [ pick(plain), pick(plain), pick(hostTypes.slice(0, 7)), 1 + random(3) ];
        return [ 'setCell', args, hosts[i].setCell(...args) ]; },
    ( ) => { const i = random(2); const args = [ pick(plain), pick(plain), pick(hostTypes.slice(0, 7)) ];
        return [ 'unsetCell', args, hosts[i].unsetCell(...args) ]; },
    ( ) => { const i = random(2); const args = [ pick([ '*', 'com', pick(plain) ]), pickURL(), pick([ '*', pick(hostTypes) ]), random(4) ];
        return [ 'setRule', args, urlRules[i].setRule(...args) ]; },
    ( ) => { const i = random(2); const args = [ pick(switches), pick(plain), random(3) ];
        return [ 'toggle', args, sw[i].toggle(...args) ]; },
    ( ) => { const i = random(2); const args = [ pick(switches), pick(plain), random(2) === 0, pick([ undefined, true, false ]) ];
        return [ 'toggleZ', args, sw[i].toggleZ(...args) ]; },
    ( ) => { const i = random(2); const src = pick(plain);
        const des = Object.fromEntries(Array.from({ length: random(5) }, ( ) => [ pick(plain), true ]));
        const same = [ hosts[i].hasSameRules(hosts[1-i], src, des), sw[i].hasSameRules(sw[1-i], src) ];
        if ( random(2) ) { return [ 'same', src, des, same ]; }
        const from = Array.from({ length: random(5) }, pickURL); const type = pick(hostTypes);
        return [ 'copy', src, des, same, hosts[i].copyRules(hosts[1-i], src, des), sw[i].copyRules(sw[1-i], src), urlRules[i].copyRules(urlRules[1-i], src, from, type) ]; },
    ( ) => { if ( random(5) ) { return []; } const i = random(2);
        hosts[i].assign(hosts[1-i]); urlRules[i].assign(urlRules[1-i]); sw[i].assign(sw[1-i]); return [ 'assign' ]; },
    ( ) => { if ( random(10) ) { return []; } const i = random(2);
        hosts[i].changed = urlRules[i].changed = sw[i].changed = false; return [ 'unchanged' ]; },
    ( ) => { if ( random(30) ) { return []; } const i = random(2);
        hosts[i].reset(); urlRules[i].reset(); sw[i].reset(); return [ 'reset' ]; },
];

for ( let n = 0; n < parseInt(count, 10); n++ ) {
    print(...pick(operations)());
    for ( let i = 0; i < 2; i++ ) {
        print(hosts[i].toString(), urlRules[i].toArray(), urlRules[i].toString(), sw[i].toString(),
            hosts[i].export1stPartyRules(), hosts[i].changed, urlRules[i].changed, sw[i].changed);
        for ( let j = 0; j < 4; j++ ) {
            const src = pick(plain), type = pick(hostTypes);
            const args = [ src, random(20) ? pick(plain) : '', type ];
            print(args, hosts[i].evaluateCellZY(...args), hosts[i].toLogData(), hosts[i].lookupRuleData(...args));
            const url = pickURL();
            print(src, url, type, urlRules[i].evaluateZ(src, url, type), registers(urlRules[i]), urlRules[i].toLogData());
            const name = pick(switches);
            print(name, src, sw[i].evaluate(name, src), sw[i].evaluateZ(name, src), registers(sw[i]));
        }
    }
    for ( let j = 0; j < 4; j++ ) {
        const top = pick(origins);
        const fctxt = new FilteringContext();
        fctxt.setURL(pickURL() + pick([ '', 'ads/', 'banner?x=1' ])).setType(pick(requestTypes))
             .setDocOriginFromURL(random(3) ? top : pick(origins)).setTabOriginFromURL(top);
        const advanced = random(2) === 0;
        const headers = [ { name: 'x-test', value: pick([ 'a', 'b', '1' ]) }, { name: 'none' } ];
        print(fctxt.url, fctxt.type, advanced, filterRequest(fctxt, advanced), filterHeaders(fctxt, headers, advanced));
    }
}

process.stdout.write(out.join('\n') + '\n');
