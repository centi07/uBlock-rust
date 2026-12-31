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

// Runs the modules in charge of extended filters outside of a browser, and
// prints everything they do for a sample of sites. Meant to be used with two
// versions of the modules, to compare the outputs.
//
// Usage: node ext.mjs <src dir> <wasm dir or -> <psl> <list> [site count] [selfie]
//
// Environment: FULL=1 to print long strings instead of their hash

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const [ srcDir, wasmDir, pslPath, listPath, siteCount = '3000', mode ] = process.argv.slice(2);

/******************************************************************************/

// Replace the modules which depend on a browser

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ubo-ext-'));
process.on('exit', ( ) => { fs.rmSync(dir, { recursive: true }); });
fs.cpSync(path.join(srcDir, 'js'), path.join(dir, 'js'), { recursive: true });
fs.cpSync(path.join(srcDir, 'lib'), path.join(dir, 'lib'), { recursive: true });
fs.writeFileSync(path.join(dir, 'package.json'), '{ "type": "module" }');
if ( wasmDir !== '-' ) {
    fs.cpSync(wasmDir, path.join(dir, 'js/wasm'), { recursive: true });
}
const stub = (name, content) => fs.writeFileSync(path.join(dir, 'js', name), content);
stub('background.js', 'export default globalThis.µb;');
stub('logger.js', 'export default globalThis.logger;');
stub('broadcast.js', 'export const onBroadcast = ( ) => {};');
stub('cachestorage.js', 'export default {};');
stub('vapi-scripting.js', 'export const reset = ( ) => {};');
stub('make-scriptlets.js', `
    export const resetAll = ( ) => {}, resetFramework = ( ) => {};
    export const init = ( ) => {}, importScriptlet = ( ) => {};
    export const compile = (_, { args, matches, excludeMatches }) => {
        globalThis.record('inject', { args, matches, excludeMatches });
    };
    export const commit = ( ) => ({}), commitFramework = ( ) => ({});
`);

// Fix the bugs of the original which are known to be fixed in the Rust version
const fix = (name, before, after) => {
    const file = path.join(dir, 'js', name);
    const text = fs.readFileSync(file, 'utf8');
    if ( text.includes(before) === false ) { throw new Error(`Can't fix ${name}`); }
    fs.writeFileSync(file, text.replace(before, ( ) => after));
};
if ( wasmDir === '-' ) {
    // Response headers could no longer be processed after such a filter:
    //   #@#^responseheader(refresh)
    fix('httpheader-filtering.js', "'', 1, headerName", "'', `-${headerName}`");
    // The selector was lost: .ad:matches-media(print)
    fix('cosmetic-filtering.js', 'let style;\n', 'let style;\n    selector ||= pfilter.selector;\n');
    // The exception was used as a filter: *#@#.ad
    fix('cosmetic-filtering.js', "args[1] === '*'", 'false');
}

let records = [];
const shorten = s => process.env.FULL || s.length < 1000
    ? s
    : `${s.length}:${createHash('sha1').update(s).digest('hex')}`;
const record = globalThis.record = (...args) => { records.push(args); };

let timers = [];
const fctxt = {
    setFilter(filter) { record('log', filter); return this; },
};
for ( const name of [ 'duplicate', 'fromTabId', 'setRealm', 'setType', 'setURL', 'setDocOriginFromURL', 'toLogger' ] ) {
    fctxt[name] = ( ) => fctxt;
}
const env = [ 'ublock', 'firefox', 'native_css_has', 'html_filtering', 'ipaddress' ];
globalThis.self = globalThis;
globalThis.fetch = async ( ) => ({ text: async ( ) => '' });
globalThis.vAPI = {
    defer: { create: fn => ({
        on() { timers.push(fn); },
        off() {},
        onidle() {},
        ongoing() { return true; },
    }) },
    tabs: { insertCSS: (tabId, details) => { record('css', shorten(details.code)); } },
    webextFlavor: { soup: new Set(), env },
    generateSecret: ( ) => '',
};
const errors = [];
globalThis.logger = { enabled: true, writeOne: details => { errors.push(details.text); } };
globalThis.µb = {
    canFilterResponseData: true,
    filteringContext: fctxt,
    hiddenSettings: { allowGenericProceduralFilters: mode === 'procedural' },
    trustedSites: { getMatcher: ( ) => ({ match: ( ) => false, data: new Map() }) },
    userSettings: { advancedUserEnabled: true },
};

/******************************************************************************/

const load = name => import(pathToFileURL(path.join(dir, 'js', name)));
if ( wasmDir === '-' ) {
    await import(pathToFileURL(path.join(dir, 'lib/regexanalyzer/regex.js')));
} else {
    const { initWasm } = await load('wasm-loader.js');
    await initWasm(fs.readFileSync(path.join(wasmDir, 'ubo_bg.wasm')));
}
const { default: publicSuffixList } = await load('publicsuffix.js');
const { default: punycode } = await import(pathToFileURL(path.join(dir, 'lib/punycode.js')));
publicSuffixList.parse(fs.readFileSync(pslPath, 'utf8'), punycode.toASCII);
const { domainFromHostname } = await load('uri-utils.js');
const { redirectEngine } = await load('redirect-engine.js');
const { builtinScriptlets } = await load('resources/scriptlets.js');
for ( const { name, aliases } of builtinScriptlets ) {
    for ( const alias of aliases || [] ) { redirectEngine.aliases.set(alias, name); }
}
const { getTrustedTokens } = await load('trusted-tokens.js');
const { sessionFirewall } = await load('filtering-engines.js');
const { default: staticExt } = await load('static-ext-filtering.js');
const { default: cosmetic } = await load('cosmetic-filtering.js');
const { default: scriptlets } = await load('scriptlet-filtering.js');
const { default: headers } = await load('httpheader-filtering.js');
const { default: html } = await load('html-filtering.js');
const io = await load('static-filtering-io.js');

// Same as in the original `storage.js`
const originalCompile = async text => {
    const sfp = await load('static-filtering-parser.js');
    const { FilterCompiler } = await load('static-net-filtering.js');
    const { LineIterator } = await load('text-utils.js');
    const writer = new io.CompiledListWriter();
    writer.properties.set('name', 'list');
    const parser = new sfp.AstFilterParser({
        trustedSource: true,
        maxTokenLength: 7,
        nativeCssHas: true,
        canFilterResponseBody: true,
        trustedTokens: getTrustedTokens(),
    });
    const compiler = new FilterCompiler();
    const lineIter = new LineIterator(sfp.utils.preparser.prune(text, env));
    compiler.start(writer);
    while ( lineIter.eot() === false ) {
        let line = lineIter.next();
        while ( line.endsWith(' \\') ) {
            if ( lineIter.peek(4) !== '    ' ) { break; }
            line = line.slice(0, -2).trim() + lineIter.next().trim();
        }
        parser.parse(line);
        if ( parser.isFilter() === false ) { continue; }
        if ( parser.hasError() ) {
            errors.push(`Invalid filter (list): ${parser.raw}`);
            continue;
        }
        if ( parser.isExtendedFilter() ) {
            staticExt.compile(parser, writer);
            continue;
        }
        if ( parser.isNetworkFilter() === false ) { continue; }
        if ( compiler.compile(parser, writer) ) { continue; }
        if ( compiler.error !== undefined ) { errors.push(compiler.error); }
    }
    compiler.finish(writer);
    return writer.toString();
};

const rustCompile = async text => {
    const { compileList } = await load('wasm-loader.js');
    const [ compiled, ...messages ] = compileList(
        text, 'list', true, Array.from(getTrustedTokens()), true, true,
        mode === 'procedural', Array.from(redirectEngine.aliases).flat(), env
    );
    errors.push(...messages);
    return compiled;
};

/******************************************************************************/

const out = [];
const sortKeys = (k, v) => v instanceof Object && Array.isArray(v) === false
    ? Object.fromEntries(Object.entries(v).sort((a, b) => a[0] < b[0] ? -1 : 1))
    : v;
const print = (...args) => { out.push(JSON.stringify(args, sortKeys)); };
const time = async (name, fn) => {
    const t0 = performance.now();
    const r = await fn();
    process.stderr.write(`${name}: ${(performance.now() - t0).toFixed(1)} ms\n`);
    return r;
};

// Time spent in each function, by call
const timings = new Map();
const timed = (name, fn) => {
    const t0 = performance.now();
    const r = fn();
    const entry = timings.get(name) ?? timings.set(name, []).get(name);
    entry.push(performance.now() - t0);
    return r;
};

const text = fs.readFileSync(listPath, 'utf8');
const compile = wasmDir === '-' ? originalCompile : rustCompile;
if ( mode === 'warm' ) { await compile(text); errors.length = 0; }
const compiled = await time('compile', ( ) => compile(text));
for ( const line of compiled.split('\n') ) { print('compiled', line); }
for ( const line of errors ) { print('error', line); }

await time('load', ( ) => {
    staticExt.reset();
    staticExt.fromCompiledContent(
        wasmDir === '-' ? new io.CompiledListReader(compiled) : compiled,
        { skipCosmetic: false, skipGenericCosmetic: false }
    );
    staticExt.freeze();
});
const counts = ( ) => [ cosmetic, scriptlets, headers, html ].map(a => [ a.acceptedCount, a.discardedCount ]);
print('counts', counts(), cosmetic.getFilterCount(), scriptlets.getFilterCount(), html.getFilterCount());
if ( mode === 'selfie' ) {
    const selfie = structuredClone(await time('to selfie', ( ) => staticExt.toSelfie()));
    staticExt.reset();
    await time('from selfie', ( ) => staticExt.fromSelfie(selfie));
}
for ( const line of cosmetic.dump().split('\n') ) { print('dump', line); }

// Pseudo-random, but always the same
let seed = 1;
const random = n => {
    seed = seed + 0x6D2B79F5 | 0;
    let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) % n;
};
const pick = a => a[random(a.length)];

const targets = new Set();
const hashes = new Set();
for ( const line of compiled.split('\n') ) {
    let match = /^\[(?:8|32|64),"([^"]+)"/.exec(line);
    if ( match ) { targets.add(match[1]); continue; }
    match = /^\[0,(\d+),/.exec(line);
    if ( match ) { hashes.add(parseInt(match[1], 10)); }
}
const allTargets = Array.from(targets);
const allHashes = Array.from(hashes);
const special = allTargets.filter(s => /[/>*]/.test(s));

const siteFromTarget = target => {
    if ( target.startsWith('/') ) {
        target = target.slice(1, -1).replace(/\\\./g, '.').replace(/\\d\+/g, '1').replace(/[^\w./-]/g, '');
    }
    target = target.replace('>>', '').replace(/\*$/, pick([ 'com', 'co.uk', 'net' ]));
    const [ , hostname, pathname ] = /^([^/]*)(.*)$/.exec(target);
    const prefix = pick([ '', '', 'www.', 'a.b.' ]);
    // The original compares hostnames with a trailing dot in an unusual way
    return { hostname: `${prefix}${hostname}`.toLowerCase().replace(/\.+$/, ''), pathname: `${pathname || '/'}${pick([ '', 'x/y.html?q=1' ])}` };
};

sessionFirewall.fromString('allowed.example allowed.example * allow');

const responseHeaders = [ 'Refresh', 'Location', 'set-cookie', 'report-to', 'content-type', 'Set-Cookie' ];
const recent = [];
await time('sites', async ( ) => {
    for ( let i = 0; i < parseInt(siteCount, 10); i++ ) {
        let site = i !== 0 && random(4) === 0
            ? pick(recent)
            : siteFromTarget(pick(random(4) === 0 && special.length ? special : allTargets));
        if ( i === 10 ) { site = { hostname: 'allowed.example', pathname: '/' }; }
        recent.push(site);
        const { hostname, pathname } = site;
        const domain = domainFromHostname(hostname);
        const url = `https://${hostname}${pathname}`;
        const request = { tabId: 1, frameId: 0, hostname, domain, url };
        const options = {
            noSpecificCosmeticFiltering: random(10) === 0,
            noGenericCosmeticFiltering: random(3) === 0,
            dontInject: random(10) === 0,
        };
        records = [];
        const specific = timed('specific', ( ) => cosmetic.retrieveSpecificSelectors(request, options));
        specific.injectedCSS = shorten(specific.injectedCSS ?? '');
        const wanted = [ random(0xFFFFFF) ];
        for ( let j = random(20); j > 0; j-- ) { wanted.push(pick(allHashes)); }
        const generic = timed('generic', ( ) => cosmetic.retrieveGenericSelectors({
            tabId: 1,
            frameId: 0,
            hostname: random(3) === 0 ? hostname : '',
            hashes: wanted,
            exceptions: specific.exceptionFilters,
            safeOnly: random(2) === 0,
        }));
        if ( random(4) === 0 ) {
            const selectors = [ `img[src="${random(100)}"]`, `iframe[src="${i}"]` ];
            cosmetic.addToSelectorCache({ hostname, type: 'net', selectors });
        }
        if ( random(20) === 0 ) { cosmetic.disableSurveyor({ hostname }); }
        if ( random(50) === 0 ) {
            cosmetic.removeFromSelectorCache(pick(recent).hostname, pick([ undefined, 'net', 'cosmetic' ]));
        }
        const pending = timers;
        timers = [];
        pending.forEach(fn => fn());
        const ancestors = Array.from({ length: random(3) }, ( ) => {
            const { hostname } = siteFromTarget(pick(random(2) && special.length ? special : allTargets));
            return { hostname, domain: domainFromHostname(hostname) };
        });
        const filters = timed('scriptlets', ( ) => scriptlets.retrieve({ ...request, ancestors }));
        timed('inject', ( ) => scriptlets.getContentScripts(url));
        const fctxt = Object.assign(Object.create(µb.filteringContext), {
            tabId: 1,
            url,
            getHostname: ( ) => hostname,
            getDomain: ( ) => domain,
        });
        const kept = responseHeaders.map(name => ({ name }));
        const modified = timed('headers', ( ) => headers.apply(fctxt, kept)) ?? false;
        const found = timed('html', ( ) => html.retrieve(fctxt));
        print('site', url, options, specific, generic, filters, modified || false, kept.map(a => a.name),
            found && [ Array.from(found.plains), Array.from(found.procedurals) ], records);
    }
});

for ( const [ name, all ] of timings ) {
    all.sort((a, b) => a - b);
    const mean = all.reduce((a, b) => a + b, 0) / all.length;
    process.stderr.write(`${name}: ${(mean * 1000).toFixed(0)} us, median ${(all[all.length >> 1] * 1000).toFixed(0)}\n`);
}
process.stdout.write(out.join('\n') + '\n');
