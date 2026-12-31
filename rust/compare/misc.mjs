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

// Compare smaller parts with the original: which lists a filter comes from,
// LZ4 decompression, literals in regexes and registrable domains.
//
// Usage: node misc.mjs <original src> <extension dir> <psl> <list> <count>

import * as vm from 'node:vm';
import { domainToASCII, pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const [ baseDir, oursDir, pslPath, listPath, count ] = process.argv.slice(2);
const load = (dir, name) => import(pathToFileURL(resolve(dir, name)));
const read = (dir, name) => readFileSync(resolve(dir, name), 'utf8');

globalThis.self = globalThis;
globalThis.vAPI = undefined;

const ours = await load(oursDir, 'js/wasm-loader.js');
await ours.initWasm(readFileSync(resolve(oursDir, 'js/wasm/ubo_bg.wasm')));

let seed = 1;
const random = n => {
    seed = Math.imul(seed, 1103515245) + 12345 >>> 0;
    return (seed >>> 8) % n;
};
const pick = list => list[random(list.length)];

const report = (name, total, differences) => {
    console.log(`${name}: ${total} compared, ${differences.length} differences`);
    for ( const text of differences.slice(0, 5) ) { console.log(`  ${text.slice(0, 600)}`); }
};

const text = readFileSync(listPath, 'utf8');

/******************************************************************************/

// Regexes

{
    await load(baseDir, 'lib/regexanalyzer/regex.js');
    const original = await load(baseDir, 'js/regex-analyzer.js');
    const regexes = new Set(Array.from(text.matchAll(/\/[^\n]+?\/(?=\$|#|,|\n)/g), m => m[0].slice(1, -1)));
    const differences = [];
    for ( const s of regexes ) {
        for ( const name of [ 'literalStrFromRegex', 'tokenizableStrFromRegex' ] ) {
            const [ a, b ] = [ original[name](s), ours[name](s) ];
            if ( a !== b ) { differences.push(JSON.stringify([ name, s, a, b ])); }
        }
    }
    report('regexes', regexes.size, differences);
}

/******************************************************************************/

// Domains

{
    const { default: original } = await load(baseDir, 'lib/publicsuffixlist/publicsuffixlist.js');
    const { default: list } = await load(oursDir, 'js/publicsuffix.js');
    const psl = readFileSync(pslPath, 'utf8');
    original.parse(psl, domainToASCII);
    list.parse(psl);
    list.fromSelfie(list.toSelfie());
    const hostnames = new Set(text.match(/[a-z0-9_-]+(?:\.[a-z0-9_-]+)+/g));
    for ( const line of psl.split('\n') ) {
        const s = line.trim().replace(/^!|^\*\./, '');
        if ( s === '' || s.startsWith('//') ) { continue; }
        for ( const prefix of [ '', 'a.', 'b.a.' ] ) { hostnames.add(prefix + domainToASCII(s)); }
    }
    hostnames.add('WWW.Example.CO.UK').add('').add('.com').add('a..com');
    const differences = [];
    for ( const s of hostnames ) {
        const [ a, b ] = [ original.getDomain(s), list.getDomain(s) ];
        if ( a !== b ) { differences.push(JSON.stringify([ s, a, b ])); }
    }
    report('domains', hostnames.size, differences);
}

/******************************************************************************/

// LZ4

{
    const context = {};
    vm.runInThisContext(`(function() { ${read(baseDir, 'lib/lz4/lz4-block-codec-js.js')} })`).call(context);
    const codec = new context.LZ4BlockJS();
    const differences = [];
    const total = 200;
    for ( let i = 0; i < total; i++ ) {
        const start = random(text.length);
        const data = new TextEncoder().encode(text.slice(start, start + random(1 << random(20))));
        const encoded = codec.encodeBlock(data, 8).slice();
        encoded.set([ 0x18, 0x4D, 0x22, 0x04 ]);
        new DataView(encoded.buffer).setUint32(4, data.length, true);
        const decoded = ours.decodeLz4(encoded);
        if ( decoded === undefined || Buffer.compare(decoded, data) !== 0 ) {
            differences.push(`${data.length} bytes at ${start}`);
        }
        // Must neither crash nor hang
        encoded[8 + random(encoded.length - 8)] = random(256);
        ours.decodeLz4(encoded);
        ours.decodeLz4(encoded.subarray(0, random(encoded.length)));
    }
    report('lz4', total, differences);
}

/******************************************************************************/

// Reverse lookup

{
    const responses = [];
    globalThis.postMessage = msg => { responses.push(msg.response); };

    // Bugs of the original:
    // - Regexes with a path lose their first and last characters
    // - Response headers are not found if there is a dash in the name
    // - IPv6 addresses are used as regexes
    let source = read(baseDir, 'js/reverselookup-worker.js');
    const fix = (before, after) => {
        if ( source.includes(before) === false ) { throw new Error(`Can't fix: ${before}`); }
        source = source.replace(before, ( ) => after);
    };
    fix('target.slice(1, pathPos)', 'target.slice(0, pathPos)');
    fix('target.slice(pathPos, -1)', 'target.slice(pathPos)');
    fix('candidate !== needle', 'candidate !== details.needle');
    fix("hn.split('.')", "hn.replace(/[[\\]]/g, '\\\\$&').split('.')");
    vm.runInThisContext(`(function() { ${source} })`)();
    const original = globalThis.onmessage;
    await load(oursDir, 'js/reverselookup-worker.js');
    const rust = globalThis.onmessage;

    const lines = text.split('\n');
    const parts = 8;
    const compiled = [];
    for ( let i = 0; i < parts; i++ ) {
        const part = lines.filter((_, j) => j % parts === i || j % 97 === 0).join('\n');
        compiled.push(ours.compileList(part, `list${i}`, true, [], true, true, true, [], [])[0]);
    }
    const send = async (fn, msg) => { await fn({ data: msg }); return responses.pop(); };
    for ( const [ i, content ] of compiled.entries() ) {
        const details = { assetKey: `list${i}`, title: `List ${i}`, supportURL: '', content };
        await send(original, { what: 'setList', details: { ...details } });
        await send(rust, { what: 'setList', details: { ...details } });
    }

    const filters = { net: [], ext: [] };
    let section;
    for ( const line of compiled.join('\n').split('\n') ) {
        if ( line.startsWith('#block-start-') ) { section = line.slice(13); continue; }
        if ( line.startsWith('[') === false ) { continue; }
        if ( section === 'NETWORK_FILTERS:GOOD' ) { filters.net.push(line); }
        else if ( section.startsWith('NETWORK_FILTERS') === false ) { filters.ext.push(line); }
    }

    const { domainFromHostname } = await load(oursDir, 'js/uri-utils.js');
    // Something which has good chances to match a simple regex
    const exampleOf = regex => regex.slice(1, -1)
        .replace(/\\d|\[0-9[^\]]*\]/g, '1').replace(/\\w|\[[^\]]*\]/g, 'a')
        .replace(/\{(\d+)[^}]*\}|[+*?^$]/g, '').replace(/\((?:\?:)?([^|()]*)[^()]*\)/g, '$1')
        .replaceAll('\\', '');
    const queryFromExtended = line => {
        const args = JSON.parse(line);
        const kind = args[0];
        const isGeneric = kind < 8;
        const target = isGeneric ? '' : args[1];
        const s = kind === 0 ? args[2] : isGeneric ? args[1] : args[2].slice(1);
        const exception = isGeneric === false && args[2].startsWith('-');
        let selector = s, needle;
        if ( kind === 32 ) { needle = s; selector = `+js(${s})`; }
        else if ( kind === 64 && isHeader.has(line) ) {
            needle = s; selector = `responseheader(${s})`;
        } else if ( s.startsWith('{') ) { selector = JSON.parse(s).raw; }
        let [ , hn, path ] = /^([^/]*)(.*)$/.exec(target.startsWith('/') ? exampleOf(target) : target);
        hn = hn.replace('*', 'com') || pick(hosts);
        if ( random(3) === 0 ) { hn = `www.${hn}`; }
        if ( random(8) === 0 ) { hn = pick(hosts); }
        return {
            what: 'fromExtendedFilter',
            url: URL.canParse(`https://${hn}`) ? `https://${hn}${path || '/'}` : 'https://example.com/',
            domain: domainFromHostname(URL.canParse(`https://${hn}`) ? hn : 'example.com'),
            ignoreGeneric: random(4) === 0,
            ignoreSpecific: random(4) === 0,
            rawFilter: `#${exception !== (random(10) === 0) ? '@' : ''}#${kind === 64 ? '^' : ''}${selector}`,
            needle,
        };
    };
    const hosts = [ 'example.com', 'www.google.co.uk', 'a.b.example.org', '127.0.0.1', 'localhost' ];
    const isHeader = new Set();
    for ( const content of compiled ) {
        const match = /#block-start-HTTPHEADER_FILTERS\n([^]*?)#block-end/.exec(content);
        for ( const line of match?.[1].split('\n') ?? [] ) { isHeader.add(line); }
    }

    // Rare kinds must be looked up too
    const byKind = Map.groupBy(filters.ext, line => `${/\d+/.exec(line)[0]} ${isHeader.has(line)} ${line.includes('"/')}`);
    const differences = [];
    const time = { original: 0, rust: 0 };
    let found = 0;
    for ( let i = 0; i < count; i++ ) {
        const msg = i % 4 === 0 && filters.net.length !== 0
            ? { what: 'fromNetFilter', compiledFilter: random(9) === 0 ? pick(filters.net).slice(1) : pick(filters.net), rawFilter: 'x' }
            : queryFromExtended(pick(pick(Array.from(byKind.values()))));
        // No answer from the original if there is nothing to look for
        if ( msg.rawFilter !== 'x' && /[\w*]/.test(msg.needle || msg.rawFilter) === false ) { continue; }
        let t = performance.now();
        let a;
        try { a = await send(original, msg); } catch (reason) { a = `${reason}`; }
        time.original += performance.now() - t;
        t = performance.now();
        const b = await send(rust, msg);
        time.rust += performance.now() - t;
        const [ sa, sb ] = [ a, b ].map(v => JSON.stringify(v, (k, v) => v));
        if ( sa !== '{}' && sa !== '{"x":[]}' ) { found += 1; }
        if ( sa !== sb ) { differences.push(JSON.stringify([ msg, a, b ])); }
    }
    report(`reverse lookup (${Array.from(byKind.keys()).join('; ')})`, count, differences);
    console.log(`  ${found} found; original ${(time.original / count).toFixed(2)} ms, rust ${(time.rust / count).toFixed(2)} ms per lookup`);
}

process.exit(0);
