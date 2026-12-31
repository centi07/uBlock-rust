// Match the same generated requests with the reference JS and with Rust.
import { readFileSync } from 'fs';
import { spawnSync } from 'child_process';
import { domainToASCII } from 'url';
const [ , , base, cli, compiled, count = '20000', mode = 'optimize', seedArg = '1' ] = process.argv;
const { CompiledListReader } = await import(`${base}/js/static-filtering-io.js`);
const { FilteringContext } = await import(`${base}/js/filtering-context.js`);
const { StaticNetFilteringEngine } = await import(`${base}/js/static-net-filtering.js`);
const psl = (await import(`${base}/lib/publicsuffixlist/publicsuffixlist.js`)).default;
const pslPath = `${base}/assets/thirdparties/publicsuffix.org/list/effective_tld_names.dat`;
psl.parse(readFileSync(pslPath, 'utf8'), domainToASCII);

let seed = parseInt(seedArg);
const rnd = n => { seed = Math.imul(seed, 1103515245) + 12345 >>> 0; return (seed >>> 8) % n; };
const pick = a => a[rnd(a.length)];
const text = readFileSync(compiled, 'utf8');
const lines = text.split('\n').filter(s => s.startsWith('['));
const typeNames = [ '', 'stylesheet', 'image', 'object', 'script', 'xmlhttprequest', 'sub_frame', 'font', 'media', 'websocket', 'ping', 'other', 'popup', 'popunder', 'main_frame', 'generichide', 'specifichide', 'inline-font', 'inline-script' ];
const methods = [ '', 'get', 'get', 'post', 'head' ];
const hosts = [ 'example.com', 'www.example.co.uk', 'google.com', 'www.google.fr', 'cdn.site.net', 'a.b.c.org', '127.0.0.1', '192.168.1.5' ];
const fill = s => s.replace(/\*/g, ( ) => pick([ '', 'x', '/ab-1/' ])).replace(/\^/g, ( ) => pick([ '/', '?', ':', '&' ]));
const unentity = s => s.replace(/\.\*$/, ( ) => pick([ '.com', '.co.uk', '.pl' ]));
const make = line => {
    const [ bits, , fdata ] = JSON.parse(line);
    const r = { host: '', path: '', left: false, right: false, doc: undefined, top: undefined };
    const walk = f => {
        if ( typeof f === 'string' ) { if ( rnd(2) ) { r.host = f; } else { r.doc = f; } return; }
        const [ id, a ] = f;
        if ( id === 41 || id === 42 ) { a.forEach(walk); return; }
        if ( id >= 2 && id <= 5 || id === 57 ) { r.path = fill(a); if ( id === 5 ) { r.hn = (f[2] & 4) !== 0; r.left = (f[2] & 2) !== 0; r.right = (f[2] & 1) !== 0; } }
        else if ( id === 6 || id === 7 ) { r.hn = true; }
        else if ( id === 8 ) { r.left = true; }
        else if ( id === 9 ) { r.right = true; }
        else if ( id === 11 ) { r.path = a.replace(/\\([./-])/g, '$1').replace(/\\d/g, '7').replace(/\\w/g, 'k').replace(/[\\^$()?+*{}|[\]]/g, ''); }
        else if ( id >= 14 && id <= 19 ) { const h = pick(a.split('|')); if ( rnd(4) || id % 2 === 0 ) { r.doc = unentity(h); } }
        else if ( id >= 22 && id <= 27 || id === 38 ) { const h = pick(a.split('|')); if ( r.hn !== true && rnd(4) ) { r.host = unentity(h); } }
        else if ( id >= 30 && id <= 35 ) { r.top = unentity(pick(a.split('|'))); }
        else if ( id === 39 && f[2] === 3 ) { r.param = a === '' ? 'x' : f[3].replace(/^~|[/\\^$]/g, '') || 'utm'; }
    };
    walk(fdata);
    const sub = ( ) => pick([ '', '', '', 'www.', 'a.b.', 'x' ]);
    let url;
    if ( /^(https?|wss?):/.test(r.path) ) { url = r.path; }
    else if ( r.left ) { url = `https://${r.path}`; }
    else if ( r.hn ) { url = `${pick([ 'https', 'https', 'http', 'wss' ])}://${sub()}${r.path.replace(/^\./, '')}`; if ( /^\w+:\/\/[^/?:&]+$/.test(url) ) { url += '/'; } }
    else { url = `${pick([ 'https', 'http' ])}://${sub()}${r.host || pick(hosts)}/${pick([ '', 'a/', 'js/x-' ])}${r.path.replace(/^\//, '')}`; }
    if ( r.right === false ) { url += pick([ '', '', '/z.js', '?q=1', 'q', '&Ad=2' ]); }
    if ( r.param ) { url += `${url.includes('?') ? '&' : '?'}${r.param}=1`; }
    if ( rnd(12) === 0 ) { url = url.toUpperCase().replace(/^\w+:/, s => s.toLowerCase()); }
    const type = (bits >> 5) & 31;
    const doc = r.doc || (rnd(3) ? pick(hosts) : '');
    const host = s => s && s.startsWith('/') ? pick(hosts) : s;
    return {
        url: url.replace(/[^\x21-\x7e]/g, ''),
        doc: doc === '' ? '' : `https://${pick([ '', 'www.' ])}${host(doc)}/`,
        top: `https://${host(r.top) || pick(hosts)}/`,
        type: type !== 0 && rnd(5) ? typeNames[type] ?? 'other' : pick(typeNames.slice(1)),
        method: pick(methods),
        ip: pick([ '', '', '10.0.0.1', '93.184.216.34', '::1', '::ffff:c0a8:1', '172.20.1.1', 'fd00::1' ]),
        headers: pick([ [], [ { name: 'Content-Type', value: 'text/html' }, { name: 'Content-Length', value: '1234' } ], [ { name: 'Set-Cookie', value: 'a=b' }, { name: 'server', value: 'x' }, { name: 'content-disposition', value: 'inline; filename="foo.js"' } ] ]),
    };
};
// Give each combination of filter classes the same odds
const groups = new Map();
for ( const line of lines ) {
    const [ bits, th, f ] = JSON.parse(line);
    const ids = f => Array.isArray(f) ? Array.isArray(f[1]) ? `${f[0]}(${f[1].map(ids)})` : `${f[0]}${f[0] === 39 ? `:${f[2]}` : ''}` : `h${th}`;
    const k = `${bits & 0x3C03} ${ids(f)}`;
    if ( groups.has(k) === false ) { groups.set(k, []); }
    groups.get(k).push(line);
}
const strata = [ ...groups.values() ];
const requests = Array.from({ length: +count }, ( ) => make(rnd(4) ? pick(pick(strata)) : pick(lines)));

if ( process.env.DUMP ) { (await import('fs')).writeFileSync(process.env.DUMP, requests.map(r => JSON.stringify(r)).join('\n')); process.exit(0); }
const engine = new StaticNetFilteringEngine();
let t = performance.now();
engine.fromCompiled(new CompiledListReader(text));
engine.freeze();
if ( mode !== 'raw' ) { engine.optimize(); }
console.log(`js load: ${Math.round(performance.now() - t)}ms, ${engine.getFilterCount()} filters`);
const kinds = [ 'redirect-rule', 'removeparam', 'csp', 'permissions', 'uritransform', 'replace', 'urlskip' ];
const log = ( ) => { const d = engine.toLogData(); return d ? [ d.raw, d.regex, d.tokenHash, d.reason ?? null ] : null; };
const js = requests.map(q => {
    const f = new FilteringContext();
    f.setURL(q.url).setType(q.type).setDocOriginFromURL(q.doc).setTabOriginFromURL(q.top).setMethod(q.method);
    f.ipaddress = q.ip;
    const out = [];
    const verdict = r => out.push([ r, engine.isBlockImportant(), log() ]);
    verdict(engine.matchRequest(f));
    verdict(engine.matchRequest(f, 2));
    verdict(engine.matchHeaders(f, q.headers));
    for ( const k of kinds ) {
        out.push((engine.matchAndFetchModifiers(f, k) || []).map(m => { const d = m.logData(); return [ d.result, m.value, d.raw, d.regex ]; }));
    }
    return JSON.stringify(out);
});
const child = spawnSync(cli, [ 'match', pslPath, compiled, mode ], { input: requests.map(r => JSON.stringify(r)).join('\n'), maxBuffer: 2**30 });
process.stdout.write(child.stderr.toString());
const rs = child.stdout.toString().split('\n');
let bad = 0;
const stats = {};
requests.forEach((q, i) => {
    const o = JSON.parse(js[i]);
    const k = `match=${o[0][0]}`; stats[k] = (stats[k] || 0) + 1;
    if ( o[2][0] ) { stats.headers = (stats.headers || 0) + 1; }
    kinds.forEach((n, j) => { if ( o[3+j].length ) { stats[n] = (stats[n] || 0) + 1; } });
    if ( js[i] === rs[i] ) { return; }
    if ( ++bad > 8 ) { return; }
    const p = rs[i] ? JSON.parse(rs[i]) : [];
    const at = o.findIndex((v, j) => JSON.stringify(v) !== JSON.stringify(p[j]));
    console.log(JSON.stringify(q).slice(0, 400), `\n  part ${at}\n  js ${JSON.stringify(o[at]).slice(0, 500)}\n  rs ${JSON.stringify(p[at])?.slice(0, 500)}`);
});
console.log(`${strata.length} class combinations, ${requests.length} requests, ${bad} differences`, stats);
process.exit(0);
