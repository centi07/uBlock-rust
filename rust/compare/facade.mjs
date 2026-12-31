// Original engine vs. facade over WebAssembly: same results, and timings.
import { readFileSync } from 'fs';
const [ , , base, ours, compiled, reqs ] = process.argv;
import { domainToASCII } from 'url';
globalThis.self = globalThis;
const load = async dir => {
    const psl = (await import(`${dir}/lib/publicsuffixlist/publicsuffixlist.js`)).default;
    psl.parse(readFileSync(`${base}/assets/thirdparties/publicsuffix.org/list/effective_tld_names.dat`, 'utf8'), domainToASCII);
    const { StaticNetFilteringEngine } = await import(`${dir}/js/static-net-filtering.js`);
    const { FilteringContext } = await import(`${dir}/js/filtering-context.js`);
    const { CompiledListReader } = await import(`${dir}/js/static-filtering-io.js`);
    return { e: new StaticNetFilteringEngine(), FilteringContext, CompiledListReader };
};
const text = readFileSync(compiled, 'utf8');
const requests = readFileSync(reqs, 'utf8').split('\n').map(s => JSON.parse(s)).filter(q => URL.canParse(q.url));
const time = (name, fn) => { const t = performance.now(); const r = fn(); console.log(`  ${name}: ${(performance.now() - t).toFixed(0)} ms`); return r; };
const out = [];
for ( const dir of [ base, ours ] ) {
    console.log(dir === base ? 'original' : 'rust');
    const { e, FilteringContext, CompiledListReader } = await load(dir);
    await e.init(dir === ours ? readFileSync(`${dir}/js/wasm/ubo_bg.wasm`) : undefined);
    time('load', ( ) => { e.fromCompiled(new CompiledListReader(text)); e.freeze(); });
    time('optimize', ( ) => e.optimize());
    let t = performance.now();
    const selfie = structuredClone(await e.toSelfie());
    console.log(`  to selfie: ${(performance.now() - t).toFixed(0)} ms, ${selfie.data?.length ?? '?'} bytes`);
    t = performance.now();
    if ( await e.fromSelfie(selfie) !== true ) { throw 'selfie'; }
    console.log(`  from selfie: ${(performance.now() - t).toFixed(0)} ms`);
    const ctx = requests.map(q => { const f = new FilteringContext(); f.setURL(q.url).setType(q.type).setDocOriginFromURL(q.doc).setTabOriginFromURL(q.top).setMethod(q.method); f.ipaddress = q.ip; f.getHostname(); f.getDocDomain(); f.getTabHostname(); return f; });
    const rounds = 5, us = [];
    for ( let i = 0; i < rounds; i++ ) { const t = performance.now(); for ( const f of ctx ) { e.matchRequest(f); } us.push((performance.now() - t) * 1000 / ctx.length); }
    console.log(`  matchRequest: ${us.map(v => v.toFixed(2)).join(', ')} us per request`);
    out.push(ctx.map((f, i) => {
        const log = d => d && [ d.result, d.raw, d.regex, d.reason, d.modifier, d.isPureHostname(), d.isUntokenized() ];
        const r = [ e.matchRequest(f), e.isBlockImportant(), log(e.toLogData()), e.matchHeaders(f, requests[i].headers), e.isBlockImportant(), log(e.toLogData()) ];
        for ( const fn of [ 'transformURL', 'filterQuery', 'urlSkip' ] ) {
            f.redirectURL = undefined;
            const a = fn === 'urlSkip' ? e[fn](f, false) : e[fn](f);
            r.push(f.redirectURL, a && a.map(m => log(m.logData())));
        }
        return JSON.stringify(r);
    }));
}
let bad = 0;
requests.forEach((q, i) => { if ( out[0][i] !== out[1][i] && ++bad <= 5 ) { console.log(JSON.stringify(q).slice(0, 300), '\n js', out[0][i].slice(0, 500), '\n rs', out[1][i].slice(0, 500)); } });
console.log(`${requests.length} requests, ${bad} differences`);
process.exit(0);
