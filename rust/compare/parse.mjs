// Parse lines with the reference JS and with either the CLI or the JS facade of
// another package, then compare.
//
// node parse.mjs <base> <cli or package> <mode> <list>
import { readFileSync, statSync } from 'fs';
import { spawnSync } from 'child_process';
const [ , , base, cli, mode, list ] = process.argv;
// The regex analyzer is a global in the browser.
await import(`${base}/lib/regexanalyzer/regex.js`);
const trusted = mode !== 'untrusted';
const options = {
    interactive: mode === 'interactive',
    trustedSource: trusted,
    trustedTokens: trusted ? undefined : new Set([ 'noop.js', 'trusted-set.js', 'trusted-set' ]),
    nativeCssHas: mode !== 'interactive',
    canFilterResponseBody: trusted,
    maxTokenLength: 7,
};
const sections = { GOOD: 'Good', BAD: 'Bad', REQUESTHEADER: 'RequestHeader' };
const describer = async base => {
    const sfp = await import(`${base}/js/static-filtering-parser.js`);
    const { CompiledListWriter } = await import(`${base}/js/static-filtering-io.js`);
    const snfe = await import(`${base}/js/static-net-filtering.js`);
    const parser = new sfp.AstFilterParser({ ...options });
    const compiler = new snfe.FilterCompiler();
    return line => {
        if ( Object.hasOwn(parser, 'result') ) { parser.result.error = undefined; }
        parser.parse(line);
        const tree = [];
        const walker = parser.getWalker();
        for ( let node = walker.reset(); node !== 0; node = walker.next() ) {
            tree.push([
                walker.depth, parser.getNodeType(node),
                parser.getNodeStringBeg(node), parser.getNodeStringEnd(node),
                parser.getNodeFlags(node) >>> 0,
                parser.isNodeTransformed(node) ? parser.getNodeTransform(node) : null,
            ]);
        }
        walker.dispose();
        const out = [ parser.astType, parser.astTypeFlavor, parser.astFlags, parser.astError, tree ];
        if ( parser.isNetworkFilter() ) {
            for ( const toDNR of [ false, true ] ) {
                parser.options.toDNR = toDNR;
                const writer = new CompiledListWriter();
                compiler.error = undefined;
                if ( compiler.compile(parser, writer) ) {
                    out.push(Array.from(writer.blocks).flatMap(([ id, lines ]) =>
                        lines.map(line => [ sections[id.slice(16)], line ])
                    ));
                } else {
                    out.push(compiler.error ? 'Unsupported' : 'Invalid');
                }
            }
        } else if ( parser.isExtendedFilter() ) {
            const { exception, raw, compiled, error } = parser.result;
            out.push([ exception, raw, compiled || null, error ?? null ]);
        }
        return JSON.stringify(out);
    };
};
const input = readFileSync(list, 'utf8').replace(/\r/g, '');
const lines = input.split('\n');
if ( lines.at(-1) === '' ) { lines.pop(); }
const describe = await describer(base);
let actual, stats;
if ( statSync(cli).isDirectory() ) {
    const { initWasm } = await import(`${cli}/js/wasm-loader.js`);
    await initWasm(readFileSync(`${cli}/js/wasm/ubo_bg.wasm`));
    const describe = await describer(cli);
    actual = lines.map(describe);
    stats = 'facade';
} else {
    const r = spawnSync(cli, [ 'parse', mode ], { input: lines.join('\n') + '\n', maxBuffer: 2 ** 31, encoding: 'utf8' });
    if ( r.status !== 0 ) { console.error(r.stderr); process.exit(1); }
    actual = r.stdout.split('\n');
    stats = r.stderr.trim();
}
let differences = 0;
for ( let i = 0; i < lines.length; i++ ) {
    const expected = describe(lines[i]);
    if ( expected === actual[i] ) { continue; }
    // The second half of a surrogate pair can't be the start of a node in Rust.
    if ( /\$.*[\u{10000}-\u{10ffff}]/u.test(lines[i]) ) {
        const summary = s => { const o = JSON.parse(s); o[4] = null; return JSON.stringify(o); };
        if ( summary(expected) === summary(actual[i]) && /"Invalid","Invalid"\]$/.test(expected) ) { continue; }
    }
    differences += 1;
    if ( differences > 25 ) { continue; }
    let pos = 0;
    while ( expected[pos] === actual[i][pos] ) { pos += 1; }
    pos = Math.max(pos - 40, 0);
    console.log(`${i+1}: ${lines[i].slice(0, 200)}\n  js:   ${expected.slice(pos, pos + 160)}\n  rust: ${actual[i].slice(pos, pos + 160)}`);
}
console.log({ mode, lines: lines.length, differences }, stats);
process.exit(differences !== 0 ? 1 : 0);
