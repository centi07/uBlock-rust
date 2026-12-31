// Compile filter lists with the reference JS and save the result.
import { readFileSync, writeFileSync } from 'fs';
import { domainToASCII } from 'url';
const [ , , base, out, ...lists ] = process.argv;
const sfp = await import(`${base}/js/static-filtering-parser.js`);
const { CompiledListWriter } = await import(`${base}/js/static-filtering-io.js`);
const { LineIterator } = await import(`${base}/js/text-utils.js`);
const m = await import(`${base}/js/static-net-filtering.js`);
const psl = (await import(`${base}/lib/publicsuffixlist/publicsuffixlist.js`)).default;
psl.parse(readFileSync(`${base}/assets/thirdparties/publicsuffix.org/list/effective_tld_names.dat`, 'utf8'), domainToASCII);
const writer = new CompiledListWriter();
const compiler = new m.FilterCompiler();
const parser = new sfp.AstFilterParser({ maxTokenLength: m.MAX_TOKEN_LENGTH, trustedSource: true });
let n = 0, rejected = 0;
const t0 = performance.now();
for ( const path of lists ) {
    const it = new LineIterator(readFileSync(path, 'utf8'));
    while ( it.eot() === false ) {
        parser.parse(it.next());
        if ( parser.isFilter() === false || parser.isNetworkFilter() === false ) { continue; }
        n += 1;
        if ( compiler.compile(parser, writer) === false ) { rejected += 1; }
    }
}
writeFileSync(out, writer.toString());
console.log({ n, rejected, ms: Math.round(performance.now() - t0) });
