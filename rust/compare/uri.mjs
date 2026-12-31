import { readFileSync, writeFileSync } from 'fs';
import { execFileSync } from 'child_process';
import { domainToASCII } from 'url';
const [ , , base, cli, assets ] = process.argv;
const u = await import(`${base}/js/uri-utils.js`);
const psl = (await import(`${base}/lib/publicsuffixlist/publicsuffixlist.js`)).default;
const pslPath = `${base}/assets/thirdparties/publicsuffix.org/list/effective_tld_names.dat`;
const pslText = readFileSync(pslPath, 'utf8');
psl.parse(pslText, domainToASCII);
const urls = new Set();
for ( const f of assets.split(',') ) {
    for ( const m of readFileSync(f, 'utf8').matchAll(/[a-z0-9_-]+(?:\.[a-z0-9_-]+)+/gi) ) {
        urls.add(`https://${m[0]}/a`); urls.add(`http://x.${m[0]}:80/?q`);
    }
}
for ( const l of pslText.split('\n') ) {
    const s = l.trim().replace(/^!|^\*\./, '');
    if ( s === '' || s.startsWith('//') ) { continue; }
    for ( const p of [ '', 'a.', 'b.a.', 'c.b.a.' ] ) { urls.add(`https://${p}${s}/`); }
}
for ( const s of [ 'http://u:p@h.com:1/', 'http://u@h.com', 'http://a@b@c.com/', 'http://[::1]:8/', 'http://u@[::1]/', 'http://1.2.3.4/', 'https://1.2.3.4/', 'http://1.2.3/', 'http://h.com:x/', 'http://h..com/', 'https://.h.com/', 'https://h.com.', 'https://h.com../', 'data:,x', 'about:blank', 'blob:https://h.com/x', '//h.com/x', '/h.com', '', 'x://', 'http:///a', 'https://a/', 'https://a_/', 'HTTPS://A.Com/x', 'ws://h.com', 'moz-extension://ab-cd/x', 'http://Ünï.de/', 'http://a。b.com/', 'https://H.COM/a:b', 'http://@h.com/', 'http://h.com:/', `https://${'a.'.repeat(140)}com/` ] ) { urls.add(s); }
const list = [ ...urls ];
const js = list.map(url => {
    const hn = u.hostnameFromURI(url);
    return [ hn, u.domainFromHostname(hn), u.originFromURI(url), u.decomposeHostname(hn, []).join(',') ].join('\t');
});
const rs = execFileSync(cli, [ 'uri', pslPath ], { input: list.join('\n') + '\n', maxBuffer: 2**30 }).toString().split('\n');
let bad = 0;
list.forEach((url, i) => { if ( js[i] !== rs[i] && ++bad <= 15 ) { console.log(JSON.stringify({ url, js: js[i], rs: rs[i] })); } });
console.log(`${list.length} urls, ${bad} differences`);
