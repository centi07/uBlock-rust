// Run the MV3 extension in Chrome, against a local server.
//
// node chrome-e2e.mjs <extension directory>
import { createRequire } from 'module';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'fs';
import http from 'http';
import { join } from 'path';
import { tmpdir } from 'os';
const HOME = process.env.HOME;
const require = createRequire(`${HOME}/.local/opt/webtools/x.js`);
const puppeteer = require('puppeteer-core');
const [ , , dir ] = process.argv;
const chromeDir = `${HOME}/.local/opt/chrome/chrome`;
const executablePath = readdirSync(chromeDir)
    .flatMap(a => [ join(chromeDir, a, 'chrome'), join(chromeDir, a, 'chrome-linux64/chrome') ])
    .find(a => existsSync(a) && a.endsWith('chrome'));

const page = port => `<!doctype html><title>t</title>
<div class="banner-ads-right" id="ad">ad</div><div id="ok">ok</div><div id="mine">mine</div>
<div id="proc"><b>sponsored</b></div><div id="set">set</div>
<script>window.r={};const t=(k,u)=>fetch(u,{mode:'no-cors'}).then(()=>r[k]='loaded',()=>r[k]='blocked');
t('ad','http://cdn.taboola.com:${port}/libtrc/x');t('plain','/data.json');t('custom','http://cdn.plainsite.org:${port}/x');t('customPath','/custom/path.js');</script>`;
const server = http.createServer((q, s) => {
    s.setHeader('content-type', q.url === '/' ? 'text/html' : 'application/javascript');
    s.end(q.url === '/' ? page(server.address().port) : '1');
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmpdir(), 'ubol-e2e-'));
const browser = await puppeteer.launch({
    executablePath, headless: true, pipe: true, enableExtensions: true, userDataDir: profile,
    args: [ '--no-first-run', '--no-sandbox', '--host-resolver-rules=MAP * 127.0.0.1' ],
});
let code = 1;
try {
    console.log(await browser.version());
    const extension = await browser.installExtension(dir);
    const id = extension.id ?? extension;
    await sleep(3000);
    const errors = [];
    const watch = (p, name) => {
        p.on('pageerror', e => errors.push(`${name}: ${e?.stack ?? e}`));
        p.on('console', m => { if ( m.type() === 'error' ) { errors.push(`${name}: ${m.text()}`); } });
    };
    const visit = async label => {
        const p = await browser.newPage();
        await p.goto(`http://www.testsite.com:${port}/`);
        await sleep(1500);
        console.log(label, JSON.stringify(await p.evaluate(( ) => ({
            ...Object.fromEntries(Object.entries(window.r).sort()),
            hidden: [ 'ad', 'ok', 'mine', 'proc' ].filter(id => getComputedStyle(document.getElementById(id)).display === 'none').join(),
            constant: window.e2eConstant,
        }))));
        await p.close();
    };
    // Needed for custom filters
    const settings = await browser.newPage();
    await settings.goto('chrome://extensions');
    await settings.evaluate(id => chrome.developerPrivate.updateExtensionConfiguration({ extensionId: id, userScriptsAccess: true }), id);
    await sleep(2000);
    await settings.close();
    await visit('default:');

    const dashboard = await browser.newPage();
    watch(dashboard, 'dashboard');
    await dashboard.goto(`chrome-extension://${id}/dashboard.html`);
    await sleep(1000);
    // Compiled in an offscreen document
    const text = [
        '||cdn.plainsite.org^$xhr',
        '/^http:\\/\\/www\\.testsite\\.com:\\d+\\/custom\\/path/$xhr,domain=testsite.com',
        '||bad.example^$foo',
        'testsite.com###mine',
        'testsite.com##div:has-text(sponsored)',
        'testsite.com##+js(set, e2eConstant, true)',
        'testsite.com##div:has-text(',
    ].join('\n');
    const state = await dashboard.evaluate(async text => {
        await chrome.runtime.sendMessage({ what: 'setDeveloperMode', state: true });
        const t0 = Date.now();
        await chrome.runtime.sendMessage({ what: 'setSandboxFilters', text });
        const elapsed = Date.now() - t0;
        const normalize = s => s.replace(/[\da-f]{8}-?([\da-f]{4}-?){3}[\da-f]{12}/g, 'uuid');
        const scripts = await chrome.userScripts?.getScripts() ?? [];
        return {
            slow: elapsed > 30000,
            rules: JSON.stringify(await chrome.declarativeNetRequest.getDynamicRules()),
            scripts: scripts.map(a => `${a.id} ${a.world} ${a.matches} ${normalize(JSON.stringify(a.js)).length}`).sort(),
        };
    }, text);
    console.log('custom filters:', JSON.stringify(state, null, 1));
    await visit('custom:');

    // Pages using the parser directly
    console.log('modules:', JSON.stringify(await dashboard.evaluate(async ( ) => {
        const out = {};
        const { FilterEditor } = await import('/js/filter-editor.js');
        out.editor = typeof FilterEditor;
        out.dnrEditor = typeof (await import('/js/rw-dnr-editor.js')).ReadWriteDNREditor;
        const sfp = await import('/js/static-filtering-parser.js');
        const compiler = new sfp.ExtSelectorCompiler({ nativeCssHas: true });
        for ( const s of [ 'div > .a:has(b)', 'div:has-text(/a/)', 'div:xpath(//a[)', 'div:xpath(//a)', '..a' ] ) {
            const r = {};
            compiler.compile(s, r);
            out[s] = r.compiled ?? null;
        }
        const { parseFilters } = await import('/js/ubo-parser.js');
        out.pasted = parseFilters('||a.com^$script,3p\n@@||b.com/x$xhr', {});
        return out;
    })));
    const picker = await browser.newPage();
    watch(picker, 'picker');
    await picker.goto(`chrome-extension://${id}/picker-ui.html`);
    await sleep(700);
    console.log('picker:', await picker.evaluate(( ) => document.querySelector('textarea') !== null));

    // Highlighting
    const develop = await browser.newPage();
    watch(develop, 'editor');
    await develop.goto(`chrome-extension://${id}/dashboard.html`);
    await sleep(500);
    await develop.evaluate(( ) => document.querySelector('.tabButton[data-pane="filters"]').click());
    await sleep(1500);
    console.log('editor:', JSON.stringify(await develop.evaluate(( ) =>
        Array.from(document.querySelectorAll('.cm-line')).slice(0, 8).map(a => a.innerHTML.replace(/ class="[^"]*"/g, m => m.replace(/ͼ\w+/g, '').trim()).slice(0, 400))
    )));
    console.log('errors:', errors.map(a => a.slice(0, 400)));
    code = 0;
} catch (e) { console.log(`${e.stack}`.slice(0, 1500)); }
await browser.close(); server.close(); rmSync(profile, { recursive: true, force: true });
process.exit(code);
