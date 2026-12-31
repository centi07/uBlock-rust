import { createRequire } from 'module';
import http from 'http';
import { execFileSync } from 'child_process';
const HOME = process.env.HOME;
const require = createRequire(`${HOME}/.local/opt/webtools/x.js`);
const { Builder } = require('selenium-webdriver');
const firefox = require('selenium-webdriver/firefox');
const [ , , dir, xpi ] = process.argv;
execFileSync('python3', [ '-I', '-c', `import zipfile,os,sys
z=zipfile.ZipFile(sys.argv[2],'w',zipfile.ZIP_DEFLATED,compresslevel=1)
for r,_,fs in os.walk(sys.argv[1]):
    for f in fs:
        p=os.path.join(r,f); z.write(p,os.path.relpath(p,sys.argv[1]))
z.close()`, dir, xpi ]);
const seen = [];
const page = port => `<!doctype html><title>t</title><div class="banner-ads-right" id="ad">ad</div><div id="ok">ok</div>
<img src="/ads/banners/x.png"><img src="/pics/x.png"><script>
window.r={};const t=(k,u)=>fetch(u,{mode:'no-cors'}).then(()=>r[k]='loaded',()=>r[k]='blocked');
t('adHost','http://ib.adnxs.com:${port}/x');t('ad','http://cdn.taboola.com:${port}/libtrc/x');t('plainHost','http://cdn.plainsite.org:${port}/x');t('plain','/data.json');</script>`;
const server = http.createServer((q, s) => { seen.push(q.headers.host.split(':')[0] + q.url); s.setHeader('content-type', /^\/(\?|$|cookie)/.test(q.url) ? 'text/html' : 'application/javascript'); if ( q.url === '/cookie' ) { s.setHeader('set-cookie', 'e2e=1'); return s.end('<p class="html-filter">x</p><p id="kept">x</p><p class="proc">hide me</p><p class="proc">not me</p><p id="styled">x</p><p class="ad_728x90">x</p>'); } s.end(q.url === '/' ? page(server.address().port) : '1'); });
await new Promise(r => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const uuid = '5b1f6d0e-6c1a-4c57-9d6e-0a4b8f2f7a11';
const o = new firefox.Options().addArguments('-headless').setBinary(`${HOME}/.local/opt/firefox/firefox`)
    .setPreference('network.dns.localDomains', 'www.testsite.com,ib.adnxs.com,cdn.taboola.com,cdn.plainsite.org')
    // Nothing else can be reached, so that only the lists of the package are used
    .setPreference('network.proxy.type', 1).setPreference('network.proxy.allow_hijacking_localhost', false)
    .setPreference('network.proxy.http', '127.0.0.1').setPreference('network.proxy.http_port', 9)
    .setPreference('network.proxy.ssl', '127.0.0.1').setPreference('network.proxy.ssl_port', 9)
    .setPreference('network.proxy.no_proxies_on', 'www.testsite.com,ib.adnxs.com,cdn.taboola.com,cdn.plainsite.org')
    .setPreference('dom.security.https_first', false).setPreference('dom.security.https_only_mode', false)
    .setPreference('extensions.webextensions.uuids', JSON.stringify({ 'ublock-rust@localhost': uuid }));
const d = await new Builder().forBrowser('firefox').setFirefoxOptions(o).setFirefoxService(new firefox.ServiceBuilder().addArguments('--allow-system-access')).build();
const sleep = ms => new Promise(r => setTimeout(r, ms));
let code = 1;
try {
    await d.installAddon(xpi, true);
    const main = await d.getWindowHandle();
    const ext = async (path, wait, js) => {
        const before = new Set(await d.getAllWindowHandles());
        await d.setContext('chrome');
        await d.executeScript(`gBrowser.selectedTab = gBrowser.addTab(arguments[0], { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });`, `moz-extension://${uuid}/${path}`);
        await d.setContext('content');
        await sleep(wait);
        const h = (await d.getAllWindowHandles()).find(h => before.has(h) === false);
        await d.switchTo().window(h);
        const r = await d.executeScript(js);
        await d.close(); await d.switchTo().window(main);
        return r;
    };
    for ( let i = 0; i < 24; i++ ) {
        await d.get(`http://www.testsite.com:${port}/`);
        await sleep(500);
        const r = await d.executeScript('return window.r');
        if ( r?.ad === 'blocked' || i === 23 ) {
            console.log('attempts', i + 1, 'fetch', r);
            break;
        }
    }
    seen.length = 0;
    await d.get(`http://www.testsite.com:${port}/`);
    await sleep(1500);
    console.log('requests reaching the server:', seen);
    console.log('cosmetic:', await d.executeScript(`return ['ad','ok'].map(id=>id+'='+getComputedStyle(document.getElementById(id)).display)`));
    console.log('support:', (await ext('support.html', 2500, `return document.querySelector('.CodeMirror')?.wrappedJSObject?.CodeMirror?.getValue() ?? document.querySelector('.CodeMirror')?.innerText ?? document.body.innerText`))?.slice(0, 1200));
    console.log('popup:', await ext('popup-fenix.html', 1500, `return document.body.className.slice(0,160)+' | '+(document.querySelector('#version')?.textContent||'')`));
    // Editor, then filters compiled by the background page
    console.log('editor:', await ext('1p-filters.html', 1500, `return new Promise(resolve => {
        const el = document.querySelector('.CodeMirror'), cm = (el.wrappedJSObject ?? el).CodeMirror;
        cm.setValue(${JSON.stringify([
            '||cdn.plainsite.org^$xhr,3p', '||bad.example^$foo', 'testsite.com###ok', 'testsite.com##div:xpath(//a[)',
            'testsite.com##+js(set, e2eConstant, true)', 'testsite.com##^responseheader(set-cookie)', 'testsite.com##^.html-filter', 'testsite.com##.proc:has-text(hide)', 'testsite.com###styled:style(color: rgb(1, 2, 3) !important)', '#@#.ad_728x90', '/ads[0-9]{1\\,2}/$script,domain=a.com|~b.a.com', '! comment https://a.com/', '!#if env_firefox', '!#endif',
        ].join('\n'))});
        setTimeout(() => {
            const lines = Array.from(document.querySelectorAll('.CodeMirror-line')).slice(0, 14).map(a => a.innerHTML.replace(/ role="presentation"| style="[^"]*"/g, ''));
            const marks = Array.from(document.querySelectorAll('.CodeMirror-lintmarker')).map(a => (a.dataset.error || '') + a.textContent.trim());
            document.querySelector('#enableMyFilters input').checked = true;
            document.querySelector('#userFiltersApply').disabled = false;
            document.querySelector('#userFiltersApply').click();
            setTimeout(() => resolve(JSON.stringify([ lines, marks ], null, 1)), 2500);
        }, 1500);
    })`));
    await d.get(`http://www.testsite.com:${port}/`);
    await sleep(1500);
    console.log('user filters:', await d.executeScript(`return JSON.stringify([ Object.entries(window.r).sort(), window.e2eConstant, getComputedStyle(document.getElementById('ok')).display ])`));
    await d.get(`http://www.testsite.com:${port}/cookie`);
    await sleep(1500);
    const extended = ( ) => d.executeScript(`return JSON.stringify([ document.cookie, document.querySelector('.html-filter') === null, document.getElementById('kept') !== null,
        Array.from(document.querySelectorAll('.proc, .ad_728x90')).map(a => getComputedStyle(a).display), getComputedStyle(document.getElementById('styled')).color ])`);
    console.log('extended filters:', await extended());
    // Dynamic rules
    const rules = [ '* cdn.plainsite.org * noop', 'www.testsite.com 3p-script block'.replace(' 3p', ' * 3p'), `* http://www.testsite.com:${port}/data.json * block`, `* http://ib.adnxs.com:${port}/x xmlhttprequest allow`, 'no-popups: testsite.com true', 'no-remote-fonts: * true', 'not a rule' ];
    const send = (what, js) => ext('dashboard.html', 800, `return (async ( ) => { const { vAPI } = window.wrappedJSObject ?? window; const send = msg => vAPI.messaging.send('dashboard', msg); ${js} })()`);
    console.log('rules:', await send('rules', `
        await send({ what: 'userSettings', name: 'advancedUserEnabled', value: true });
        for ( const permanent of [ false, true ] ) { await send({ what: 'modifyRuleset', permanent, toRemove: 'no-csp-reports: * true', toAdd: ${JSON.stringify(rules.join('\n'))} }); }
        const { permanentRules, sessionRules } = await send({ what: 'getRules' });
        return JSON.stringify([ permanentRules, sessionRules ]);`).then(s => s.replaceAll(port, 'PORT')));
    const withRules = async ( ) => {
        await d.get(`http://www.testsite.com:${port}/`);
        await sleep(1500);
        return d.executeScript('return JSON.stringify(Object.entries(window.r).sort())');
    };
    console.log('with rules:', await withRules());
    console.log('popup data:', await ext('popup-fenix.html', 2500, `return (async ( ) => { const { vAPI } = window.wrappedJSObject ?? window;
        const tabs = await browser.tabs.query({ url: 'http://www.testsite.com/*' });
        const r = await vAPI.messaging.send('popupPanel', { what: 'getPopupData', tabId: tabs[0].id });
        return JSON.stringify([ r.firewallRules, Object.entries(r.hostnameDict).sort((a, b) => a[0] < b[0] ? -1 : 1), r.matrixIsDirty, r.noPopups, r.noRemoteFonts, r.noScripting, r.pageCounts ]); })()`));
    // Logger: what is reported for the same pages
    const readLog = js => ext('dashboard.html', 800, `return (async ( ) => { const { vAPI } = window.wrappedJSObject ?? window;
        const { entries } = await vAPI.messaging.send('loggerUI', { what: 'readAll', ownerId: 1234 }); ${js} })()`);
    await readLog('');
    await withRules();
    await d.get(`http://www.testsite.com:${port}/cookie`); await sleep(1500);
    console.log('logger:', (await readLog(`return entries.map(s => JSON.parse(s)).filter(a => a.realm !== 'message').map(a =>
        [ a.realm, a.type, a.url, JSON.stringify(a.filter, (k, v) => k === 'tokenHash' ? undefined : v) ].join(' ')).sort().join('\\n')`)).replaceAll(port, 'PORT'));
    // Which lists do filters come from
    console.log('lists:', (await ext('dashboard.html', 800, `return (async ( ) => { const { vAPI } = window.wrappedJSObject ?? window;
        const send = msg => vAPI.messaging.send('loggerUI', msg);
        const url = 'http://www.testsite.com:${port}/cookie';
        const out = [];
        for ( const rawFilter of [ '||taboola.com^', '||cdn.plainsite.org^$xhr,3p', '||not.in.any.list.example^' ] ) {
            out.push(await send({ what: 'listsFromNetFilter', rawFilter }));
        }
        for ( const rawFilter of [ '##.ad_728x90', '#@#.ad_728x90', '###ok', '##.proc:has-text(hide)', '##^.html-filter', '##^responseheader(set-cookie)', '##+js(set, e2eConstant, true)' ] ) {
            out.push(await send({ what: 'listsFromCosmeticFilter', url, dochn: 'www.testsite.com', tabhn: 'www.testsite.com', rawFilter }));
        }
        return out.map(a => JSON.stringify(a)).join('\\n'); })()`)).replaceAll(port, 'PORT'));
    // Strict blocking
    await d.get(`http://cdn.taboola.com:${port}/`).catch(( ) => {});
    await sleep(1000);
    console.log('strict-blocked:', decodeURIComponent(await d.getCurrentUrl()).replaceAll(port, 'PORT'));
    await d.get(`http://www.testsite.com:${port}/`);
    console.log('rules editor:', await ext('dyna-rules.html', 2000, `return Array.from(document.querySelectorAll('.CodeMirror')).map(a => (a.wrappedJSObject ?? a).CodeMirror.getValue()).join('\\n--\\n')`).then(s => s.replaceAll(port, 'PORT')));
    console.log('DNR rules:', await ext('dashboard.html', 800, `return (async ( ) => { const { vAPI } = window.wrappedJSObject ?? window;
        const s14e = await import('/js/s14e-serializer.js');
        const r = s14e.deserialize(await vAPI.messaging.send('devTools', { what: 'snfeToDNR' }));
        const { ruleset, ...rest } = r.network;
        // The order in which lists are loaded, and so the order of domains, is random
        const sorted = (k, v) => Array.isArray(v) ? v.slice().sort() : v instanceof Object ? Object.fromEntries(Object.entries(v).sort((a, b) => a[0] < b[0] ? -1 : 1)) : v;
        const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(ruleset.map(a => JSON.stringify({ ...a, id: undefined, _warning: undefined }, sorted)).sort().join()));
        return [ ruleset.length, new Uint32Array(digest).join('-'), rest.acceptedFilterCount, rest.generichideExclusions.length, r.specificCosmetic?.size, r.scriptlet?.size ].join(' ');
    })()`));
    console.log('picker:', await ext('web_accessible_resources/epicker-ui.html', 1500, `return document.querySelector('.CodeMirror') !== null`));
    code = 0;
    // RESTART: force a selfie, reload the extension, then check again
    const made = await ext('dashboard.html', 800, `return new Promise(r => browser.runtime.getBackgroundPage().then(async w => {
        const s = w.document.createElement('script'); s.type = 'module'; s.src = '/js/e2e-selfie.js'; w.document.body.append(s);
        for ( let i = 0; i < 60 && !w.e2eSelfie; i++ ) { await new Promise(r => setTimeout(r, 250)); } r(String(w.e2eSelfie)); }))`);
    console.log('selfie:', made);
    // Let it be written to storage
    await sleep(5000);
    await d.setContext('chrome');
    await d.executeScript(`const id='ublock-rust@localhost'; return AddonManager.getAddonByID(id).then(async a => { await a.disable(); await a.enable(); })`);
    await d.setContext('content');
    await sleep(4000);
    seen.length = 0;
    await d.get(`http://www.testsite.com:${port}/`);
    await sleep(1500);
    console.log('after restart:', await d.executeScript('return window.r'), seen);
    console.log('with rules:', await withRules());
    await d.get(`http://www.testsite.com:${port}/cookie`); await sleep(1500);
    console.log('extended filters:', await extended());
    console.log('ready:', (await ext('support.html', 2500, `return document.querySelector('.CodeMirror')?.innerText`))?.match(/allReadyAfter.*/)?.[0]);
    await d.setContext('chrome'); const errs = await d.executeScript(`return Services.console.getMessageArray().map(m=>String(m.message||m)).filter(m=>m.includes(arguments[0]) && /Error/.test(m) && !/localization/.test(m)).map(m=>m.slice(0,300)).slice(-8)`, uuid); console.log('console:', errs);
} catch (e) { console.log(`${e}`.slice(0, 1500)); }
await d.quit(); server.close(); process.exit(code);
