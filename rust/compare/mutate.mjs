// Create filters out of existing ones, by splicing, repeating, removing or
// replacing parts of these.
//
// node mutate.mjs <list> <count> <seed>
import { readFileSync } from 'fs';
const [ , , list, count, seed ] = process.argv;
let state = Number(seed) >>> 0 || 1;
const random = n => {
    state ^= state << 13; state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5; state >>>= 0;
    return state % n;
};
const all = readFileSync(list, 'utf8').split('\n').filter(s => s.length > 3 && s.length < 200);
// Favor lines with a rich syntax
const rich = all.filter(s => /[$:/[({\\]|#[@$?%^]/.test(s.replace(/^\|\|/, '')) && /^[^$]*\$third-party$/.test(s) === false);
const pick = a => a[random(a.length)];
const bits = Array.from('|*^$,~#@/\\\'"`()[]{}=:.+-_! \t%&?<>;0aZé中😀');
bits.push('##', '#@#', '#?#', '##+js(', '##^', '$$', '@@', '||', '\\,', ':has(', ':not(', ':is(',
    ':has-text(', ':matches-css(', ':matches-css-before(', ':xpath(', ':upward(2)', ':remove()', ':style(', ':matches-path(',
    ':matches-attr(', ':matches-media(', ':matches-prop(', ':min-text-length(3)', ':others()', ':watch-attr(', ':spath(',
    '::before', '$domain=', ',domain=', 'from=', ',to=', ',top=', ',denyallow=', 'removeparam=', 'redirect=', 'redirect-rule=',
    'replace=/a/b/', 'uritransform=/a/b/g', 'urlskip=?u', 'csp=', 'permissions=', 'header=', 'requestheader=', 'responseheader=', 'ipaddress=',
    'method=get|~post', 'reason=', ',important', ',badfilter', ',match-case', ',strict1p', ',strict3p', ',~third-party', ',1p,3p',
    ',all', ',~script', ',popup', ',doc', ',ehide', ',empty', ',mp4', ',genericblock', ',webrtc', 'example.*', 'xn--', '1.2.3.4', '[::1]',
    '/^ab{1\\,2}c/', '/a|b/', '[a="b" i]', '\\3a ', '>', ' + ', ' ~ ', 'nth-child(2n+1 of a)', '*|', '$removeparam');
for ( let i = 0; i < Number(count); i++ ) {
    let s = pick(rich);
    for ( let n = 1 + random(3); n !== 0; n-- ) {
        const chars = Array.from(s);
        const a = random(chars.length + 1);
        const b = Math.min(a + 1 + random(random(4) ? 3 : 30), chars.length);
        const [ head, mid, tail ] = [ chars.slice(0, a).join(''), chars.slice(a, b).join(''), chars.slice(b).join('') ];
        switch ( random(7) ) {
        case 0: s = head + tail; break;
        case 1: s = head + mid + mid + tail; break;
        case 2: case 3: s = head + pick(bits) + mid + tail; break;
        case 4: s = head + pick(bits) + tail; break;
        case 5: { const o = Array.from(pick(rich)); s = head + o.slice(random(o.length)).join(''); break; }
        case 6: s = mid + head + tail; break;
        }
    }
    console.log(s);
}
