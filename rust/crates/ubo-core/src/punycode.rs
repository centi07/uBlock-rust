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

//! RFC 3492 encoding, as needed to normalize hostnames and to display them.

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;

fn digit(d: u32) -> char {
    (if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 }) as char
}

fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (BASE - TMIN + 1) * delta / (delta + 38)
}

/// Encode one label, without the `xn--` prefix. `None` on overflow.
pub fn encode(label: &str) -> Option<String> {
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    let total = label.chars().count() as u32;
    if basic != 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias, mut handled) = (128u32, 0u32, 72u32, basic);
    while handled < total {
        let m = label.chars().map(u32::from).filter(|&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for c in label.chars().map(u32::from) {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c != n {
                continue;
            }
            let mut q = delta;
            let mut k = BASE;
            loop {
                let t = k.saturating_sub(bias).clamp(TMIN, TMAX);
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (BASE - t)));
                q = (q - t) / (BASE - t);
                k += BASE;
            }
            out.push(digit(q));
            bias = adapt(delta, handled + 1, handled == basic);
            delta = 0;
            handled += 1;
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(out)
}

/// Decode one label, without its `xn--` prefix. `None` if not valid.
pub fn decode(label: &str) -> Option<String> {
    let (basic, rest) = label.rsplit_once('-').filter(|(basic, _)| !basic.is_empty()).unwrap_or(("", label));
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    let mut input = rest.bytes();
    while input.len() != 0 {
        let before = i;
        let (mut weight, mut k) = (1u32, BASE);
        loop {
            let digit = match input.next()? {
                b @ b'0'..=b'9' => b - b'0' + 26,
                b @ b'a'..=b'z' => b - b'a',
                b @ b'A'..=b'Z' => b - b'A',
                _ => return None,
            };
            let digit = u32::from(digit);
            i = i.checked_add(digit.checked_mul(weight)?)?;
            let t = k.saturating_sub(bias).clamp(TMIN, TMAX);
            if digit < t {
                break;
            }
            weight = weight.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        bias = adapt(i - before, len, before == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

/// Convert each label of a hostname, leaving alone what comes before `@`.
fn map_labels(hostname: &str, convert: impl Fn(&str) -> Option<String>) -> String {
    let (local, domain) = match hostname.split_once('@') {
        Some((_, domain)) => hostname.split_at(hostname.len() - domain.len()),
        None => ("", hostname),
    };
    let mut out = String::with_capacity(hostname.len());
    out.push_str(local);
    for (i, label) in domain.split(['.', '\u{3002}', '\u{FF0E}', '\u{FF61}']).enumerate() {
        if i != 0 {
            out.push('.');
        }
        out.push_str(convert(label).as_deref().unwrap_or(label));
    }
    out
}

/// Convert each non-ASCII label of a hostname to its `xn--` form.
pub fn to_ascii(hostname: &str) -> String {
    if hostname.is_ascii() {
        return hostname.to_owned();
    }
    map_labels(hostname, |label| if label.is_ascii() { None } else { Some(format!("xn--{}", encode(label)?)) })
}

/// Convert each `xn--` label of a hostname to its readable form.
pub fn to_unicode(hostname: &str) -> String {
    if !hostname.contains("xn--") {
        return hostname.to_owned();
    }
    map_labels(hostname, |label| decode(&label.strip_prefix("xn--")?.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::{to_ascii, to_unicode};

    #[test]
    fn known_values() {
        assert_eq!(to_ascii("bücher.example"), "xn--bcher-kva.example");
        assert_eq!(to_ascii("пример.рф"), "xn--e1afmkfd.xn--p1ai");
        assert_eq!(to_ascii("例え。テスト"), "xn--r8jz45g.xn--zckzah");
        assert_eq!(to_ascii("plain.example"), "plain.example");
    }

    #[test]
    fn round_trip() {
        for hostname in ["bücher.example", "пример.рф", "例え.テスト", "a-b-ü.example", "😀.example"] {
            assert_eq!(to_unicode(&to_ascii(hostname)), hostname);
        }
        assert_eq!(to_unicode("xn--!.example"), "xn--!.example");
    }
}
