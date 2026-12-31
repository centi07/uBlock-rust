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

//! Hostname and origin extraction, see `src/js/uri-utils.js`.

use crate::punycode;
use crate::psl::PublicSuffixList;
use std::borrow::Cow;

fn is_host_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'.' | b'_' | b'-')
}

fn is_plain_host(s: &str) -> bool {
    s.len() > 1
        && s.bytes().all(is_host_byte)
        && matches!(s.as_bytes()[s.len() - 1], b'0'..=b'9' | b'a'..=b'z')
}

fn host_from_common_url(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let host = &rest[..rest.find('/')?];
    is_plain_host(host).then_some(host)
}

fn authority(url: &str) -> Option<&str> {
    let after_scheme = match url.find([':', '/', '?', '#']) {
        Some(i) if i != 0 && url.as_bytes()[i] == b':' => &url[i + 1..],
        _ => url,
    };
    let rest = after_scheme.strip_prefix("//")?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    (!authority.is_empty()).then_some(authority)
}

fn is_port(s: &str) -> bool {
    s.is_empty() || s.strip_prefix(':').is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

fn host_without_port(s: &str) -> Option<&str> {
    let (host, port) = s.split_at(s.find(':').unwrap_or(s.len()));
    (!host.is_empty() && is_port(port)).then_some(host)
}

fn ipv6_without_port(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('[')?;
    let end = inner.find(']')?;
    let valid = end != 0 && inner[..end].bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
    (valid && is_port(&inner[end + 1..])).then(|| &s[..end + 2])
}

pub fn hostname_from_uri(url: &str) -> Cow<'_, str> {
    if let Some(host) = host_from_common_url(url) {
        return Cow::Borrowed(host);
    }
    let Some(authority) = authority(url) else {
        return Cow::Borrowed("");
    };
    let without_user = authority.split_once('@').map(|(_, host)| host);
    let host = without_user
        .and_then(host_without_port)
        .or_else(|| host_without_port(authority))
        .or_else(|| ipv6_without_port(without_user.unwrap_or(authority)));
    let Some(host) = host else {
        return Cow::Borrowed("");
    };
    let host = host.trim_end_matches('.');
    if host.bytes().all(is_host_byte) {
        Cow::Borrowed(host)
    } else {
        Cow::Owned(punycode::to_ascii(&host.to_lowercase()))
    }
}

pub fn origin_from_uri(url: &str) -> Cow<'_, str> {
    if let Some(host) = host_from_common_url(url) {
        return Cow::Borrowed(&url[..8 + host.len()]);
    }
    let origin = url.find([':', '/', '?', '#']).filter(|&i| i != 0).and_then(|i| {
        let rest = url[i..].strip_prefix("://")?;
        let len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        (len != 0).then(|| &url[..i + 3 + len])
    });
    match origin {
        Some(s) => Cow::Owned(s.to_lowercase()),
        None => Cow::Borrowed(""),
    }
}

pub fn is_network_uri(url: &str) -> bool {
    ["https://", "http://", "wss://", "ws://", "ftp://", "ftps://"].iter().any(|s| url.starts_with(s))
}

fn is_ip_address(hostname: &str) -> bool {
    if let Some(inner) = hostname.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':');
    }
    hostname.split('.').count() == 4
        && hostname.split('.').all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

pub fn domain_from_hostname<'a>(psl: &PublicSuffixList, hostname: &'a str) -> &'a str {
    if is_ip_address(hostname) { hostname } else { psl.domain(hostname) }
}

/// `example.co.uk` => `example.*`
pub fn entity_from_domain(domain: &str) -> String {
    domain.split_once('.').map_or_else(String::new, |(name, _)| format!("{name}.*"))
}

/// The hostname itself followed by all its broader forms, ending with `*`.
pub fn decompose_hostname(hostname: &str) -> Vec<&str> {
    let mut out = vec![hostname];
    let named = hostname.bytes().any(|b| matches!(b, b'g'..=b'z' | b'_' | b'-'));
    let ipv4 = !named
        && hostname.rsplit_once('.').is_some_and(|(_, s)| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
        });
    let ipv6 = !named && hostname.starts_with('[');
    let mut current = hostname;
    while current != "*" && !current.is_empty() {
        let next = if ipv4 {
            current.rfind('.').map(|i| &current[..i])
        } else if ipv6 {
            None
        } else {
            current.find('.').map(|i| &current[i + 1..])
        };
        current = next.unwrap_or("*");
        if !current.is_empty() {
            out.push(current);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames() {
        for (url, hostname) in [
            ("https://www.example.com/a?b", "www.example.com"),
            ("http://EXAMPLE.com:8080/", "example.com"),
            ("http://user:pw@example.com:1/", "example.com"),
            ("http://[::1]:80/", "[::1]"),
            ("https://example.com./", "example.com"),
            ("//example.com/x", "example.com"),
            ("https://bücher.example/", "xn--bcher-kva.example"),
            ("data:text/plain,abc", ""),
            ("about:blank", ""),
        ] {
            assert_eq!(hostname_from_uri(url), hostname, "{url}");
        }
        assert_eq!(origin_from_uri("HTTP://Example.com:81/x"), "http://example.com:81");
    }

    #[test]
    fn decompose() {
        assert_eq!(decompose_hostname("a.b.com"), ["a.b.com", "b.com", "com", "*"]);
        assert_eq!(decompose_hostname("10.0.1"), ["10.0.1", "10.0", "10", "*"]);
        assert_eq!(decompose_hostname("[::1]"), ["[::1]", "*"]);
        assert_eq!(decompose_hostname("*"), ["*"]);
    }
}
