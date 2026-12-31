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

//! Public suffix list: <https://publicsuffix.org/list/>

use crate::punycode;
use std::cmp::Ordering;

const IS_SUFFIX: u8 = 0b01;
const IS_EXCEPTION: u8 = 0b10;

#[derive(Default)]
struct Node {
    label: Box<[u8]>,
    flags: u8,
    /// Sorted by label length, then by bytes, so `*` always comes first.
    children: Vec<Node>,
}

fn compare(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

struct Match {
    /// Offset of the public suffix in the hostname.
    suffix: usize,
    /// Offset of the suffix plus one label, if there is such a label.
    domain: Option<usize>,
    /// Whether the implicit or an explicit wildcard rule was used.
    wildcard: bool,
}

#[derive(Default)]
pub struct PublicSuffixList {
    root: Node,
}

impl PublicSuffixList {
    pub fn parse(text: &str) -> Self {
        let mut list = Self::default();
        list.add("*", false);
        for line in text.lines() {
            let line = line.split("//").next().unwrap_or("").trim();
            let (line, exception) = match line.strip_prefix('!') {
                Some(rest) => (rest, true),
                None => (line, false),
            };
            if line.is_empty() {
                continue;
            }
            let plain = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-');
            if line.bytes().all(plain) {
                list.add(line, exception);
            } else {
                list.add(&punycode::to_ascii(&line.to_lowercase()), exception);
            }
        }
        list
    }

    fn add(&mut self, rule: &str, exception: bool) {
        let mut node = &mut self.root;
        for label in rule.as_bytes().rsplit(|&b| b == b'.') {
            let i = match node.children.binary_search_by(|c| compare(&c.label, label)) {
                Ok(i) => i,
                Err(i) => {
                    let label = label.into();
                    node.children.insert(i, Node { label, ..Node::default() });
                    i
                }
            };
            node = &mut node.children[i];
        }
        node.flags |= if exception { IS_SUFFIX | IS_EXCEPTION } else { IS_SUFFIX };
    }

    /// All the rules, in a form which is faster to parse than the original.
    pub fn to_text(&self) -> String {
        fn write(node: &Node, parent: &str, out: &mut String) {
            for child in &node.children {
                let label = String::from_utf8_lossy(&child.label);
                let rule = if parent.is_empty() { label.into_owned() } else { format!("{label}.{parent}") };
                if child.flags & IS_SUFFIX != 0 {
                    let prefix = if child.flags & IS_EXCEPTION != 0 { "!" } else { "" };
                    out.extend([prefix, &rule, "\n"]);
                }
                write(child, &rule, out);
            }
        }
        let mut out = String::new();
        write(&self.root, "", &mut out);
        out
    }

    fn find(&self, hostname: &str) -> Option<Match> {
        let bytes = &hostname.as_bytes()[..hostname.len().min(255)];
        if bytes.is_empty() || bytes[0] == b'.' {
            return None;
        }
        let parent = |beg: usize| {
            (beg != 0).then(|| bytes[..beg - 1].iter().rposition(|&b| b == b'.').map_or(0, |i| i + 1))
        };
        let mut found = None;
        let mut wildcard = false;
        let mut node = &self.root;
        let mut end = bytes.len();
        let mut previous = None;
        loop {
            let beg = bytes[..end].iter().rposition(|&b| b == b'.').map_or(0, |i| i + 1);
            let label = &bytes[beg..end];
            node = match node.children.binary_search_by(|c| compare(&c.label, label)) {
                Ok(i) => &node.children[i],
                Err(_) => match node.children.first() {
                    Some(first) if &*first.label == b"*" => {
                        wildcard = true;
                        first
                    }
                    _ => break,
                },
            };
            if node.flags & IS_EXCEPTION != 0 {
                if previous.is_some() {
                    found = previous;
                }
                break;
            }
            if node.flags & IS_SUFFIX != 0 {
                found = Some(beg);
            }
            if beg == 0 {
                break;
            }
            previous = Some(beg);
            end = beg - 1;
        }
        found.map(|suffix| Match { suffix, domain: parent(suffix), wildcard })
    }

    /// Registrable domain of a hostname, or an empty string if there is none.
    pub fn domain<'a>(&self, hostname: &'a str) -> &'a str {
        self.find(hostname).and_then(|m| m.domain).and_then(|i| hostname.get(i..)).unwrap_or("")
    }

    pub fn public_suffix<'a>(&self, hostname: &'a str) -> &'a str {
        self.find(hostname).and_then(|m| hostname.get(m.suffix..)).unwrap_or("")
    }

    pub fn contains_suffix(&self, hostname: &str) -> bool {
        self.find(hostname).is_some_and(|m| m.suffix == 0 && !m.wildcard)
    }
}

#[cfg(test)]
mod tests {
    use super::PublicSuffixList;

    #[test]
    fn rules() {
        let psl = PublicSuffixList::parse("// comment\ncom\nuk\nco.uk\n*.ck\n!www.ck\nрф\n");
        for (hostname, domain) in [
            ("com", ""),
            ("example.com", "example.com"),
            ("a.b.example.com", "example.com"),
            ("a.example.co.uk", "example.co.uk"),
            ("co.uk", ""),
            ("a.b.c.ck", "b.c.ck"),
            ("c.ck", ""),
            ("a.www.ck", "www.ck"),
            ("a.b.unknown", "b.unknown"),
            ("a.b.xn--p1ai", "b.xn--p1ai"),
            (".com", ""),
            ("", ""),
        ] {
            assert_eq!(psl.domain(hostname), domain, "{hostname}");
        }
        assert!(psl.contains_suffix("co.uk"));
        assert!(!psl.contains_suffix("unknown"));
        assert_eq!(psl.public_suffix("a.b.co.uk"), "co.uk");
        let text = psl.to_text();
        assert_eq!(text.lines().count(), 7);
        assert_eq!(PublicSuffixList::parse(&text).to_text(), text);
    }
}
