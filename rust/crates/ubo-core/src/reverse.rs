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

//! Find out which lists a filter comes from, ported from
//! `reverselookup-worker.js`.
//!
//! Filters are looked up in the compiled lists, so nothing about their origin
//! needs to be kept by the filtering engines.

use crate::list::section;
use crate::regex::Compiler;
use serde_json::Value;

/// https://github.com/uBlockOrigin/uBlock-issues/issues/2092
///   Order matters
const EXTENDED_SECTIONS: [&str; 5] = [
    "COSMETIC_FILTERS:SPECIFIC",
    "COSMETIC_FILTERS:GENERIC",
    "SCRIPTLET_FILTERS",
    "HTML_FILTERS",
    "HTTPHEADER_FILTERS",
];

struct List {
    key: String,
    /// One compiled filter per line
    network: String,
    extended: String,
}

/// An extended filter, as reported by the logger.
#[derive(Default)]
pub struct ExtendedFilter<'a> {
    pub raw: &'a str,
    /// Compiled arguments of a scriptlet, or name of a response header
    pub needle: Option<&'a str>,
    pub hostname: &'a str,
    pub domain: &'a str,
    pub pathname: &'a str,
    pub ignore_generic: bool,
    pub ignore_specific: bool,
}

pub struct ReverseLookup {
    lists: Vec<List>,
    compile_regex: Compiler,
}

impl ReverseLookup {
    pub fn new(compile_regex: Compiler) -> Self {
        Self { lists: vec![], compile_regex }
    }

    /// `compiled` replaces the content of a list with the same key.
    pub fn set_list(&mut self, key: &str, compiled: &str) {
        let content = |names: &[&str]| {
            let lines: Vec<&str> = names.iter().flat_map(|name| section(compiled, name)).collect();
            lines.join("\n")
        };
        let list = List {
            key: key.to_owned(),
            network: content(&["NETWORK_FILTERS:GOOD"]),
            extended: content(&EXTENDED_SECTIONS),
        };
        match self.lists.iter_mut().find(|list| list.key == key) {
            Some(slot) => *slot = list,
            None => self.lists.push(list),
        }
    }

    /// Keys of the lists with a network filter, given in its compiled form.
    ///
    /// https://github.com/MajkiIT/polish-ads-filter/issues/14768#issuecomment-536006312
    ///   Avoid reporting badfilter-ed filters.
    pub fn network(&self, compiled: &str) -> Vec<&str> {
        let found = |list: &&List| {
            let is_line = |(i, s): (usize, &str)| {
                let (before, after) = (&list.network[..i], &list.network[i + s.len()..]);
                (before.is_empty() || before.ends_with('\n')) && (after.is_empty() || after.starts_with('\n'))
            };
            !compiled.is_empty() && list.network.match_indices(compiled).any(is_line)
        };
        self.lists.iter().filter(found).map(|list| list.key.as_str()).collect()
    }

    /// Filters which could be the one reported, along with the key of the list
    /// they come from. There is at most one per list.
    pub fn extended(&self, filter: &ExtendedFilter) -> Vec<(String, &str)> {
        let Some(query) = Query::new(filter, self.compile_regex) else {
            return vec![];
        };
        let find = |list: &List| -> Option<String> {
            // Most lines do not have the token, so do not look at each of them
            let mut from = 0;
            while let Some(i) = list.extended.get(from..)?.find(query.token) {
                let beg = list.extended[..from + i].rfind('\n').map_or(0, |i| i + 1);
                let end = list.extended[from + i..].find('\n').map_or(list.extended.len(), |j| from + i + j);
                if let Some(found) = query.matches(&list.extended[beg..end]) {
                    return Some(found);
                }
                from = end + 1;
            }
            None
        };
        self.lists.iter().filter_map(|list| Some((find(list)?, list.key.as_str()))).collect()
    }
}

struct Query<'a> {
    filter: &'a ExtendedFilter<'a>,
    /// Up to and including the last `#` or `^`
    prefix: &'a str,
    selector: &'a str,
    exception: bool,
    html: bool,
    /// The longer, the lower the number of false positives
    token: &'a str,
    compile_regex: Compiler,
}

/// Name of the header in `responseheader(...)`
fn is_response_header(selector: &str) -> bool {
    let name = selector.strip_prefix("responseheader(").and_then(|s| s.strip_suffix(')'));
    name.is_some_and(|name| !name.is_empty())
}

/// https://github.com/uBlockOrigin/uBlock-issues/issues/1139
///   Mind that there is no guarantee a selector has `\w` characters.
fn longest_token(s: &str) -> &str {
    let words = s.split(|c: char| c != '*' && c != '_' && !c.is_ascii_alphanumeric());
    let words = words.flat_map(|s| s.split_inclusive('*')).flat_map(|s| match s.strip_suffix('*') {
        Some(word) => [word, &s[word.len()..]],
        None => [s, ""],
    });
    // The last one if many are the longest
    words.max_by_key(|s| s.len()).unwrap_or("")
}

/// Whether `target` is `hostname`, or a parent domain of it.
fn is_same_or_parent(target: &str, hostname: &str) -> bool {
    hostname.strip_suffix(target).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

impl<'a> Query<'a> {
    fn new(filter: &'a ExtendedFilter<'a>, compile_regex: Compiler) -> Option<Self> {
        let raw = filter.raw;
        let exception = raw.starts_with("#@#");
        let len = if exception { 3 } else { 2 };
        if !exception && !raw.starts_with("##") {
            return None;
        }
        let html = raw[len..].starts_with('^');
        let (prefix, selector) = raw.split_at(len + usize::from(html));
        let token = longest_token(filter.needle.filter(|s| !s.is_empty()).unwrap_or(selector));
        Some(Self { filter, prefix, selector, exception, html, token, compile_regex })
    }

    /// The filter as found in the list if this is the one looked for.
    fn matches(&self, line: &str) -> Option<String> {
        let args: Value = serde_json::from_str(line).ok()?;
        let arg = |i: usize| args.get(i).and_then(Value::as_str);
        let kind = args.get(0)?.as_u64()?;
        // Do not confuse cosmetic filters with HTML ones.
        if (kind == 64) != self.html {
            return None;
        }
        match kind {
            // https://github.com/gorhill/uBlock/issues/2763
            0 if self.filter.ignore_generic => None,
            0 | 4 | 5 => {
                let selector = arg(if kind == 0 { 2 } else { 1 })?;
                (!self.exception && selector == self.selector).then(|| [self.prefix, self.selector].concat())
            }
            8 | 32 | 64 => {
                let target = arg(1)?;
                let candidate = arg(2)?;
                let candidate = candidate.strip_prefix(if self.exception { '-' } else { '+' })?;
                let found = match kind {
                    32 => Some(candidate) == self.filter.needle,
                    _ => self.is_selector(candidate),
                };
                // https://www.reddit.com/r/uBlockOrigin/comments/d6vxzj/
                //   Ignore match if specific cosmetic filters are disabled
                let ignored = kind == 8 && !self.exception && self.filter.ignore_specific;
                (found && !ignored && self.is_target(target))
                    .then(|| [target, self.prefix, self.selector].concat())
            }
            _ => None,
        }
    }

    fn is_selector(&self, candidate: &str) -> bool {
        if is_response_header(self.selector) {
            return candidate == self.filter.needle.unwrap_or(self.token);
        }
        if !candidate.starts_with('{') {
            return candidate == self.selector;
        }
        let procedural = serde_json::from_str::<Value>(candidate).ok();
        procedural.is_some_and(|v| v.get("raw").and_then(Value::as_str) == Some(self.selector))
    }

    fn is_target(&self, target: &str) -> bool {
        if let Some(rest) = target.strip_prefix('/') {
            return self.is_regex_target(rest.strip_suffix('/').unwrap_or(rest));
        }
        match target.find('/') {
            Some(pos) => {
                self.is_hostname_target(&target[..pos]) && self.filter.pathname.starts_with(&target[pos..])
            }
            None => self.is_hostname_target(target),
        }
    }

    fn is_hostname_target(&self, target: &str) -> bool {
        let ExtendedFilter { hostname, domain, .. } = *self.filter;
        if target.is_empty() || is_same_or_parent(target, hostname) {
            return true;
        }
        // https://github.com/uBlockOrigin/uBlock-issues/issues/803
        //   Support looking up selectors of the form `*##...`
        let Some(pos) = domain.find('.') else {
            return false;
        };
        let end = (hostname.len() + pos).saturating_sub(domain.len());
        let entity = target.strip_suffix(".*");
        target == "*" || entity.is_some_and(|s| is_same_or_parent(s, hostname.get(..end).unwrap_or("")))
    }

    /// The part after the first escaped slash, if any, is about the path.
    fn is_regex_target(&self, target: &str) -> bool {
        let test = |source: &str, s: &str| (self.compile_regex)(source, "").is_some_and(|re| re.test(s));
        let ExtendedFilter { hostname, pathname, .. } = *self.filter;
        match target.find("\\/") {
            Some(pos) => {
                test(&format!("{}$", &target[..pos]), hostname) && test(&format!("^{}", &target[pos..]), pathname)
            }
            None => test(target, hostname),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regex::Regex;

    struct Contains(String);

    impl Regex for Contains {
        fn match_end(&self, text: &str) -> Option<usize> {
            text.find(self.0.trim_start_matches('^').trim_end_matches('$')).map(|i| i + self.0.len())
        }
    }

    fn lookup() -> ReverseLookup {
        let mut lookup = ReverseLookup::new(|source, _| Some(Box::new(Contains(source.replace('\\', "")))));
        lookup.set_list("a", concat!(
            "#block-start-NETWORK_FILTERS:GOOD\n[0,1,\"ads\"]\n#block-end-NETWORK_FILTERS:GOOD\n",
            "#block-start-COSMETIC_FILTERS:SPECIFIC\n",
            "[8,\"example.com\",\"+.ad\"]\n[8,\"shop.*\",\"+.offer\"]\n[8,\"example.com/x\",\"+.path\"]\n",
            "[8,\"/example.com\\\\/y/\",\"+.regex\"]\n[8,\"\",\"-.not\"]\n",
            "[8,\"a.com\",\"+{\\\"raw\\\":\\\".b:upward(1)\\\"}\"]\n",
            "#block-end-COSMETIC_FILTERS:SPECIFIC\n",
        ));
        lookup.set_list("b", concat!(
            "#block-start-NETWORK_FILTERS:GOOD\n[0,1,\"ads2\"]\n[0,1,\"ads\"]\n#block-end-NETWORK_FILTERS:GOOD\n",
            "#block-start-COSMETIC_FILTERS:GENERIC\n[0,123,\".ad\"]\n#block-end-COSMETIC_FILTERS:GENERIC\n",
            "#block-start-HTTPHEADER_FILTERS\n[64,\"a.com\",\"+x-some-name\"]\n#block-end-HTTPHEADER_FILTERS\n",
        ));
        lookup
    }

    #[test]
    fn network() {
        let lookup = lookup();
        assert_eq!(lookup.network("[0,1,\"ads\"]"), ["a", "b"]);
        assert_eq!(lookup.network("[0,1,\"ads2\"]"), ["b"]);
        assert!(lookup.network("[0,1,\"ad").is_empty());
    }

    #[test]
    fn extended() {
        let lookup = lookup();
        let find = |raw: &str, url: (&str, &str, &str), needle: Option<&str>| {
            let (hostname, domain, pathname) = url;
            let filter = ExtendedFilter { raw, needle, hostname, domain, pathname, ..Default::default() };
            let found = lookup.extended(&filter);
            found.into_iter().map(|(filter, key)| format!("{key} {filter}")).collect::<Vec<_>>()
        };
        let example = ("www.example.com", "example.com", "/xy");
        assert_eq!(find("##.ad", example, None), ["a example.com##.ad", "b ##.ad"]);
        assert_eq!(find("##.ad", ("example.org", "example.org", "/"), None), ["b ##.ad"]);
        assert_eq!(find("##.path", example, None), ["a example.com/x##.path"]);
        assert_eq!(find("##.regex", ("example.com", "example.com", "/yz"), None), ["a /example.com\\/y/##.regex"]);
        assert!(find("##.regex", example, None).is_empty());
        assert_eq!(find("##.offer", ("m.shop.co.uk", "shop.co.uk", "/"), None), ["a shop.*##.offer"]);
        assert!(find("##.offer", ("myshop.co.uk", "myshop.co.uk", "/"), None).is_empty());
        assert_eq!(find("#@#.not", example, None), ["a #@#.not"]);
        assert!(find("##.not", example, None).is_empty());
        assert_eq!(find("##.b:upward(1)", ("a.com", "a.com", "/"), None), ["a a.com##.b:upward(1)"]);
        let header = "##^responseheader(x-some-name)";
        assert_eq!(find(header, ("a.com", "a.com", "/"), Some("x-some-name")), [format!("b a.com{header}")]);
    }
}
