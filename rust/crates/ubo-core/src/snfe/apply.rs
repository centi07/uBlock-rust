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

//! What to do with a request, according to the filters which apply to it.

use super::{Engine, LogData, Modifier, ModifierType, RequestDetails, Verdict};
use crate::js::{is_word, regex_literal, trim};
use crate::regex::{Compiler, Regex};
use crate::sfp::values::{redirect_priority, redirect_token};

/// Which parameters are affected by a `removeparam=` filter.
pub(super) enum ParamMatcher {
    All,
    Name { name: String, not: bool },
    Regex { regex: Box<dyn Regex>, not: bool },
    Invalid,
}

impl ParamMatcher {
    fn new(value: &str, compile_regex: Compiler) -> Self {
        let value = trim(value);
        if value.is_empty() {
            return Self::All;
        }
        let not = value.starts_with('~');
        let value = value.strip_prefix('~').unwrap_or(value);
        let regex = if let Some((source, flags)) = regex_literal(value) {
            compile_regex(source, flags)
        } else if let Some(source) = value.strip_prefix('|') {
            // TODO: remove once no longer used in filter lists
            compile_regex(&format!("^{source}"), "i")
        } else if value.contains('|') {
            // Multiple values not supported (because very inefficient)
            None
        } else {
            return Self::Name { name: value.to_owned(), not };
        };
        regex.map_or(Self::Invalid, |regex| Self::Regex { regex, not })
    }

    fn matches(&self, name: &str, value: &str) -> bool {
        match self {
            Self::All => true,
            Self::Name { name: wanted, not } => (name == wanted) != *not,
            Self::Regex { regex, not } => {
                let decoded = decode_uri_component(value);
                regex.test(&format!("{name}={}", decoded.as_deref().unwrap_or(value))) != *not
            }
            Self::Invalid => false,
        }
    }
}

/// Same as the JavaScript function, `None` where it throws.
fn decode_uri_component(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut parts = s.split('%');
    out.extend_from_slice(parts.next()?.as_bytes());
    for part in parts {
        let digits = part.get(..2).filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))?;
        out.push(u8::from_str_radix(digits, 16).ok()?);
        out.extend_from_slice(&part.as_bytes()[2..]);
    }
    String::from_utf8(out).ok()
}

/// Outcome of `removeparam=` filters.
#[derive(Debug, Default, PartialEq)]
pub struct Pruned {
    /// `None` if there is nothing to remove
    pub url: Option<String>,
    /// Filters which had an effect
    pub applied: Vec<Modifier>,
}

impl Engine {
    /// https://github.com/uBlockOrigin/uBlock-issues/issues/1626
    ///   Do not redirect when the number of query parameters does not change.
    pub fn filter_query(&mut self, details: &RequestDetails) -> Pruned {
        let mut out = Pruned::default();
        let url = details.url;
        let Some((base, rest)) = url.split_once('?') else {
            return out;
        };
        let modifiers = self.match_modifiers(details, ModifierType::RemoveParam);
        if modifiers.is_empty() {
            return out;
        }
        let (query, hash) = rest.split_at(rest.find('#').unwrap_or(rest.len()));
        // There is nothing after a trailing separator
        let query = query.strip_suffix('&').unwrap_or(query);
        let mut params: Vec<(&str, &str)> = if query.is_empty() && !rest.starts_with('&') {
            vec![]
        } else {
            query.split('&').map(|s| s.split_once('=').unwrap_or((s, ""))).collect()
        };
        let count = params.len();
        for modifier in modifiers {
            if params.is_empty() {
                break;
            }
            let compile_regex = self.store.compile_regex;
            let matcher = self
                .param_matchers
                .entry(modifier.unit)
                .or_insert_with(|| ParamMatcher::new(&modifier.value, compile_regex));
            let is_all = matches!(matcher, ParamMatcher::All);
            let mut found = is_all;
            if modifier.is_exception() {
                found |= params.iter().any(|(name, value)| matcher.matches(name, value));
            } else {
                let before = params.len();
                params.retain(|(name, value)| !matcher.matches(name, value));
                found |= params.len() != before;
            }
            if found {
                out.applied.push(modifier);
            }
            if is_all {
                break;
            }
        }
        if params.len() != count {
            let mut pruned = base.to_owned();
            for (i, (name, value)) in params.iter().enumerate() {
                pruned.push(if i == 0 { '?' } else { '&' });
                pruned.push_str(name);
                if !value.is_empty() {
                    pruned.push('=');
                    pruned.push_str(value);
                }
            }
            pruned.push_str(hash);
            out.url = Some(pruned);
        }
        out
    }

    /// `redirect-rule=` filters which apply to a request. The last one is the
    /// one to enforce: the one with the highest priority, among those with a
    /// resource which exists.
    pub fn redirects(&mut self, details: &RequestDetails, has_token: &dyn Fn(&str) -> bool) -> Vec<Modifier> {
        let mut modifiers = self.match_modifiers(details, ModifierType::RedirectRule);
        if modifiers.len() > 1 {
            modifiers.sort_by_cached_key(|m| {
                let exists = has_token(redirect_token(&m.value));
                (exists, if exists { redirect_priority(&m.value) } else { 0 })
            });
        }
        modifiers
    }

    /// The filter which decides whether to block the navigation to a page.
    ///
    /// Filters with the `document` option have precedence over those without,
    /// which must match the whole hostname, except if the latter are important
    /// or are an exception to a filter which blocks.
    pub fn strict_block(&mut self, details: &RequestDetails) -> Option<LogData> {
        let specific = self.match_request(details, true, true);
        let specific_log = self.log_data();
        if specific == Verdict::Block && self.is_block_important() {
            return specific_log;
        }
        let details = RequestDetails { type_value: Some(0), ..*details };
        let generic = self.match_request(&details, true, true);
        let important = self.is_block_important();
        let generic_log = self.log_data();
        let generic = match &generic_log {
            Some(log) if generic == Verdict::Block && !self.is_whole_site(log, &details) => Verdict::None,
            _ => generic,
        };
        let use_generic = match (specific, generic) {
            (Verdict::None, _) => true,
            (_, Verdict::Block) => important,
            (Verdict::Block, Verdict::Allow) => true,
            _ => false,
        };
        if !use_generic {
            return specific_log;
        }
        generic_log.filter(|_| generic != Verdict::None)
    }

    /// https://github.com/gorhill/uBlock/issues/3208
    ///   Mind case insensitivity.
    /// https://github.com/uBlockOrigin/uBlock-issues/issues/1147
    ///   Do not strict-block if the filter pattern does not contain at least one
    ///   token character.
    fn is_whole_site(&self, log: &LogData, details: &RequestDetails) -> bool {
        if !log.raw.bytes().any(is_word) {
            return false;
        }
        let Some(regex) = (self.store.compile_regex)(&log.regex, "i") else {
            return false;
        };
        let Some(end) = regex.match_end(&details.url.to_lowercase()) else {
            return false;
        };
        // https://github.com/chrisaljoudi/uBlock/issues/1128
        // https://github.com/chrisaljoudi/uBlock/issues/1212
        //   Verify that the end of the match is anchored to the end of the
        //   hostname.
        // https://github.com/uBlockOrigin/uAssets/issues/7619#issuecomment-653010310
        //   Also match FQDN.
        let Some(start) = details.url.find(details.hostname) else {
            return false;
        };
        let hostname_end = start + details.hostname.len();
        match end.checked_sub(hostname_end) {
            Some(0 | 1) => true,
            Some(2) => details.url.as_bytes().get(hostname_end) == Some(&b'.'),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_components() {
        assert_eq!(decode_uri_component("a%20b%C3%A9").as_deref(), Some("a bé"));
        for s in ["%", "%2", "%zz", "%+1", "%C3", "a%é"] {
            assert_eq!(decode_uri_component(s), None, "{s}");
        }
    }
}
