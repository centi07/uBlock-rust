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

use super::{action_from_name, action_name, for_each_rule};
use crate::punycode;
use crate::uri::decompose_hostname;
use indexmap::IndexMap;

const TYPES: [&str; 7] = ["*", "inline-script", "1p-script", "3p-script", "3p-frame", "image", "3p"];

fn type_offset(kind: &str) -> Option<u32> {
    TYPES.iter().position(|&s| s == kind).map(|i| i as u32 * 2)
}

fn is_hostname(s: &str) -> bool {
    s == "*"
        || s.bytes().all(|b| {
            matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'_' | b'.' | b'[' | b']' | b':' | b'%' | b'-')
        })
}

/// Without a domain, the relation can't be labelled "3rd-party".
fn is_third_party(src: &str, des: &str, domain_of: &dyn Fn(&str) -> String) -> bool {
    if des == "*" || src == "*" || src.is_empty() {
        return false;
    }
    // No domain can very well occur: localhost, file scheme, etc.
    let domain = domain_of(src);
    let domain = if domain.is_empty() { src } else { &domain };
    // Do not confuse 'example.com' with 'anotherexample.com'
    des.strip_suffix(domain).is_none_or(|rest| !rest.is_empty() && !rest.ends_with('.'))
}

/// Rules are of the form: source, destination, type, action. At least one of
/// destination and type is `*`.
#[derive(Default)]
pub struct HostRules {
    /// "source destination" => 2 bits per type
    rules: IndexMap<String, u32>,
    pub changed: bool,
    // Details about the last evaluation
    pub r: u32,
    pub kind: String,
    pub y: String,
    pub z: String,
    key: String,
}

impl HostRules {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn assign(&mut self, other: &Self) {
        let count = self.rules.len();
        self.rules.retain(|k, _| other.rules.contains_key(k));
        self.changed |= self.rules.len() != count;
        for (k, &bits) in &other.rules {
            if self.rules.get(k) != Some(&bits) {
                self.rules.insert(k.clone(), bits);
                self.changed = true;
            }
        }
    }

    fn keys<'a>(src: &'a str, des: &'a [String]) -> impl Iterator<Item = String> + 'a {
        let specific = des.iter().flat_map(move |des| [format!("* {des}"), format!("{src} {des}")]);
        ["* *".to_owned(), format!("{src} *")].into_iter().chain(specific)
    }

    pub fn copy_rules(&mut self, from: &Self, src: &str, des: &[String]) -> bool {
        for key in Self::keys(src, des) {
            let bits = from.rules.get(&key).copied();
            if bits == self.rules.get(&key).copied() {
                continue;
            }
            match bits {
                Some(bits) => self.rules.insert(key, bits),
                None => self.rules.shift_remove(&key),
            };
            self.changed = true;
        }
        self.changed
    }

    pub fn has_same_rules(&self, other: &Self, src: &str, des: &[String]) -> bool {
        Self::keys(src, des).all(|key| self.rules.get(&key) == other.rules.get(&key))
    }

    pub fn set_cell(&mut self, src: &str, des: &str, kind: &str, state: u32) -> bool {
        let offset = type_offset(kind).unwrap_or(0);
        let key = format!("{src} {des}");
        let before = self.rules.get(&key).copied().unwrap_or(0);
        let after = before & !(3 << offset) | state << offset;
        if after == before {
            return false;
        }
        if after == 0 {
            self.rules.shift_remove(&key);
        } else {
            self.rules.insert(key, after);
        }
        self.changed = true;
        true
    }

    pub fn unset_cell(&mut self, src: &str, des: &str, kind: &str, domain_of: &dyn Fn(&str) -> String) -> bool {
        if self.evaluate(src, des, kind, domain_of) == 0 {
            return false;
        }
        self.set_cell(src, des, kind, 0);
        self.changed = true;
        true
    }

    pub fn cell(&self, src: &str, des: &str, kind: &str) -> u32 {
        let bits = self.rules.get(&format!("{src} {des}")).copied().unwrap_or(0);
        bits >> type_offset(kind).unwrap_or(0) & 3
    }

    /// Look up the source hostname, then all its broader forms.
    fn evaluate_z(&mut self, sources: &[&str], des: &str, kind: &str) -> u32 {
        let offset = type_offset(kind).unwrap_or(0);
        for src in sources {
            self.key.clear();
            self.key.extend([src, " ", des]);
            let r = self.rules.get(self.key.as_str()).map_or(0, |bits| bits >> offset & 3);
            if r != 0 {
                self.r = r;
                kind.clone_into(&mut self.kind);
                des.clone_into(&mut self.y);
                (*src).clone_into(&mut self.z);
                return r;
            }
        }
        0
    }

    /// Precedence: from most specific to least specific.
    pub fn evaluate(&mut self, src: &str, des: &str, kind: &str, domain_of: &dyn Fn(&str) -> String) -> u32 {
        self.r = 0;
        // Pathological case
        if des.is_empty() {
            return 0;
        }
        self.kind.clear();
        if self.rules.is_empty() {
            return 0;
        }
        let sources = decompose_hostname(src);

        // Specific destination, any party, any type
        for des in decompose_hostname(des) {
            if des == "*" {
                break;
            }
            let r = self.evaluate_z(&sources, des, "*");
            if r != 0 {
                return r;
            }
        }

        // Any destination: specific party, then any party
        let third_party = is_third_party(src, des, domain_of);
        let specific_type = match (third_party, kind) {
            (true, "script") => "3p-script",
            (true, "sub_frame" | "object") => "3p-frame",
            (false, "script") => "1p-script",
            _ => "",
        };
        let is_rule_type = kind != "*" && type_offset(kind).is_some();
        let candidates = [
            (!specific_type.is_empty(), specific_type),
            (third_party, "3p"),
            (is_rule_type, kind),
            (is_rule_type && kind.starts_with("3p-"), "3p"),
            (true, "*"),
        ];
        for (applies, kind) in candidates {
            if applies {
                let r = self.evaluate_z(&sources, "*", kind);
                if r != 0 {
                    return r;
                }
            }
        }
        0
    }

    /// The rule found by the last evaluation, except for its action.
    pub fn last_rule(&self) -> String {
        format!("{} {} {}", self.z, self.y, self.kind)
    }

    pub fn last_action(&self) -> &'static str {
        action_name(self.r)
    }

    pub fn to_list(&self) -> Vec<String> {
        let mut out = vec![];
        for (key, bits) in &self.rules {
            let (src, des) = key.split_once(' ').unwrap_or((key, ""));
            let (src, des) = (punycode::to_unicode(src), punycode::to_unicode(des));
            for (i, kind) in TYPES.iter().enumerate() {
                let action = bits >> (i * 2) & 3;
                if action != 0 {
                    out.push(format!("{src} {des} {kind} {}", action_name(action)));
                }
            }
        }
        out
    }

    pub fn add_from_text(&mut self, text: &str) {
        for_each_rule(text, |parts| {
            self.add(parts);
        });
    }

    fn parse(parts: &[&str]) -> Option<(String, String, u32)> {
        let &[src, des, kind, action, ..] = parts else {
            return None;
        };
        // Ignore switches and URL-based rules
        if src.ends_with(':') || des.contains('/') {
            return None;
        }
        type_offset(kind)?;
        let action = action_from_name(action)?;
        // https://github.com/chrisaljoudi/uBlock/issues/840
        if des != "*" && kind != "*" {
            return None;
        }
        let (src, des) = (punycode::to_ascii(src), punycode::to_ascii(des));
        // https://github.com/chrisaljoudi/uBlock/issues/1082
        (is_hostname(&src) && is_hostname(&des)).then_some((src, des, action))
    }

    /// Returns `false` if this is not a hostname-based rule.
    pub fn add(&mut self, parts: &[&str]) -> bool {
        let Some((src, des, action)) = Self::parse(parts) else {
            return false;
        };
        self.set_cell(&src, &des, parts[2], action);
        true
    }

    pub fn remove(&mut self, parts: &[&str]) -> bool {
        let Some((src, des, _)) = Self::parse(parts) else {
            return false;
        };
        self.set_cell(&src, &des, parts[2], 0);
        true
    }

    /// Hostnames for which there is an `allow` rule disabling all filtering on
    /// their own pages.
    pub fn first_party_allowed(&self) -> Vec<String> {
        let allowed = self.rules.iter().filter(|(_, bits)| *bits & 3 == super::ALLOW);
        let pairs = allowed.filter_map(|(key, _)| key.split_once(' '));
        pairs.filter(|(src, des)| *src != "*" && !src.is_empty() && src == des).map(|(src, _)| src.to_owned()).collect()
    }
}
