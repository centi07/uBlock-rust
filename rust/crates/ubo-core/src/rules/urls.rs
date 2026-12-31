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
use crate::uri::decompose_hostname;
use indexmap::IndexMap;

#[derive(Clone)]
struct Entry {
    url: String,
    action: u32,
}

/// Rules are of the form: hostname, URL, type, action. The URL is a prefix.
#[derive(Default)]
pub struct UrlRules {
    /// "hostname type" => entries, sorted from shorter to longer URL
    rules: IndexMap<String, Vec<Entry>>,
    pub changed: bool,
    // Details about the last evaluation
    pub r: u32,
    pub context: String,
    pub url: String,
    pub kind: String,
    key: String,
}

impl UrlRules {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn assign(&mut self, other: &Self) {
        self.rules.retain(|k, _| other.rules.contains_key(k));
        for (k, entries) in &other.rules {
            self.rules.insert(k.clone(), entries.clone());
        }
        self.changed = true;
    }

    /// Remove the rule if there is no action.
    pub fn set(&mut self, hostname: &str, url: &str, kind: &str, action: u32) -> bool {
        if action == 0 {
            return self.unset(hostname, url, kind);
        }
        let entries = self.rules.entry(format!("{hostname} {kind}")).or_default();
        if let Some(entry) = entries.iter_mut().find(|entry| entry.url == url) {
            if entry.action == action {
                return false;
            }
            entry.action = action;
        } else {
            let len = |url: &str| url.encode_utf16().count();
            let pos = entries.iter().position(|entry| len(&entry.url) > len(url));
            entries.insert(pos.unwrap_or(entries.len()), Entry { url: url.to_owned(), action });
        }
        self.changed = true;
        true
    }

    fn unset(&mut self, hostname: &str, url: &str, kind: &str) -> bool {
        let key = format!("{hostname} {kind}");
        let Some(entries) = self.rules.get_mut(&key) else {
            return false;
        };
        let Some(pos) = entries.iter().position(|entry| entry.url == url) else {
            return false;
        };
        entries.remove(pos);
        if entries.is_empty() {
            self.rules.shift_remove(&key);
        }
        self.changed = true;
        true
    }

    /// The longest URL prevails, for the most specific hostname.
    pub fn evaluate(&mut self, hostname: &str, url: &str, kind: &str) -> u32 {
        self.r = 0;
        if self.rules.is_empty() {
            return 0;
        }
        for context in decompose_hostname(hostname) {
            for kind in [kind, "*"] {
                self.key.clear();
                self.key.extend([context, " ", kind]);
                let entries = self.rules.get(self.key.as_str());
                let Some(entry) = entries.and_then(|v| v.iter().rev().find(|entry| url.starts_with(&entry.url))) else {
                    continue;
                };
                self.r = entry.action;
                self.url.clone_from(&entry.url);
                context.clone_into(&mut self.context);
                kind.clone_into(&mut self.kind);
                return self.r;
            }
        }
        0
    }

    pub fn last_action(&self) -> &'static str {
        action_name(self.r)
    }

    /// Whether the last evaluation found a rule for these exact values.
    fn is_own(&self, hostname: &str, url: &str, kind: &str) -> bool {
        self.r != 0 && self.context == hostname && self.url == url && self.kind == kind
    }

    pub fn copy_rules(&mut self, from: &mut Self, hostname: &str, urls: &[String], kind: &str) -> bool {
        for url in urls.iter().rev() {
            from.evaluate(hostname, url, kind);
            let from_own = from.is_own(hostname, url, kind);
            self.evaluate(hostname, url, kind);
            let own = self.is_own(hostname, url, kind);
            if from_own && !own || from.r != self.r {
                self.set(hostname, url, kind, from.r);
                self.changed = true;
            }
            if !from_own && own {
                self.unset(hostname, url, kind);
                self.changed = true;
            }
        }
        self.changed
    }

    pub fn to_list(&self) -> Vec<String> {
        let mut out = vec![];
        for (key, entries) in &self.rules {
            let hostname = key.split(' ').next().unwrap_or("");
            let kind = key.rsplit(' ').next().unwrap_or("");
            for Entry { url, action } in entries {
                out.push(format!("{hostname} {url} {kind} {}", action_name(*action)));
            }
        }
        out
    }

    pub fn add_from_text(&mut self, text: &str) {
        for_each_rule(text, |parts| {
            self.add(parts);
        });
    }

    fn is_valid(parts: &[&str]) -> bool {
        let &[_, url, kind, action] = parts else {
            return false;
        };
        let is_type = kind == "*" || kind.bytes().all(|b| matches!(b, b'a'..=b'z' | b'_' | b'-'));
        url.find("://").is_some_and(|pos| pos != 0)
            && is_type
            && !matches!(kind, "doc" | "main_frame")
            && action_from_name(action).is_some()
    }

    /// Returns `false` if this is not a URL-based rule.
    pub fn add(&mut self, parts: &[&str]) -> bool {
        if !Self::is_valid(parts) {
            return false;
        }
        self.set(parts[0], parts[1], parts[2], action_from_name(parts[3]).unwrap_or(0));
        true
    }

    pub fn remove(&mut self, parts: &[&str]) -> bool {
        if !Self::is_valid(parts) {
            return false;
        }
        self.unset(parts[0], parts[1], parts[2]);
        true
    }
}
