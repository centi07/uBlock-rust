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

//! Cosmetic filters, ported from `cosmetic-filtering.js`.
//!
//! - Generic
//!   - Low generic: looked up by hash of a class or id, found in the page by
//!     the surveyor in the content script
//!   - High generic: everything else, always injected. Simple selectors are
//!     injected apart from complex ones, so that an exception filter does not
//!     affect both.
//! - Specific: looked up by hostname

use super::cache::SelectorCache;
use super::db::{self, HostnameDb};
use super::{COSMETIC_GENERIC, COSMETIC_SPECIFIC, Counts, Duplicates, LoadOptions, Site};
use crate::js::{byte_at, is_space, is_word};
use crate::list::{ListOptions, ListWriter, section};
use crate::regex::Compiler;
use crate::sfp::Ast;
use crate::sfp::nodes::EXT_OPTIONS;
use indexmap::IndexSet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

const LOW_GENERIC: u32 = 0;
const HIGH_GENERIC_SIMPLE: u32 = 4;
const HIGH_GENERIC_COMPLEX: u32 = 5;
const SPECIFIC: u32 = 8;

const HIDE: &str = "\n{display:none!important;}";

fn is_name(b: u8) -> bool {
    is_word(b) || b == b'-'
}

/// Length of a class or id at the start of `s`, 0 if there is none.
fn name_len(s: &str, is_name: impl Fn(u8) -> bool) -> usize {
    if !matches!(byte_at(s, 0), b'#' | b'.') {
        return 0;
    }
    let len = s.bytes().skip(1).take_while(|&b| is_name(b)).count();
    if len == 0 { 0 } else { len + 1 }
}

/// Nothing but a class or id.
fn is_simplest(selector: &str) -> bool {
    !selector.is_empty() && name_len(selector, is_name) == selector.len()
}

/// The class or id to look up a selector with. It might not be suitable for a
/// list of selectors.
pub fn key_from_selector(selector: &str) -> Option<String> {
    utf16_key(selector).map(|key| String::from_utf16_lossy(&key))
}

fn single_selector_key(selector: &str) -> Option<Vec<u16>> {
    if selector.contains(',') { None } else { utf16_key(selector) }
}

fn utf16_key(selector: &str) -> Option<Vec<u16>> {
    let len = name_len(selector, |b| is_name(b) || b == b'\\');
    let key = if len != 0 { &selector[..len] } else { inner_key(selector)? };
    if key.contains('\\') { unescaped_key(selector) } else { Some(key.encode_utf16().collect()) }
}

/// First class or id after a tag name, or class or id at the very end.
fn inner_key(selector: &str) -> Option<&str> {
    let pos = selector.find(['#', '.', '[', '(']).unwrap_or(selector.len());
    if pos != 0 {
        let len = name_len(&selector[pos..], is_name);
        if len != 0 {
            return Some(&selector[pos..pos + len]);
        }
    }
    let len = selector.bytes().rev().take_while(|&b| is_name(b)).count();
    let start = selector.len().checked_sub(len + 1).filter(|_| len != 0)?;
    matches!(byte_at(selector, start), b'#' | b'.').then(|| &selector[start..])
}

/// https://github.com/gorhill/uBlock/issues/1668
///   The key must be literal: unescape escaped CSS before extracting key.
fn unescaped_key(selector: &str) -> Option<Vec<u16>> {
    let units: Vec<u16> = selector.encode_utf16().collect();
    let ascii = |i: usize| units.get(i).and_then(|&c| u8::try_from(c).ok()).unwrap_or(0);
    let mut key = vec![units[0]];
    let mut i = 1;
    while let Some(&c) = units.get(i) {
        if is_name(ascii(i)) {
            key.push(c);
            i += 1;
            continue;
        }
        if ascii(i) != b'\\' {
            break;
        }
        let digits = (i + 1..units.len()).take_while(|&i| ascii(i).is_ascii_hexdigit()).count();
        if digits != 0 && ascii(i + 1 + digits) == b' ' {
            let digits = &units[i + 1..i + 1 + digits];
            let code = digits.iter().fold(0u16, |n, &c| {
                n << 4 | char::from_u32(c.into()).and_then(|c| c.to_digit(16)).unwrap_or(0) as u16
            });
            key.push(code);
            i += digits.len() + 2;
            continue;
        }
        match units.get(i + 1) {
            None | Some(0x0A | 0x0D | 0x2028 | 0x2029) => break,
            Some(&c) => key.push(c),
        }
        i += 2;
    }
    (key.len() > 1).then_some(key)
}

/// http://www.cse.yorku.ca/~oz/hash.html#djb2
///   Must mirror content script surveyor's version
fn hash_from_key(key: &[u16]) -> u32 {
    let (kind, name) = (i32::from(key[0]), &key[1..]);
    let step = (name.len() + 7) >> 3;
    let mut hash = ((kind << 5) + kind) ^ name.len() as i32;
    for &c in name.iter().step_by(step.max(1)) {
        hash = (hash << 5).wrapping_add(hash) ^ i32::from(c);
    }
    hash as u32 & 0xFF_FFFF
}

/// A single attribute selector, or a compound one.
fn is_simple_high_generic(selector: &str) -> bool {
    if !selector.is_empty() && !selector.contains(is_space) {
        return true;
    }
    let attribute = selector.trim_start_matches(|c: char| c.is_ascii_lowercase());
    let content = attribute.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    content.is_some_and(|s| !s.is_empty() && !s.contains(']'))
}

/// Add a cosmetic filter to a compiled list.
pub fn compile(ast: &Ast, options: &ListOptions, writer: &mut ListWriter) -> Result<(), String> {
    let exception = ast.is_exception();
    let raw = &ast.result.raw;
    let error = |kind: &str, prefix: &str| format!("Invalid {kind} filter in {}: {prefix}{raw}", options.name);
    let mut specific = |hostname: &str, exception: bool| {
        let compiled = ast.result.compiled.as_ref().ok_or_else(|| error("cosmetic", "##"))?;
        let prefix = if exception { '-' } else { '+' };
        let line = json!([SPECIFIC, hostname, format!("{prefix}{compiled}")]).to_string();
        writer.select(COSMETIC_SPECIFIC).push(&line);
        Ok::<(), String>(())
    };

    // https://github.com/chrisaljoudi/uBlock/issues/151
    //   Negated hostname means the filter applies to all non-negated hostnames
    //   of same filter OR globally if there is no non-negated hostnames.
    let mut is_generic = true;
    if ast.has_options() {
        for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad) {
            is_generic &= entry.not;
            if !(exception && entry.not) {
                specific(entry.hn, exception || entry.not)?;
            }
        }
    }
    if !is_generic {
        return Ok(());
    }

    // https://github.com/chrisaljoudi/uBlock/issues/497
    //   All generic exception filters are stored as hostname-based filter
    //   whereas the hostname is the empty string (which matches all
    //   hostnames). No distinction is made between declarative and
    //   procedural selectors, since they really exist only to cancel
    //   out other cosmetic filters.
    if exception {
        return specific("", true).map_err(|_| error("cosmetic", "#@#"));
    }
    let Some(compiled) = &ast.result.compiled else {
        return Err(error("generic cosmetic", ""));
    };
    writer.select(COSMETIC_GENERIC);

    // https://github.com/uBlockOrigin/uBlock-issues/issues/131
    //   Support generic procedural filters as per advanced settings.
    if compiled.starts_with('{') {
        if !options.generic_procedural {
            return Err(error("generic cosmetic", "##"));
        }
        let line = json!([SPECIFIC, "", format!("+{compiled}")]).to_string();
        writer.select(COSMETIC_SPECIFIC).push(&line);
        return Ok(());
    }
    let line = if let Some(key) = single_selector_key(compiled) {
        json!([LOW_GENERIC, hash_from_key(&key), compiled])
    } else if is_simple_high_generic(compiled) {
        json!([HIGH_GENERIC_SIMPLE, compiled])
    } else {
        json!([HIGH_GENERIC_COMPLEX, compiled])
    };
    writer.push(&line.to_string());
    Ok(())
}

/// Some procedural filters can be converted into a CSS rule.
fn css_from_procedural(filter: &Value) -> Option<String> {
    if filter["cssable"] != true {
        return None;
    }
    let (mut media, mut selector) = (None, None);
    if let Some(tasks) = filter["tasks"].as_array() {
        if tasks.first()?[0] != "matches-media" || tasks.len() > 2 {
            return None;
        }
        media = tasks[0][1].as_str();
        if let Some(task) = tasks.get(1) {
            if task[0] != "spath" {
                return None;
            }
            selector = task[1].as_str();
        }
    }
    let selector = selector.filter(|s| !s.is_empty()).or(filter["selector"].as_str())?;
    let mut style = None;
    if let Some(action) = filter["action"].as_array() {
        if action.first()? != "style" {
            return None;
        }
        style = action.get(1).and_then(Value::as_str);
    }
    match (media, style) {
        (None, None) => None,
        (None, Some(style)) => Some(format!("{selector}\n{{{style}}}")),
        (Some(media), None) => Some(format!("@media {media} {{\n{selector}{HIDE}\n}}")),
        (Some(media), Some(style)) => Some(format!("@media {media} {{\n{selector}\n{{{style}}}\n}}")),
    }
}

/// Generic selectors which are always injected.
#[derive(Default)]
struct HighGeneric {
    selectors: IndexSet<String>,
    /// All of the above, ready to be injected
    css: String,
    /// Same as above without the given exceptions. These are the same for most
    /// sites.
    last: (Vec<String>, String),
}

impl HighGeneric {
    fn new(selectors: IndexSet<String>) -> Self {
        let css = Self::join(selectors.iter());
        Self { selectors, css, last: Default::default() }
    }

    fn join<'a>(selectors: impl Iterator<Item = &'a String>) -> String {
        selectors.map(String::as_str).collect::<Vec<_>>().join(",\n")
    }

    /// Append the rule to inject, after removal of the exceptions.
    fn add_css(&mut self, exceptions: &IndexSet<&str>, css: &mut Vec<String>, excepted: &mut Vec<String>) {
        let found: IndexSet<&str> = exceptions.iter().filter(|s| self.selectors.contains(**s)).copied().collect();
        let selectors = if found.is_empty() {
            &self.css
        } else {
            if !found.iter().eq(&self.last.0) {
                let selectors = Self::join(self.selectors.iter().filter(|s| !found.contains(s.as_str())));
                self.last = (found.iter().map(|&s| s.to_owned()).collect(), selectors);
            }
            &self.last.1
        };
        excepted.extend(found.iter().map(|&s| s.to_owned()));
        if !selectors.is_empty() {
            css.push([selectors, HIDE].concat());
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SiteOptions {
    pub no_specific: bool,
    pub no_generic: bool,
}

/// What a content script needs to know.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Specific {
    pub ready: bool,
    pub exception_filters: Vec<String>,
    pub excepted_filters: Vec<String>,
    pub procedural_filters: Vec<String>,
    pub converted_procedural_filters: Vec<String>,
    pub disable_surveyor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generic_cosmetic_hashes: Option<Vec<u32>>,
}

/// Stylesheets to inject in a page.
#[derive(Default)]
pub struct Injected {
    pub cosmetic: String,
    /// To hide elements for which a request was blocked
    pub net: String,
}

pub struct Generic {
    pub css: String,
    pub excepted: Vec<String>,
}

#[derive(Deserialize)]
pub struct Snapshot {
    counts: Counts,
    specific: db::Data,
    low_generic: HashMap<u32, String>,
    high_simple: IndexSet<String>,
    high_complex: IndexSet<String>,
}

pub struct Cosmetic {
    ready: bool,
    pub counts: Counts,
    specific: HostnameDb,
    /// Hash of class or id => selectors
    low_generic: HashMap<u32, String>,
    high_simple: HighGeneric,
    high_complex: HighGeneric,
    pub cache: SelectorCache,
}

impl Cosmetic {
    pub fn new(compile_regex: Compiler) -> Self {
        Self {
            ready: false,
            counts: Counts::default(),
            specific: HostnameDb::new(compile_regex),
            low_generic: HashMap::new(),
            high_simple: HighGeneric::default(),
            high_complex: HighGeneric::default(),
            cache: SelectorCache::default(),
        }
    }

    pub fn reset(&mut self) {
        self.ready = false;
        self.counts = Counts::default();
        self.specific.clear();
        self.low_generic = HashMap::new();
        self.high_simple = HighGeneric::default();
        self.high_complex = HighGeneric::default();
        self.cache.clear();
    }

    pub fn freeze(&mut self) {
        self.specific.freeze();
        for high in [&mut self.high_simple, &mut self.high_complex] {
            *high = HighGeneric::new(std::mem::take(&mut high.selectors));
        }
        self.ready = true;
    }

    pub(super) fn add_compiled(&mut self, compiled: &str, options: LoadOptions, duplicates: &mut Duplicates) {
        for (name, enabled) in
            [(COSMETIC_SPECIFIC, options.cosmetic), (COSMETIC_GENERIC, options.cosmetic && options.generic_cosmetic)]
        {
            for line in section(compiled, name) {
                self.counts.accepted += 1;
                if !enabled || !duplicates.is_new(line) || self.add_line(line).is_none() {
                    self.counts.discarded += 1;
                }
            }
        }
    }

    fn add_line(&mut self, line: &str) -> Option<()> {
        let args: Vec<Value> = serde_json::from_str(line).ok()?;
        let text = |i: usize| args.get(i).and_then(Value::as_str);
        match args.first()?.as_u64()? as u32 {
            SPECIFIC => self.specific.store(text(1)?, text(2)?),
            LOW_GENERIC => {
                let bucket = self.low_generic.entry(args.get(1)?.as_u64()? as u32).or_default();
                if !bucket.is_empty() {
                    bucket.push_str(",\n");
                }
                bucket.push_str(text(2)?);
            }
            HIGH_GENERIC_SIMPLE => _ = self.high_simple.selectors.insert(text(1)?.to_owned()),
            HIGH_GENERIC_COMPLEX => _ = self.high_complex.selectors.insert(text(1)?.to_owned()),
            _ => return None,
        }
        Some(())
    }

    /// What must be done as soon as a page is loading.
    pub fn for_site(&mut self, site: Site, options: SiteOptions) -> (Specific, Injected) {
        let mut out =
            Specific { ready: self.ready, disable_surveyor: self.low_generic.is_empty(), ..Default::default() };
        let mut css: Vec<String> = vec![];
        let all;
        let mut exceptions: IndexSet<&str> = IndexSet::new();
        self.cache.touch(site.hostname);
        let cached = self.cache.get(site.hostname);

        if !options.no_specific {
            // Cached cosmetic filters: these are always declarative.
            let mut selectors: IndexSet<&str> = IndexSet::new();
            if let Some(cached) = cached {
                let hashes = if cached.cosmetic.is_empty() { vec![] } else { cached.hashes.iter().copied().collect() };
                selectors.extend(cached.cosmetic.iter().map(String::as_str));
                out.generic_cosmetic_hashes = Some(hashes);
                out.disable_surveyor |= cached.disable_surveyor;
            }

            all = self.specific.lookup(site);
            let mut procedurals = vec![];
            for s in &all {
                let selector = &s[1..];
                if db::is_exception(s) {
                    exceptions.insert(selector);
                } else if selector.starts_with('{') {
                    procedurals.push(selector);
                } else {
                    selectors.insert(selector);
                }
            }
            out.exception_filters = exceptions.iter().map(|&s| s.to_owned()).collect();

            let (excepted, selectors): (Vec<&str>, Vec<&str>) =
                selectors.iter().partition(|s| exceptions.contains(**s));
            out.excepted_filters.extend(excepted.iter().map(|&s| s.to_owned()));
            if !selectors.is_empty() {
                css.push(selectors.join(",\n") + HIDE);
            }

            // Some procedural filters are really declarative cosmetic
            // filters, so we extract and inject them immediately.
            for procedural in procedurals {
                if exceptions.contains(procedural) {
                    out.excepted_filters.push(procedural.to_owned());
                    continue;
                }
                let filter: Value = serde_json::from_str(procedural).unwrap_or_default();
                if let Some(raw) = filter["raw"].as_str().filter(|raw| exceptions.contains(raw)) {
                    out.excepted_filters.push(raw.to_owned());
                    continue;
                }
                match css_from_procedural(&filter) {
                    Some(rule) => {
                        css.push(rule);
                        out.converted_procedural_filters.push(procedural.to_owned());
                    }
                    None => out.procedural_filters.push(procedural.to_owned()),
                }
            }
        }

        if !options.no_generic {
            for high in [&mut self.high_simple, &mut self.high_complex] {
                high.add_css(&exceptions, &mut css, &mut out.excepted_filters);
            }
        }

        let mut net = cached.map(|cached| cached.net().join("\n")).unwrap_or_default();
        if !net.is_empty() {
            net.push_str(HIDE);
        }
        (out, Injected { cosmetic: css.join("\n\n"), net })
    }

    /// Selectors for the classes and ids found in a page. It is the
    /// responsibility of the caller to provide the exceptions to be applied.
    pub fn for_hashes(
        &mut self,
        hostname: &str,
        hashes: &[u32],
        exceptions: &[String],
        safe_only: bool,
    ) -> Option<Generic> {
        let mut selectors: IndexSet<&str> = IndexSet::new();
        let mut found = vec![];
        for hash in hashes {
            if let Some(bucket) = self.low_generic.get(hash) {
                selectors.extend(bucket.split(",\n").filter(|s| !(safe_only && is_simplest(s))));
                found.push(*hash);
            }
        }
        let mut excepted = vec![];
        if !selectors.is_empty() {
            excepted.extend(exceptions.iter().filter(|s| selectors.shift_remove(s.as_str())).cloned());
        }
        if selectors.is_empty() && excepted.is_empty() {
            return None;
        }
        let selectors: Vec<&str> = selectors.into_iter().collect();
        if !hostname.is_empty() {
            self.cache.add_cosmetic(hostname, &selectors, &found);
        }
        let css = if selectors.is_empty() { String::new() } else { selectors.join(",\n") + HIDE };
        Some(Generic { css, excepted })
    }

    pub fn dump(&self) -> String {
        fn sorted<'a>(selectors: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
            let mut out: Vec<&str> = selectors.collect();
            out.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out
        }
        let low = sorted(self.low_generic.values().flat_map(|bucket| bucket.split(",\n")));
        let mut high = sorted(self.high_simple.selectors.iter().map(String::as_str));
        high.extend(sorted(self.high_complex.selectors.iter().map(String::as_str)));
        let mut out = vec![
            "Cosmetic Filtering Engine internals:".to_owned(),
            format!("specific: {}", self.specific.len()),
            format!("generic: {}", low.len() + high.len()),
            format!("+ lowly generic: {}", low.len()),
        ];
        out.extend(low.iter().map(|s| format!("  {s}")));
        out.push(format!("+ highly generic: {}", high.len()));
        out.extend(high.iter().map(|s| format!("  {s}")));
        out.join("\n")
    }

    /// What `restore()` expects.
    pub(super) fn save(&self) -> impl Serialize + '_ {
        let high = (&self.high_simple.selectors, &self.high_complex.selectors);
        (self.counts, self.specific.data(), &self.low_generic, high.0, high.1)
    }

    pub(super) fn restore(&mut self, snapshot: Snapshot) {
        self.counts = snapshot.counts;
        self.specific.set_data(snapshot.specific);
        self.low_generic = snapshot.low_generic;
        self.high_simple = HighGeneric::new(snapshot.high_simple);
        self.high_complex = HighGeneric::new(snapshot.high_complex);
        self.ready = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(selector: &str) -> Option<String> {
        single_selector_key(selector).map(|key| String::from_utf16_lossy(&key))
    }

    #[test]
    fn keys() {
        assert_eq!(key(".ad").as_deref(), Some(".ad"));
        assert_eq!(key("#ad > div").as_deref(), Some("#ad"));
        assert_eq!(key("div.ad[a]").as_deref(), Some(".ad"));
        assert_eq!(key("[a] > .ad").as_deref(), Some(".ad"));
        assert_eq!(key("#\\31 23\\:4").as_deref(), Some("#123:4"));
        assert_eq!(key("[href]"), None);
        assert_eq!(key(".a > b,c"), None);
    }

    #[test]
    fn simple_selectors() {
        assert!(is_simple_high_generic("div[id^=\"a b\"]"));
        assert!(is_simple_high_generic("[a]>[b]"));
        assert!(!is_simple_high_generic("[a] > [b c]"));
        assert!(!is_simple_high_generic("a b"));
    }
}
