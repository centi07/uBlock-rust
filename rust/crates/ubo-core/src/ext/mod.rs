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

//! Extended filters: cosmetic, scriptlet, HTML and response header filters.

mod cache;
mod cosmetic;
mod db;
mod scriptlet;

pub use cache::Kind;
pub use cosmetic::{Cosmetic, Generic, Injected, SiteOptions, Specific, key_from_selector};
pub use scriptlet::SiteScriptlet;

use crate::list::{ListOptions, ListWriter, section};
use crate::regex::Compiler;
use crate::sfp::Ast;
use crate::sfp::nodes::*;
use db::HostnameDb;
use indexmap::IndexSet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

const COSMETIC_SPECIFIC: &str = "COSMETIC_FILTERS:SPECIFIC";
const COSMETIC_GENERIC: &str = "COSMETIC_FILTERS:GENERIC";
const SCRIPTLETS: &str = "SCRIPTLET_FILTERS";
const HEADERS: &str = "HTTPHEADER_FILTERS";
const HTML: &str = "HTML_FILTERS";

/// Where a filter must apply. Selectors are prefixed with `-` in exception
/// filters, `+` otherwise.
#[derive(Clone, Copy, Debug)]
pub struct Site<'a> {
    pub hostname: &'a str,
    /// `example.*` where the hostname is `example.com`
    pub entity: &'a str,
    pub url: &'a str,
}

/// Add an extended filter to a compiled list.
pub fn compile(ast: &Ast, options: &ListOptions, writer: &mut ListWriter) -> Result<(), String> {
    match ast.flavor {
        AST_TYPE_EXTENDED_SCRIPTLET => scriptlet::compile(ast, options, writer),
        AST_TYPE_EXTENDED_RESPONSEHEADER => compile_header(ast, writer),
        AST_TYPE_EXTENDED_HTML => return compile_html(ast, options, writer),
        AST_TYPE_EXTENDED_COSMETIC => return cosmetic::compile(ast, options, writer),
        _ => return Err(format!("Unknown extended filter in {}: {}", options.name, ast.raw)),
    }
    Ok(())
}

fn compile_header(ast: &Ast, writer: &mut ListWriter) {
    writer.select(HEADERS);
    let exception = ast.is_exception();
    let header = ast.text(ast.branch(EXT_PATTERN_RESPONSEHEADER));
    // Nameless is meaningful only for exception filters.
    if header.is_empty() && !exception {
        return;
    }
    // Only exception filters are allowed to be global.
    if !ast.has_options() {
        if exception {
            writer.push(&json!([64, "", format!("-{header}")]).to_string());
        }
        return;
    }
    for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad) {
        let prefix = if exception != entry.not { '-' } else { '+' };
        writer.push(&json!([64, entry.hn, format!("{prefix}{header}")]).to_string());
    }
}

fn compile_html(ast: &Ast, options: &ListOptions, writer: &mut ListWriter) -> Result<(), String> {
    let exception = ast.is_exception();
    let error = || format!("Invalid HTML filter in {}: ##{}", options.name, ast.result.raw);
    let compiled = ast.result.compiled.as_ref().ok_or_else(error)?;
    writer.select(HTML);
    // Only exception filters are allowed to be global.
    if !ast.has_options() {
        if exception {
            writer.push(&json!([64, "", format!("-{compiled}")]).to_string());
        }
        return Ok(());
    }
    let entries = || ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad);
    // Not allowed since it's equivalent to forbidden generic HTML filters
    if !exception && entries().all(|entry| entry.not) {
        return Err(error());
    }
    for entry in entries().filter(|entry| !(exception && entry.not)) {
        let prefix = if exception || entry.not { '-' } else { '+' };
        writer.push(&json!([64, entry.hn, format!("{prefix}{compiled}")]).to_string());
    }
    Ok(())
}

/// Number of filters found in lists, and how many of these were dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub accepted: u32,
    pub discarded: u32,
}

/// Which filters to load from a compiled list.
#[derive(Clone, Copy, Debug)]
pub struct LoadOptions {
    pub cosmetic: bool,
    pub generic_cosmetic: bool,
    pub html: bool,
}

/// Hashes of the lines already loaded.
#[derive(Default)]
struct Duplicates {
    hasher: RandomState,
    hashes: HashSet<u64>,
}

impl Duplicates {
    fn is_new(&mut self, line: &str) -> bool {
        self.hashes.insert(self.hasher.hash_one(line))
    }

    fn clear(&mut self) {
        self.hashes = HashSet::new();
    }
}

/// Filters which are looked up only by hostname.
struct Specifics {
    section: &'static str,
    counts: Counts,
    db: HostnameDb,
}

impl Specifics {
    fn new(section: &'static str, compile_regex: Compiler) -> Self {
        Self { section, counts: Counts::default(), db: HostnameDb::new(compile_regex) }
    }

    fn reset(&mut self) {
        self.counts = Counts::default();
        self.db.clear();
    }

    fn add_compiled(&mut self, compiled: &str, duplicates: &mut Duplicates) {
        for line in section(compiled, self.section) {
            self.counts.accepted += 1;
            match serde_json::from_str::<(u32, String, String)>(line) {
                Ok((_, target, selector)) if duplicates.is_new(line) => self.db.store(&target, &selector),
                _ => self.counts.discarded += 1,
            }
        }
    }
}

/// Must be increased whenever the layout of any serialized type changes.
const SELFIE_VERSION: u8 = 1;

pub struct ExtEngine {
    pub cosmetic: Cosmetic,
    scriptlets: Specifics,
    headers: Specifics,
    html: Specifics,
    duplicates: Duplicates,
}

impl ExtEngine {
    pub fn new(compile_regex: Compiler) -> Self {
        Self {
            cosmetic: Cosmetic::new(compile_regex),
            scriptlets: Specifics::new(SCRIPTLETS, compile_regex),
            headers: Specifics::new(HEADERS, compile_regex),
            html: Specifics::new(HTML, compile_regex),
            duplicates: Duplicates::default(),
        }
    }

    pub fn reset(&mut self) {
        self.cosmetic.reset();
        for specifics in [&mut self.scriptlets, &mut self.headers, &mut self.html] {
            specifics.reset();
        }
        self.duplicates.clear();
    }

    /// `freeze()` must be called once all lists have been added.
    pub fn add_compiled(&mut self, compiled: &str, options: LoadOptions) {
        self.cosmetic.add_compiled(compiled, options, &mut self.duplicates);
        self.scriptlets.add_compiled(compiled, &mut self.duplicates);
        self.headers.add_compiled(compiled, &mut self.duplicates);
        if options.html {
            self.html.add_compiled(compiled, &mut self.duplicates);
        }
    }

    pub fn freeze(&mut self) {
        self.duplicates.clear();
        self.cosmetic.freeze();
        for specifics in [&mut self.scriptlets, &mut self.headers, &mut self.html] {
            specifics.db.freeze();
        }
    }

    /// In order: cosmetic, scriptlet, response header and HTML filters.
    pub fn counts(&self) -> [Counts; 4] {
        [self.cosmetic.counts, self.scriptlets.counts, self.headers.counts, self.html.counts]
    }

    pub fn scriptlet_count(&self) -> usize {
        self.scriptlets.db.len()
    }

    pub fn html_count(&self) -> usize {
        self.html.db.len()
    }

    /// Scriptlet filters to report for a page, `None` if there are none at
    /// all. `ancestors` are hostnames and entities of the parent frames.
    pub fn scriptlets(&self, site: Site, ancestors: &[String]) -> Option<Vec<String>> {
        scriptlet::lookup(&self.scriptlets.db, site, ancestors)
    }

    pub fn scriptlets_for_site(&self, hostname: &str, domain: &str) -> Vec<SiteScriptlet<'_>> {
        scriptlet::lookup_site(&self.scriptlets.db, hostname, domain)
    }

    /// Names of the response headers to remove prefixed with `+`, and of those
    /// which would be removed if not for an exception prefixed with `-`.
    pub fn headers(&self, site: Site) -> Vec<String> {
        if self.headers.db.len() == 0 || site.hostname.is_empty() {
            return vec![];
        }
        let all = self.headers.db.lookup(site);
        let headers = all.iter().filter_map(|s| s.strip_prefix('+'));
        if all.contains("-") {
            return headers.map(|_| "-".to_owned()).collect();
        }
        headers.map(|name| if is_excepted(&all, name) { format!("-{name}") } else { format!("+{name}") }).collect()
    }

    /// Same as above for HTML filters.
    pub fn html(&self, site: Site) -> Vec<String> {
        let all = self.html.db.lookup(site);
        let selectors = all.iter().filter_map(|s| s.strip_prefix('+'));
        selectors.map(|s| if is_excepted(&all, s) { format!("-{s}") } else { format!("+{s}") }).collect()
    }

    pub fn to_selfie(&self) -> Vec<u8> {
        let specifics = [&self.scriptlets, &self.headers, &self.html].map(|s| (s.counts, s.db.data()));
        // Can't fail: all types are supported, and the output is growable
        postcard::to_extend(&(self.cosmetic.save(), specifics), vec![SELFIE_VERSION]).unwrap_or_default()
    }

    /// Returns `false` and leaves the engine empty if the selfie is not valid.
    pub fn from_selfie(&mut self, selfie: &[u8]) -> bool {
        type Body = (cosmetic::Snapshot, [(Counts, db::Data); 3]);
        self.reset();
        let Some((&SELFIE_VERSION, body)) = selfie.split_first() else {
            return false;
        };
        let Ok((cosmetic, [scriptlets, headers, html])) = postcard::from_bytes::<Body>(body) else {
            return false;
        };
        self.cosmetic.restore(cosmetic);
        for (specifics, (counts, data)) in
            [(&mut self.scriptlets, scriptlets), (&mut self.headers, headers), (&mut self.html, html)]
        {
            specifics.counts = counts;
            specifics.db.set_data(data);
        }
        true
    }
}

fn is_excepted(all: &IndexSet<&str>, selector: &str) -> bool {
    all.contains(format!("-{selector}").as_str())
}

#[cfg(test)]
mod tests;
