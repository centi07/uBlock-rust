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

//! Scriptlet filters, ported from `scriptlet-filtering-core.js`.

use super::db::{HostnameDb, is_exception};
use super::{SCRIPTLETS, Site, is_excepted};
use crate::list::{ListOptions, ListWriter};
use crate::sfp::Ast;
use crate::sfp::nodes::EXT_OPTIONS;
use indexmap::{IndexMap, IndexSet};
use serde::Serialize;
use serde_json::json;

pub fn compile(ast: &Ast, options: &ListOptions, writer: &mut ListWriter) {
    writer.select(SCRIPTLETS);
    let exception = ast.is_exception();
    let mut args = ast.scriptlet_args();
    let name;
    if let Some(first) = args.first_mut() {
        name = format!("{first}.js");
        let resolved: &str = options.scriptlet_aliases.get(name.as_str()).copied().unwrap_or(&name);
        // Without the `.js` suffix
        *first = resolved.get(..resolved.len().saturating_sub(3)).unwrap_or("");
    }
    // Nameless is meaningful only for exception filters.
    if args.is_empty() && !exception {
        return;
    }
    let normalized = json!(args).to_string();
    // Only exception filters are allowed to be global.
    if !ast.has_options() {
        if exception {
            writer.push(&json!([32, "", format!("-{normalized}")]).to_string());
        }
        return;
    }
    // https://github.com/gorhill/uBlock/issues/3375
    //   Ignore instances of exception filter with negated hostnames,
    //   because there is no way to create an exception to an exception.
    for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad && !(exception && entry.not)) {
        let prefix = if exception || entry.not { '-' } else { '+' };
        writer.push(&json!([32, entry.hn, format!("{prefix}{normalized}")]).to_string());
    }
}

fn requote(s: &str) -> String {
    let is_line_break = |c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}');
    let is_quoted = ["\"", "'", "`"].iter().any(|quote| {
        s.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)).is_some_and(|s| !s.contains(is_line_break))
    });
    if !s.is_empty() && !s.contains(',') && !is_quoted {
        return s.to_owned();
    }
    match ['\'', '"', '`'].into_iter().find(|&quote| !s.contains(quote)) {
        Some(quote) => format!("{quote}{s}{quote}"),
        None => format!("'{}'", s.replace('\'', "\\'")),
    }
}

/// Back to a readable filter.
fn decompile(args: &str, exception: bool) -> String {
    let prefix = if exception { "#@#" } else { "##" };
    let args: Vec<String> = serde_json::from_str(args).unwrap_or_default();
    let args: Vec<String> = args.iter().map(|s| requote(s)).collect();
    format!("{prefix}+js({})", args.join(", "))
}

pub fn lookup(db: &HostnameDb, site: Site, ancestors: &[String]) -> Option<Vec<String>> {
    if db.len() == 0 {
        return None;
    }
    let mut all = db.lookup(site);
    for ancestor in ancestors.iter().filter(|s| !s.is_empty()) {
        db.lookup_hostname(&format!("{ancestor}>>"), &mut all);
    }
    if all.is_empty() {
        return None;
    }
    // Wholly disable scriptlet injection?
    if all.contains("-[]") {
        return Some(vec!["#@#+js()".to_owned()]);
    }
    let scriptlets: IndexSet<&str> = all.iter().filter_map(|s| s.strip_prefix('+')).collect();
    let (excepted, applied): (Vec<&str>, Vec<&str>) = scriptlets.iter().partition(|s| is_excepted(&all, s));
    let applied = applied.iter().map(|args| decompile(args, false));
    Some(applied.chain(excepted.iter().map(|args| decompile(args, true))).collect())
}

/// Where to inject a scriptlet.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteScriptlet<'a> {
    /// Name and arguments, as a JSON array
    pub args: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude_matches: Vec<String>,
}

pub fn lookup_site<'a>(db: &'a HostnameDb, hostname: &str, domain: &str) -> Vec<SiteScriptlet<'a>> {
    let mut out: IndexMap<&str, SiteScriptlet> = IndexMap::new();
    db.for_each_in_site(hostname, domain, |target, s| {
        let args = &s[1..];
        let entry = out.entry(args).or_insert_with(|| SiteScriptlet { args, ..Default::default() });
        if is_exception(s) {
            entry.exclude_matches.push(target.to_owned());
        } else if entry.matches.first().is_some_and(|s| s == "*") {
            // Already everywhere
        } else if target == "*" {
            entry.matches = vec!["*".to_owned()];
        } else {
            entry.matches.push(target.to_owned());
        }
    });
    out.into_values().collect()
}
