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

//! Compilation of filter lists meant to be part of a package, ported from
//! `static-dnr-filtering.js`.

use super::network::{self, Network};
use super::rule::{Header, Rule};
use crate::ext::key_from_selector;
use crate::list::Lines;
use crate::sfp::nodes::*;
use crate::sfp::{Ast, Host, Parser, ParserOptions, preparser};
use crate::snfe::compiler::{self, Error, Section};
use indexmap::{IndexMap, IndexSet};
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// Where a cosmetic or scriptlet filter applies.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    /// Class or id to look up a selector with
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Name and arguments of a scriptlet
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trusted_source: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rejected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_matches: Option<Vec<String>>,
}

impl Target {
    pub fn exclude(&mut self, hostnames: impl IntoIterator<Item = String>) {
        self.exclude_matches.get_or_insert_default().extend(hostnames);
    }

    /// There is no point in listing hostnames once everything is a match.
    pub fn include(&mut self, hostnames: impl IntoIterator<Item = String>) {
        let matches = self.matches.get_or_insert_default();
        for hn in hostnames {
            if matches.first().is_some_and(|s| s == "*") {
                break;
            }
            if hn == "*" {
                matches.clear();
            }
            matches.push(hn);
        }
    }
}

/// Selector or arguments => target. Serialized as a list of pairs, so as to be
/// used as is to create a `Map`.
pub type Targets = IndexMap<String, Target>;

#[derive(Serialize)]
pub struct GenericSelector {
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    selector: String,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Output {
    pub network: Network,
    pub generic_cosmetic_filters: Vec<GenericSelector>,
    pub generic_cosmetic_exceptions: Vec<GenericSelector>,
    #[serde(with = "indexmap::map::serde_seq")]
    pub specific_cosmetic: Targets,
    #[serde(with = "indexmap::map::serde_seq")]
    pub scriptlet: Targets,
    /// Filters without a rule, with the reason
    pub invalid: IndexSet<String>,
}

pub struct Builder {
    host: Host,
    env: Vec<String>,
    /// What directives about trust are signed with
    secret: Option<String>,
    trusted_tokens: HashSet<String>,
    /// Persists across lists, unlike the option of the parser
    trusted_source: bool,
    good: IndexSet<String>,
    /// Filters disabled by `badfilter`
    bad: IndexSet<String>,
    header_rules: Vec<Rule>,
    out: Output,
}

impl Builder {
    pub fn new(host: Host, env: Vec<String>, secret: Option<String>, trusted_tokens: HashSet<String>) -> Self {
        Self {
            host,
            env,
            secret,
            trusted_tokens,
            trusted_source: false,
            good: IndexSet::new(),
            bad: IndexSet::new(),
            header_rules: vec![],
            out: Output::default(),
        }
    }

    /// Filters to ignore, compiled. These can be from other rulesets.
    pub fn bad_filters(&mut self) -> &mut IndexSet<String> {
        &mut self.bad
    }

    pub fn add_list(&mut self, name: &str, text: &str, trusted_source: bool) {
        let env: Vec<&str> = self.env.iter().map(String::as_str).collect();
        let options = ParserOptions {
            trusted_source,
            trusted_tokens: Some(self.trusted_tokens.clone()),
            native_css_has: env.contains(&"native_css_has"),
            bad_types: vec![NET_OPTION_NAME_REDIRECTRULE],
            ..Default::default()
        };
        let mut parser = Parser::new(self.host, options);
        let directive = |state: &str| self.secret.as_ref().map(|secret| format!("!#trusted {state} {secret}"));
        let (trusted_on, trusted_off) = (directive("on"), directive("off"));
        let text = preparser::prune(text, &env).into_owned();
        let mut lines = Lines::new(&text);
        while let Some(line) = lines.next_logical() {
            parser.parse(&line);
            if parser.ast.kind == AST_TYPE_COMMENT {
                for (directive, state) in [(&trusted_on, true), (&trusted_off, false)] {
                    if directive.as_deref() == Some(&*line) {
                        parser.options.trusted_source = state;
                        self.trusted_source = state;
                    }
                }
                continue;
            }
            if !matches!(parser.ast.kind, AST_TYPE_NETWORK | AST_TYPE_EXTENDED) {
                continue;
            }
            if parser.ast.has_error() {
                let reason = match parser.ast.error {
                    AST_ERROR_OPTION_EXCLUDED => "Incompatible with DNR",
                    _ => "Rejected filter",
                };
                self.out.invalid.insert(format!("{reason}: {line}"));
            } else if parser.ast.kind == AST_TYPE_EXTENDED {
                self.add_extended(&parser.ast);
            } else {
                self.add_network(&parser, name);
            }
        }
    }

    fn add_network(&mut self, parser: &Parser, name: &str) {
        match compiler::compile(parser, true) {
            Ok(lines) => {
                for (section, line) in lines {
                    match section {
                        Section::Good => {
                            self.out.network.filter_count += 1;
                            self.good.insert(line);
                        }
                        Section::Bad => drop(self.bad.insert(line)),
                        Section::RequestHeader => {}
                    }
                }
            }
            Err(Error::Unsupported) => {
                self.out.invalid.insert(format!("Invalid network filter in {name}: {}", parser.ast.raw));
            }
            Err(Error::Invalid) => {}
        }
    }

    fn add_extended(&mut self, ast: &Ast) {
        match ast.flavor {
            AST_TYPE_EXTENDED_SCRIPTLET => self.add_scriptlet(ast),
            AST_TYPE_EXTENDED_RESPONSEHEADER => self.add_response_header(ast),
            AST_TYPE_EXTENDED_HTML => {}
            _ => self.add_cosmetic(ast),
        }
    }

    fn add_scriptlet(&mut self, ast: &Ast) {
        if !ast.has_options() {
            return;
        }
        let exception = ast.is_exception();
        let args = ast.scriptlet_args();
        let token = json!(args).to_string();
        for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad && !(exception && entry.not)) {
            let trusted_source = self.trusted_source;
            let target = self.out.scriptlet.entry(token.clone()).or_insert_with(|| Target {
                args: Some(args.iter().map(|&s| s.to_owned()).collect()),
                trusted_source,
                ..Target::default()
            });
            let hn = [entry.hn.to_owned()];
            if exception || entry.not { target.exclude(hn) } else { target.include(hn) }
        }
    }

    fn add_response_header(&mut self, ast: &Ast) {
        let node = ast.branch(EXT_PATTERN_RESPONSEHEADER);
        if !ast.has_options() || ast.is_exception() || node == 0 {
            return;
        }
        let mut rule = Rule::default();
        rule.action.kind = "modifyHeaders".into();
        rule.action.response_headers = Some(vec![Header {
            header: ast.text(node).to_owned(),
            operation: Some("remove".into()),
            ..Header::default()
        }]);
        let condition = &mut rule.condition;
        condition.resource_types = Some(vec!["main_frame".into(), "sub_frame".into()]);
        for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad && !entry.hn.contains('/')) {
            if entry.not {
                condition.excluded_initiator_domains.get_or_insert_default().push(entry.hn.to_owned());
            } else if entry.hn == "*" {
                condition.initiator_domains = None;
            } else {
                condition.initiator_domains.get_or_insert_default().push(entry.hn.to_owned());
            }
        }
        self.header_rules.push(rule);
    }

    fn add_generic(&mut self, selector: &str, exception: bool) {
        if selector.len() <= 1 || selector.starts_with('{') {
            return;
        }
        let list = match exception {
            true => &mut self.out.generic_cosmetic_exceptions,
            false => &mut self.out.generic_cosmetic_filters,
        };
        list.push(GenericSelector { key: key_from_selector(selector), selector: selector.to_owned() });
    }

    /// https://github.com/chrisaljoudi/uBlock/issues/151
    ///   Negated hostname means the filter applies to all non-negated hostnames
    ///   of same filter OR globally if there is no non-negated hostnames.
    fn add_cosmetic(&mut self, ast: &Ast) {
        let exception = ast.result.exception;
        let compiled = ast.result.compiled.as_deref();
        if !ast.has_options() {
            return self.add_generic(compiled.unwrap_or(""), exception);
        }
        let Some(compiled) = compiled else {
            let raw = format!("Invalid filter: ...##{}", ast.result.raw);
            self.out.specific_cosmetic.insert(raw, Target { rejected: true, ..Target::default() });
            return;
        };
        let (mut included, mut excluded) = (vec![], vec![]);
        for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad && !(exception && entry.not)) {
            if exception || entry.not {
                excluded.push(entry.hn.to_owned());
            } else if entry.hn == "*" {
                self.add_generic(compiled, false);
            } else {
                included.push(entry.hn.to_owned());
            }
        }
        if included.is_empty() && excluded.is_empty() {
            return;
        }
        if !exception && included.is_empty() {
            self.add_generic(compiled, false);
        }
        let target = self.out.specific_cosmetic.entry(compiled.to_owned()).or_insert_with(|| {
            let key = Some(compiled).filter(|s| !s.starts_with('{')).and_then(key_from_selector);
            Target { key, ..Target::default() }
        });
        if !included.is_empty() {
            target.include(included);
        }
        if !excluded.is_empty() {
            target.exclude(excluded);
        }
    }

    /// `extension_paths` are the resources a request can be redirected to.
    pub fn finish(&mut self, extension_paths: &HashMap<String, String>) -> Output {
        let mut out = std::mem::take(&mut self.out);
        let filter_count = out.network.filter_count;
        let good = std::mem::take(&mut self.good);
        let is_accepted = |line: &&str| !self.bad.contains(*line);
        let accepted_filter_count = good.iter().map(String::as_str).filter(is_accepted).count();
        let accepted = good.iter().map(String::as_str).filter(is_accepted);
        out.network = network::from_compiled(accepted, extension_paths, self.host.compile_regex);
        out.network.filter_count = filter_count;
        out.network.accepted_filter_count = accepted_filter_count;
        out.network.rejected_filter_count = good.len() - accepted_filter_count;
        out.network.ruleset.append(&mut self.header_rules);
        let mut id = 0;
        for rule in &mut out.network.ruleset {
            let is_valid = rule.error.is_empty();
            id += u32::from(is_valid);
            rule.id = Some(if is_valid { id } else { 0 });
        }
        out
    }
}
