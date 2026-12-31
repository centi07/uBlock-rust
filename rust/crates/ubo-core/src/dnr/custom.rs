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

//! Compilation of filters by the extension itself, ported from
//! `ubo-parser.js` and `compile-filters.js`. As opposed to filters from
//! packaged rulesets, each filter is a distinct rule at first.

use super::minimize::{expand_remove_params, minimize, minimize_hostnames, retain_valid};
use super::rule::{Condition, Header, Redirect, Rule};
use super::ruleset::{Target, Targets};
use super::{sort_dedup, split_redirect};
use crate::js::trim;
use crate::sfp::nodes::*;
use crate::sfp::values::{parse_header, parse_replace_by_regex, plain_param_name};
use crate::sfp::{Ast, DomainEntry, Parser};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;

const DEFAULT_RESOURCE_TYPES: [&str; 13] = [
    "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest",
    "ping", "csp_report", "media", "websocket", "other",
];
const DOCUMENT_TYPES: [&str; 3] = ["main_frame", "sub_frame", "object"];

#[derive(Default)]
pub struct CustomOptions {
    /// Types supported by the browser, those we know of if empty
    pub resource_types: Vec<String>,
    /// Name or alias => name of a resource to redirect to
    pub redirects: HashMap<String, String>,
}

impl CustomOptions {
    fn all_types(&self) -> Vec<String> {
        match self.resource_types.as_slice() {
            [] => DEFAULT_RESOURCE_TYPES.map(str::to_owned).into(),
            types => types.to_vec(),
        }
    }
}

#[derive(Default, Serialize)]
pub struct FilterStats {
    pub total: usize,
    pub accepted: usize,
    pub rejected: usize,
}

#[derive(Default, Serialize)]
pub struct RuleStats {
    pub total: usize,
    pub plain: usize,
    pub regex: usize,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomList {
    pub filter_stats: FilterStats,
    pub rule_stats: RuleStats,
    pub dnr_rules: Vec<Rule>,
    #[serde(with = "indexmap::map::serde_seq")]
    pub specific_cosmetic_details: Targets,
    #[serde(with = "indexmap::map::serde_seq")]
    pub scriptlet_details: Targets,
}

pub fn compile_custom(parser: &mut Parser, text: &str, options: &CustomOptions) -> CustomList {
    let mut out = CustomList::default();
    let mut rules = vec![];
    let trusted = parser.options.trusted_source;
    for line in text.split('\n') {
        parser.parse(trim(line));
        let ast = &parser.ast;
        if ast.has_error() {
            continue;
        }
        if ast.is_network_filter() {
            out.filter_stats.total += 1;
            if add_network_filter(parser, options, &mut rules).is_some() {
                out.filter_stats.accepted += 1;
            } else {
                out.filter_stats.rejected += 1;
            }
        } else if ast.kind == AST_TYPE_EXTENDED && ast.has_options() {
            match ast.flavor {
                AST_TYPE_EXTENDED_SCRIPTLET => add_scriptlet(ast, trusted, &mut out.scriptlet_details),
                AST_TYPE_EXTENDED_COSMETIC => add_cosmetic(ast, trusted, &mut out.specific_cosmetic_details),
                _ => {}
            }
        }
    }
    out.dnr_rules = finalize(rules);
    let is_regex = |rule: &&Rule| rule.condition.regex_filter.as_ref().is_some_and(|s| !s.is_empty());
    let total = out.dnr_rules.len();
    let regex = out.dnr_rules.iter().filter(is_regex).count();
    out.rule_stats = RuleStats { total, plain: total - regex, regex };
    out
}

/// Rules for the network filters in a text.
pub fn parse_network_filters(parser: &mut Parser, text: &str, options: &CustomOptions) -> Vec<Rule> {
    let mut rules = vec![];
    for line in text.split('\n') {
        parser.parse(line);
        add_network_filter(parser, options, &mut rules);
    }
    finalize(rules)
}

/// Rules which can be used as is by the browser.
pub fn finalize(rules: Vec<Rule>) -> Vec<Rule> {
    let mut rules = minimize(rules);
    minimize_hostnames(&mut rules);
    retain_valid(&mut rules);
    rules
}

fn add_scriptlet(ast: &Ast, trusted: bool, targets: &mut Targets) {
    if ast.is_exception() {
        return;
    }
    let args = ast.scriptlet_args();
    let token = json!(args).to_string();
    for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad) {
        let target = targets.entry(token.clone()).or_insert_with(|| Target {
            args: Some(args.iter().map(|&s| s.to_owned()).collect()),
            trusted_source: trusted,
            ..Target::default()
        });
        if entry.not {
            target.exclude([entry.hn.to_owned()]);
        } else {
            // Only trusted sources can inject everywhere
            target.include((entry.hn != "*" || trusted).then(|| entry.hn.to_owned()));
        }
    }
}

fn add_cosmetic(ast: &Ast, trusted: bool, targets: &mut Targets) {
    let Some(compiled) = &ast.result.compiled else {
        return;
    };
    let exception = ast.result.exception;
    let (mut included, mut excluded) = (vec![], vec![]);
    for entry in ast.domains(EXT_OPTIONS).filter(|entry| !entry.bad && !(exception && entry.not)) {
        if exception || entry.not {
            excluded.push(entry.hn.to_owned());
        } else if entry.hn != "*" || trusted {
            included.push(entry.hn.to_owned());
        }
    }
    // Generic filters are not supported
    if included.is_empty() && (!exception || excluded.is_empty()) {
        return;
    }
    let target = targets.entry(without_raw(compiled)).or_default();
    target.include(included);
    target.exclude(excluded);
}

/// Remove the original text from a procedural selector, where it is always the
/// last property.
fn without_raw(compiled: &str) -> String {
    match compiled.starts_with('{').then(|| compiled.find(",\"raw\":")).flatten() {
        Some(pos) => format!("{}}}", &compiled[..pos]),
        None => compiled.to_owned(),
    }
}

/// Hostnames to include and to exclude. `None` if the filter can't be applied
/// without those which are not supported.
fn hostnames(ast: &Ast, kind: u32) -> Option<[Vec<String>; 2]> {
    let [mut included, mut excluded] = [vec![], vec![]];
    let mut ignored = false;
    for entry in ast.domains(kind) {
        let is_bad = entry.bad || entry.hn.contains(['/', '*']);
        match (entry.not, is_bad) {
            (false, false) => included.push(entry.hn.to_owned()),
            (true, false) => excluded.push(entry.hn.to_owned()),
            (false, true) => ignored = true,
            (true, true) => return None,
        }
    }
    (!ignored || !included.is_empty()).then_some([included, excluded])
}

fn set(slot: &mut Option<Vec<String>>, mut list: Vec<String>) {
    if !list.is_empty() {
        sort_dedup(&mut list);
        *slot = Some(list);
    }
}

/// See `network.rs` about priorities. `None` if there is no equivalent rule.
fn add_network_filter(parser: &Parser, options: &CustomOptions, out: &mut Vec<Rule>) -> Option<()> {
    let ast = &parser.ast;
    if !ast.is_network_filter() || ast.has_error() {
        return None;
    }
    let is_exception = ast.is_exception();
    let mut is_important = false;
    let mut rule = Rule::default();
    let (action, condition) = (&mut rule.action, &mut rule.condition);
    action.kind = if is_exception { "allow" } else { "block" }.into();
    set_pattern(ast, condition);

    let mut types = vec![];
    let mut excluded_types = vec![];
    let mut default_types: Vec<&str> = vec![];
    let mut has_unsupported_type = false;
    let mut request_domains = vec![];
    let mut excluded_request_domains = vec![];
    let mut redirect_priority = 0;

    for &kind in ast.node_types() {
        let negated = ast.is_negated(kind);
        let value = ast.option_value(kind);
        let mut add_type = |name: &str| {
            if negated { &mut excluded_types } else { &mut types }.push(name.to_owned());
        };
        let party = |first: bool| Some(if first { "firstParty" } else { "thirdParty" }.to_owned());
        match kind {
            NET_OPTION_NAME_STRICT1P
            | NET_OPTION_NAME_STRICT3P
            | NET_OPTION_NAME_BADFILTER
            | NET_OPTION_NAME_CNAME
            | NET_OPTION_NAME_EHIDE
            | NET_OPTION_NAME_GENERICBLOCK
            | NET_OPTION_NAME_GHIDE
            | NET_OPTION_NAME_IPADDRESS
            | NET_OPTION_NAME_REDIRECTRULE
            | NET_OPTION_NAME_REPLACE
            | NET_OPTION_NAME_SHIDE
            | NET_OPTION_NAME_URLSKIP => return None,
            NET_OPTION_NAME_1P => condition.domain_type = party(!negated),
            NET_OPTION_NAME_3P => condition.domain_type = party(negated),
            NET_OPTION_NAME_INLINEFONT
            | NET_OPTION_NAME_INLINESCRIPT
            | NET_OPTION_NAME_POPUNDER
            | NET_OPTION_NAME_POPUP
            | NET_OPTION_NAME_WEBRTC => has_unsupported_type |= !negated,
            NET_OPTION_NAME_ALL => types.extend(options.all_types()),
            NET_OPTION_NAME_CSS => add_type("stylesheet"),
            NET_OPTION_NAME_DOC => add_type("main_frame"),
            NET_OPTION_NAME_FONT => add_type("font"),
            NET_OPTION_NAME_FRAME => add_type("sub_frame"),
            NET_OPTION_NAME_IMAGE => add_type("image"),
            NET_OPTION_NAME_MEDIA => add_type("media"),
            NET_OPTION_NAME_OBJECT => add_type("object"),
            NET_OPTION_NAME_OTHER => add_type("other"),
            NET_OPTION_NAME_PING => add_type("ping"),
            NET_OPTION_NAME_SCRIPT => add_type("script"),
            NET_OPTION_NAME_WEBSOCKET => add_type("websocket"),
            NET_OPTION_NAME_XHR => add_type("xmlhttprequest"),
            NET_OPTION_NAME_CSP | NET_OPTION_NAME_PERMISSIONS => {
                if action.response_headers.is_some() {
                    return None;
                }
                let name = match kind {
                    NET_OPTION_NAME_CSP => "content-security-policy",
                    _ => "permissions-policy",
                };
                action.kind = "modifyHeaders".into();
                action.response_headers = Some(vec![Header::append(name, value.to_owned())]);
                default_types.extend(DOCUMENT_TYPES);
            }
            NET_OPTION_NAME_DENYALLOW => {
                let bad = |entry: &DomainEntry| entry.not || entry.bad || entry.hn.contains(['/', '*']);
                if ast.domains(kind).any(|entry| bad(&entry)) {
                    return None;
                }
                let before = excluded_request_domains.len();
                excluded_request_domains.extend(ast.domains(kind).map(|entry| entry.hn.to_owned()));
                if excluded_request_domains.len() == before {
                    return None;
                }
            }
            NET_OPTION_NAME_FROM => {
                let [included, excluded] = hostnames(ast, kind)?;
                set(&mut condition.initiator_domains, included);
                set(&mut condition.excluded_initiator_domains, excluded);
            }
            NET_OPTION_NAME_TO => {
                let [included, excluded] = hostnames(ast, kind)?;
                request_domains.extend(included);
                excluded_request_domains.extend(excluded);
            }
            NET_OPTION_NAME_TOP => {
                let [included, excluded] = hostnames(ast, kind)?;
                set(&mut condition.top_domains, included);
                set(&mut condition.excluded_top_domains, excluded);
            }
            NET_OPTION_NAME_RESPONSEHEADER => {
                let parsed = parse_header(value, parser.host.compile_regex);
                if parsed.bad || parsed.is_regex {
                    return None;
                }
                let values = (!parsed.value.is_empty()).then(|| vec![parsed.value]);
                let headers = Some(vec![Header { header: parsed.name, values, ..Header::default() }]);
                if parsed.not {
                    condition.excluded_response_headers = headers;
                } else {
                    condition.response_headers = headers;
                }
            }
            NET_OPTION_NAME_IMPORTANT => is_important = true,
            NET_OPTION_NAME_MATCHCASE => condition.is_url_filter_case_sensitive = Some(true),
            NET_OPTION_NAME_METHOD => {
                let value = value.to_lowercase();
                let (excluded, included): (Vec<&str>, Vec<&str>) = value.split('|').partition(|s| s.starts_with('~'));
                let owned = |list: Vec<&str>, prefix: usize| list.iter().map(|s| s[prefix..].to_owned()).collect();
                set(&mut condition.request_methods, owned(included, 0));
                set(&mut condition.excluded_request_methods, owned(excluded, 1));
            }
            NET_OPTION_NAME_REDIRECT => {
                if action.kind != "block" {
                    return None;
                }
                let (name, priority) = split_redirect(value);
                let name = options.redirects.get(name)?;
                redirect_priority = priority;
                action.kind = "redirect".into();
                action.redirect = Some(Redirect::to_extension(format!("/web_accessible_resources/{name}")));
            }
            NET_OPTION_NAME_REMOVEPARAM => {
                let name = plain_param_name(value)?;
                let has_pattern = condition.url_filter.is_some() || condition.regex_filter.is_some();
                if !name.is_empty() && !has_pattern {
                    condition.url_filter = Some(format!("^{name}="));
                }
                let names = Some(name).filter(|name| !name.is_empty()).map(str::to_owned);
                action.kind = "redirect".into();
                action.redirect = Some(Redirect::remove_params(Some(names.into_iter().collect())));
                default_types.extend(["main_frame", "sub_frame", "xmlhttprequest"]);
            }
            NET_OPTION_NAME_URLTRANSFORM => {
                let parsed = parse_replace_by_regex(value).filter(|parsed| parsed.pattern.is_empty())?;
                action.kind = "redirect".into();
                action.redirect = Some(Redirect::by_regex(&parsed.replacement));
            }
            _ => {}
        }
    }

    // A hostname pattern is redundant with `to=`, which prevails
    set(&mut condition.request_domains, request_domains);
    set(&mut condition.excluded_request_domains, excluded_request_domains);

    // Exclusions of types which are not supported have no effect
    let supported = options.all_types();
    excluded_types.retain(|name| supported.contains(name));
    if types.is_empty() && excluded_types.is_empty() {
        if has_unsupported_type {
            return None;
        }
        types.extend(default_types.into_iter().map(str::to_owned));
    }
    if !excluded_types.is_empty() {
        if !types.is_empty() || has_unsupported_type {
            return None;
        }
        excluded_types.push("main_frame".into());
    }
    set(&mut condition.resource_types, types);
    set(&mut condition.excluded_resource_types, excluded_types);

    let is_modifier = action.response_headers.is_some() || action.redirect.is_some();
    let is_redirect = action.redirect.as_ref().is_some_and(|redirect| redirect.extension_path.is_some());
    rule.priority = match (is_modifier, is_exception) {
        (false, true) => Some(30),
        (false, false) => Some(if is_important { 40 } else { 10 }),
        _ if is_redirect => Some(redirect_priority + if is_important { 41 } else { 11 }),
        _ => None,
    };
    // A low-priority "allow" implements exceptions
    if is_modifier && is_exception {
        action.kind = "allow".into();
        action.redirect = None;
        action.response_headers = None;
    }
    let document_rule = expand_remove_params(&mut rule);
    out.push(rule);
    out.extend(document_rule);
    Some(())
}

fn set_pattern(ast: &Ast, condition: &mut Condition) {
    let pattern = ast.network_pattern();
    match ast.flavor {
        AST_TYPE_NETWORK_PATTERN_HOSTNAME => condition.request_domains = Some(vec![pattern.to_owned()]),
        AST_TYPE_NETWORK_PATTERN_REGEX => condition.regex_filter = Some(pattern.to_owned()),
        AST_TYPE_NETWORK_PATTERN_ANY => {}
        AST_TYPE_NETWORK_PATTERN_PLAIN | AST_TYPE_NETWORK_PATTERN_GENERIC => {
            let has = |flag: u32| ast.flags & flag != 0;
            let prefix = if has(AST_FLAG_NET_PATTERN_LEFT_HNANCHOR) {
                "||"
            } else if has(AST_FLAG_NET_PATTERN_LEFT_ANCHOR) {
                "|"
            } else {
                ""
            };
            let suffix = if has(AST_FLAG_NET_PATTERN_RIGHT_ANCHOR) { "|" } else { "" };
            condition.url_filter = Some(format!("{prefix}{pattern}{suffix}"));
        }
        _ => condition.url_filter = Some(pattern.to_owned()),
    }
}
