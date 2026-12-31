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

//! Conversion of compiled network filters.

use super::rule::{Condition, Header, Redirect, Rule};
use super::split_redirect;
use crate::js::regex_literal_body;
use crate::regex::{self, Compiler};
use crate::regex_analyzer::{is_re2, to_header_pattern};
use crate::sfp::values::{parse_header, parse_replace_by_regex};
use crate::snfe::consts::*;
use indexmap::{IndexMap, IndexSet};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;

/// Indexed by type value, empty where there is no such type of rule. Filters
/// for popups are not rules, but are needed to create scripts.
const DNR_TYPE_NAMES: [&str; 15] = [
    "", "stylesheet", "image", "object", "script", "xmlhttprequest", "sub_frame", "font", "media",
    "websocket", "ping", "other", "popup", "", "main_frame",
];
const GENERICHIDE: u32 = 15 << TYPE_SHIFT;

// Priority:
//   Removeparam: 1-4
//   Block: 10 (default priority)
//   Redirect: 11-19
//   Excepted redirect: 21-29
//   Allow: 30
//   Block important: 40
//   Redirect important: 41-49
const REALMS: [(u32, &str, u32); 12] = [
    (BLOCK, "block", 10),
    (ALLOW, "allow", 30),
    (IMPORTANT, "block", 10),
    (ModifierType::RedirectRule.realm(), "redirect", 11),
    (ModifierType::RemoveParam.realm(), "removeparam", 1),
    (ModifierType::Csp.realm(), "csp", 1),
    (ModifierType::Permissions.realm(), "permissions", 1),
    (ModifierType::UriTransform.realm(), "uritransform", 1),
    (HEADERS, "block", 10),
    (HEADERS | ALLOW, "allow", 30),
    (HEADERS | IMPORTANT, "block", 10),
    (ModifierType::UrlSkip.realm(), "urlskip", 1),
];
/// Added to the above
const IMPORTANT_PRIORITY: u32 = 30;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Network {
    pub ruleset: Vec<Rule>,
    pub filter_count: usize,
    pub accepted_filter_count: usize,
    pub rejected_filter_count: usize,
    pub generichide_exclusions: IndexSet<String>,
    pub generichide_inclusions: IndexSet<String>,
}

/// Rules created out of the filters with the same category bits. There is a
/// single rule for all pure hostnames, and for all filters which are about
/// just the origin.
#[derive(Default)]
struct Bucket(IndexMap<u32, Vec<Rule>>);

impl Bucket {
    fn add(&mut self, token: u32, data: &Value, compiler: Compiler) {
        let url_filter = match token {
            DOT_TOKEN | ANY_TOKEN => None,
            ANY_HTTPS_TOKEN => Some("|https://"),
            ANY_HTTP_TOKEN => Some("|http://"),
            _ => {
                let mut rule = Rule::default();
                add_unit(&mut rule, data, compiler);
                self.0.entry(NO_TOKEN).or_default().push(rule);
                return;
            }
        };
        let rules = self.0.entry(token).or_insert_with(|| {
            let mut rule = Rule::default();
            rule.condition.url_filter = url_filter.map(str::to_owned);
            vec![rule]
        });
        let Condition { request_domains, initiator_domains, .. } = &mut rules[0].condition;
        let list = if token == DOT_TOKEN { request_domains } else { initiator_domains };
        list.get_or_insert_default().push(text(data));
    }

    fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.0.values().flatten()
    }
}

pub fn from_compiled<'a>(
    good: impl Iterator<Item = &'a str>,
    extension_paths: &HashMap<String, String>,
    compiler: Compiler,
) -> Network {
    let mut buckets: HashMap<u32, Bucket> = HashMap::new();
    for line in good {
        if let Ok((bits, token, data)) = serde_json::from_str::<(u32, u32, Value)>(line) {
            buckets.entry(bits).or_default().add(token, &data, compiler);
        }
    }
    let mut out = Network::default();
    collect_generichide(&buckets, &mut out);

    let mut ruleset = IndexSet::new();
    for (realm, action, priority) in REALMS {
        for (party, domain_type) in [(0, None), (FIRST_PARTY, Some("firstParty")), (THIRD_PARTY, Some("thirdParty"))] {
            for (type_value, type_name) in (0..).zip(DNR_TYPE_NAMES) {
                if type_value != 0 && type_name.is_empty() {
                    continue;
                }
                let Some(bucket) = buckets.remove(&(realm | party | type_value << TYPE_SHIFT)) else {
                    continue;
                };
                for mut rule in bucket.0.into_values().flatten() {
                    rule.action.kind = action.to_owned();
                    rule.priority = Some(priority);
                    if let Some(domain_type) = domain_type {
                        rule.condition.domain_type = Some(domain_type.to_owned());
                    }
                    if type_value != 0 {
                        rule.condition.resource_types = Some(vec![type_name.to_owned()]);
                    }
                    ruleset.insert(rule);
                }
            }
        }
    }
    out.ruleset = ruleset.into_iter().collect();

    for rule in &mut out.ruleset {
        // https://github.com/uBlockOrigin/uAssets/issues/29451#issuecomment-3150181993
        if rule.important {
            rule.priority = rule.priority.map(|n| n + IMPORTANT_PRIORITY);
        }
        salvage_domains(rule);
        apply_modifier(rule, extension_paths);
        // The default priority is 1
        rule.priority = rule.priority.filter(|&n| n > 1);
    }
    out
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

/// Domain options are described in `consts::fid`.
fn domain_list(condition: &mut Condition, id: u32) -> Option<&mut Option<Vec<String>>> {
    let negated = id % 2 == 1;
    Some(match (id, negated) {
        (fid::DENY_ALLOW, _) => &mut condition.excluded_request_domains,
        (fid::FROM..fid::TO, false) => &mut condition.initiator_domains,
        (fid::FROM..fid::TO, true) => &mut condition.excluded_initiator_domains,
        (fid::TO..fid::TOP, false) => &mut condition.request_domains,
        (fid::TO..fid::TOP, true) => &mut condition.excluded_request_domains,
        (fid::TOP..fid::DENY_ALLOW, false) => &mut condition.top_domains,
        (fid::TOP..fid::DENY_ALLOW, true) => &mut condition.excluded_top_domains,
        _ => return None,
    })
}

fn add_unit(rule: &mut Rule, unit: &Value, compiler: Compiler) {
    let Some(id) = unit[0].as_u64().map(|n| n as u32) else {
        return;
    };
    let number = |i: usize| unit[i].as_u64().unwrap_or(0) as u32;
    if let Some(list) = domain_list(&mut rule.condition, id) {
        let list = list.get_or_insert_default();
        let is_set = id == fid::DENY_ALLOW || ((id - fid::FROM) % 8) & !1 == fid::DOMAIN_SET;
        if is_set {
            list.extend(unit[1].as_str().unwrap_or_default().split('|').map(str::to_owned));
        } else {
            list.push(text(&unit[1]));
        }
        return;
    }
    let condition = &mut rule.condition;
    let mut edit_pattern = |edit: &dyn Fn(&str) -> String| {
        let pattern = condition.url_filter.take().unwrap_or_default();
        condition.url_filter = Some(edit(&pattern));
    };
    match id {
        fid::HIT_ANY | fid::COMPOSITE_ALL => {
            for unit in unit[1].as_array().into_iter().flatten() {
                add_unit(rule, unit, compiler);
            }
        }
        fid::IMPORTANT => rule.important = true,
        fid::PLAIN | fid::PLAIN1 | fid::PLAIN_X | fid::PLAIN_LONG => condition.url_filter = Some(text(&unit[1])),
        fid::GENERIC => {
            let pattern = text(&unit[1]);
            let anchor = number(2);
            let prefix = match (anchor & 0b100 != 0, anchor & 0b010 != 0) {
                (true, _) if pattern.starts_with('.') => "||*",
                (true, _) => "||",
                (false, true) => "|",
                _ => "",
            };
            let suffix = if anchor & 0b001 != 0 { "|" } else { "" };
            condition.url_filter = Some(format!("{prefix}{pattern}{suffix}"));
        }
        fid::ANCHOR_HN_LEFT => edit_pattern(&|s| format!("||{s}")),
        fid::ANCHOR_HN => condition.request_domains = condition.url_filter.take().map(|s| vec![s]),
        fid::ANCHOR_LEFT => edit_pattern(&|s| format!("|{s}")),
        fid::ANCHOR_RIGHT => edit_pattern(&|s| format!("{s}|")),
        fid::TRAILING_SEPARATOR => edit_pattern(&|s| format!("{s}^")),
        fid::REGEX => {
            let source = text(&unit[1]);
            if !is_re2(&source) {
                rule.error.push(format!("regexFilter is not RE2-compatible: {source}"));
            }
            condition.regex_filter = Some(source);
            if number(2) == 1 {
                condition.is_url_filter_case_sensitive = Some(true);
            }
        }
        fid::METHOD => {
            let (included, excluded) = (number(1), number(2));
            let names = |bits: u32| {
                let is_set = |&(i, _): &(usize, &&str)| i != 0 && bits & 1 << i != 0;
                METHOD_NAMES.iter().enumerate().filter(is_set).map(|(_, name)| name.to_string()).collect()
            };
            if included != 0 {
                condition.request_methods = Some(names(included));
            }
            if excluded & !included != 0 {
                condition.excluded_request_methods = Some(names(excluded & !included));
            }
        }
        fid::NOT_TYPE => {
            let bits = number(1);
            let is_excluded = |&(i, _): &(u32, &str)| i != 0 && bits & 1 << (i - 1) != 0;
            let names = (0..=OTHER_TYPE).zip(DNR_TYPE_NAMES).filter(is_excluded);
            let mut names: Vec<String> = names.map(|(_, name)| name.to_owned()).collect();
            if !names.is_empty() {
                names.push("main_frame".to_owned());
            }
            condition.excluded_resource_types = Some(names);
        }
        fid::MODIFIER => {
            rule.modifier_action = Some(number(1));
            rule.modifier_type = ModifierType::from_id(number(2)).map(|kind| kind.name().to_owned());
            rule.modifier_value = Some(text(&unit[3]));
        }
        fid::STRICT_PARTY => {
            let party = if number(1) == 0 { 1 } else { 3 };
            rule.error.push(format!("strict{party}p not supported"));
        }
        fid::RESPONSE_HEADERS => add_header(rule, &text(&unit[1]), compiler),
        fid::REQUEST_HEADERS => {
            rule.error.push(format!("requestheader=\"{}\" not supported", text(&unit[1])));
        }
        fid::IP_ADDRESS => rule.error.push(format!("\"ipaddress={}\" not supported", text(&unit[1]))),
        _ => {}
    }
}

fn add_header(rule: &mut Rule, option: &str, compiler: Compiler) {
    let parsed = parse_header(option, compiler);
    let value = match &parsed.regex {
        _ if parsed.bad => None,
        Some((source, _)) if parsed.is_regex => to_header_pattern(source),
        _ => Some(parsed.value),
    };
    let Some(value) = value else {
        rule.error.push(format!("responseheader=\"{option}\" not supported"));
        return;
    };
    let condition = &mut rule.condition;
    let list = if parsed.not { &mut condition.excluded_response_headers } else { &mut condition.response_headers };
    let values = Some(vec![value]).filter(|values| !values[0].is_empty());
    list.get_or_insert_default().push(Header { header: parsed.name, values, ..Header::default() });
}

fn collect_generichide(buckets: &HashMap<u32, Bucket>, out: &mut Network) {
    let excluded = buckets.get(&(ALLOW | GENERICHIDE));
    let included = buckets.get(&(IMPORTANT | GENERICHIDE));
    let hostnames = |a: &Option<Vec<String>>, b: &Option<Vec<String>>| a.as_ref().or(b.as_ref()).cloned().unwrap_or_default();
    for Rule { condition: c, .. } in excluded.iter().flat_map(|bucket| bucket.rules()) {
        out.generichide_exclusions.extend(hostnames(&c.initiator_domains, &c.request_domains));
        out.generichide_inclusions.extend(hostnames(&c.excluded_initiator_domains, &c.excluded_request_domains));
    }
    for Rule { condition: c, .. } in included.iter().flat_map(|bucket| bucket.rules()) {
        out.generichide_inclusions.extend(hostnames(&c.initiator_domains, &c.request_domains));
    }
}

/// Entities and regular expressions are not supported. The rule is still of
/// use without these if there are other hostnames.
fn salvage_domains(rule: &mut Rule) {
    let is_supported = |s: &String| !s.ends_with(".*") && !s.starts_with('/');
    let c = &mut rule.condition;
    for (included, excluded) in [
        (&mut c.initiator_domains, &mut c.excluded_initiator_domains),
        (&mut c.request_domains, &mut c.excluded_request_domains),
        (&mut c.top_domains, &mut c.excluded_top_domains),
    ] {
        if let Some(list) = included.as_mut().filter(|list| !list.iter().all(is_supported)) {
            let (before, all) = (list.len(), list.join("|"));
            if list.iter().any(is_supported) {
                list.retain(is_supported);
                let count = before - list.len();
                rule.warning.push(format!("Salvaged rule by ignoring {count} unsupported domain= option: {all}"));
            } else {
                rule.error.push(format!("Can't salvage rule with unsupported domain= option: {all}"));
            }
        }
        if let Some(list) = excluded {
            list.retain(is_supported);
            if list.is_empty() {
                *excluded = None;
            }
        }
    }
}

fn apply_modifier(rule: &mut Rule, extension_paths: &HashMap<String, String>) {
    let (Some(kind), Some(value)) = (rule.modifier_type.as_deref().and_then(ModifierType::from_name), &rule.modifier_value)
    else {
        return;
    };
    let value = value.clone();
    let is_exception = rule.modifier_action == Some(ALLOW);
    let action = &mut rule.action;
    match kind {
        // A low-priority "allow" implements exceptions
        ModifierType::Csp | ModifierType::Permissions | ModifierType::RemoveParam | ModifierType::UriTransform
            if is_exception => {
            action.kind = "allow".into();
        }
        ModifierType::Csp => {
            action.kind = "modifyHeaders".into();
            action.response_headers = Some(vec![Header::append("content-security-policy", value.clone())]);
        }
        ModifierType::Permissions => {
            action.kind = "modifyHeaders".into();
            action.response_headers = Some(vec![Header::append("permissions-policy", value.replace('|', ", "))]);
        }
        ModifierType::RedirectRule => {
            let (name, priority) = split_redirect(&value);
            rule.priority = rule.priority.map(|n| n + priority);
            let path = extension_paths.get(name).filter(|path| !path.is_empty());
            if !value.is_empty() && path.is_none() {
                rule.error.push(format!("Unpatchable redirect filter: {value}"));
            }
            if is_exception {
                action.kind = "block".into();
                rule.priority = rule.priority.map(|n| n + 10);
            } else {
                action.kind = "redirect".into();
                action.redirect = Some(Redirect::to_extension(path.map_or(name, String::as_str).to_owned()));
            }
        }
        ModifierType::RemoveParam => {
            action.kind = "redirect".into();
            let name = param_name(&value);
            action.redirect = Some(Redirect::remove_params(name.map(|name| vec![name.to_owned()])));
        }
        ModifierType::UriTransform => {
            match parse_replace_by_regex(&value) {
                Some(parsed) if parsed.pattern.is_empty() => {
                    if rule.condition.regex_filter.is_some() {
                        action.kind = "redirect".into();
                        action.redirect = Some(Redirect::by_regex(&parsed.replacement));
                    } else {
                        rule.error.push(format!("Incompatible with DNR (need regexFilter): uritransform={value}"));
                    }
                }
                _ => rule.error.push(format!("Incompatible with DNR: uritransform={value}")),
            }
        }
        ModifierType::UrlSkip => {
            if let Some(pattern) = rule.condition.url_filter.take() {
                rule.condition.regex_filter = Some(regex_from_url_filter(&pattern));
            }
        }
        ModifierType::Redirect | ModifierType::Replace => {
            rule.error.push(format!("Unsupported modifier {}", kind.name()));
        }
    }
    match kind {
        ModifierType::RemoveParam => restrict_remove_param(rule, param_name(&value)),
        ModifierType::Permissions => target_documents(&mut rule.condition),
        _ => {}
    }
}

/// `None` if the whole query must be removed.
fn param_name(value: &str) -> Option<&str> {
    Some(value).filter(|name| !matches!(*name, "" | "|"))
}

fn restrict_remove_param(rule: &mut Rule, name: Option<&str>) {
    let condition = &mut rule.condition;
    if condition.resource_types.is_none() && condition.excluded_resource_types.is_none() {
        let types = ["image", "main_frame", "sub_frame", "xmlhttprequest"];
        condition.resource_types = Some(types.map(str::to_owned).into());
    }
    let Some(name) = name else {
        return;
    };
    if regex_literal_body(name.strip_prefix('~').unwrap_or(name)).is_some() {
        rule.error.push(format!("Unsupported regex-based removeParam: {name}"));
    }
    // https://github.com/uBlockOrigin/uBOL-home/discussions/575
    match &mut condition.url_filter {
        None if condition.regex_filter.is_none() => condition.url_filter = Some(format!("^{name}=")),
        Some(pattern) if pattern.starts_with("||") && !pattern.to_lowercase().contains(&name.to_lowercase()) => {
            pattern.push_str(&format!("*^{name}="));
        }
        _ => {}
    }
}

/// Some modifiers only work on document resources.
///
/// https://github.com/uBlockOrigin/uBOL-home/issues/156
fn target_documents(condition: &mut Condition) {
    for (from, to) in [
        (&mut condition.initiator_domains, &mut condition.request_domains),
        (&mut condition.excluded_initiator_domains, &mut condition.excluded_request_domains),
    ] {
        if let Some(mut hostnames) = from.take() {
            to.get_or_insert_default().append(&mut hostnames);
        }
    }
}

fn regex_from_url_filter(pattern: &str) -> String {
    let (pattern, left) = match (pattern.strip_prefix("||"), pattern.strip_prefix('|')) {
        (Some(rest), _) => (rest, 0b100),
        (None, Some(rest)) => (rest, 0b010),
        _ => (pattern, 0),
    };
    let (pattern, right) = pattern.strip_suffix('|').map_or((pattern, 0), |rest| (rest, 0b001));
    regex::from_generic_pattern(pattern, left | right)
}
