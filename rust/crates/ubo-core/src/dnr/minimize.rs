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

//! Reduce the number of rules, and the size of these.

use super::rule::{Condition, Header, Rule};
use super::{sort, sort_dedup};
use indexmap::IndexMap;
use std::collections::HashSet;

type List = Option<Vec<String>>;

const MAIN_FRAME: &str = "main_frame";

/// Make rules comparable. Properties for internal use are lost, since merged
/// rules can originate from different filters.
fn normalize(rule: &mut Rule) {
    rule.id = None;
    rule.error.clear();
    rule.warning.clear();
    rule.important = false;
    rule.modifier_action = None;
    rule.modifier_type = None;
    rule.modifier_value = None;
    let c = &mut rule.condition;
    let lists = [
        &mut c.excluded_initiator_domains,
        &mut c.excluded_request_domains,
        &mut c.excluded_request_methods,
        &mut c.excluded_resource_types,
        &mut c.excluded_top_domains,
        &mut c.initiator_domains,
        &mut c.request_domains,
        &mut c.request_methods,
        &mut c.resource_types,
        &mut c.top_domains,
    ];
    lists.into_iter().flatten().for_each(|list| sort(list));
    for header in [&mut c.response_headers, &mut c.excluded_response_headers].into_iter().flatten().flatten() {
        header.values.iter_mut().for_each(|list| sort(list));
    }
    rule.remove_params().into_iter().flatten().for_each(|list| sort(list));
}

/// Merge rules which differ only by a list. When there is a meaning to the
/// absence of a list, i.e. anything matches, it prevails over any other.
fn merge_lists<T>(
    rules: Vec<Rule>,
    list_of: impl Fn(&mut Rule) -> Option<&mut Option<Vec<T>>>,
    none_is_all: bool,
    finish: impl Fn(&mut Vec<T>),
) -> Vec<Rule> {
    struct Merged<T> {
        id: Option<u32>,
        list: Vec<T>,
    }
    let mut out = vec![];
    let mut distinct: IndexMap<Rule, Merged<T>> = IndexMap::new();
    for mut rule in rules {
        let Some(slot) = list_of(&mut rule) else {
            out.push(rule);
            continue;
        };
        if !none_is_all && slot.as_ref().is_none_or(Vec::is_empty) {
            out.push(rule);
            continue;
        }
        let mut list = slot.take().unwrap_or_default();
        let id = rule.id;
        normalize(&mut rule);
        match distinct.entry(rule) {
            indexmap::map::Entry::Vacant(entry) => drop(entry.insert(Merged { id, list })),
            indexmap::map::Entry::Occupied(mut entry) => {
                let merged = &mut entry.get_mut().list;
                if list.is_empty() {
                    merged.clear();
                } else if !merged.is_empty() {
                    merged.append(&mut list);
                }
            }
        }
    }
    out.extend(distinct.into_iter().map(|(mut rule, Merged { id, mut list })| {
        rule.id = id;
        if !list.is_empty() {
            finish(&mut list);
            if let Some(slot) = list_of(&mut rule) {
                *slot = Some(list);
            }
        }
        rule
    }));
    out
}

/// Merge rules which differ only by included and excluded domains.
fn merge_domains(rules: Vec<Rule>, lists_of: impl Fn(&mut Condition) -> [&mut List; 2]) -> Vec<Rule> {
    let mut distinct: IndexMap<Rule, (Option<u32>, [Vec<String>; 2])> = IndexMap::new();
    for mut rule in rules {
        let [mut included, mut excluded] = lists_of(&mut rule.condition).map(|list| list.take().unwrap_or_default());
        let id = rule.id;
        normalize(&mut rule);
        match distinct.entry(rule) {
            indexmap::map::Entry::Vacant(entry) => drop(entry.insert((id, [included, excluded]))),
            indexmap::map::Entry::Occupied(mut entry) => {
                let [all_included, all_excluded] = &mut entry.get_mut().1;
                if included.is_empty() {
                    all_included.clear();
                } else if !all_included.is_empty() {
                    all_included.append(&mut included);
                }
                all_excluded.append(&mut excluded);
            }
        }
    }
    let finish = |(mut rule, (id, lists)): (Rule, (Option<u32>, [Vec<String>; 2]))| {
        rule.id = id;
        for (slot, mut list) in lists_of(&mut rule.condition).into_iter().zip(lists) {
            if !list.is_empty() {
                sort_dedup(&mut list);
                *slot = Some(list);
            }
        }
        rule
    };
    distinct.into_iter().map(finish).collect()
}

/// Merge rules where possible.
pub fn minimize(mut rules: Vec<Rule>) -> Vec<Rule> {
    // By default, rules do not apply to documents. This must be explicit for
    // rules without a pattern, as the list of types could be merged with one
    // which does have documents.
    for Rule { condition: c, .. } in &mut rules {
        let has_types = c.excluded_resource_types.is_some() || c.resource_types.is_some();
        let has_pattern = [&c.url_filter, &c.regex_filter].into_iter().flatten().any(|s| !s.is_empty());
        if !has_types && !has_pattern {
            c.excluded_resource_types = Some(vec![MAIN_FRAME.into()]);
        }
    }
    let keep_all = |_: &mut Vec<Header>| {};
    rules = merge_lists(rules, |rule| Some(&mut rule.action.response_headers), false, keep_all);
    rules = merge_lists(rules, Rule::remove_params, false, sort_dedup);
    rules = merge_lists(rules, |rule| Some(&mut rule.condition.response_headers), false, keep_all);
    rules = merge_lists(rules, |rule| Some(&mut rule.condition.resource_types), true, sort_dedup);
    rules = merge_lists(rules, |rule| Some(&mut rule.condition.request_methods), true, sort_dedup);
    rules = merge_domains(rules, |c| [&mut c.initiator_domains, &mut c.excluded_initiator_domains]);
    rules = merge_domains(rules, |c| [&mut c.request_domains, &mut c.excluded_request_domains]);
    rules = merge_domains(rules, |c| [&mut c.top_domains, &mut c.excluded_top_domains]);
    for Rule { condition: c, .. } in &mut rules {
        if c.resource_types.is_none() && c.excluded_resource_types.as_deref().is_some_and(|l| l == [MAIN_FRAME]) {
            c.excluded_resource_types = None;
        }
    }
    rules
}

fn domain_lists(c: &mut Condition) -> [&mut List; 4] {
    [
        &mut c.request_domains,
        &mut c.excluded_request_domains,
        &mut c.initiator_domains,
        &mut c.excluded_initiator_domains,
    ]
}

/// Remove hostnames which are subdomains of another one.
pub fn minimize_hostnames(rules: &mut [Rule]) {
    for list in rules.iter_mut().flat_map(|rule| domain_lists(&mut rule.condition)).flatten() {
        let all: HashSet<String> = list.iter().cloned().collect();
        let has_parent = |hn: &str| hn.match_indices('.').any(|(i, _)| all.contains(&hn[i + 1..]));
        let before = list.len();
        list.retain(|hn| !has_parent(hn));
        if list.len() != before {
            sort_dedup(list);
        }
    }
}

/// A rule which removes parameters from the URL of documents must be matched
/// against the document itself, there might be no initiator.
///
/// https://github.com/uBlockOrigin/uBOL-home/discussions/736
pub fn expand_remove_params(rule: &mut Rule) -> Option<Rule> {
    fn to_request_domains(c: &mut Condition) {
        for (from, to) in [
            (&mut c.initiator_domains, &mut c.request_domains),
            (&mut c.excluded_initiator_domains, &mut c.excluded_request_domains),
        ] {
            if let Some(mut hostnames) = from.take() {
                to.get_or_insert_default().append(&mut hostnames);
            }
        }
    }
    rule.remove_params()?.as_ref()?;
    let condition = &mut rule.condition;
    let types = condition.resource_types.as_mut()?;
    if condition.initiator_domains.is_none() || !types.iter().any(|s| s == MAIN_FRAME) {
        return None;
    }
    if types.len() == 1 {
        to_request_domains(condition);
        return None;
    }
    types.retain(|s| s != MAIN_FRAME);
    let mut document_rule = rule.clone();
    document_rule.condition.resource_types = Some(vec![MAIN_FRAME.into()]);
    to_request_domains(&mut document_rule.condition);
    Some(document_rule)
}

/// Remove rules the browser would reject.
pub fn retain_valid(rules: &mut Vec<Rule>) {
    rules.retain_mut(|rule| {
        let c = &mut rule.condition;
        if c.resource_types.is_some() && c.excluded_resource_types.is_some() {
            return false;
        }
        if c.request_methods.is_some() && c.excluded_request_methods.is_some() {
            return false;
        }
        for list in domain_lists(c).into_iter().flatten().filter(|list| !list.is_empty()) {
            list.retain(|hn| !hn.ends_with(".*"));
            if list.is_empty() {
                return false;
            }
        }
        let substitution = rule.action.redirect.as_ref().and_then(|redirect| redirect.regex_substitution.as_ref());
        substitution.is_none_or(String::is_empty) || rule.condition.regex_filter.is_some()
    });
}
