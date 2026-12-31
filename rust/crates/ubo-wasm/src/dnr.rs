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

//! Creation of `declarativeNetRequest` rules. Rules and results are exchanged
//! as JSON.

use super::parser::HOST;
use std::collections::HashMap;
use ubo_core::dnr::{self, CustomOptions, Rule};
use ubo_core::sfp::{Parser, ParserOptions};
use wasm_bindgen::prelude::*;

/// From a flat list of keys and values.
fn to_map(pairs: Vec<String>) -> HashMap<String, String> {
    let mut pairs = pairs.into_iter();
    std::iter::from_fn(|| Some((pairs.next()?, pairs.next()?))).collect()
}

fn to_json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Creates rules out of whole filter lists.
#[wasm_bindgen]
pub struct RulesetBuilder(dnr::Builder);

#[wasm_bindgen]
impl RulesetBuilder {
    #[wasm_bindgen(constructor)]
    pub fn new(env: Vec<String>, secret: Option<String>, trusted_tokens: Vec<String>, bad_filters: Vec<String>) -> Self {
        let mut builder = dnr::Builder::new(HOST, env, secret, trusted_tokens.into_iter().collect());
        builder.bad_filters().extend(bad_filters);
        Self(builder)
    }

    #[wasm_bindgen(js_name = addList)]
    pub fn add_list(&mut self, name: &str, text: &str, trusted_source: bool) {
        self.0.add_list(name, text, trusted_source);
    }

    /// `extension_paths` is a flat list of resource names and paths.
    pub fn finish(&mut self, extension_paths: Vec<String>) -> String {
        to_json(&self.0.finish(&to_map(extension_paths)))
    }

    #[wasm_bindgen(js_name = badFilters)]
    pub fn bad_filters(&mut self) -> Vec<String> {
        self.0.bad_filters().iter().cloned().collect()
    }
}

/// `redirects` is a flat list of names or aliases, and names.
#[wasm_bindgen(js_name = compileCustomFilters)]
pub fn compile_custom_filters(
    text: &str,
    trusted_source: bool,
    trusted_tokens: Option<Vec<String>>,
    native_css_has: bool,
    resource_types: Vec<String>,
    redirects: Vec<String>,
) -> String {
    let trusted_tokens = trusted_tokens.map(|tokens| tokens.into_iter().collect());
    let options = ParserOptions { trusted_source, trusted_tokens, native_css_has, ..Default::default() };
    let custom_options = CustomOptions { resource_types, redirects: to_map(redirects) };
    to_json(&dnr::compile_custom(&mut Parser::new(HOST, options), text, &custom_options))
}

#[wasm_bindgen(js_name = rulesFromNetworkFilters)]
pub fn rules_from_network_filters(text: &str, resource_types: Vec<String>, redirects: Vec<String>) -> String {
    let options = ParserOptions { trusted_source: true, ..Default::default() };
    let custom_options = CustomOptions { resource_types, redirects: to_map(redirects) };
    to_json(&dnr::parse_network_filters(&mut Parser::new(HOST, options), text, &custom_options))
}

/// `undefined` if these are not rules.
fn transform_rules(rules: &str, transform: impl FnOnce(Vec<Rule>) -> Vec<Rule>) -> Option<String> {
    serde_json::from_str(rules).ok().map(|rules| to_json(&transform(rules)))
}

#[wasm_bindgen(js_name = minimizeRules)]
pub fn minimize_rules(rules: &str) -> Option<String> {
    transform_rules(rules, dnr::minimize)
}

/// Same as above, for rules which are not reviewed before being used.
#[wasm_bindgen(js_name = finalizeRules)]
pub fn finalize_rules(rules: &str) -> Option<String> {
    transform_rules(rules, dnr::finalize)
}

#[wasm_bindgen(js_name = expandRemoveParamsRules)]
pub fn expand_remove_params_rules(rules: &str) -> Option<String> {
    transform_rules(rules, |mut rules| {
        let mut extra: Vec<Rule> = rules.iter_mut().filter_map(dnr::expand_remove_params).collect();
        rules.append(&mut extra);
        rules
    })
}
