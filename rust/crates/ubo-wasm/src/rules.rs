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

//! Bindings to the dynamic rules. See `src/js/dynamic-net-filtering.js`,
//! `src/js/url-net-filtering.js` and `src/js/hnswitches.js` for the JS side.

use js_sys::Function;
use ubo_core::rules;
use wasm_bindgen::prelude::*;

pub fn call_domain_of(domain_of: &Function, hostname: &str) -> String {
    let result = domain_of.call1(&JsValue::NULL, &hostname.into());
    result.ok().and_then(|v| v.as_string()).unwrap_or_default()
}

fn as_strs(parts: &[String]) -> Vec<&str> {
    parts.iter().map(String::as_str).collect()
}

#[wasm_bindgen]
pub struct HostRules {
    pub(crate) rules: rules::HostRules,
    pub(crate) domain_of: Function,
}

#[wasm_bindgen]
impl HostRules {
    /// `domain_of` returns the registrable domain of a hostname.
    #[wasm_bindgen(constructor)]
    pub fn new(domain_of: Function) -> Self {
        Self { rules: rules::HostRules::default(), domain_of }
    }

    pub fn reset(&mut self) {
        self.rules.reset();
    }

    #[wasm_bindgen(getter)]
    pub fn changed(&self) -> bool {
        self.rules.changed
    }

    #[wasm_bindgen(setter)]
    pub fn set_changed(&mut self, changed: bool) {
        self.rules.changed = changed;
    }

    #[wasm_bindgen(getter)]
    pub fn r(&self) -> u32 {
        self.rules.r
    }

    /// Source, destination and type of the rule found by the last evaluation.
    #[wasm_bindgen(js_name = lastRule)]
    pub fn last_rule(&self) -> String {
        self.rules.last_rule()
    }

    #[wasm_bindgen(js_name = lastAction)]
    pub fn last_action(&self) -> String {
        self.rules.last_action().to_owned()
    }

    pub fn assign(&mut self, other: &HostRules) {
        self.rules.assign(&other.rules);
    }

    #[wasm_bindgen(js_name = copyRules)]
    pub fn copy_rules(&mut self, from: &HostRules, src: &str, des: Vec<String>) -> bool {
        self.rules.copy_rules(&from.rules, src, &des)
    }

    #[wasm_bindgen(js_name = hasSameRules)]
    pub fn has_same_rules(&self, other: &HostRules, src: &str, des: Vec<String>) -> bool {
        self.rules.has_same_rules(&other.rules, src, &des)
    }

    #[wasm_bindgen(js_name = setCell)]
    pub fn set_cell(&mut self, src: &str, des: &str, kind: &str, state: u32) -> bool {
        self.rules.set_cell(src, des, kind, state)
    }

    #[wasm_bindgen(js_name = unsetCell)]
    pub fn unset_cell(&mut self, src: &str, des: &str, kind: &str) -> bool {
        self.rules.unset_cell(src, des, kind, &|hn| call_domain_of(&self.domain_of, hn))
    }

    #[wasm_bindgen(js_name = evaluateCell)]
    pub fn evaluate_cell(&self, src: &str, des: &str, kind: &str) -> u32 {
        self.rules.cell(src, des, kind)
    }

    #[wasm_bindgen(js_name = evaluateCellZY)]
    pub fn evaluate(&mut self, src: &str, des: &str, kind: &str) -> u32 {
        self.rules.evaluate(src, des, kind, &|hn| call_domain_of(&self.domain_of, hn))
    }

    #[wasm_bindgen(js_name = toArray)]
    pub fn to_array(&self) -> Vec<String> {
        self.rules.to_list()
    }

    #[wasm_bindgen(js_name = addFromText)]
    pub fn add_from_text(&mut self, text: &str) {
        self.rules.add_from_text(text);
    }

    pub fn add(&mut self, parts: Vec<String>) -> bool {
        self.rules.add(&as_strs(&parts))
    }

    pub fn remove(&mut self, parts: Vec<String>) -> bool {
        self.rules.remove(&as_strs(&parts))
    }

    #[wasm_bindgen(js_name = firstPartyAllowed)]
    pub fn first_party_allowed(&self) -> Vec<String> {
        self.rules.first_party_allowed()
    }
}

#[wasm_bindgen]
#[derive(Default)]
pub struct UrlRules(pub(crate) rules::UrlRules);

#[wasm_bindgen]
impl UrlRules {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.0.reset();
    }

    #[wasm_bindgen(getter)]
    pub fn changed(&self) -> bool {
        self.0.changed
    }

    #[wasm_bindgen(setter)]
    pub fn set_changed(&mut self, changed: bool) {
        self.0.changed = changed;
    }

    #[wasm_bindgen(getter)]
    pub fn r(&self) -> u32 {
        self.0.r
    }

    #[wasm_bindgen(getter)]
    pub fn context(&self) -> String {
        self.0.context.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn url(&self) -> String {
        self.0.url.clone()
    }

    #[wasm_bindgen(getter, js_name = type)]
    pub fn kind(&self) -> String {
        self.0.kind.clone()
    }

    #[wasm_bindgen(js_name = lastAction)]
    pub fn last_action(&self) -> String {
        self.0.last_action().to_owned()
    }

    pub fn assign(&mut self, other: &UrlRules) {
        self.0.assign(&other.0);
    }

    #[wasm_bindgen(js_name = copyRules)]
    pub fn copy_rules(&mut self, from: &mut UrlRules, hostname: &str, urls: Vec<String>, kind: &str) -> bool {
        self.0.copy_rules(&mut from.0, hostname, &urls, kind)
    }

    #[wasm_bindgen(js_name = setRule)]
    pub fn set_rule(&mut self, hostname: &str, url: &str, kind: &str, action: u32) -> bool {
        self.0.set(hostname, url, kind, action)
    }

    #[wasm_bindgen(js_name = evaluateZ)]
    pub fn evaluate(&mut self, hostname: &str, url: &str, kind: &str) -> u32 {
        self.0.evaluate(hostname, url, kind)
    }

    #[wasm_bindgen(js_name = toArray)]
    pub fn to_array(&self) -> Vec<String> {
        self.0.to_list()
    }

    #[wasm_bindgen(js_name = addFromText)]
    pub fn add_from_text(&mut self, text: &str) {
        self.0.add_from_text(text);
    }

    pub fn add(&mut self, parts: Vec<String>) -> bool {
        self.0.add(&as_strs(&parts))
    }

    pub fn remove(&mut self, parts: Vec<String>) -> bool {
        self.0.remove(&as_strs(&parts))
    }
}

#[wasm_bindgen]
#[derive(Default)]
pub struct SwitchRules(rules::SwitchRules);

#[wasm_bindgen]
impl SwitchRules {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        let mut rules = Self::default();
        rules.reset();
        rules
    }

    pub fn reset(&mut self) {
        self.0.reset();
    }

    #[wasm_bindgen(getter)]
    pub fn changed(&self) -> bool {
        self.0.changed
    }

    #[wasm_bindgen(setter)]
    pub fn set_changed(&mut self, changed: bool) {
        self.0.changed = changed;
    }

    #[wasm_bindgen(getter)]
    pub fn r(&self) -> u32 {
        self.0.r
    }

    #[wasm_bindgen(getter)]
    pub fn n(&self) -> String {
        self.0.n.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn z(&self) -> String {
        self.0.z.clone()
    }

    pub fn assign(&mut self, from: &SwitchRules) {
        self.0.assign(&from.0);
    }

    #[wasm_bindgen(js_name = copyRules)]
    pub fn copy_rules(&mut self, from: &SwitchRules, hostname: &str) -> bool {
        self.0.copy_rules(&from.0, hostname)
    }

    #[wasm_bindgen(js_name = hasSameRules)]
    pub fn has_same_rules(&self, other: &SwitchRules, hostname: &str) -> bool {
        self.0.has_same_rules(&other.0, hostname)
    }

    pub fn toggle(&mut self, name: &str, hostname: &str, state: u32) -> bool {
        self.0.toggle(name, hostname, state)
    }

    #[wasm_bindgen(js_name = toggleZ)]
    pub fn toggle_all(&mut self, name: &str, hostname: &str, deep: bool, state: Option<bool>) -> bool {
        self.0.toggle_all(name, hostname, deep, state)
    }

    pub fn evaluate(&self, name: &str, hostname: &str) -> u32 {
        self.0.evaluate_one(name, hostname)
    }

    #[wasm_bindgen(js_name = evaluateZ)]
    pub fn evaluate_all(&mut self, name: &str, hostname: &str) -> bool {
        self.0.evaluate(name, hostname)
    }

    #[wasm_bindgen(js_name = toArray)]
    pub fn to_array(&self) -> Vec<String> {
        self.0.to_list()
    }

    #[wasm_bindgen(js_name = addFromText)]
    pub fn add_from_text(&mut self, text: &str) {
        self.0.add_from_text(text);
    }

    pub fn add(&mut self, parts: Vec<String>) -> bool {
        self.0.add(&as_strs(&parts))
    }

    pub fn remove(&mut self, parts: Vec<String>) -> bool {
        self.0.remove(&as_strs(&parts))
    }
}
