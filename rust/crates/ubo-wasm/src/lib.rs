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

//! Bindings to the core. See `src/js/static-net-filtering.js` for the JS side.
//!
//! No function should return a `JsValue`, or any type of `js_sys`, on its own:
//! V8 inlines calls to these, then crashes if the caller is deoptimized while
//! the call is in progress, at least up to version 12.4. Strings and `Vec` are
//! fine.

mod dnr;
mod ext;
mod parser;
mod rules;

use js_sys::Function;
use rules::{call_domain_of, HostRules, UrlRules};
use ubo_core::regex::Regex;
use ubo_core::rules::{filter_headers, filter_request, Rules};
use ubo_core::snfe::{type_value, Engine, LogData, Modifier, ModifierType, RequestDetails, Verdict};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = RegExp)]
    type JsRegExp;
    #[wasm_bindgen(constructor, js_class = "RegExp", catch)]
    fn new(pattern: &str, flags: &str) -> Result<JsRegExp, JsValue>;
    #[wasm_bindgen(method)]
    fn test(this: &JsRegExp, text: &str) -> bool;
}

struct HostRegex(JsRegExp);

impl Regex for HostRegex {
    fn test(&self, text: &str) -> bool {
        self.0.test(text)
    }
}

fn compile_regex(pattern: &str, flags: &str) -> Option<Box<dyn Regex>> {
    JsRegExp::new(pattern, flags).ok().map(|re| Box::new(HostRegex(re)) as Box<dyn Regex>)
}

/// Value for `NetRequest.type_id`, -1 if unknown.
#[wasm_bindgen(js_name = typeIdFromName)]
pub fn type_id_from_name(name: &str) -> i32 {
    type_value(name).map_or(-1, |v| v as i32)
}

/// 0 if unknown.
#[wasm_bindgen(js_name = modifierIdFromName)]
pub fn modifier_id_from_name(name: &str) -> u32 {
    ModifierType::from_name(name).map_or(0, |v| v as u32)
}

#[derive(Default)]
struct Request {
    url: String,
    hostname: String,
    doc_hostname: String,
    top_hostname: String,
    ip_address: String,
    type_id: i32,
    method: u32,
    third_party: bool,
}

impl Request {
    fn details(&self) -> RequestDetails<'_> {
        RequestDetails {
            url: &self.url,
            hostname: &self.hostname,
            doc_hostname: &self.doc_hostname,
            top_hostname: &self.top_hostname,
            ip_address: &self.ip_address,
            type_value: u32::try_from(self.type_id).ok(),
            method: self.method,
            third_party: self.third_party,
        }
    }
}

#[wasm_bindgen]
pub struct NetEngine {
    engine: Engine,
    request: Request,
}

#[wasm_bindgen]
impl NetEngine {
    /// `domain_of` returns the registrable domain of a hostname.
    #[wasm_bindgen(constructor)]
    pub fn new(domain_of: Function) -> Self {
        let domain_of = move |hostname: &str| call_domain_of(&domain_of, hostname);
        Self { engine: Engine::new(compile_regex, Box::new(domain_of)), request: Request::default() }
    }

    pub fn reset(&mut self) {
        self.engine.reset();
    }

    #[wasm_bindgen(js_name = addCompiled)]
    pub fn add_compiled(&mut self, compiled: &str) {
        self.engine.add_compiled(compiled);
    }

    pub fn freeze(&mut self) {
        self.engine.freeze();
    }

    pub fn optimize(&mut self, max: usize) -> bool {
        self.engine.optimize(max)
    }

    #[wasm_bindgen(getter, js_name = acceptedCount)]
    pub fn accepted_count(&self) -> usize {
        self.engine.accepted_count
    }

    #[wasm_bindgen(getter, js_name = discardedCount)]
    pub fn discarded_count(&self) -> usize {
        self.engine.discarded_count
    }

    #[wasm_bindgen(js_name = requestHeaderHostnames)]
    pub fn request_header_hostnames(&self) -> Vec<String> {
        self.engine.request_header_hostnames.iter().cloned().collect()
    }

    #[wasm_bindgen(js_name = toSelfie)]
    pub fn to_selfie(&mut self) -> Vec<u8> {
        self.engine.to_selfie()
    }

    #[wasm_bindgen(js_name = fromSelfie)]
    pub fn from_selfie(&mut self, selfie: &[u8]) -> bool {
        self.engine.from_selfie(selfie)
    }

    /// Describe the request to evaluate with the methods below.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = setRequest)]
    pub fn set_request(
        &mut self,
        url: String,
        hostname: String,
        doc_hostname: String,
        top_hostname: String,
        ip_address: String,
        type_id: i32,
        method: u32,
        third_party: bool,
    ) {
        self.request =
            Request { url, hostname, doc_hostname, top_hostname, ip_address, type_id, method, third_party };
    }

    /// Bits 0-1: verdict, bit 2: an important filter was matched.
    #[wasm_bindgen(js_name = matchRequest)]
    pub fn match_request(&mut self, exact_type: bool, always_allow: bool) -> u32 {
        let verdict = self.engine.match_request(&self.request.details(), exact_type, always_allow);
        self.result(verdict)
    }

    /// Headers are a flat list of names and values.
    #[wasm_bindgen(js_name = matchHeaders)]
    pub fn match_headers(&mut self, headers: Vec<String>) -> u32 {
        let verdict = self.engine.match_headers(&self.request.details(), to_pairs(headers));
        self.result(verdict)
    }

    /// Same as `matchRequest()`, after the rules created by the user. Bits 3
    /// to 5 tell which of URL-based rules, hostname-based rules and static
    /// filters have details about the result.
    #[wasm_bindgen(js_name = filterRequest)]
    pub fn filter_request(&mut self, kind: &str, urls: &mut UrlRules, hosts: &mut HostRules, use_hosts: bool) -> u32 {
        let HostRules { rules: hosts, domain_of } = hosts;
        let domain_of = |hostname: &str| call_domain_of(domain_of, hostname);
        let mut rules = Rules { urls: &mut urls.0, hosts: use_hosts.then_some(hosts), domain_of: &domain_of };
        filter_request(&mut self.engine, &mut rules, &self.request.details(), kind)
    }

    /// Same as `matchHeaders()`, unless there is an `allow` rule. The result
    /// is as in `filterRequest()`.
    #[wasm_bindgen(js_name = filterHeaders)]
    pub fn filter_headers(
        &mut self,
        kind: &str,
        headers: Vec<String>,
        urls: &mut UrlRules,
        hosts: &mut HostRules,
        use_hosts: bool,
    ) -> u32 {
        let HostRules { rules: hosts, domain_of } = hosts;
        let domain_of = |hostname: &str| call_domain_of(domain_of, hostname);
        let mut rules = Rules { urls: &mut urls.0, hosts: use_hosts.then_some(hosts), domain_of: &domain_of };
        filter_headers(&mut self.engine, &mut rules, &self.request.details(), kind, to_pairs(headers))
    }

    fn result(&self, verdict: Verdict) -> u32 {
        verdict as u32 | u32::from(self.engine.is_block_important()) << 2
    }

    /// Flat list with 4 integers per modifier: unit, reported unit, token hash
    /// and category bits.
    #[wasm_bindgen(js_name = matchModifiers)]
    pub fn match_modifiers(&mut self, modifier_id: u32) -> Vec<u32> {
        let Some(kind) = ModifierType::from_id(modifier_id) else {
            return Vec::new();
        };
        let found = self.engine.match_modifiers(&self.request.details(), kind);
        found.iter().flat_map(|m| [m.unit, m.reported, m.token_hash, m.bits]).collect()
    }

    #[wasm_bindgen(js_name = modifierValue)]
    pub fn modifier_value(&self, unit: u32) -> Option<String> {
        self.engine.modifier_value(unit).map(str::to_owned)
    }

    /// Result, filter, regex, token hash and reason; `undefined` if the last
    /// request did not match.
    #[wasm_bindgen(js_name = logData)]
    pub fn log_data(&self) -> Option<Vec<JsValue>> {
        self.engine.log_data().map(log_to_js)
    }

    #[wasm_bindgen(js_name = modifierLogData)]
    pub fn modifier_log_data(&self, unit: u32, reported: u32, token_hash: u32, bits: u32) -> Vec<JsValue> {
        let modifier = Modifier { unit, reported, token_hash, bits, value: String::new() };
        log_to_js(self.engine.modifier_log_data(&modifier))
    }
}

fn to_pairs(flat: Vec<String>) -> Vec<(String, String)> {
    let mut flat = flat.into_iter();
    std::iter::from_fn(|| Some((flat.next()?, flat.next()?))).collect()
}

fn log_to_js(data: LogData) -> Vec<JsValue> {
    vec![data.result.into(), data.raw.into(), data.regex.into(), data.token_hash.into(), data.reason.into()]
}
