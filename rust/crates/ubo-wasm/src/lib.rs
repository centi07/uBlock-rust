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
mod reverse;
mod rules;

use js_sys::{Function, JsString};
use rules::{call_domain_of, HostRules, UrlRules};
use ubo_core::psl::PublicSuffixList;
use ubo_core::regex::Regex;
use ubo_core::regex_analyzer;
use ubo_core::rules::{filter_headers, filter_request, Rules};
use ubo_core::snfe::{type_value, Engine, LogData, Modifier, ModifierType, RequestDetails, Verdict};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = RegExp)]
    type JsRegExp;
    #[wasm_bindgen(constructor, js_class = "RegExp", catch)]
    fn new(pattern: &str, flags: &str) -> Result<JsRegExp, JsValue>;
    #[wasm_bindgen(method, catch)]
    fn test(this: &JsRegExp, text: &str) -> Result<bool, JsValue>;
    #[wasm_bindgen(method, catch)]
    fn exec(this: &JsRegExp, text: &str) -> Result<Option<JsMatch>, JsValue>;
    type JsMatch;
    #[wasm_bindgen(method, getter)]
    fn index(this: &JsMatch) -> usize;
    #[wasm_bindgen(method, indexing_getter)]
    fn get(this: &JsMatch, i: u32) -> JsString;
}

/// Browsers throw when running out of stack, which a page can cause with a long
/// URL. This must not go through Rust code: what is borrowed at this point would
/// stay so forever, i.e. nothing would be filtered anymore.
struct HostRegex(JsRegExp);

impl Regex for HostRegex {
    fn match_end(&self, text: &str) -> Option<usize> {
        self.0.exec(text).ok()?.map(|found| found.index() + found.get(0).length() as usize)
    }
    fn test(&self, text: &str) -> bool {
        self.0.test(text).unwrap_or(false)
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
    pruned_url: Option<String>,
}

#[wasm_bindgen]
impl NetEngine {
    /// `domain_of` returns the registrable domain of a hostname.
    #[wasm_bindgen(constructor)]
    pub fn new(domain_of: Function) -> Self {
        let domain_of = move |hostname: &str| call_domain_of(&domain_of, hostname);
        let engine = Engine::new(compile_regex, Box::new(domain_of));
        Self { engine, request: Request::default(), pruned_url: None }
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
        flatten(&self.engine.match_modifiers(&self.request.details(), kind))
    }

    /// Same as `matchModifiers()`, for the filters which decide whether to
    /// redirect. The last one is the one to enforce. `has_token` tells whether
    /// there is a resource with a given name.
    #[wasm_bindgen(js_name = matchRedirects)]
    pub fn match_redirects(&mut self, has_token: &Function) -> Vec<u32> {
        let has_token = |token: &str| {
            has_token.call1(&JsValue::NULL, &token.into()).is_ok_and(|v| v.is_truthy())
        };
        flatten(&self.engine.redirects(&self.request.details(), &has_token))
    }

    /// Same as `matchModifiers()`, for the filters which remove parameters
    /// from the URL. See also `prunedUrl()`.
    #[wasm_bindgen(js_name = filterQuery)]
    pub fn filter_query(&mut self) -> Vec<u32> {
        let pruned = self.engine.filter_query(&self.request.details());
        self.pruned_url = pruned.url;
        flatten(&pruned.applied)
    }

    /// The URL without the parameters removed by the last `filterQuery()`,
    /// `undefined` if none were removed.
    #[wasm_bindgen(js_name = prunedUrl)]
    pub fn pruned_url(&mut self) -> Option<String> {
        self.pruned_url.take()
    }

    /// Details, as in `logData()`, about the filter which decides whether to
    /// block the navigation to a page.
    #[wasm_bindgen(js_name = strictBlock)]
    pub fn strict_block(&mut self) -> Option<Vec<JsValue>> {
        self.engine.strict_block(&self.request.details()).map(log_to_js)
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

fn flatten(modifiers: &[Modifier]) -> Vec<u32> {
    modifiers.iter().flat_map(|m| [m.unit, m.reported, m.token_hash, m.bits]).collect()
}

fn to_pairs(flat: Vec<String>) -> Vec<(String, String)> {
    let mut flat = flat.into_iter();
    std::iter::from_fn(|| Some((flat.next()?, flat.next()?))).collect()
}

fn log_to_js(data: LogData) -> Vec<JsValue> {
    vec![data.result.into(), data.raw.into(), data.regex.into(), data.token_hash.into(), data.reason.into()]
}

/// The longest literal part of a regular expression.
#[wasm_bindgen(js_name = literalStrFromRegex)]
pub fn literal_str_from_regex(source: &str) -> String {
    regex_analyzer::literal_string(source)
}

/// See `regex_analyzer::tokenizable_string()`.
#[wasm_bindgen(js_name = tokenizableStrFromRegex)]
pub fn tokenizable_str_from_regex(source: &str) -> String {
    regex_analyzer::tokenizable_string(source)
}

/// Decompress what older versions saved to cloud storage.
#[wasm_bindgen(js_name = decodeLz4)]
pub fn decode_lz4(data: &[u8]) -> Option<Vec<u8>> {
    ubo_core::lz4::decode(data)
}

/// Used where the browser has no such list on its own.
#[wasm_bindgen(js_name = SuffixList)]
pub struct SuffixList(PublicSuffixList);

#[wasm_bindgen(js_class = SuffixList)]
impl SuffixList {
    #[wasm_bindgen(constructor)]
    pub fn new(text: &str) -> Self {
        Self(PublicSuffixList::parse(text))
    }

    /// Registrable domain of a hostname, empty if there is none.
    #[wasm_bindgen(js_name = getDomain)]
    pub fn domain(&self, hostname: &str) -> String {
        self.0.domain(&hostname.to_lowercase()).to_owned()
    }

    #[wasm_bindgen(js_name = toText)]
    pub fn to_text(&self) -> String {
        self.0.to_text()
    }
}
