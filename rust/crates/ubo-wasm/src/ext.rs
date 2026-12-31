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

//! Bindings to the extended filters. See `src/js/ext-engine.js` for the JS
//! side.

use super::compile_regex;
use ubo_core::ext::{self, Kind, LoadOptions, Site, SiteOptions};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct ExtEngine {
    engine: ext::ExtEngine,
    injected: ext::Injected,
}

#[wasm_bindgen]
#[allow(clippy::new_without_default, clippy::wrong_self_convention)]
impl ExtEngine {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self { engine: ext::ExtEngine::new(compile_regex), injected: ext::Injected::default() }
    }

    pub fn reset(&mut self) {
        self.engine.reset();
    }

    pub fn freeze(&mut self) {
        self.engine.freeze();
    }

    #[wasm_bindgen(js_name = addCompiled)]
    pub fn add_compiled(&mut self, compiled: &str, cosmetic: bool, generic_cosmetic: bool, html: bool) {
        self.engine.add_compiled(compiled, LoadOptions { cosmetic, generic_cosmetic, html });
    }

    /// Accepted then discarded counts, for each of: cosmetic, scriptlet,
    /// response header and HTML filters.
    pub fn counts(&self) -> Vec<u32> {
        self.engine.counts().iter().flat_map(|counts| [counts.accepted, counts.discarded]).collect()
    }

    #[wasm_bindgen(js_name = scriptletCount)]
    pub fn scriptlet_count(&self) -> usize {
        self.engine.scriptlet_count()
    }

    #[wasm_bindgen(js_name = htmlCount)]
    pub fn html_count(&self) -> usize {
        self.engine.html_count()
    }

    #[wasm_bindgen(js_name = toSelfie)]
    pub fn to_selfie(&self) -> Vec<u8> {
        self.engine.to_selfie()
    }

    #[wasm_bindgen(js_name = fromSelfie)]
    pub fn from_selfie(&mut self, selfie: &[u8]) -> bool {
        self.engine.from_selfie(selfie)
    }

    /// Returns details in JSON form. Stylesheets are available from the
    /// functions below until the next call.
    #[wasm_bindgen(js_name = cosmeticForSite)]
    pub fn cosmetic_for_site(
        &mut self,
        hostname: &str,
        entity: &str,
        url: &str,
        no_specific: bool,
        no_generic: bool,
    ) -> String {
        let options = SiteOptions { no_specific, no_generic };
        let (specific, injected) = self.engine.cosmetic.for_site(Site { hostname, entity, url }, options);
        self.injected = injected;
        serde_json::to_string(&specific).unwrap_or_default()
    }

    #[wasm_bindgen(js_name = takeCosmeticCss)]
    pub fn take_cosmetic_css(&mut self) -> String {
        std::mem::take(&mut self.injected.cosmetic)
    }

    #[wasm_bindgen(js_name = takeNetCss)]
    pub fn take_net_css(&mut self) -> String {
        std::mem::take(&mut self.injected.net)
    }

    /// Returns a stylesheet followed by the exceptions found to apply.
    #[wasm_bindgen(js_name = cosmeticForHashes)]
    pub fn cosmetic_for_hashes(
        &mut self,
        hostname: &str,
        hashes: Vec<u32>,
        exceptions: Vec<String>,
        safe_only: bool,
    ) -> Option<Vec<String>> {
        let found = self.engine.cosmetic.for_hashes(hostname, &hashes, &exceptions, safe_only)?;
        Some([vec![found.css], found.excepted].concat())
    }

    #[wasm_bindgen(js_name = cosmeticDump)]
    pub fn cosmetic_dump(&self) -> String {
        self.engine.cosmetic.dump()
    }

    #[wasm_bindgen(js_name = cacheCosmeticSelectors)]
    pub fn cache_cosmetic_selectors(&mut self, hostname: &str, selectors: Vec<String>, hashes: Vec<u32>) {
        self.engine.cosmetic.cache.add_cosmetic(hostname, &selectors, &hashes);
    }

    #[wasm_bindgen(js_name = cacheNetSelectors)]
    pub fn cache_net_selectors(&mut self, hostname: &str, selectors: Vec<String>) {
        self.engine.cosmetic.cache.add_net(hostname, &selectors);
    }

    #[wasm_bindgen(js_name = disableSurveyor)]
    pub fn disable_surveyor(&mut self, hostname: &str) {
        self.engine.cosmetic.cache.disable_surveyor(hostname);
    }

    #[wasm_bindgen(js_name = needsPruning)]
    pub fn needs_pruning(&self) -> bool {
        self.engine.cosmetic.cache.needs_pruning()
    }

    #[wasm_bindgen(js_name = pruneCache)]
    pub fn prune_cache(&mut self) {
        self.engine.cosmetic.cache.prune();
    }

    /// For all sites if there is no hostname. `kind` is `cosmetic`, `net`, or
    /// nothing for both.
    #[wasm_bindgen(js_name = removeFromCache)]
    pub fn remove_from_cache(&mut self, hostname: Option<String>, kind: Option<String>) {
        let kind = match kind.as_deref() {
            None => None,
            Some("cosmetic") => Some(Kind::Cosmetic),
            Some("net") => Some(Kind::Net),
            Some(_) => return,
        };
        self.engine.cosmetic.cache.remove(hostname.as_deref(), kind);
    }

    /// Scriptlet filters to report. `ancestors` are hostnames and entities of
    /// the parent frames.
    pub fn scriptlets(
        &self,
        hostname: &str,
        entity: &str,
        url: &str,
        ancestors: Vec<String>,
    ) -> Option<Vec<String>> {
        self.engine.scriptlets(Site { hostname, entity, url }, &ancestors)
    }

    /// Scriptlets which might have to be injected in frames of a site, as a
    /// JSON array of `{ args, matches, excludeMatches }`.
    #[wasm_bindgen(js_name = scriptletsForSite)]
    pub fn scriptlets_for_site(&self, hostname: &str, domain: &str) -> String {
        serde_json::to_string(&self.engine.scriptlets_for_site(hostname, domain)).unwrap_or_default()
    }

    /// Prefix is `+` for headers to remove, `-` for exceptions.
    pub fn headers(&self, hostname: &str, entity: &str, url: &str) -> Vec<String> {
        self.engine.headers(Site { hostname, entity, url })
    }

    /// Prefix is `+` for selectors of elements to remove, `-` for exceptions.
    pub fn html(&self, hostname: &str, entity: &str, url: &str) -> Vec<String> {
        self.engine.html(Site { hostname, entity, url })
    }
}
