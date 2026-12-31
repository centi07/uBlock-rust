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

//! Bindings used by `src/js/reverselookup-worker.js`.

use super::compile_regex;
use ubo_core::reverse;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct ReverseLookup(reverse::ReverseLookup);

#[wasm_bindgen]
impl ReverseLookup {
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(reverse::ReverseLookup::new(compile_regex))
    }

    #[wasm_bindgen(js_name = setList)]
    pub fn set_list(&mut self, key: &str, compiled: &str) {
        self.0.set_list(key, compiled);
    }

    /// Keys of the lists with a network filter, given in its compiled form.
    #[wasm_bindgen(js_name = fromNetFilter)]
    pub fn network(&self, compiled: &str) -> Vec<String> {
        self.0.network(compiled).into_iter().map(str::to_owned).collect()
    }

    /// Flat list of filters, each followed by the key of a list it is in.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = fromExtendedFilter)]
    pub fn extended(
        &self,
        raw: &str,
        needle: Option<String>,
        hostname: &str,
        domain: &str,
        pathname: &str,
        ignore_generic: bool,
        ignore_specific: bool,
    ) -> Vec<String> {
        let needle = needle.as_deref();
        let filter =
            reverse::ExtendedFilter { raw, needle, hostname, domain, pathname, ignore_generic, ignore_specific };
        self.0.extended(&filter).into_iter().flat_map(|(filter, key)| [filter, key.to_owned()]).collect()
    }
}
