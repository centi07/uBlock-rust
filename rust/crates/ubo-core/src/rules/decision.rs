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

//! Decision about a request, ported from `PageStore.filterRequest()` and
//! `PageStore.filterOnHeaders()`.

use super::{ALLOW, BLOCK, HostRules, NOOP, UrlRules};
use crate::snfe::{Engine, RequestDetails};

/// The verdict originates from an important static filter.
pub const IMPORTANT: u32 = 1 << 2;
// Where to find details about the verdict. More than one can be set: static
// filters are evaluated even if there is a matching `noop` rule.
pub const BY_URL_RULE: u32 = 1 << 3;
pub const BY_HOST_RULE: u32 = 1 << 4;
pub const BY_STATIC_FILTER: u32 = 1 << 5;

/// Bits 0-1: 0 = no match, 1 = block, 2 = allow. Others: see above.
pub type Outcome = u32;

pub struct Rules<'a> {
    pub urls: &'a mut UrlRules,
    /// Hostname-based rules are only for advanced users.
    pub hosts: Option<&'a mut HostRules>,
    pub domain_of: &'a dyn Fn(&str) -> String,
}

/// Precedence: URL-based rules, hostname-based rules, static filters.
pub fn filter_request(engine: &mut Engine, rules: &mut Rules, request: &RequestDetails, kind: &str) -> Outcome {
    let mut origin = 0;
    let mut result = rules.urls.evaluate(request.top_hostname, request.url, kind);
    if result != 0 {
        origin |= BY_URL_RULE;
    } else if let Some(hosts) = rules.hosts.as_deref_mut() {
        result = hosts.evaluate(request.top_hostname, request.hostname, kind, rules.domain_of);
        if result == BLOCK || result == ALLOW {
            origin |= BY_HOST_RULE;
        }
    }
    if result == 0 || result == NOOP {
        result = engine.match_request(request, false, false) as u32;
        if result != 0 {
            origin |= BY_STATIC_FILTER;
        }
        if engine.is_block_important() {
            origin |= IMPORTANT;
        }
    }
    result | origin
}

/// `allow` rules override static filters which block according to headers.
pub fn filter_headers(
    engine: &mut Engine,
    rules: &mut Rules,
    request: &RequestDetails,
    kind: &str,
    headers: Vec<(String, String)>,
) -> Outcome {
    let result = engine.match_headers(request, headers) as u32;
    if result == 0 {
        return 0;
    }
    if result == BLOCK {
        if rules.urls.evaluate(request.top_hostname, request.url, kind) == ALLOW {
            return ALLOW | BY_URL_RULE;
        }
        if let Some(hosts) = rules.hosts.as_deref_mut()
            && hosts.evaluate(request.top_hostname, request.hostname, kind, rules.domain_of) == ALLOW
        {
            return ALLOW | BY_HOST_RULE;
        }
    }
    result | BY_STATIC_FILTER | if engine.is_block_important() { IMPORTANT } else { 0 }
}
