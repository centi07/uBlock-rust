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

//! Rules created by users: hostname-based (firewall), URL-based, and per-site
//! switches. Ported from `dynamic-net-filtering.js`, `url-net-filtering.js`
//! and `hnswitches.js`.
//!
//! The order in which rules are created is preserved, users see it.

mod decision;
mod hosts;
mod switches;
mod urls;

pub use decision::{BY_HOST_RULE, BY_STATIC_FILTER, BY_URL_RULE, IMPORTANT, Outcome, Rules, filter_headers, filter_request};
pub use hosts::HostRules;
pub use switches::SwitchRules;
pub use urls::UrlRules;

use crate::js::{is_space, trim};
use crate::list::Lines;

pub const BLOCK: u32 = 1;
pub const ALLOW: u32 = 2;
pub const NOOP: u32 = 3;

fn action_from_name(name: &str) -> Option<u32> {
    Some(match name {
        "block" => BLOCK,
        "allow" => ALLOW,
        "noop" => NOOP,
        _ => return None,
    })
}

fn action_name(action: u32) -> &'static str {
    ["", "block", "allow", "noop"].get(action as usize).copied().unwrap_or("")
}

/// Call `add` with the parts of each rule.
fn for_each_rule(text: &str, mut add: impl FnMut(&[&str])) {
    let mut lines = Lines::new(text);
    while let Some(line) = lines.next() {
        let parts: Vec<&str> = trim(line).split(is_space).filter(|s| !s.is_empty()).collect();
        add(&parts);
    }
}

#[cfg(test)]
mod tests;
