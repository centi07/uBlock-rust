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

//! Rules for the `declarativeNetRequest` API.
//!
//! - `ruleset`: whole filter lists, for rulesets which are part of a package
//! - `custom`: user filters and imported lists, compiled by the extension

mod custom;
mod minimize;
mod network;
mod rule;
mod ruleset;
#[cfg(test)]
mod tests;

pub use custom::{CustomList, CustomOptions, compile_custom, finalize, parse_network_filters};
pub use minimize::{expand_remove_params, minimize};
pub use rule::{Action, Condition, Header, Redirect, Rule};
pub use ruleset::{Builder, Output};

/// Sort like `Array.sort()` does.
fn sort(list: &mut [String]) {
    if list.iter().all(|s| s.is_ascii()) {
        list.sort_unstable();
    } else {
        list.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    }
}

fn sort_dedup(list: &mut Vec<String>) {
    sort(list);
    list.dedup();
}

/// Split `name:priority`. There is a limit to the priority, so as to not get
/// past the range assigned to redirect rules.
fn split_redirect(value: &str) -> (&str, u32) {
    match value.rsplit_once(':') {
        Some((name, digits)) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            (name, digits.parse().unwrap_or(u32::MAX).min(8))
        }
        _ => (value, 0),
    }
}
