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

//! Value of the `responseheader=` and `requestheader=` filter options.

use crate::regex::escape;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HeaderValue {
    pub name: String,
    pub not: bool,
    pub value: String,
    pub pattern: String,
    pub ignore_case: bool,
}

impl HeaderValue {
    /// `None` if there is no header name.
    pub fn parse(arg: &str) -> Option<Self> {
        let arg = arg.trim();
        let (name, rest) = arg.split_once(':').unwrap_or((arg, ""));
        if name.is_empty() {
            return None;
        }
        let (not, value) = match rest.strip_prefix('~') {
            Some(value) => (true, value),
            None => (false, rest),
        };
        let (pattern, ignore_case) = match regex_literal(value) {
            Some(parts) => parts,
            None => (wildcards_to_regex(value), true),
        };
        Some(Self { name: name.to_lowercase(), not, value: value.to_owned(), pattern, ignore_case })
    }
}

fn regex_literal(s: &str) -> Option<(String, bool)> {
    let rest = s.strip_prefix('/')?;
    let (body, ignore_case) = match rest.strip_suffix("/i") {
        Some(body) => (body, true),
        None => (rest.strip_suffix('/')?, false),
    };
    (!body.is_empty()).then(|| (body.to_owned(), ignore_case))
}

fn wildcards_to_regex(s: &str) -> String {
    let mut out = String::new();
    let mut beg = 0;
    for (i, c) in s.char_indices() {
        if !matches!(c, '*' | '?') || s[..i].ends_with('\\') {
            continue;
        }
        out.push_str(&escape(&s[beg..i]));
        out.push_str(if c == '*' { ".*" } else { ".?" });
        beg = i + 1;
    }
    out + &escape(&s[beg..])
}
