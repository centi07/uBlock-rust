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

//! Filters use JavaScript regular expressions, so their execution is left to
//! the host: the native `RegExp` in browsers, another engine elsewhere.

use std::cell::OnceCell;

pub trait Regex {
    /// End of the first match, in UTF-16 code units.
    fn match_end(&self, text: &str) -> Option<usize>;
    fn test(&self, text: &str) -> bool {
        self.match_end(text).is_some()
    }
}

/// Compile a pattern with the given JavaScript flags, `None` if invalid.
pub type Compiler = fn(&str, &str) -> Option<Box<dyn Regex>>;

/// A regex compiled the first time it is needed. Invalid ones never match.
#[derive(Default)]
pub struct LazyRegex(OnceCell<Option<Box<dyn Regex>>>);

impl LazyRegex {
    pub fn test(&self, compiler: Compiler, flags: &str, text: &str, source: impl FnOnce() -> String) -> bool {
        self.0.get_or_init(|| compiler(&source(), flags)).as_ref().is_some_and(|re| re.test(text))
    }
}

/// Escape a string so that it matches literally.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if ".*+?^${}()|[]\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Matches a separator, i.e. `^` in filter patterns.
pub const SEPARATOR: &str = "(?:[^%.0-9a-z_-]|$)";

/// Convert a filter pattern with wildcards and separators. Anchor bits are
/// 0b100: hostname, 0b010: start of URL, 0b001: end of URL.
pub fn from_generic_pattern(s: &str, anchor: u32) -> String {
    let mut body = String::new();
    let mut wildcard = false;
    for c in s.trim_matches('*').chars() {
        if c == '*' {
            if !wildcard {
                body.push_str(".*?");
            }
            wildcard = true;
            continue;
        }
        wildcard = false;
        if c == '^' {
            body.push_str(SEPARATOR);
        } else {
            if ".+?${}()|[]\\".contains(c) {
                body.push('\\');
            }
            body.push(c);
        }
    }
    let prefix = match (anchor & 0b100 != 0, anchor & 0b010 != 0) {
        (true, _) if body.starts_with("\\.") => "^[^:]+://(?:[^/]+)?",
        (true, _) => "^[^:]+://(?:[^/]+\\.)?",
        (false, true) => "^",
        _ => "",
    };
    format!("{prefix}{body}{}", if anchor & 0b001 != 0 { "$" } else { "" })
}
