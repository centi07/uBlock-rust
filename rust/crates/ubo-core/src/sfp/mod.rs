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

//! Parser for filter lists, one line at a time.
//!
//! The result is a syntax tree meant to be walked from top to bottom, then
//! left to right. Each node refers to a slice of the source text, and
//! optionally to a normalized version of that slice.

pub mod nodes;
mod parser;
pub mod preparser;
mod selector;
pub mod values;

pub use parser::{Ast, DomainEntry, ExtResult, Parser, ParserOptions};
pub use selector::{SelectorCompiler, SelectorOptions};

use crate::regex::Compiler;

/// What the parser needs from its environment.
#[derive(Clone, Copy)]
pub struct Host {
    pub compile_regex: Compiler,
    /// Normalize a hostname the way URLs are, `None` if invalid.
    pub normalize_hostname: fn(&str) -> Option<String>,
    pub is_valid_xpath: fn(&str) -> bool,
}

#[cfg(test)]
impl Host {
    /// Accepts everything.
    pub(crate) fn permissive() -> Self {
        struct Never;
        impl crate::regex::Regex for Never {
            fn match_end(&self, _: &str) -> Option<usize> {
                None
            }
        }
        Self {
            compile_regex: |_, _| Some(Box::new(Never)),
            normalize_hostname: |s| Some(s.to_lowercase()),
            is_valid_xpath: |_| true,
        }
    }
}
