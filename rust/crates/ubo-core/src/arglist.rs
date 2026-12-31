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

//! Parser for lists of arguments, which can be quoted or escaped.

use crate::js::{find_from, leading_space, slice, slice_from, trailing_space};

#[derive(Clone, Debug)]
pub struct ArglistParser {
    separator: char,
    /// The quote character for a quoted argument, otherwise the separator.
    actual_separator: char,
    pub must_quote: bool,
    pub quote_beg: usize,
    pub quote_end: usize,
    pub arg_beg: usize,
    pub arg_end: usize,
    pub separator_beg: usize,
    pub separator_end: usize,
    /// The argument contains escaped separators, see `normalize_arg`.
    pub transform: bool,
    pub failed: bool,
}

impl ArglistParser {
    /// The separator must be an ASCII character.
    pub fn new(separator: char) -> Self {
        Self {
            separator,
            actual_separator: separator,
            must_quote: false,
            quote_beg: 0,
            quote_end: 0,
            arg_beg: 0,
            arg_end: 0,
            separator_beg: 0,
            separator_end: 0,
            transform: false,
            failed: false,
        }
    }

    pub fn next_arg(&mut self, s: &str, beg: usize) {
        self.quote_beg = beg + leading_space(slice_from(s, beg));
        self.failed = false;
        let first = slice_from(s, self.quote_beg).chars().next();
        if let Some(quote @ ('"' | '\'' | '`')) = first {
            self.find_separator(s, quote);
            if self.arg_end != s.len() {
                self.quote_end = self.arg_end + 1;
                self.separator_beg = self.quote_end;
                self.separator_end = self.quote_end + leading_space(slice_from(s, self.quote_end));
                if self.separator_end == s.len() {
                    return;
                }
                if slice_from(s, self.separator_end).starts_with(self.separator) {
                    self.separator_end += 1;
                    return;
                }
            }
        }
        self.find_separator(s, self.separator);
        self.separator_beg = self.arg_end;
        self.separator_end = self.arg_end;
        if self.separator_beg < s.len() {
            self.separator_end += 1;
        }
        self.arg_end -= trailing_space(slice(s, 0, self.separator_beg));
        self.quote_end = self.arg_end;
        self.failed = self.must_quote;
    }

    fn find_separator(&mut self, s: &str, separator: char) {
        self.arg_beg = self.quote_beg + usize::from(separator != self.separator);
        self.arg_end = self.arg_beg;
        self.transform = false;
        self.actual_separator = separator;
        let needle = separator.encode_utf8(&mut [0; 4]).to_owned();
        while self.arg_end < s.len() {
            let Some(pos) = find_from(s, &needle, self.arg_end) else {
                self.arg_end = s.len();
                return;
            };
            if trailing_backslashes(&s[..pos]) & 1 == 0 {
                self.arg_end = pos;
                return;
            }
            self.transform = true;
            self.arg_end = pos + 1;
        }
    }

    /// Unescape separators in the last argument found.
    pub fn normalize_arg(&self, s: &str) -> String {
        unescape_char(s, self.actual_separator)
    }
}

fn trailing_backslashes(s: &str) -> usize {
    s.len() - s.trim_end_matches('\\').len()
}

/// Remove the backslash of all escaped instances of an ASCII character.
pub fn unescape_char(s: &str, c: char) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(c) {
        let before = &rest[..pos];
        out.push_str(&before[..before.len() - (trailing_backslashes(before) & 1)]);
        out.push(c);
        rest = &rest[pos + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        let mut parser = ArglistParser::new(',');
        let (mut out, mut i) = (vec![], 0);
        while i < s.len() {
            parser.next_arg(s, i);
            out.push(parser.normalize_arg(slice(s, parser.arg_beg, parser.arg_end)));
            i = parser.separator_end;
        }
        out
    }

    #[test]
    fn splits_arguments() {
        assert_eq!(args("a, b\\,c , 'd, e', \"f\"g"), ["a", "b,c", "d, e", "\"f\"g"]);
    }
}
