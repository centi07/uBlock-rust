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

//! Validation of uBO-flavored JSON path queries, see `src/js/jsonpath.js` for
//! the syntax and for the evaluation of queries.

use crate::js::{byte_at, is_space, is_word};
use crate::regex::Compiler;

pub fn is_valid(query: &str, regex: Compiler) -> bool {
    let (query, v2) = match query.strip_prefix("v2:") {
        Some(query) => (query, true),
        None => (query, false),
    };
    let Some(end) = (Parser { query, v2, regex }).path(0) else {
        return false;
    };
    let rest = &query[end..];
    if rest.is_empty() {
        return true;
    }
    let value = if let Some(value) = rest.strip_prefix('=') {
        call_argument(value).unwrap_or(value)
    } else if let Some(value) = rest.strip_prefix("+=") {
        value
    } else {
        return false;
    };
    is_json(value)
}

fn is_json(s: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(s).is_ok()
}

/// `name(argument)`
fn call_argument(s: &str) -> Option<&str> {
    let (name, rest) = s.split_once('(')?;
    let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase());
    rest.strip_suffix(')').filter(|arg| valid && !arg.is_empty())
}

struct Parser<'a> {
    query: &'a str,
    v2: bool,
    regex: Compiler,
}

impl Parser<'_> {
    /// Returns where the path ends.
    fn path(&self, mut i: usize) -> Option<usize> {
        let query = self.query;
        if query.is_empty() {
            return None;
        }
        if matches!(byte_at(query, i), b'$' | b'@') {
            i += 1;
        }
        // Whether a dot accessor needs an identifier, and is the plain one.
        let mut pending = None;
        while i < query.len() {
            let rest = &query[i..];
            match rest.as_bytes()[0] {
                b' ' => i += 1,
                b'.' => {
                    if pending.is_some() {
                        return None;
                    }
                    let descendants = rest.starts_with("..");
                    pending = Some(!descendants);
                    i += 1 + usize::from(descendants);
                }
                b';' => {
                    if !rest.starts_with(";$") {
                        return None;
                    }
                    i += 2;
                    pending = None;
                }
                b'{' => {
                    i += quantifier(rest)?;
                    pending = None;
                }
                b'[' => {
                    if pending == Some(true) {
                        return None;
                    }
                    if rest.starts_with("[?") {
                        let not = usize::from(byte_at(rest, 2) == b'!');
                        i = self.path(i + 2 + not)?;
                        if byte_at(query, i) != b']' {
                            return None;
                        }
                        i += 1;
                    } else if rest.starts_with("[*]") {
                        i += 3;
                    } else {
                        i = self.identifiers(i + 1)? + 1;
                    }
                    pending = None;
                }
                _ if pending.is_none() => {
                    i = self.expression(i).unwrap_or(i);
                    break;
                }
                _ => {
                    i = self.unquoted_identifier(i)?;
                    pending = None;
                }
            }
        }
        pending.is_none().then_some(i)
    }

    fn identifiers(&self, mut i: usize) -> Option<usize> {
        let mut needed = true;
        while i < self.query.len() {
            match byte_at(self.query, i) {
                b']' => break,
                b' ' => i += 1,
                b',' => {
                    if needed {
                        return None;
                    }
                    needed = true;
                    i += 1;
                }
                quote @ (b'"' | b'\'') => {
                    i = until_char(self.query, quote, i + 1)?.1;
                    needed = false;
                }
                c if c == b'-' || c.is_ascii_digit() => {
                    let start = i + usize::from(c == b'-');
                    let len = digits(&self.query[start..]);
                    if len == 0 {
                        return None;
                    }
                    i = start + len;
                    needed = false;
                }
                _ if self.v2 => return None,
                // An identifier is still needed, as in the JS version.
                _ => i = self.unquoted_identifier(i)?,
            }
        }
        (!needed && i < self.query.len()).then_some(i)
    }

    fn unquoted_identifier(&self, i: usize) -> Option<usize> {
        let rest = &self.query[i..];
        let first = byte_at(rest, 0);
        if first == b'/' {
            let (source, end) = until_char(self.query, b'/', i + 1)?;
            (self.regex)(&source, "")?;
            return Some(end);
        }
        if first == b'*' {
            return Some(i + 1);
        }
        if !is_word(first) || first.is_ascii_digit() {
            return None;
        }
        Some(i + rest.bytes().take_while(|&b| is_word(b)).count())
    }

    fn expression(&self, i: usize) -> Option<usize> {
        let rest = &self.query[i..];
        if rest.starts_with("=/") {
            let Some((source, end)) = until_char(self.query, b'/', i + 2) else {
                return Some(i);
            };
            let flags = if byte_at(self.query, end) == b'i' { "i" } else { "" };
            (self.regex)(&source, flags)?;
            return Some(end + flags.len());
        }
        let expr = rest.trim_start_matches(is_space);
        let operand = match expr.as_bytes() {
            [b'!' | b'=' | b'^' | b'$' | b'*', b'=', ..] | [b'<' | b'>', b'=', ..] => &expr[2..],
            [b'<' | b'>', ..] => &expr[1..],
            _ => return None,
        };
        let operand = operand.trim_start_matches(is_space);
        let first = operand.chars().next()?.len_utf8();
        let len = first + operand[first..].find(']')?;
        let value = &operand[..len];
        if value.starts_with('\'') {
            until_char(value, b'\'', 1)?;
        } else if !is_json(value) {
            return None;
        }
        Some(self.query.len() - operand.len() + len)
    }
}

fn digits(s: &str) -> usize {
    s.bytes().take_while(u8::is_ascii_digit).count()
}

/// Length of `{n}`, `{n,m}`, `{n,}` or `{,m}`, along with the `;$` after it.
fn quantifier(s: &str) -> Option<usize> {
    let min = digits(&s[1..]);
    let mut len = 1 + min;
    if byte_at(s, len) == b',' {
        let max = digits(&s[len + 1..]);
        if min + max == 0 {
            return None;
        }
        len += 1 + max;
    } else if min == 0 {
        return None;
    }
    s[len..].starts_with("};$").then_some(len + 3)
}

/// Unescaped content up to the target, and the position after the target.
fn until_char(s: &str, target: u8, beg: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let (mut out, mut beg, mut end) = (String::new(), beg, beg);
    loop {
        let c = *bytes.get(end)?;
        if c == target {
            out.push_str(&s[beg..end]);
            return Some((out, end + 1));
        }
        if c == b'\\' && bytes.get(end + 1) == Some(&target) {
            out.push_str(&s[beg..end]);
            end += 1;
            beg = end;
        }
        end += 1;
    }
}
