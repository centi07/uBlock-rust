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

//! Text helpers which follow the semantics of their JavaScript counterparts.

/// `\s` in regular expressions, also what `trim()` removes.
pub fn is_space(c: char) -> bool {
    matches!(c,
        '\t'..='\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}'
        | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

/// `\w` in regular expressions.
pub fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn trim(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Length of leading whitespace.
pub fn leading_space(s: &str) -> usize {
    s.len() - s.trim_start_matches(is_space).len()
}

/// Length of trailing whitespace.
pub fn trailing_space(s: &str) -> usize {
    s.len() - s.trim_end_matches(is_space).len()
}

/// `slice()`: never fails, crossed or out of bounds positions yield nothing.
pub fn slice(s: &str, beg: usize, end: usize) -> &str {
    s.get(beg..end.min(s.len())).unwrap_or("")
}

pub fn slice_from(s: &str, beg: usize) -> &str {
    s.get(beg..).unwrap_or("")
}

pub fn byte_at(s: &str, pos: usize) -> u8 {
    s.as_bytes().get(pos).copied().unwrap_or(0)
}

/// Position of `needle` at or after `from`.
pub fn find_from(s: &str, needle: &str, from: usize) -> Option<usize> {
    s.get(from..)?.find(needle).map(|i| i + from)
}

pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `source` property of a regular expression.
pub fn regex_source(s: &str) -> String {
    if s.is_empty() {
        return "(?:)".into();
    }
    let mut out = String::with_capacity(s.len());
    let (mut escaped, mut in_class) = (false, false);
    for c in s.chars() {
        let terminator = match c {
            '\n' => "n",
            '\r' => "r",
            '\u{2028}' => "u2028",
            '\u{2029}' => "u2029",
            _ => "",
        };
        if !terminator.is_empty() {
            if !escaped {
                out.push('\\');
            }
            out.push_str(terminator);
            escaped = false;
            continue;
        }
        if escaped {
            escaped = false;
        } else {
            match c {
                '\\' => escaped = true,
                '[' => in_class = true,
                ']' => in_class = false,
                '/' if !in_class => out.push('\\'),
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// Content of a string in the form `/.../`, which can't be empty.
pub fn regex_literal_body(s: &str) -> Option<&str> {
    s.strip_prefix('/')?.strip_suffix('/').filter(|s| !s.is_empty())
}

/// Same as above, with an optional `i` flag.
pub fn regex_literal(s: &str) -> Option<(&str, &str)> {
    match s.strip_suffix('i').and_then(regex_literal_body) {
        Some(body) => Some((body, "i")),
        None => regex_literal_body(s).map(|body| (body, "")),
    }
}

/// Convert byte offsets to UTF-16 offsets. Offsets must be in range.
pub struct Utf16Offsets(Option<Vec<u32>>);

impl Utf16Offsets {
    pub fn new(s: &str) -> Self {
        if s.is_ascii() {
            return Self(None);
        }
        let mut map = vec![0; s.len() + 1];
        let mut offset = 0;
        for (i, c) in s.char_indices() {
            map[i..i + c.len_utf8()].fill(offset);
            offset += c.len_utf16() as u32;
        }
        map[s.len()] = offset;
        Self(Some(map))
    }

    pub fn get(&self, offset: u32) -> u32 {
        self.0.as_ref().map_or(offset, |map| map[offset as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_sources() {
        assert_eq!(regex_source(r"a/b[/]\/"), r"a\/b[/]\/");
        assert_eq!(regex_source("a\\\nb"), "a\\nb");
        assert_eq!(regex_literal("/a/i"), Some(("a", "i")));
        assert_eq!(regex_literal("//"), None);
    }

    #[test]
    fn utf16_offsets() {
        let offsets = Utf16Offsets::new("é😀a");
        assert_eq!([0, 2, 6, 7].map(|i| offsets.get(i)), [0, 1, 3, 4]);
    }
}
