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

//! Values of network filter options.

use crate::arglist::{ArglistParser, unescape_char};
use crate::js::{byte_at, regex_literal, slice, slice_from, trim};
use crate::jsonpath;
use crate::regex::{self, Compiler};

/// Name of the resource, without the priority or the `%` prefix.
pub fn redirect_token(value: &str) -> &str {
    let token = trim(value);
    let token = token.strip_prefix('%').unwrap_or(token);
    let without_digits = token.trim_end_matches(|c: char| c.is_ascii_digit());
    if without_digits.len() == token.len() {
        return token;
    }
    let without_sign = without_digits.strip_suffix('-').unwrap_or(without_digits);
    without_sign.strip_suffix(':').unwrap_or(token)
}

/// The integer after the name of the resource, 0 if there is none.
pub fn redirect_priority(value: &str) -> i64 {
    let value = trim(value);
    let end = value.strip_prefix('%').unwrap_or(value).strip_prefix(redirect_token(value));
    // Can only fail for lack of digits
    end.and_then(|s| s.strip_prefix(':')).map_or(0, |s| s.parse().unwrap_or(0))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HeaderValue {
    pub name: String,
    pub value: String,
    pub bad: bool,
    pub not: bool,
    pub is_regex: bool,
    pub regex: Option<(String, &'static str)>,
}

pub fn parse_header(value: &str, compiler: Compiler) -> HeaderValue {
    let value = trim(value);
    let (name, value) = value.split_once(':').unwrap_or((value, ""));
    let name = name.to_lowercase();
    let mut out = HeaderValue { bad: name.is_empty(), name, not: value.starts_with('~'), ..Default::default() };
    let value = value.strip_prefix('~').unwrap_or(value);
    out.value = value.to_owned();
    if value.is_empty() {
        return out;
    }
    if let Some((source, flags)) = regex_literal(value) {
        out.is_regex = true;
        out.bad |= compiler(source, flags).is_none();
        out.regex = Some((source.to_owned(), if flags.is_empty() { "" } else { "i" }));
        return out;
    }
    let mut source = String::new();
    let mut beg = 0;
    for (i, c) in value.match_indices(['*', '?']) {
        if i != 0 && byte_at(value, i - 1) == b'\\' {
            continue;
        }
        source.push_str(&regex::escape(&value[beg..i]));
        source.push_str(if c == "*" { ".*" } else { ".?" });
        beg = i + 1;
    }
    source.push_str(&regex::escape(&value[beg..]));
    out.regex = Some((source, "i"));
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct ReplaceByRegex<'a> {
    pub pattern: String,
    pub replacement: String,
    pub flags: &'a str,
}

/// Value in the form `/pattern/replacement/flags`.
///
/// https://adguard.com/kb/general/ad-filtering/create-own-filters/#replace-modifier
pub fn parse_replace_by_regex(s: &str) -> Option<ReplaceByRegex<'_>> {
    if !s.starts_with('/') {
        return None;
    }
    let mut parser = ArglistParser::new('/');
    let mut next = |beg| {
        parser.next_arg(s, beg);
        let mut arg = slice(s, parser.arg_beg, parser.arg_end).to_owned();
        if parser.transform {
            arg = parser.normalize_arg(&arg);
        }
        let arg = unescape_char(&unescape_char(&arg, '$'), ',');
        (arg, parser.separator_beg, parser.separator_end)
    };
    let (pattern, _, end) = next(1);
    let (replacement, beg, end) = next(end);
    (beg != end).then(|| ReplaceByRegex { pattern, replacement, flags: slice_from(s, end) })
}

/// The pattern can be empty only if allowed to.
pub fn is_valid_replace_by_regex(s: &str, compiler: Compiler, allow_empty: bool) -> bool {
    parse_replace_by_regex(s).is_some_and(|parsed| match parsed.pattern.as_str() {
        "" => allow_empty,
        pattern => compiler(pattern, parsed.flags).is_some(),
    })
}

/// Name of the parameter in a `removeparam=` option, empty for all of them.
/// `None` if this is not about a specific parameter.
pub fn plain_param_name(value: &str) -> Option<&str> {
    let name = trim(value);
    let is_plain = !name.starts_with('~') && !name.contains('|') && regex_literal(name).is_none();
    is_plain.then_some(name)
}

pub fn is_valid_replace(s: &str, compiler: Compiler) -> bool {
    if s.starts_with('/') {
        return is_valid_replace_by_regex(s, compiler, false);
    }
    match s.split_once(':') {
        Some(("json" | "jsonl", query)) => jsonpath::is_valid(query, compiler),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_tokens() {
        assert_eq!(redirect_token(" noop.js:-10 "), "noop.js");
        assert_eq!(redirect_token("%a:b:1"), "a:b");
        assert_eq!(redirect_token("noop-1"), "noop-1");
        assert_eq!([" noop.js:-10 ", "%a:b:1", "noop-1", "a:"].map(redirect_priority), [-10, 1, 0, 0]);
    }

    #[test]
    fn headers() {
        let compiler: Compiler = |_, _| None;
        let header = parse_header("Via:~a*.b", compiler);
        assert_eq!((header.name.as_str(), header.not, header.bad), ("via", true, false));
        assert_eq!(header.regex, Some(("a.*\\.b".into(), "i")));
        assert!(parse_header("via:/(/", compiler).bad);
    }
}
