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

//! Reconstruct the text of a filter from its compiled form.

use super::consts::*;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct LogData {
    /// 1: block, 2: allow
    pub result: u32,
    pub raw: String,
    pub regex: String,
    pub token_hash: u32,
    pub reason: Option<String>,
}

#[derive(Default)]
pub(super) struct LogBuilder {
    pub pattern: Vec<String>,
    pub regex: Vec<String>,
    pub options: Vec<String>,
    pub denyallow: Vec<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub top: Vec<String>,
    pub is_regex: bool,
    pub reason: Option<String>,
}

impl LogBuilder {
    pub fn finish(mut self, bits: u32, token_hash: u32) -> LogData {
        if bits & THIRD_PARTY != 0 {
            self.options.insert(0, "3p".into());
        } else if bits & FIRST_PARTY != 0 {
            self.options.insert(0, "1p".into());
        }
        let type_value = (bits & TYPE_MASK) >> TYPE_SHIFT;
        if type_value != 0 {
            let name = TYPE_NAMES.get(type_value as usize).copied().unwrap_or_default();
            self.options.insert(0, name.into());
        }
        let mut raw = String::new();
        if bits & ALLOW != 0 {
            raw.push_str("@@");
        }
        let pattern = self.pattern.concat();
        raw.push_str(&pattern);
        if !self.is_regex && pattern.starts_with('/') && pattern.ends_with('/') {
            raw.push('*');
        }
        for (name, values) in
            [("denyallow", &self.denyallow), ("from", &self.from), ("to", &self.to), ("top", &self.top)]
        {
            if !values.is_empty() {
                self.options.push(format!("{name}={}", values.join("|")));
            }
        }
        if !self.options.is_empty() {
            raw.push('$');
            raw.push_str(&self.options.join(","));
        }
        LogData {
            result: if bits & ALLOW == 0 { 1 } else { 2 },
            raw,
            regex: self.regex.concat(),
            token_hash,
            reason: self.reason,
        }
    }
}

/// Quote an option value if it could not be parsed back otherwise.
pub(super) fn requote(s: &str) -> String {
    let quoted = s.len() > 1 && ["\"", "'", "`"].iter().any(|q| s.starts_with(q) && s.ends_with(q));
    if !quoted && !s.starts_with('$') && !s.contains(',') {
        return s.to_owned();
    }
    match ['\'', '"', '`'].into_iter().find(|&q| !s.contains(q)) {
        Some(q) => format!("{q}{s}{q}"),
        None => format!("'{}'", s.replace('\'', "\\'")),
    }
}

pub(super) fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.as_bytes();
    while let [first, rest @ ..] = bytes {
        let decoded = (*first == b'%')
            .then(|| rest.get(..2).and_then(|h| std::str::from_utf8(h).ok()))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(decoded.unwrap_or(*first));
        bytes = if decoded.is_some() { &rest[2..] } else { rest };
    }
    String::from_utf8_lossy(&out).into_owned()
}
