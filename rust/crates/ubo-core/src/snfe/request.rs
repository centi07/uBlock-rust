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

//! Everything filters can be matched against.

use super::consts::*;
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;

/// Only this many bytes are looked at when searching for patterns.
pub const HAYSTACK_MAX: usize = 8192;

#[derive(Clone, Copy, Debug, Default)]
pub struct RequestDetails<'a> {
    pub url: &'a str,
    pub hostname: &'a str,
    pub doc_hostname: &'a str,
    pub top_hostname: &'a str,
    pub ip_address: &'a str,
    /// `None` if unknown.
    pub type_value: Option<u32>,
    /// Bit of the request method, 0 if unknown.
    pub method: u32,
    pub third_party: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Target {
    From,
    To,
    Top,
}

/// A hostname and its lazily computed entity form.
#[derive(Default)]
pub(super) struct Host {
    pub name: String,
    /// Changes whenever the hostname does, for the benefit of caches.
    pub serial: u32,
    entity: OnceCell<String>,
}

impl Host {
    fn set(&mut self, name: &str) {
        if self.name != name {
            name.clone_into(&mut self.name);
            self.serial = self.serial.wrapping_add(1).max(1);
            self.entity.take();
        }
    }

    pub fn entity(&self, domain_of: &dyn Fn(&str) -> String) -> &str {
        self.entity.get_or_init(|| {
            let domain = domain_of(&self.name);
            let name = domain.find('.').and_then(|i| {
                let end = (self.name.len() + i).checked_sub(domain.len())?;
                self.name.get(..end)
            });
            name.map_or(String::new(), |name| format!("{name}.*"))
        })
    }
}

#[derive(Default)]
pub(super) struct Request {
    pub url_raw: String,
    /// Lowercase
    pub url: String,
    pub from: Host,
    pub to: Host,
    pub top: Host,
    pub ip_address: String,
    pub method: u32,
    pub type_value: u32,
    pub headers: Vec<(String, String)>,
    /// Bounds of the hostname in the URL
    pub host_range: Option<(usize, usize)>,
    tokens: Vec<(u32, u32)>,
    tokenized: bool,
}

impl Request {
    pub fn set(&mut self, details: &RequestDetails, type_value: u32) {
        if self.url_raw != details.url {
            details.url.clone_into(&mut self.url_raw);
            self.url = details.url.to_lowercase();
            self.tokenized = false;
        }
        self.from.set(details.doc_hostname);
        self.to.set(details.hostname);
        self.top.set(details.top_hostname);
        details.ip_address.clone_into(&mut self.ip_address);
        self.method = details.method;
        self.type_value = type_value;
        self.host_range = self
            .url
            .find(':')
            .filter(|&i| !details.hostname.is_empty() && self.url[i..].starts_with("://"))
            .map(|i| (i + 3, i + 3 + details.hostname.len()));
    }

    pub fn host(&self, target: Target) -> &Host {
        match target {
            Target::From => &self.from,
            Target::To => &self.to,
            Target::Top => &self.top,
        }
    }

    pub fn haystack(&self) -> &[u8] {
        &self.url.as_bytes()[..self.url.len().min(HAYSTACK_MAX)]
    }

    pub fn tokenize(&mut self, known: &KnownTokens) {
        if self.tokenized {
            return;
        }
        self.tokenized = true;
        let mut tokens = std::mem::take(&mut self.tokens);
        tokens.clear();
        let bytes = self.haystack();
        let mut i = 0;
        while i < bytes.len() {
            if token_char(bytes[i]) == 0 {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && token_char(bytes[i]) != 0 {
                i += 1;
            }
            let hash = hash_token(&bytes[start..i]);
            if known.contains(hash) {
                tokens.push((hash, start as u32));
            }
        }
        tokens.push((ANY_TOKEN, 0));
        if self.url.starts_with("https://") {
            tokens.push((ANY_HTTPS_TOKEN, 0));
        } else if self.url.starts_with("http://") {
            tokens.push((ANY_HTTP_TOKEN, 0));
        }
        tokens.push((NO_TOKEN, 0));
        self.tokens = tokens;
    }

    pub fn invalidate_tokens(&mut self) {
        self.tokenized = false;
    }

    /// Pairs of token hash and position.
    pub fn tokens(&self) -> &[(u32, u32)] {
        &self.tokens
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

const fn token_char(b: u8) -> u32 {
    match b {
        b'0'..=b'9' => (b - b'0') as u32 + 1,
        b'%' => 11,
        b'a'..=b'z' => (b - b'a') as u32 + 12,
        _ => 0,
    }
}

/// djb2 of the first characters of a token.
pub fn hash_token(token: &[u8]) -> u32 {
    let mut chars = token.iter().take(MAX_TOKEN_LENGTH).map(|&b| token_char(b));
    let first = chars.next().unwrap_or(0);
    chars.fold(first, |hash, v| (hash << 5).wrapping_add(hash) ^ v) & 0x0FFF_FFFF
}

/// Tokens used by at least one filter, with possible false positives.
#[derive(Serialize, Deserialize)]
pub struct KnownTokens(Vec<u64>);

impl Default for KnownTokens {
    fn default() -> Self {
        Self(vec![0; 1024])
    }
}

impl KnownTokens {
    pub fn add(&mut self, hash: u32) {
        self.0[(hash & 0xFFFF) as usize >> 6] |= 1 << (hash & 63);
    }

    fn contains(&self, hash: u32) -> bool {
        self.0[(hash & 0xFFFF) as usize >> 6] >> (hash & 63) & 1 != 0
    }
}
