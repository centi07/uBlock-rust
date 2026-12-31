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

//! Compiler for network filters. The output is what the engine is fed with.

use super::consts::*;
use super::request::hash_token;
use crate::js::{byte_at, encode_uri_component, regex_literal};
use crate::regex_analyzer::tokenizable_string;
use crate::sfp::nodes::*;
use crate::sfp::{Ast, Parser, values};
use serde_json::{Value, json};

/// Tokens which are too common to be of any use, along with the number of
/// times these occur in the 200K+ URLs used in the original benchmark.
const BAD_TOKENS: [(&str, u32); 100] = [
    ("01", 2016), ("02", 3438), ("11", 1566), ("12", 1914), ("2018", 1697), ("2019", 3943),
    ("274", 1512), ("600", 1559), ("ac", 2509), ("ajax", 1463), ("amazon", 5440), ("api", 3382),
    ("app", 1556), ("assets", 10746), ("bridge3", 1501), ("cdn", 7568), ("co", 4783),
    ("com", 76987), ("common", 2205), ("content", 6900), ("core", 2601), ("crop", 1431),
    ("css", 19715), ("de", 13155), ("default", 1825), ("dist", 1599), ("embed", 1639), ("en", 5146),
    ("eu", 3322), ("facebook", 5178), ("false", 1715), ("files", 2361), ("fonts", 6095),
    ("fr", 5199), ("gif", 3350), ("global", 1593), ("google", 3026), ("googleapis", 2860),
    ("gstatic", 2581), ("html", 4837), ("http", 5813), ("https", 123617), ("icon", 3048),
    ("icons", 2748), ("id", 2459), ("image", 5028), ("images", 31812), ("imasdk", 1501),
    ("img", 11109), ("jpg", 32221), ("jquery", 3531), ("js", 43620), ("json", 1572), ("logo", 3194),
    ("main", 1737), ("media", 4833), ("min", 7807), ("na", 1957), ("net", 15239), ("new", 1412),
    ("news", 1496), ("org", 3924), ("php", 3972), ("pl", 2262), ("player", 1634), ("plugins", 1526),
    ("png", 19140), ("prod", 3289), ("public", 2076), ("random", 1505), ("rsrc", 2387),
    ("ru", 5427), ("scripts", 1446), ("sites", 1505), ("ssl", 5735), ("static", 15724),
    ("styles", 1533), ("svg", 5976), ("themes", 3107), ("thumb", 1895), ("thumbs", 1485),
    ("ttf", 1470), ("tv", 2762), ("twitter", 1440), ("ui", 1841), ("uk", 2357), ("uploads", 2963),
    ("us", 2271), ("user", 1454), ("utag", 2466), ("v1", 3019), ("v2", 1954), ("v3", 2816),
    ("ver", 2448), ("web", 1853), ("width", 1494), ("woff", 1593), ("woff2", 3200), ("wp", 6444),
    ("www", 33129),
];

const fn type_bit(type_value: u32) -> u32 {
    1 << (type_value - 1)
}

const NETWORK_TYPES: u32 = (1 << OTHER_TYPE) - 1;
const POPUP: u32 = type_bit(12);
const DOCUMENT: u32 = type_bit(14);
const GENERICHIDE: u32 = type_bit(15);
const SPECIFICHIDE: u32 = type_bit(16);
const INLINE_FONT: u32 = type_bit(17);
const INLINE_SCRIPT: u32 = type_bit(18);
const UNSUPPORTED: u32 = type_bit(21);
const FRAME: u32 = type_bit(6);
const MEDIA: u32 = type_bit(8);
const ALL_TYPES: u32 = NETWORK_TYPES | POPUP | DOCUMENT | INLINE_FONT | INLINE_SCRIPT;

fn type_bit_from_option(kind: u32) -> Option<u32> {
    Some(match kind {
        NET_OPTION_NAME_CSS => type_bit(1),
        NET_OPTION_NAME_IMAGE => type_bit(2),
        NET_OPTION_NAME_OBJECT => type_bit(3),
        NET_OPTION_NAME_SCRIPT => type_bit(4),
        NET_OPTION_NAME_XHR => type_bit(5),
        NET_OPTION_NAME_FRAME => FRAME,
        NET_OPTION_NAME_FONT => type_bit(7),
        NET_OPTION_NAME_MEDIA => MEDIA,
        NET_OPTION_NAME_WEBSOCKET => type_bit(9),
        NET_OPTION_NAME_PING => type_bit(10),
        NET_OPTION_NAME_OTHER => type_bit(OTHER_TYPE),
        NET_OPTION_NAME_POPUP => POPUP,
        NET_OPTION_NAME_POPUNDER => type_bit(13),
        NET_OPTION_NAME_DOC => DOCUMENT,
        NET_OPTION_NAME_GHIDE => GENERICHIDE,
        NET_OPTION_NAME_SHIDE => SPECIFICHIDE,
        NET_OPTION_NAME_EHIDE => GENERICHIDE | SPECIFICHIDE,
        NET_OPTION_NAME_INLINEFONT => INLINE_FONT,
        NET_OPTION_NAME_INLINESCRIPT => INLINE_SCRIPT,
        NET_OPTION_NAME_CNAME => type_bit(19),
        NET_OPTION_NAME_GENERICBLOCK | NET_OPTION_NAME_WEBRTC => UNSUPPORTED,
        NET_OPTION_NAME_ALL => ALL_TYPES,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Good,
    Bad,
    RequestHeader,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    /// Valid, but there is no support for its options.
    Unsupported,
}

/// Lines to add to sections of a compiled list.
pub type Output = Vec<(Section, String)>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum PatternKind {
    Hostname,
    Generic,
    Regex,
    Other,
}

#[derive(Clone, Debug)]
struct Filter {
    action: u32,
    party: u32,
    /// See `regex::from_generic_pattern`.
    anchor: u32,
    pattern: String,
    pattern_kind: PatternKind,
    bad_filter: bool,
    important: bool,
    match_case: bool,
    modifier: Option<(ModifierType, String)>,
    /// Positive for 1st-party, negative for 3rd-party
    strict_party: i32,
    has_strict_party: bool,
    has_method: bool,
    methods: u32,
    not_methods: u32,
    types: u32,
    not_types: u32,
    from: Option<Vec<String>>,
    to: Option<Vec<String>>,
    top: Option<Vec<String>>,
    denyallow: Option<String>,
    ip_address: Option<String>,
    request_header: Option<String>,
    response_header: Option<String>,
    reason: Option<String>,
    token: u32,
    token_beg: usize,
}

/// Compile the filter last parsed. No block filter is created out of redirect
/// filters when the target is a DNR ruleset.
pub fn compile(parser: &Parser, to_dnr: bool) -> Result<Output, Error> {
    let mut filter = Filter::from_ast(&parser.ast)?;
    let section = if filter.bad_filter { Section::Bad } else { Section::Good };
    let mut lines = vec![];
    // Reminder: `redirect=` is a combination of a `redirect-rule` filter and
    // a block filter.
    if let Some((modifier @ ModifierType::Redirect, _)) = &mut filter.modifier {
        *modifier = ModifierType::RedirectRule;
        if !to_dnr {
            let mut block = Filter { modifier: None, ..filter.clone() };
            block.compile(parser, &mut lines);
        }
    }
    filter.compile(parser, &mut lines);
    let mut out: Output = lines.into_iter().map(|line| (section, line)).collect();
    if filter.request_header.is_some() && !filter.bad_filter && !parser.ast.is_exception() {
        out.push((Section::RequestHeader, json!(filter.pattern_hostname()).to_string()));
    }
    Ok(out)
}

impl Filter {
    fn from_ast(ast: &Ast) -> Result<Self, Error> {
        if ast.has_error() {
            return Err(Error::Invalid);
        }
        let mut anchor = 0;
        if ast.flags & AST_FLAG_NET_PATTERN_LEFT_HNANCHOR != 0 {
            anchor |= 0b100;
        } else if ast.flags & AST_FLAG_NET_PATTERN_LEFT_ANCHOR != 0 {
            anchor |= 0b010;
        }
        if ast.flags & AST_FLAG_NET_PATTERN_RIGHT_ANCHOR != 0 {
            anchor |= 0b001;
        }
        let mut filter = Self {
            action: if ast.is_exception() { ALLOW } else { BLOCK },
            party: 0,
            anchor,
            pattern: ast.network_pattern().to_owned(),
            pattern_kind: match ast.flavor {
                AST_TYPE_NETWORK_PATTERN_HOSTNAME => PatternKind::Hostname,
                AST_TYPE_NETWORK_PATTERN_GENERIC => PatternKind::Generic,
                AST_TYPE_NETWORK_PATTERN_REGEX => PatternKind::Regex,
                _ => PatternKind::Other,
            },
            bad_filter: false,
            important: false,
            match_case: false,
            modifier: None,
            strict_party: 0,
            has_strict_party: false,
            has_method: false,
            methods: 0,
            not_methods: 0,
            types: 0,
            not_types: 0,
            from: None,
            to: None,
            top: None,
            denyallow: None,
            ip_address: None,
            request_header: None,
            response_header: None,
            reason: None,
            token: NO_TOKEN,
            token_beg: 0,
        };
        for &kind in ast.node_types() {
            filter.add_option(ast, kind)?;
        }
        if filter.party == FIRST_PARTY | THIRD_PARTY {
            filter.party = 0;
        }
        // Negated network types? Toggle on all network type bits.
        // Negated non-network types can only toggle themselves.
        //
        // https://github.com/gorhill/uBlock/issues/2385
        //   Toggle on all network types if:
        //   - at least one network type is negated; or
        //   - no network type is present -- i.e. all network types are
        //     implicitly toggled on
        if filter.not_types != 0 && filter.types != 0 {
            filter.types &= !filter.not_types | NETWORK_TYPES;
        }
        // CSP/permissions options implicitly apply only to document/subdocument.
        if let Some((ModifierType::Csp | ModifierType::Permissions, _)) = filter.modifier
            && filter.types == 0
        {
            filter.types = DOCUMENT | FRAME;
        }
        // https://github.com/gorhill/uBlock/issues/2283
        //   Abort if type is only for unsupported types, otherwise toggle off
        //   `unsupported` bit.
        if filter.types & UNSUPPORTED != 0 {
            filter.types &= !UNSUPPORTED;
            if filter.types == 0 {
                return Err(Error::Unsupported);
            }
        }
        // Plain hostname? (from HOSTS file)
        if filter.pattern_kind == PatternKind::Hostname && !ast.has_options() {
            filter.anchor |= 0b100;
        } else if filter.pattern_kind != PatternKind::Regex && filter.pattern.len() > 1024 {
            return Err(Error::Unsupported);
        }
        Ok(filter)
    }

    fn add_option(&mut self, ast: &Ast, kind: u32) -> Result<(), Error> {
        let negated = ast.is_negated(kind);
        if let Some(bits) = type_bit_from_option(kind) {
            // The `all` option can't be negated.
            if negated && kind != NET_OPTION_NAME_ALL {
                self.not_types |= bits;
            } else {
                self.types |= bits;
            }
            return Ok(());
        }
        let value = || ast.option_value(kind).to_owned();
        match kind {
            NET_OPTION_NAME_1P => self.party |= if negated { THIRD_PARTY } else { FIRST_PARTY },
            NET_OPTION_NAME_3P => self.party |= if negated { FIRST_PARTY } else { THIRD_PARTY },
            NET_OPTION_NAME_STRICT1P => {
                self.strict_party = if self.strict_party == -1 { 0 } else { 1 };
                self.has_strict_party = true;
            }
            NET_OPTION_NAME_STRICT3P => {
                self.strict_party = if self.strict_party == 1 { 0 } else { -1 };
                self.has_strict_party = true;
            }
            NET_OPTION_NAME_BADFILTER => self.bad_filter = true,
            NET_OPTION_NAME_CSP => self.modifier = Some((ModifierType::Csp, value())),
            NET_OPTION_NAME_PERMISSIONS => self.set_modifier(ModifierType::Permissions, value())?,
            NET_OPTION_NAME_REDIRECTRULE => self.set_modifier(ModifierType::RedirectRule, value())?,
            NET_OPTION_NAME_REMOVEPARAM => self.set_modifier(ModifierType::RemoveParam, value())?,
            NET_OPTION_NAME_REPLACE => self.set_modifier(ModifierType::Replace, value())?,
            NET_OPTION_NAME_URLSKIP => self.set_modifier(ModifierType::UrlSkip, value())?,
            NET_OPTION_NAME_URLTRANSFORM => self.set_modifier(ModifierType::UriTransform, value())?,
            NET_OPTION_NAME_REDIRECT => self.set_redirect(value())?,
            NET_OPTION_NAME_EMPTY => self.set_redirect("empty".into())?,
            NET_OPTION_NAME_MP4 => {
                self.set_redirect("noopmp4-1s".into())?;
                self.types |= MEDIA;
            }
            NET_OPTION_NAME_DENYALLOW => self.denyallow = Some(domain_list(ast, kind)?.join("|")),
            NET_OPTION_NAME_FROM => self.from = Some(domain_list(ast, kind)?),
            NET_OPTION_NAME_TO => self.to = Some(domain_list(ast, kind)?),
            NET_OPTION_NAME_TOP => self.top = Some(domain_list(ast, kind)?),
            NET_OPTION_NAME_IPADDRESS => self.ip_address = Some(value()),
            NET_OPTION_NAME_REQUESTHEADER => self.request_header = Some(value()),
            NET_OPTION_NAME_RESPONSEHEADER => self.response_header = Some(value()),
            NET_OPTION_NAME_REASON => self.reason = Some(value()),
            NET_OPTION_NAME_METHOD => {
                self.has_method = true;
                self.set_methods(ast.option_value(kind));
            }
            NET_OPTION_NAME_IMPORTANT => {
                self.important = true;
                self.action = IMPORTANT;
            }
            NET_OPTION_NAME_MATCHCASE => self.match_case = true,
            _ => {}
        }
        Ok(())
    }

    fn set_modifier(&mut self, kind: ModifierType, value: String) -> Result<(), Error> {
        if self.modifier.is_some() {
            return Err(Error::Invalid);
        }
        self.modifier = Some((kind, value));
        Ok(())
    }

    /// An exception can't create a block filter.
    fn set_redirect(&mut self, resource: String) -> Result<(), Error> {
        let kind = if self.action == ALLOW { ModifierType::RedirectRule } else { ModifierType::Redirect };
        self.set_modifier(kind, resource)
    }

    fn set_methods(&mut self, value: &str) {
        // Either lowercase or uppercase
        let is_method = |s: &str, name: &str| s == name || s.to_ascii_uppercase() == name;
        let bit = |name: &str| METHOD_NAMES.iter().skip(1).position(|s| is_method(s, name)).map_or(0, |i| 2 << i);
        for name in value.split('|') {
            match name.strip_prefix('~') {
                Some(name) => self.not_methods |= bit(name),
                None => self.methods |= bit(name),
            }
        }
        self.methods &= !self.not_methods;
    }

    fn has_units(&self) -> bool {
        self.from.is_some() || self.has_units_besides_from()
    }

    fn has_units_besides_from(&self) -> bool {
        self.to.is_some()
            || self.top.is_some()
            || self.denyallow.is_some()
            || self.request_header.is_some()
            || self.response_header.is_some()
            || self.has_strict_party
            || self.modifier.is_some()
            || self.not_types != 0
            || self.important
            || self.has_method
            || self.ip_address.is_some()
            || self.reason.is_some()
    }

    /// Given a string, find a good token. Tokens which are too generic, i.e.
    /// very common with a high probability of ending up as a miss, are not
    /// good. Avoid if possible. This has a significant positive impact on
    /// performance.
    ///
    /// For pattern-less removeparam filters, try to derive a pattern from the
    /// removeparam value.
    fn find_token(&mut self) {
        if self.pattern_kind == PatternKind::Regex {
            self.find_token_in_regex(&self.pattern.clone());
            return;
        }
        if self.pattern != "*" {
            self.find_token_in_pattern(&self.pattern.clone());
            return;
        }
        let Some((ModifierType::RemoveParam, value)) = &self.modifier else {
            return;
        };
        let value = value.clone();
        if value == "*" || value.starts_with('~') {
            return;
        }
        // https://github.com/uBlockOrigin/uAssets/discussions/14683#discussioncomment-3559284
        //   If the removeparam value is a regex, unescape escaped commas
        if let Some((source, _)) = regex_literal(&value) {
            self.find_token_in_regex(&unescape_quantifier(source));
        } else if let Some(rest) = value.strip_prefix('|') {
            self.find_token_in_regex(&format!("\\b{rest}"));
        } else {
            self.find_token_in_pattern(&value.to_lowercase());
        }
    }

    /// Note: a one-char token is better than a documented bad token.
    fn find_token_in_pattern(&mut self, s: &str) {
        let mut best_badness = u32::MAX;
        for (beg, token) in tokens(s) {
            let badness = badness(token);
            let end = beg + token.len();
            let before_wildcard = token.len() < MAX_TOKEN_LENGTH && byte_at(s, end) == b'*';
            let after_wildcard = beg != 0 && byte_at(s, beg - 1) == b'*';
            if badness >= best_badness || after_wildcard || before_wildcard {
                continue;
            }
            self.token = hash_token(token.as_bytes());
            self.token_beg = beg;
            best_badness = badness;
            if badness == 0 {
                break;
            }
        }
    }

    /// https://github.com/gorhill/uBlock/issues/2781
    ///   For efficiency purpose, try to extract a token from a regex-based
    ///   filter.
    /// https://github.com/uBlockOrigin/uBlock-issues/issues/1145#issuecomment-657036902
    ///   Mind `\b` directives: `/\bads\b/` should result in token being `ads`,
    ///   not `bads`.
    fn find_token_in_regex(&mut self, source: &str) {
        let s = tokenizable_string(source);
        let mut best_badness = u32::MAX;
        for (beg, token) in tokens(&s) {
            let end = beg + token.len();
            if beg == 0 || byte_at(&s, beg - 1) == 1 {
                continue;
            }
            if token.len() < MAX_TOKEN_LENGTH && (end == s.len() || byte_at(&s, end) == 1) {
                continue;
            }
            let badness = badness(token);
            if badness < best_badness {
                self.token = hash_token(token.to_ascii_lowercase().as_bytes());
                best_badness = badness;
                if badness == 0 {
                    break;
                }
            }
        }
    }

    /// Whether the pattern matches any URL, or any URL with a given scheme.
    fn just_origin_token(&self) -> Option<u32> {
        let from = self.from.as_ref()?;
        let is_plain = !from.iter().any(|s| s.contains(['/', '~']));
        if !is_plain || self.pattern_kind == PatternKind::Regex || self.has_units_besides_from() {
            return None;
        }
        if self.pattern == "*" {
            return Some(ANY_TOKEN);
        }
        if self.anchor != 0b010 {
            return None;
        }
        match self.pattern.strip_suffix("//").unwrap_or(&self.pattern) {
            "http*:" => Some(ANY_TOKEN),
            "https:" => Some(ANY_HTTPS_TOKEN),
            "http:" => Some(ANY_HTTP_TOKEN),
            _ => None,
        }
    }

    /// Hostname the request must be made to, `*` if any. To be used once the
    /// filter is compiled, since generic patterns are no longer anchored then.
    fn pattern_hostname(&self) -> &str {
        if self.anchor & 0b100 == 0 {
            return "*";
        }
        let s = &self.pattern;
        let label = |pos: usize| {
            let is_valid = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';
            s.as_bytes()[pos..].iter().take_while(|b| is_valid(b)).count()
        };
        let mut end = label(0);
        while end != 0 && byte_at(s, end) == b'.' && label(end + 1) != 0 {
            end += 1 + label(end + 1);
        }
        if end != 0 && matches!(byte_at(s, end), 0 | b'/' | b'^') { &s[..end] } else { "*" }
    }

    fn compile(&mut self, parser: &Parser, out: &mut Vec<String>) {
        // Pure hostnames, use more efficient dictionary lookup
        if self.pattern_kind == PatternKind::Hostname && !self.has_units() {
            self.token = DOT_TOKEN;
            self.push(&json!(self.pattern), out);
            return;
        }
        self.find_token();
        // Special pattern/option cases:
        // - `*$domain=...`
        // - `|http://$domain=...`
        // - `|https://$domain=...`
        // The semantic of "just-origin" filters is that contrary to normal
        // filters, the original filter is split into as many filters as there
        // are entries in the `domain=` option.
        if let Some(token) = self.just_origin_token() {
            self.token = token;
            for hn in self.from.iter().flatten() {
                self.push(&json!(hn), out);
            }
            return;
        }
        let mut units = self.compile_units(parser);
        let data = if units.len() == 1 { units.remove(0) } else { json!([fid::COMPOSITE_ALL, units]) };
        self.push(&data, out);
        // The IP address might be known only once a response is received.
        if self.ip_address.is_some() && self.action & HEADERS == 0 {
            self.action |= HEADERS;
            self.push(&data, out);
        }
    }

    fn compile_units(&mut self, parser: &Parser) -> Vec<Value> {
        let mut units = vec![];
        let is_slow = self.compile_pattern(&mut units);
        // Anchor: must never appear before pattern unit
        if self.anchor & 0b100 != 0 {
            let is_hostname = self.pattern_kind == PatternKind::Hostname;
            units.push(json!([if is_hostname { fid::ANCHOR_HN } else { fid::ANCHOR_HN_LEFT }]));
        } else if self.anchor & 0b010 != 0 {
            units.push(json!([fid::ANCHOR_LEFT]));
        }
        if self.anchor & 0b001 != 0 {
            units.push(json!([fid::ANCHOR_RIGHT]));
        }
        if self.methods != 0 || self.not_methods != 0 {
            units.push(json!([fid::METHOD, self.methods, self.not_methods]));
        }
        if self.not_types != 0 {
            units.push(json!([fid::NOT_TYPE, self.not_types]));
        }
        if self.strict_party != 0 {
            units.push(json!([fid::STRICT_PARTY, u32::from(self.strict_party < 0)]));
        }
        for (list, base) in [(&self.from, fid::FROM), (&self.to, fid::TO), (&self.top, fid::TOP)] {
            if let Some(list) = list {
                compile_domains(list, base, is_slow, &mut units);
            }
        }
        if let Some(hostnames) = &self.denyallow {
            units.push(json!([fid::DENY_ALLOW, hostnames, 0b01]));
        }
        if let Some(expression) = &self.ip_address {
            units.push(json!([fid::IP_ADDRESS, expression]));
        }
        for (header, fid) in
            [(&self.request_header, fid::REQUEST_HEADERS), (&self.response_header, fid::RESPONSE_HEADERS)]
        {
            if let Some(header) = header {
                let parsed = values::parse_header(header, parser.host.compile_regex);
                let separator = if parsed.value.is_empty() { "" } else { ":" };
                units.push(json!([fid, format!("{}{separator}{}", parsed.name, parsed.value)]));
                self.action |= HEADERS;
            }
        }
        if let Some(reason) = &self.reason {
            units.push(json!([fid::MESSAGE, encode_uri_component(reason)]));
        }
        // IMPORTANT: must always appear at the end of the sequence, so as to
        // ensure this is taken into account only for matching filters.
        if self.important {
            units.push(json!([fid::IMPORTANT]));
        }
        // IMPORTANT: the modifier unit MUST always appear first in a sequence
        if let Some((kind, value)) = &self.modifier {
            units.insert(0, json!([fid::MODIFIER, self.action, *kind as u32, value]));
            self.action = self.action & !ACTION_MASK | kind.realm();
        }
        units
    }

    /// Returns whether the pattern should be tested after other conditions.
    fn compile_pattern(&mut self, units: &mut Vec<Value>) -> bool {
        if self.pattern_kind == PatternKind::Regex {
            units.push(json!([fid::REGEX, self.pattern, u32::from(self.match_case)]));
            return true;
        }
        if self.pattern == "*" {
            units.push(json!([fid::ANY]));
            return false;
        }
        let pattern = self.pattern.strip_suffix('^').unwrap_or(&self.pattern);
        if self.token == NO_TOKEN || pattern.contains(['*', '^']) {
            units.push(json!([fid::GENERIC, self.pattern, self.anchor]));
            self.anchor = 0;
            return true;
        }
        let fid = match self.token_beg {
            _ if pattern.len() >= 60 => fid::PLAIN_LONG,
            0 => fid::PLAIN,
            1 => fid::PLAIN1,
            _ => fid::PLAIN_X,
        };
        units.push(json!([fid, pattern, self.token_beg]));
        if pattern.len() != self.pattern.len() {
            units.push(json!([fid::TRAILING_SEPARATOR]));
        }
        false
    }

    /// One line per type.
    fn push(&self, data: &Value, out: &mut Vec<String>) {
        let data = data.to_string();
        let bits = self.action | self.party;
        let mut push = |type_value: u32| {
            out.push(format!("[{},{},{data}]", bits | type_value << TYPE_SHIFT, self.token));
        };
        let mut types = self.types;
        // If all network types are set, create a typeless filter. Excluded
        // network types are tested at match time, so we act as if they are set.
        if types & NETWORK_TYPES == NETWORK_TYPES {
            push(0);
            types &= !NETWORK_TYPES;
        } else if types == 0 {
            push(0);
        }
        (1..32).filter(|&value| types & type_bit(value) != 0).for_each(push);
    }
}

/// Filters with invalid or no entries are rejected.
fn domain_list(ast: &Ast, kind: u32) -> Result<Vec<String>, Error> {
    let mut out = vec![];
    for entry in ast.domains(kind) {
        if entry.bad {
            return Err(Error::Invalid);
        }
        out.push(format!("{}{}", if entry.not { "~" } else { "" }, entry.hn));
    }
    if out.iter().all(String::is_empty) { Err(Error::Invalid) } else { Ok(out) }
}

/// The optimal class is picked according to the content of the option. Slow
/// patterns must be tested last.
fn compile_domains(list: &[String], base: u32, is_slow: bool, units: &mut Vec<Value>) {
    let split = |negated: bool| {
        let (mut hostnames, mut entities, mut regexes) = (vec![], vec![], vec![]);
        for s in list {
            let (not, s) = match s.strip_prefix('~') {
                Some(rest) if !rest.is_empty() => (true, rest),
                _ => (false, s.as_str()),
            };
            if s.is_empty() || not != negated {
                continue;
            }
            if s.starts_with('/') {
                regexes.push(s);
            } else if s.ends_with(".*") {
                entities.push(s);
            } else {
                hostnames.push(s);
            }
        }
        let base = base + u32::from(negated);
        let mut set = vec![];
        let mut which = 0;
        for (names, bit) in [(&mut hostnames, 0b01), (&mut entities, 0b10)] {
            if names.len() > 1 {
                set.append(names);
                which |= bit;
            }
        }
        set.sort_unstable();
        let mut out = vec![];
        if !set.is_empty() {
            out.push(json!([base + fid::DOMAIN_SET, set.join("|"), which]));
        }
        out.extend(hostnames.iter().map(|s| json!([base, s])));
        out.extend(entities.iter().map(|s| json!([base + fid::DOMAIN_ENTITY, s])));
        out.extend(regexes.iter().map(|s| json!([base + fid::DOMAIN_REGEX, s])));
        out
    };
    let mut hits = split(false);
    if hits.len() > 1 {
        hits = vec![json!([fid::HIT_ANY, hits])];
    }
    let misses = split(true);
    let position = if is_slow { 0 } else { units.len() };
    units.splice(position..position, misses.into_iter().chain(hits));
}

/// Position and text of each token.
fn tokens(s: &str) -> impl Iterator<Item = (usize, &str)> {
    let is_token_char = |b: u8| b == b'%' || b.is_ascii_alphanumeric();
    let mut pos = 0;
    std::iter::from_fn(move || {
        let rest = s.as_bytes().get(pos..)?;
        let beg = pos + rest.iter().position(|&b| is_token_char(b))?;
        let len = s.as_bytes()[beg..].iter().take_while(|&&b| is_token_char(b)).count();
        pos = beg + len;
        Some((beg, &s[beg..pos]))
    })
}

fn badness(token: &str) -> u32 {
    if token.len() == 1 {
        return 1;
    }
    BAD_TOKENS.binary_search_by_key(&token, |e| e.0).map_or(0, |i| BAD_TOKENS[i].1)
}

/// Unescape the first comma which is escaped in a quantifier: `{1\,2}`.
fn unescape_quantifier(s: &str) -> String {
    for (pos, _) in s.match_indices("\\,") {
        if s[..pos].trim_end_matches(|c: char| c.is_ascii_digit()).ends_with('{') {
            return format!("{}{}", &s[..pos], &s[pos + 1..]);
        }
    }
    s.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sfp::{Host, ParserOptions};

    fn compile_line(line: &str) -> Result<Vec<String>, Error> {
        let options = ParserOptions { trusted_source: true, ..Default::default() };
        let mut parser = Parser::new(Host::permissive(), options);
        parser.parse(line);
        compile(&parser, false).map(|lines| lines.into_iter().map(|line| line.1).collect())
    }

    #[test]
    fn filters() {
        assert_eq!(compile_line("||example.com^").unwrap(), [r#"[0,268435456,"example.com"]"#]);
        assert_eq!(compile_line("*$script,from=b.com|a.com").unwrap().len(), 2);
        assert_eq!(compile_line("||example.com^$script=1"), Err(Error::Invalid));
        // A block filter and a redirect filter
        let lines = compile_line("||a.com/b$script,redirect=noop.js").unwrap();
        assert!(lines.len() == 2 && lines[1].contains(r#"[39,0,2,"noop.js"]"#));
    }

    #[test]
    fn domains() {
        let mut units = vec![json!([0])];
        let list = ["b.com", "a.com", "~c.a.com", "d.*"].map(String::from);
        compile_domains(&list, fid::FROM, false, &mut units);
        assert_eq!(json!(units).to_string(), r#"[[0],[15,"c.a.com"],[41,[[18,"a.com|b.com",1],[16,"d.*"]]]]"#);
    }
}
