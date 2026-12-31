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

//! Filter units, the building blocks of filters. Units refer to each other by
//! index into the store.

use super::consts::*;
use super::header::HeaderValue;
use super::log::{percent_decode, requote, LogBuilder};
use super::request::{Request, Target};
use crate::biditrie::{BidiMatch, BidiTrieContainer, EXTRA_NONE};
use crate::hntrie::{HnTrieContainer, TrieRef};
use crate::regex::{self, LazyRegex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

pub(super) type UnitId = u32;

const LONG_PATTERN: usize = 60;

#[derive(Serialize, Deserialize)]
pub(super) struct DomainSet {
    target: Target,
    miss: bool,
    denyallow: bool,
    hostnames: String,
    /// 0b01: has hostnames, 0b10: has entities
    which: u32,
    /// Created on demand, 0 if not yet done
    trie: Cell<TrieRef>,
    /// Serial of the last hostname, and whether it was found in the trie
    #[serde(skip)]
    last: Cell<(u32, bool)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Scheme {
    Any,
    Http,
    Https,
}

impl Scheme {
    fn prefix(self) -> &'static str {
        match self {
            Self::Any => "",
            Self::Http => "http://",
            Self::Https => "https://",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum Unit {
    Any,
    Important,
    Plain { offset: u32, len: u32, token: u32 },
    PlainLong { pattern: String, token: u32 },
    Generic { pattern: String, anchor: u32, #[serde(skip)] re: LazyRegex },
    Regex { pattern: String, match_case: bool, #[serde(skip)] re: LazyRegex },
    AnchorHnLeft,
    AnchorHn,
    AnchorLeft,
    AnchorRight,
    TrailingSeparator,
    Method { yes: u32, no: u32 },
    NotType(u32),
    Domain { target: Target, entity: bool, miss: bool, hostname: String },
    DomainSet(Box<DomainSet>),
    DomainRegex { target: Target, miss: bool, pattern: String, #[serde(skip)] re: LazyRegex },
    Modifier { action: u32, kind: ModifierType, value: String },
    /// At least one must match
    HitAny(Vec<UnitId>),
    /// All must match, in order
    All(Vec<UnitId>),
    HostnameDict(TrieRef),
    JustOrigin { scheme: Scheme, trie: TrieRef, which: u32 },
    PlainTrie { root: u32, #[serde(skip)] last: Cell<Option<BidiMatch>> },
    LongSet { entries: Vec<(i32, UnitId)>, tokens: Vec<u32>, #[serde(skip)] last: Cell<UnitId> },
    /// The most recently added unit is matched first
    Bucket { units: Vec<UnitId>, #[serde(skip)] last: Cell<UnitId> },
    BucketIfOrigin { bucket: UnitId, test: UnitId },
    BucketIfRegex { bucket: UnitId, pattern: String, #[serde(skip)] re: LazyRegex },
    StrictParty { third: bool },
    Header { response: bool, option: String, parsed: Option<HeaderValue>, #[serde(skip)] re: LazyRegex },
    IpAddress { pattern: String, #[serde(skip)] re: LazyRegex },
    Message(String),
}

/// Registers, valid until the next evaluation.
#[derive(Default)]
pub(super) struct State {
    pub token: usize,
    pub left: usize,
    pub right: usize,
    pub important: bool,
}

pub(super) struct Store {
    pub units: Vec<Unit>,
    dest: RefCell<HnTrieContainer>,
    orig: RefCell<HnTrieContainer>,
    bidi: BidiTrieContainer,
    /// Linked lists of units sharing the same pattern in a trie
    sequences: Vec<(UnitId, u32)>,
    shared: HashMap<String, UnitId>,
    pub compile_regex: regex::Compiler,
    pub domain_of: Box<dyn Fn(&str) -> String>,
}

/// The parts of a store which need to be saved.
pub(super) type Snapshot = (Vec<Unit>, RefCell<HnTrieContainer>, RefCell<HnTrieContainer>, BidiTrieContainer, Vec<(UnitId, u32)>);

pub(super) struct Found {
    pub modifier: UnitId,
    pub reported: UnitId,
}

impl Store {
    pub fn new(compile_regex: regex::Compiler, domain_of: Box<dyn Fn(&str) -> String>) -> Self {
        Self {
            // Index 0 means "no unit"
            units: vec![Unit::Any],
            dest: RefCell::default(),
            orig: RefCell::default(),
            bidi: BidiTrieContainer::default(),
            sequences: vec![(0, 0); 2],
            shared: HashMap::new(),
            compile_regex,
            domain_of,
        }
    }

    pub fn reset(&mut self) {
        self.units.truncate(1);
        self.dest.get_mut().reset();
        self.orig.get_mut().reset();
        self.bidi.reset();
        self.sequences.truncate(2);
        self.shared.clear();
    }

    pub fn save(&self) -> impl Serialize + '_ {
        (&self.units, &self.dest, &self.orig, &self.bidi, &self.sequences)
    }

    pub fn restore(&mut self, snapshot: Snapshot) {
        (self.units, self.dest, self.orig, self.bidi, self.sequences) = snapshot;
    }

    pub fn forget_shared(&mut self) {
        self.shared = HashMap::new();
    }

    pub fn push(&mut self, unit: Unit) -> UnitId {
        self.units.push(unit);
        self.units.len() as UnitId - 1
    }

    fn unit(&self, id: UnitId) -> &Unit {
        &self.units[id as usize]
    }

    pub fn new_hostname_dict(&mut self) -> UnitId {
        let trie = self.dest.get_mut().create_trie();
        self.push(Unit::HostnameDict(trie))
    }

    pub fn new_just_origin(&mut self, scheme: Scheme) -> UnitId {
        let trie = self.orig.get_mut().create_trie();
        self.push(Unit::JustOrigin { scheme, trie, which: 0 })
    }

    pub fn add_hostname(&mut self, id: UnitId, hostname: &str) {
        match &mut self.units[id as usize] {
            Unit::HostnameDict(trie) => {
                self.dest.get_mut().add(*trie, hostname);
            }
            Unit::JustOrigin { trie, which, .. } => {
                self.orig.get_mut().add(*trie, hostname);
                *which |= if hostname.ends_with('*') { 0b10 } else { 0b01 };
            }
            _ => {}
        }
    }

    pub fn new_bucket(&mut self, units: Vec<UnitId>) -> UnitId {
        self.push(Unit::Bucket { units, last: Cell::new(0) })
    }

    /// Create a unit from its compiled form, `None` if malformed. Units which
    /// are never modified afterward are shared.
    pub fn instantiate(&mut self, args: &Value) -> Option<UnitId> {
        let fid = args.get(0)?.as_u64()?;
        if matches!(fid, 41 | 42) {
            let units = args.get(1)?.as_array()?;
            let units = units.iter().map(|u| self.instantiate(u)).collect::<Option<Vec<_>>>()?;
            return Some(self.push(if fid == 41 { Unit::HitAny(units) } else { Unit::All(units) }));
        }
        let key = args.to_string();
        if let Some(&id) = self.shared.get(&key) {
            return Some(id);
        }
        let text = |i: usize| args.get(i).and_then(Value::as_str);
        let number = |i: usize| args.get(i).and_then(Value::as_i64).map(|n| n as u32);
        let re = LazyRegex::default;
        let unit = match fid {
            0 => Unit::Any,
            1 => Unit::Important,
            2..=4 => {
                let s = text(1)?;
                Unit::Plain { offset: self.bidi.store(s), len: s.len() as u32, token: number(2)? }
            }
            5 => Unit::Generic { pattern: text(1)?.into(), anchor: number(2)?, re: re() },
            6 => Unit::AnchorHnLeft,
            7 => Unit::AnchorHn,
            8 => Unit::AnchorLeft,
            9 => Unit::AnchorRight,
            10 => Unit::TrailingSeparator,
            11 => Unit::Regex { pattern: text(1)?.into(), match_case: number(2)? != 0, re: re() },
            12 => Unit::Method { yes: number(1)?, no: number(2)? },
            13 => Unit::NotType(number(1)?),
            14..=37 => {
                let target = [Target::From, Target::To, Target::Top][(fid as usize - 14) / 8];
                let miss = fid % 2 != 0;
                match (fid - 14) % 8 {
                    0..=3 => Unit::Domain {
                        target,
                        entity: (fid - 14) % 8 > 1,
                        miss,
                        hostname: text(1)?.into(),
                    },
                    4 | 5 => Unit::domain_set(target, miss, text(1)?.into(), number(2)?),
                    _ => Unit::DomainRegex { target, miss, pattern: text(1)?.into(), re: re() },
                }
            }
            38 => {
                let mut unit = Unit::domain_set(Target::To, true, text(1)?.into(), number(2)?);
                if let Unit::DomainSet(set) = &mut unit {
                    set.denyallow = true;
                }
                unit
            }
            39 => Unit::Modifier {
                action: number(1)?,
                kind: ModifierType::from_id(number(2)?)?,
                value: text(3)?.into(),
            },
            52 => Unit::StrictParty { third: number(1)? != 0 },
            53 | 54 => Unit::Header {
                response: fid == 53,
                option: text(1)?.into(),
                parsed: HeaderValue::parse(text(1)?),
                re: re(),
            },
            55 => Unit::IpAddress { pattern: text(1)?.into(), re: re() },
            56 => Unit::Message(percent_decode(text(1)?)),
            57 => Unit::PlainLong { pattern: text(1)?.into(), token: number(2)? },
            _ => return None,
        };
        let id = self.push(unit);
        self.shared.insert(key, id);
        Some(id)
    }

    fn check_sequence(&self, mut i: u32, l: usize, r: usize, rq: &Request, st: &mut State) -> Option<UnitId> {
        while i != 0 {
            let (unit, next) = self.sequences[i as usize];
            (st.left, st.right) = (l, r);
            if self.matches(unit, rq, st) {
                return Some(unit);
            }
            i = next;
        }
        None
    }

    fn starts_with(&self, rq: &Request, st: &mut State, offset: u32, len: u32, token: u32) -> bool {
        let Some(left) = st.token.checked_sub(token as usize) else {
            return false;
        };
        let right = left + len as usize;
        if rq.haystack().get(left..right) != Some(self.bidi.bytes(offset, len)) {
            return false;
        }
        (st.left, st.right) = (left, right);
        true
    }

    fn trie_match(&self, trie: TrieRef, which: u32, target: Target, rq: &Request) -> Option<(bool, usize)> {
        let container = if target == Target::To { &self.dest } else { &self.orig }.borrow();
        let host = rq.host(target);
        let by_name = || container.matches(trie, &host.name).map(|i| (false, i));
        let by_entity = || container.matches(trie, host.entity(&self.domain_of)).map(|i| (true, i));
        let found = if which & 0b01 != 0 { by_name() } else { None };
        found.or_else(|| if which & 0b10 != 0 { by_entity() } else { None })
    }

    fn matches_domain_set(&self, set: &DomainSet, rq: &Request) -> bool {
        let serial = rq.host(set.target).serial;
        if set.last.get().0 != serial {
            if set.trie.get() == 0 {
                let container = if set.target == Target::To { &self.dest } else { &self.orig };
                set.trie.set(container.borrow_mut().create_trie_from(set.hostnames.split('|')));
            }
            let hit = self.trie_match(set.trie.get(), set.which, set.target, rq).is_some();
            set.last.set((serial, hit));
        }
        set.last.get().1
    }

    pub fn matches(&self, id: UnitId, rq: &Request, st: &mut State) -> bool {
        match self.unit(id) {
            Unit::Any | Unit::Modifier { .. } | Unit::Message(_) => true,
            Unit::Important => {
                st.important = true;
                true
            }
            Unit::Plain { offset, len, token } => self.starts_with(rq, st, *offset, *len, *token),
            Unit::PlainLong { pattern, token } => {
                let Some(left) = st.token.checked_sub(*token as usize) else {
                    return false;
                };
                if !rq.url.as_bytes()[left.min(rq.url.len())..].starts_with(pattern.as_bytes()) {
                    return false;
                }
                (st.left, st.right) = (left, left + pattern.len());
                true
            }
            Unit::Generic { pattern, anchor, re } => re.test(self.compile_regex, "", &rq.url, || {
                regex::from_generic_pattern(pattern, *anchor)
            }),
            Unit::Regex { pattern, match_case, re } => {
                re.test(self.compile_regex, if *match_case { "" } else { "i" }, &rq.url_raw, || pattern.clone())
            }
            Unit::AnchorHnLeft => is_hostname_anchored(rq, st),
            Unit::AnchorHn => {
                is_hostname_anchored(rq, st) && rq.host_range.is_some_and(|(_, end)| end == st.right)
            }
            Unit::AnchorLeft => st.left == 0,
            Unit::AnchorRight => st.right == rq.url.len(),
            Unit::TrailingSeparator => {
                if st.right == rq.url.len() {
                    return true;
                }
                let separator = rq.haystack().get(st.right).is_some_and(|&b| {
                    b.is_ascii() && !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'%' | b'.' | b'-')
                });
                st.right += usize::from(separator);
                separator
            }
            Unit::Method { yes, no } => {
                rq.method != 0 && (rq.method & yes != 0 || *no != 0 && rq.method & no == 0)
            }
            Unit::NotType(bits) => rq.type_value != 0 && bits >> (rq.type_value - 1) & 1 == 0,
            Unit::Domain { target, entity, miss, hostname } => {
                let host = rq.host(*target);
                let name = if *entity { host.entity(&self.domain_of) } else { &host.name };
                let hit = name
                    .strip_suffix(hostname.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
                hit != *miss
            }
            Unit::DomainSet(set) => self.matches_domain_set(set, rq) != set.miss,
            Unit::DomainRegex { target, miss, pattern, re } => {
                let source = || pattern.get(1..pattern.len() - 1).unwrap_or_default().to_owned();
                re.test(self.compile_regex, "", &rq.host(*target).name, source) != *miss
            }
            Unit::HitAny(units) => units.iter().any(|&u| self.matches(u, rq, st)),
            Unit::All(units) => units.iter().all(|&u| self.matches(u, rq, st)),
            Unit::HostnameDict(trie) => self.dest.borrow().matches(*trie, &rq.to.name).is_some(),
            Unit::JustOrigin { scheme, trie, which } => {
                rq.url.starts_with(scheme.prefix()) && self.trie_match(*trie, *which, Target::From, rq).is_some()
            }
            Unit::PlainTrie { root, last } => {
                let found = self.bidi.matches(*root, rq.haystack(), st.token, &mut |l, r, i| {
                    self.check_sequence(i, l, r, rq, st)
                });
                if found.is_some() {
                    last.set(found);
                }
                found.is_some()
            }
            Unit::LongSet { entries, tokens, last } => {
                let found = tokens.iter().find_map(|&token| {
                    let left = st.token.checked_sub(token as usize)?;
                    let hash = hash_long(rq.url.as_bytes().get(left..left + LONG_PATTERN)?);
                    let first = entries.partition_point(|e| e.0 < hash);
                    let same = entries[first..].iter().take_while(|e| e.0 == hash);
                    same.map(|e| e.1).find(|&u| self.matches(u, rq, st))
                });
                if let Some(unit) = found {
                    last.set(unit);
                }
                found.is_some()
            }
            Unit::Bucket { units, last } => {
                let found = units.iter().rev().copied().find(|&u| self.matches(u, rq, st));
                if let Some(unit) = found {
                    last.set(unit);
                }
                found.is_some()
            }
            Unit::BucketIfOrigin { bucket, test } => {
                self.matches(*test, rq, st) && self.matches(*bucket, rq, st)
            }
            Unit::BucketIfRegex { bucket, pattern, re } => {
                re.test(self.compile_regex, "i", &rq.url_raw, || pattern.clone())
                    && self.matches(*bucket, rq, st)
            }
            Unit::StrictParty { third } => (rq.to.name == rq.from.name) != *third,
            Unit::Header { parsed, re, .. } => {
                let Some(parsed) = parsed else {
                    return false;
                };
                match rq.header(&parsed.name) {
                    None => parsed.not,
                    Some(_) if parsed.value.is_empty() => true,
                    Some(value) => {
                        let flags = if parsed.ignore_case { "i" } else { "" };
                        re.test(self.compile_regex, flags, value, || parsed.pattern.clone()) != parsed.not
                    }
                }
            }
            Unit::IpAddress { pattern, re } => self.matches_ip(pattern, re, &rq.ip_address),
        }
    }

    fn matches_ip(&self, pattern: &str, re: &LazyRegex, address: &str) -> bool {
        if address.is_empty() {
            return false;
        }
        match pattern {
            "lan" => is_lan(address),
            "loopback" => matches!(address, "127.0.0.1" | "::1"),
            _ => {
                let inner = pattern.strip_prefix('/').and_then(|s| s.strip_suffix('/'));
                if let Some(inner) = inner {
                    re.test(self.compile_regex, "m", address, || inner.to_owned())
                } else if let Some(prefix) = pattern.strip_suffix('*') {
                    address.lines().any(|s| s.starts_with(prefix))
                } else {
                    address.lines().any(|s| s == pattern)
                }
            }
        }
    }

    /// Collect the matching modifiers of a given type.
    pub fn fetch_modifiers(
        &self,
        id: UnitId,
        reported: UnitId,
        kind: ModifierType,
        rq: &Request,
        st: &mut State,
        out: &mut Vec<Found>,
    ) {
        let is_kind = |u: UnitId| matches!(self.unit(u), Unit::Modifier { kind: k, .. } if *k == kind);
        match self.unit(id) {
            Unit::Modifier { .. } if is_kind(id) => out.push(Found { modifier: id, reported }),
            // The modifier is always the first unit
            Unit::All(units) if is_kind(units[0]) => {
                if self.matches(id, rq, st) {
                    out.push(Found { modifier: units[0], reported });
                }
            }
            Unit::Bucket { units, .. } => {
                for &unit in units.iter().rev() {
                    self.fetch_modifiers(unit, unit, kind, rq, st, out);
                }
            }
            Unit::BucketIfOrigin { bucket, test } => {
                if self.matches(*test, rq, st) {
                    self.fetch_modifiers(*bucket, reported, kind, rq, st, out);
                }
            }
            Unit::BucketIfRegex { bucket, pattern, re }
                if re.test(self.compile_regex, "i", &rq.url_raw, || pattern.clone()) =>
            {
                self.fetch_modifiers(*bucket, reported, kind, rq, st, out);
            }
            _ => {}
        }
    }

    fn first(&self, id: UnitId) -> &Unit {
        match self.unit(id) {
            Unit::All(units) => self.unit(units[0]),
            unit => unit,
        }
    }

    /// Optimize a bucket, and return the unit which should replace it.
    pub fn optimize_bucket(&mut self, id: UnitId, patterns: bool) -> UnitId {
        let Unit::Bucket { units, .. } = &mut self.units[id as usize] else {
            return id;
        };
        let mut units = std::mem::take(units);
        units.reverse();
        type Step = fn(&mut Store, &mut Vec<UnitId>) -> Option<UnitId>;
        let steps: &[Step] = if patterns {
            &[Self::optimize_patterns, Self::optimize_long_patterns]
        } else {
            &[Self::optimize_origins, Self::optimize_regexes]
        };
        for step in steps {
            if let Some(new) = step(self, &mut units) {
                if units.is_empty() {
                    return new;
                }
                units.insert(0, new);
            }
        }
        units.reverse();
        if let Unit::Bucket { units: slot, .. } = &mut self.units[id as usize] {
            *slot = units;
        }
        id
    }

    fn extract(&self, units: &mut Vec<UnitId>, min: usize, test: impl Fn(&Self, UnitId) -> bool) -> Option<Vec<UnitId>> {
        if units.len() < min || units.iter().filter(|&&u| test(self, u)).count() < min {
            return None;
        }
        let (yes, no) = units.iter().partition(|&&u| test(self, u));
        *units = no;
        Some(yes)
    }

    fn optimize_patterns(&mut self, units: &mut Vec<UnitId>) -> Option<UnitId> {
        let plain = self.extract(units, 3, |s, u| matches!(s.first(u), Unit::Plain { len, .. } if *len <= 255))?;
        let root = self.bidi.create_trie();
        for id in plain {
            let Unit::Plain { offset, len, token } = *self.first(id) else {
                continue;
            };
            let conditions = match &mut self.units[id as usize] {
                Unit::All(units) => {
                    units.remove(0);
                    Some(if units.len() == 1 { units[0] } else { id })
                }
                _ => None,
            };
            let boundary = self.bidi.add(root, offset, len, token);
            // Existing conditions are moot when there is a pattern without any
            let next = self.bidi.extra(boundary);
            if next == EXTRA_NONE {
                continue;
            }
            match conditions {
                None => self.bidi.set_extra(boundary, EXTRA_NONE),
                Some(unit) => {
                    self.sequences.push((unit, next));
                    self.bidi.set_extra(boundary, self.sequences.len() as u32 - 1);
                }
            }
        }
        Some(self.push(Unit::PlainTrie { root, last: Cell::new(None) }))
    }

    fn optimize_long_patterns(&mut self, units: &mut Vec<UnitId>) -> Option<UnitId> {
        let long = self.extract(units, 5, |s, u| matches!(s.first(u), Unit::PlainLong { .. }))?;
        let mut tokens = Vec::new();
        let mut entries = Vec::new();
        for id in long {
            if let Unit::PlainLong { pattern, token } = self.first(id) {
                entries.push((hash_long(&pattern.as_bytes()[..LONG_PATTERN]), id));
                if !tokens.contains(token) {
                    tokens.push(*token);
                }
            }
        }
        entries.sort_by_key(|e| e.0);
        Some(self.push(Unit::LongSet { entries, tokens, last: Cell::new(0) }))
    }

    fn origin_option(&self, id: UnitId) -> Option<&str> {
        match self.unit(id) {
            Unit::Domain { target: Target::From, miss: false, hostname, .. } => Some(hostname),
            Unit::DomainSet(set) if set.target == Target::From && !set.miss => Some(&set.hostnames),
            Unit::All(units) => units.iter().find_map(|&u| self.origin_option(u)),
            _ => None,
        }
    }

    fn optimize_origins(&mut self, units: &mut Vec<UnitId>) -> Option<UnitId> {
        let origins = self.extract(units, 5, |s, u| s.origin_option(u).is_some())?;
        let hostnames: Vec<&str> = origins.iter().filter_map(|&u| self.origin_option(u)).collect();
        let hostnames = hostnames.join("|");
        let test = self.push(Unit::domain_set(Target::From, false, hostnames, 0b11));
        let bucket = self.new_bucket(origins);
        Some(self.push(Unit::BucketIfOrigin { bucket, test }))
    }

    fn regex_source(&self, id: UnitId) -> Option<String> {
        match self.unit(id) {
            Unit::Generic { pattern, anchor, .. } => Some(regex::from_generic_pattern(pattern, *anchor)),
            Unit::Regex { pattern, .. } => Some(pattern.clone()),
            Unit::All(units) => units.iter().find_map(|&u| self.regex_source(u)),
            _ => None,
        }
    }

    fn optimize_regexes(&mut self, units: &mut Vec<UnitId>) -> Option<UnitId> {
        let regexes = self.extract(units, 5, |s, u| s.regex_source(u).is_some())?;
        let mut sources: Vec<String> = Vec::new();
        for source in regexes.iter().filter_map(|&u| self.regex_source(u)) {
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        let bucket = self.new_bucket(regexes);
        Some(self.push(Unit::BucketIfRegex { bucket, pattern: sources.join("|"), re: LazyRegex::default() }))
    }

    pub fn shrink_to_fit(&mut self) {
        self.dest.get_mut().shrink_to_fit();
        self.bidi.shrink_to_fit();
        self.units.shrink_to_fit();
        self.sequences.shrink_to_fit();
    }

    pub fn log(&self, id: UnitId, rq: &Request, out: &mut LogBuilder) {
        let plain = |s: &str, out: &mut LogBuilder| {
            out.pattern.push(s.to_owned());
            out.regex.push(regex::escape(s));
        };
        match self.unit(id) {
            Unit::Any => {
                out.pattern.push("*".into());
                out.regex.push("^".into());
            }
            Unit::Important => out.options.insert(0, "important".into()),
            Unit::Plain { offset, len, token } => {
                let s = String::from_utf8_lossy(self.bidi.bytes(*offset, *len));
                plain(&s, out);
                // Reflect the fact that a token must match as a whole
                let tail = s.get(*token as usize..).unwrap_or_default();
                if matches!(tail.len(), 1..=6) && tail.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'%') {
                    out.regex.push("(?![0-9A-Za-z%])".into());
                }
            }
            Unit::PlainLong { pattern, .. } => plain(pattern, out),
            Unit::Generic { pattern, anchor, .. } => {
                let prefix = match anchor {
                    a if a & 0b100 != 0 => "||",
                    a if a & 0b010 != 0 => "|",
                    _ => "",
                };
                let suffix = if anchor & 0b001 != 0 { "|" } else { "" };
                out.pattern = vec![format!("{prefix}{pattern}{suffix}")];
                out.regex = vec![regex::from_generic_pattern(pattern, anchor & !0b100)];
            }
            Unit::Regex { pattern, match_case, .. } => {
                out.pattern.push(format!("/{pattern}/"));
                out.regex.push(pattern.clone());
                out.is_regex = true;
                if *match_case {
                    out.options.push("match-case".into());
                }
            }
            Unit::AnchorHnLeft => out.pattern.insert(0, "||".into()),
            Unit::AnchorHn => {
                out.pattern.insert(0, "||".into());
                out.pattern.push("^".into());
                out.regex.push(format!("\\.?{}", regex::SEPARATOR));
            }
            Unit::AnchorLeft => {
                out.pattern.insert(0, "|".into());
                out.regex.insert(0, "^".into());
            }
            Unit::AnchorRight => {
                out.pattern.push("|".into());
                out.regex.push("$".into());
            }
            Unit::TrailingSeparator => {
                out.pattern.push("^".into());
                out.regex.push(regex::SEPARATOR.into());
            }
            Unit::Method { yes, no } => {
                let methods: Vec<String> = METHOD_NAMES
                    .iter()
                    .enumerate()
                    .filter_map(|(i, name)| match (yes >> i & 1, no >> i & 1) {
                        (1, _) => Some((*name).to_owned()),
                        (_, 1) => Some(format!("~{name}")),
                        _ => None,
                    })
                    .collect();
                out.options.push(format!("method={}", methods.join("|")));
            }
            Unit::NotType(bits) => {
                for (i, name) in TYPE_NAMES.iter().enumerate().skip(1) {
                    if bits >> (i - 1) & 1 != 0 {
                        out.options.push(format!("~{name}"));
                    }
                }
            }
            Unit::Domain { target, miss, hostname: s, .. }
            | Unit::DomainRegex { target, miss, pattern: s, .. } => {
                out.domains(*target).push(format!("{}{s}", if *miss { "~" } else { "" }));
            }
            Unit::DomainSet(set) if set.denyallow => out.denyallow.push(set.hostnames.clone()),
            Unit::DomainSet(set) => {
                let list = if set.miss { format!("~{}", set.hostnames.replace('|', "|~")) } else { set.hostnames.clone() };
                out.domains(set.target).push(list);
            }
            Unit::Modifier { kind, value, .. } => out.options.push(if value.is_empty() {
                kind.name().to_owned()
            } else {
                format!("{}={}", kind.name(), requote(value))
            }),
            Unit::HitAny(units) | Unit::All(units) => {
                for &unit in units {
                    self.log(unit, rq, out);
                }
            }
            Unit::HostnameDict(trie) => {
                let at = self.dest.borrow().matches(*trie, &rq.to.name).unwrap_or(0);
                let hostname = &rq.to.name[at..];
                out.pattern.push(format!("||{hostname}^"));
                out.regex.push(format!("{}\\.?{}", regex::escape(hostname), regex::SEPARATOR));
            }
            Unit::JustOrigin { scheme, trie, which } => {
                out.pattern.push(match scheme {
                    Scheme::Any => "*".into(),
                    _ => format!("|{}", scheme.prefix()),
                });
                out.regex.push(format!("^{}", scheme.prefix()));
                let hostname = match self.trie_match(*trie, *which, Target::From, rq) {
                    Some((false, at)) => &rq.from.name[at..],
                    Some((true, at)) => &rq.from.entity(&self.domain_of)[at..],
                    None => "",
                };
                out.from.push(hostname.to_owned());
            }
            Unit::PlainTrie { last, .. } => {
                if let Some(found) = last.get() {
                    plain(rq.url.get(found.left..found.right).unwrap_or_default(), out);
                    if let Some(unit) = found.unit {
                        self.log(unit, rq, out);
                    }
                }
            }
            Unit::LongSet { last, .. } | Unit::Bucket { last, .. } => self.log(last.get(), rq, out),
            Unit::BucketIfOrigin { bucket, .. } | Unit::BucketIfRegex { bucket, .. } => self.log(*bucket, rq, out),
            Unit::StrictParty { third } => {
                out.options.push(if *third { "strict3p" } else { "strict1p" }.into());
            }
            Unit::Header { response, option, .. } => {
                let name = if *response { "responseheader" } else { "requestheader" };
                let value = if option.is_empty() { String::new() } else { format!("={}", requote(option)) };
                out.options.push(format!("{name}{value}"));
            }
            Unit::IpAddress { pattern, .. } => out.options.push(format!("ipaddress={}", requote(pattern))),
            Unit::Message(reason) => {
                out.options.push(format!("reason={reason}"));
                out.reason = Some(reason.clone());
            }
        }
    }
}

impl Unit {
    fn domain_set(target: Target, miss: bool, hostnames: String, which: u32) -> Self {
        Self::DomainSet(Box::new(DomainSet {
            target,
            miss,
            denyallow: false,
            hostnames,
            which,
            trie: Cell::new(0),
            last: Cell::new((0, false)),
        }))
    }
}

impl LogBuilder {
    fn domains(&mut self, target: Target) -> &mut Vec<String> {
        match target {
            Target::From => &mut self.from,
            Target::To => &mut self.to,
            Target::Top => &mut self.top,
        }
    }
}

fn is_hostname_anchored(rq: &Request, st: &State) -> bool {
    rq.host_range.is_some_and(|(beg, end)| {
        st.left < end && (st.left == beg || st.left > beg && rq.url.as_bytes()[st.left - 1] == b'.')
    })
}

/// FNV-1a
fn hash_long(bytes: &[u8]) -> i32 {
    bytes.iter().fold(0x811C_9DC5_u32, |hash, &b| (hash ^ u32::from(b)).wrapping_mul(0x0100_0193)) as i32
}

/// <https://en.wikipedia.org/wiki/Reserved_IP_addresses>
fn is_lan(address: &str) -> bool {
    let word = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    match address.as_bytes()[0] {
        b'0' => address.starts_with("0."),
        b'1' => {
            if let Some(rest) = address.strip_prefix("172.") {
                let digits = &rest[..rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len())];
                return digits.parse().is_ok_and(|n: u32| (16..=31).contains(&n));
            }
            ["10.", "127.", "169.254.", "192.168."].iter().any(|s| address.starts_with(s))
        }
        b':' => {
            if matches!(address, "::" | "::1") {
                return true;
            }
            let Some((high, low)) = address.strip_prefix("::ffff:").and_then(|s| s.split_once(':')) else {
                return false;
            };
            let private = matches!(high, "a9fe" | "c0a8")
                || high.strip_prefix("7f").is_some_and(|s| word(s, 2))
                || high.strip_prefix('a').is_some_and(|s| word(s, 2));
            private && !low.is_empty() && word(low, low.len())
        }
        b'f' => address
            .strip_prefix("fc")
            .or_else(|| address.strip_prefix("fd"))
            .and_then(|s| s.split_once(':'))
            .is_some_and(|(s, _)| word(s, 2)),
        _ => false,
    }
}
