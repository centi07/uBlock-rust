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

//! Static network filtering engine, see `src/js/static-net-filtering.js`.

mod apply;
pub mod compiler;
pub(crate) mod consts;
mod header;
mod log;
mod request;
mod unit;

pub use apply::Pruned;
pub use consts::{type_value, ModifierType, MAX_TOKEN_LENGTH, METHOD_NAMES};
pub use log::LogData;
pub use request::RequestDetails;

use crate::list::section;
use apply::ParamMatcher;
use consts::*;
use log::LogBuilder;
use request::{KnownTokens, Request};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher, RandomState};
use unit::{Scheme, Snapshot, State, Store, Unit, UnitId};

/// Token hashes and category bits need little mixing.
#[derive(Default)]
struct IntHasher(u64);

impl Hasher for IntHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u32(b.into());
        }
    }
    fn write_u32(&mut self, n: u32) {
        self.0 = (self.0 ^ u64::from(n)).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(26);
    }
}

type IntMap<V> = HashMap<u32, V, BuildHasherDefault<IntHasher>>;

/// Must be increased whenever the layout of any serialized type changes.
const SELFIE_VERSION: u32 = 1;
const SELFIE_HEADER: usize = 12;

fn checksum(bytes: &[u8]) -> u64 {
    let mix = |hash: u64, n: u64| (hash ^ n).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29);
    let (chunks, rest) = bytes.as_chunks::<8>();
    let hash = chunks.iter().fold(bytes.len() as u64, |hash, c| mix(hash, u64::from_le_bytes(*c)));
    rest.iter().fold(hash, |hash, &b| mix(hash, b.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Verdict {
    None = 0,
    Block = 1,
    Allow = 2,
}

/// A modifier filter which applies to the last evaluated request.
#[derive(Clone, Debug, PartialEq)]
pub struct Modifier {
    /// Stable for as long as the engine is not reset
    pub unit: u32,
    pub reported: u32,
    pub token_hash: u32,
    pub bits: u32,
    pub value: String,
}

impl Modifier {
    pub fn is_exception(&self) -> bool {
        self.bits & ALLOW != 0
    }
}

pub struct Engine {
    store: Store,
    /// Category bits => token hash => unit
    buckets: IntMap<IntMap<UnitId>>,
    known_tokens: KnownTokens,
    to_optimize: Vec<(u32, u32)>,
    /// Filters to add, one per line
    good: String,
    /// Hashes of the above, so as to discard duplicates
    good_hashes: HashSet<u64>,
    hasher: RandomState,
    bad: HashSet<String>,
    pub accepted_count: usize,
    pub discarded_count: usize,
    pub request_header_hostnames: HashSet<String>,
    request: Request,
    state: State,
    /// Category bits, token hash and unit of the last match
    last: Option<(u32, u32, UnitId)>,
    /// Parsed values of `removeparam=` filters, by unit
    param_matchers: IntMap<ParamMatcher>,
}

impl Engine {
    pub fn new(compile_regex: crate::regex::Compiler, domain_of: Box<dyn Fn(&str) -> String>) -> Self {
        Self {
            store: Store::new(compile_regex, domain_of),
            buckets: IntMap::default(),
            known_tokens: KnownTokens::default(),
            to_optimize: Vec::new(),
            good: String::new(),
            good_hashes: HashSet::new(),
            hasher: RandomState::new(),
            bad: HashSet::new(),
            accepted_count: 0,
            discarded_count: 0,
            request_header_hostnames: HashSet::new(),
            request: Request::default(),
            state: State::default(),
            last: None,
            param_matchers: IntMap::default(),
        }
    }

    pub fn reset(&mut self) {
        self.store.reset();
        self.buckets.clear();
        self.known_tokens = KnownTokens::default();
        self.to_optimize.clear();
        self.good.clear();
        self.good_hashes.clear();
        self.bad.clear();
        self.accepted_count = 0;
        self.discarded_count = 0;
        self.request_header_hostnames.clear();
        self.request.invalidate_tokens();
        self.last = None;
        self.param_matchers.clear();
    }

    pub fn filter_count(&self) -> usize {
        self.accepted_count - self.discarded_count
    }

    /// Add the network filters of a compiled list. `freeze()` must be called
    /// once all lists have been added.
    pub fn add_compiled(&mut self, compiled: &str) {
        for line in section(compiled, "NETWORK_FILTERS:GOOD") {
            self.accepted_count += 1;
            if self.good_hashes.insert(self.hasher.hash_one(line)) {
                self.good.push_str(line);
                self.good.push('\n');
            } else {
                self.discarded_count += 1;
            }
        }
        self.bad.extend(section(compiled, "NETWORK_FILTERS:BAD").map(str::to_owned));
        self.request_header_hostnames.extend(
            section(compiled, "NETWORK_FILTERS:REQUESTHEADER").filter_map(|s| serde_json::from_str(s).ok()),
        );
    }

    pub fn freeze(&mut self) {
        self.good_hashes = HashSet::new();
        for line in std::mem::take(&mut self.good).lines() {
            if self.bad.contains(line) || self.add_line(line).is_none() {
                self.discarded_count += 1;
            }
        }
        self.bad = HashSet::new();
        self.store.forget_shared();
        self.request.invalidate_tokens();
        self.last = None;
    }

    fn add_line(&mut self, line: &str) -> Option<()> {
        let args: serde_json::Value = serde_json::from_str(line).ok()?;
        let bits = args.get(0)?.as_u64()? as u32;
        let token = args.get(1)?.as_u64()? as u32;
        let data = args.get(2)?;
        let scheme = match token {
            DOT_TOKEN | ANY_TOKEN => Scheme::Any,
            ANY_HTTPS_TOKEN => Scheme::Https,
            ANY_HTTP_TOKEN => Scheme::Http,
            _ => {
                let unit = self.store.instantiate(data)?;
                self.known_tokens.add(token);
                self.add_unit(bits, token, unit);
                // Also add to the block realm, so that the important realm
                // needs to be looked up only when there is an exception
                if bits & ACTION_MASK == IMPORTANT {
                    let unit = self.store.instantiate(data)?;
                    self.add_unit(bits & !IMPORTANT, token, unit);
                }
                return Some(());
            }
        };
        let hostname = data.as_str()?;
        let store = &mut self.store;
        let unit = *self.buckets.entry(bits).or_default().entry(token).or_insert_with(|| {
            if token == DOT_TOKEN {
                store.new_hostname_dict()
            } else {
                store.new_just_origin(scheme)
            }
        });
        store.add_hostname(unit, hostname);
        Some(())
    }

    fn add_unit(&mut self, bits: u32, token: u32, unit: UnitId) {
        let slot = self.buckets.entry(bits).or_default().entry(token).or_insert(0);
        if *slot == 0 {
            *slot = unit;
        } else if let Unit::Bucket { units, .. } = &mut self.store.units[*slot as usize] {
            units.push(unit);
        } else {
            *slot = self.store.new_bucket(vec![*slot, unit]);
            self.to_optimize.push((bits, token));
        }
    }

    /// Not critical for proper operation, so this can be deferred. Returns
    /// `true` when there is nothing left to optimize.
    pub fn optimize(&mut self, max: usize) -> bool {
        for _ in 0..max {
            let Some((bits, token)) = self.to_optimize.pop() else {
                break;
            };
            let slot = self.buckets.get_mut(&bits).and_then(|b| b.get_mut(&token));
            if let Some(slot) = slot {
                let patterns = token != NO_TOKEN && bits & MODIFY_MASK == 0;
                *slot = self.store.optimize_bucket(*slot, patterns);
            }
        }
        let done = self.to_optimize.is_empty();
        if done {
            self.store.shrink_to_fit();
        }
        self.last = None;
        done
    }

    fn realm_match(&mut self, realm: u32, type_value: u32, exact: bool, party: u32) -> bool {
        let type_bits = type_value << TYPE_SHIFT;
        let bucket = |wanted: bool, bits: u32| {
            if wanted { self.buckets.get(&bits).map(|b| (bits, b)) } else { None }
        };
        let typed = exact || type_bits != 0;
        let candidates = [
            bucket(!exact, realm),
            bucket(typed, realm | type_bits),
            bucket(!exact, realm | party),
            bucket(typed, realm | type_bits | party),
        ];
        if candidates.iter().all(Option::is_none) {
            return false;
        }
        let (store, rq, st) = (&self.store, &self.request, &mut self.state);
        let mut lookup = |token: u32, position: u32| {
            st.token = position as usize;
            candidates.iter().flatten().find_map(|(bits, bucket)| {
                let &unit = bucket.get(&token)?;
                store.matches(unit, rq, st).then_some((*bits, token, unit))
            })
        };
        let mut found = lookup(DOT_TOKEN, 0);
        if found.is_none() {
            found = self.request.tokens().iter().find_map(|&(token, position)| lookup(token, position));
        }
        if found.is_some() {
            self.last = found;
        }
        found.is_some()
    }

    fn begin(&mut self, details: &RequestDetails, type_value: u32) -> u32 {
        self.request.set(details, type_value);
        self.request.tokenize(&self.known_tokens);
        self.state.important = false;
        self.last = None;
        if details.third_party { THIRD_PARTY } else { FIRST_PARTY }
    }

    /// `exact_type` ignores filters which do not specify a type. `always_allow`
    /// looks up exceptions even if there is nothing to except.
    pub fn match_request(&mut self, details: &RequestDetails, exact_type: bool, always_allow: bool) -> Verdict {
        let mut exact = exact_type;
        let type_value = match details.type_value {
            Some(value) => {
                exact |= !always_allow && (value == 0 || value > OTHER_TYPE);
                value
            }
            None if exact_type => return Verdict::None,
            None => OTHER_TYPE,
        };
        let party = self.begin(details, type_value);
        // By order of likelihood of a match
        let blocked = self.realm_match(BLOCK, type_value, exact, party);
        if blocked || always_allow {
            if self.state.important {
                return Verdict::Block;
            }
            if self.realm_match(ALLOW, type_value, exact, party) {
                if self.realm_match(IMPORTANT, type_value, exact, party) {
                    return Verdict::Block;
                }
                return Verdict::Allow;
            }
        }
        if blocked { Verdict::Block } else { Verdict::None }
    }

    pub fn match_headers(&mut self, details: &RequestDetails, headers: Vec<(String, String)>) -> Verdict {
        let type_value = details.type_value.filter(|&v| v != 0).unwrap_or(OTHER_TYPE);
        let party = self.begin(details, type_value);
        self.request.headers = headers;
        let mut verdict = Verdict::None;
        if self.realm_match(HEADERS | BLOCK, type_value, false, party) {
            verdict = Verdict::Block;
            if !self.state.important
                && (self.realm_match(HEADERS | ALLOW, type_value, false, party)
                    || self.realm_match(ALLOW, type_value, false, party))
                && !self.realm_match(HEADERS | IMPORTANT, type_value, false, party)
            {
                verdict = Verdict::Allow;
            }
        }
        self.request.headers.clear();
        verdict
    }

    /// Modifiers to apply to a request, followed by the exceptions which were
    /// used to discard some.
    pub fn match_modifiers(&mut self, details: &RequestDetails, kind: ModifierType) -> Vec<Modifier> {
        let type_value = details.type_value.filter(|&v| v != 0).unwrap_or(OTHER_TYPE);
        let party = self.begin(details, type_value);
        let type_bits = type_value << TYPE_SHIFT;
        let realm = kind.realm();
        let candidates = [realm, realm | type_bits, realm | party, realm | type_bits | party]
            .map(|bits| self.buckets.get(&bits).map(|b| (bits, b)));
        let mut results = Vec::new();
        if candidates.iter().any(Option::is_some) {
            let mut found = Vec::new();
            for &(token_hash, position) in self.request.tokens() {
                self.state.token = position as usize;
                for (bits, bucket) in candidates.iter().flatten() {
                    let Some(&unit) = bucket.get(&token_hash) else {
                        continue;
                    };
                    self.store.fetch_modifiers(unit, unit, kind, &self.request, &mut self.state, &mut found);
                    for f in found.drain(..) {
                        if let Unit::Modifier { action, value, .. } = &self.store.units[f.modifier as usize] {
                            results.push(Modifier {
                                unit: f.modifier,
                                reported: f.reported,
                                token_hash,
                                bits: bits & !ACTION_MASK | action,
                                value: value.clone(),
                            });
                        }
                    }
                }
            }
        }
        resolve_modifiers(results)
    }

    pub fn modifier_value(&self, unit: u32) -> Option<&str> {
        match self.store.units.get(unit as usize)? {
            Unit::Modifier { value, .. } => Some(value),
            _ => None,
        }
    }

    /// Serialize the whole engine, for the sake of loading it faster later.
    pub fn to_selfie(&mut self) -> Vec<u8> {
        self.optimize(usize::MAX);
        let counts = (self.accepted_count, self.discarded_count);
        let body = (&self.buckets, &self.known_tokens, counts, &self.request_header_hostnames, self.store.save());
        let mut out = vec![0; SELFIE_HEADER];
        // Can't fail: all types are supported, and the output is growable
        out = postcard::to_extend(&body, out).unwrap_or_default();
        let checksum = checksum(&out[SELFIE_HEADER..]);
        out[..4].copy_from_slice(&SELFIE_VERSION.to_le_bytes());
        out[4..SELFIE_HEADER].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    /// Returns `false` and leaves the engine empty if the selfie is not valid.
    pub fn from_selfie(&mut self, selfie: &[u8]) -> bool {
        type Body = (IntMap<IntMap<UnitId>>, KnownTokens, (usize, usize), HashSet<String>, Snapshot);
        self.reset();
        let Some((header, body)) = selfie.split_at_checked(SELFIE_HEADER) else {
            return false;
        };
        if header[..4] != SELFIE_VERSION.to_le_bytes() || header[4..] != checksum(body).to_le_bytes() {
            return false;
        }
        let Ok((buckets, known_tokens, counts, hostnames, snapshot)) = postcard::from_bytes::<Body>(body) else {
            return false;
        };
        self.buckets = buckets;
        self.known_tokens = known_tokens;
        (self.accepted_count, self.discarded_count) = counts;
        self.request_header_hostnames = hostnames;
        self.store.restore(snapshot);
        true
    }

    pub fn is_block_important(&self) -> bool {
        self.last.is_some() && self.state.important
    }

    /// Details about the filter which decided the last verdict.
    pub fn log_data(&self) -> Option<LogData> {
        self.last.map(|(bits, token, unit)| self.log_unit(unit, bits, token))
    }

    pub fn modifier_log_data(&self, modifier: &Modifier) -> LogData {
        self.log_unit(modifier.reported, modifier.bits, modifier.token_hash)
    }

    fn log_unit(&self, unit: UnitId, bits: u32, token: u32) -> LogData {
        let mut builder = LogBuilder::default();
        self.store.log(unit, &self.request, &mut builder);
        builder.finish(bits, token)
    }
}

/// Insert or replace, while keeping the position of existing entries.
fn upsert(list: &mut Vec<Modifier>, modifier: Modifier) {
    match list.iter_mut().find(|m| m.value == modifier.value) {
        Some(slot) => *slot = modifier,
        None => list.push(modifier),
    }
}

fn resolve_modifiers(results: Vec<Modifier>) -> Vec<Modifier> {
    let (mut important, mut add, mut remove) = (Vec::new(), Vec::new(), Vec::new());
    for modifier in results {
        let list = match modifier.bits & ACTION_MASK {
            IMPORTANT => &mut important,
            BLOCK => &mut add,
            _ => &mut remove,
        };
        upsert(list, modifier);
    }
    if important.is_empty() && add.is_empty() {
        return Vec::new();
    }
    let has = |list: &[Modifier], value: &str| list.iter().any(|m| m.value == value);
    add.retain(|m| !has(&important, &m.value));
    remove.retain(|m| !has(&important, &m.value));
    if has(&remove, "") {
        // An exception without value applies to all but important filters
        if add.is_empty() {
            remove.clear();
        } else {
            add.clear();
            remove.retain(|m| m.value.is_empty());
        }
    } else {
        // Only report exceptions which are actually used
        let excepted: Vec<Modifier> = remove.iter().filter(|m| has(&add, &m.value)).cloned().collect();
        add.retain(|m| !has(&excepted, &m.value));
        remove = excepted;
    }
    add.append(&mut important);
    add.append(&mut remove);
    add
}
