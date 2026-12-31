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

//! Selectors found to be useful on a site, remembered to be injected early the
//! next time.

use indexmap::{IndexMap, IndexSet};
use std::cmp::Reverse;

const COUNT_MIN: usize = 40;
const COUNT_MAX: usize = 50;
const NET_LOW_WATERMARK: usize = 20;
const NET_HIGH_WATERMARK: usize = 30;

#[derive(Default)]
pub struct Entry {
    access_id: u32,
    pub cosmetic: IndexSet<String>,
    pub hashes: IndexSet<u32>,
    pub disable_surveyor: bool,
    /// Selectors for elements collapsed because of blocked requests, along
    /// with when each was added
    net: IndexMap<String, u32>,
}

#[derive(Default)]
pub struct SelectorCache {
    entries: IndexMap<String, Entry>,
    last_id: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Cosmetic,
    Net,
}

impl SelectorCache {
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn get(&self, hostname: &str) -> Option<&Entry> {
        self.entries.get(hostname)
    }

    /// Mark as recently used.
    pub fn touch(&mut self, hostname: &str) {
        if let Some(entry) = self.entries.get_mut(hostname) {
            self.last_id += 1;
            entry.access_id = self.last_id;
        }
    }

    fn entry(&mut self, hostname: &str) -> &mut Entry {
        self.last_id += 1;
        let entry = self.entries.entry(hostname.to_owned()).or_default();
        entry.access_id = self.last_id;
        entry
    }

    pub fn add_cosmetic(&mut self, hostname: &str, selectors: &[impl AsRef<str>], hashes: &[u32]) {
        let entry = self.entry(hostname);
        let selectors: Vec<&str> = selectors.iter().map(AsRef::as_ref).collect();
        if selectors.iter().any(|s| !s.is_empty()) {
            entry.cosmetic.insert(selectors.join(",\n"));
        }
        entry.hashes.extend(hashes);
    }

    pub fn add_net(&mut self, hostname: &str, selectors: &[String]) {
        let entry = self.entry(hostname);
        entry.net.insert(selectors.join(",\n"), entry.access_id);
        // I limit the number of cached selectors, as I expect cases where the
        // blocked network requests are never the exact same URL.
        if entry.net.len() >= NET_HIGH_WATERMARK {
            let mut ids: Vec<u32> = entry.net.values().copied().collect();
            ids.sort_unstable_by_key(|&id| Reverse(id));
            let oldest = ids[NET_LOW_WATERMARK - 1];
            entry.net.retain(|_, id| *id >= oldest);
        }
    }

    pub fn disable_surveyor(&mut self, hostname: &str) {
        if let Some(entry) = self.entries.get_mut(hostname) {
            entry.disable_surveyor = true;
        }
    }

    pub fn needs_pruning(&self) -> bool {
        self.entries.len() > COUNT_MAX
    }

    /// Forget about sites not visited recently.
    pub fn prune(&mut self) {
        if !self.needs_pruning() {
            return;
        }
        let mut ids: Vec<u32> = self.entries.values().map(|entry| entry.access_id).collect();
        ids.sort_unstable_by_key(|&id| Reverse(id));
        let oldest = ids[COUNT_MIN - 1];
        self.entries.retain(|_, entry| entry.access_id >= oldest);
    }

    /// Forget selectors for a site, or for all if there is no hostname; of a
    /// single kind if there is one.
    pub fn remove(&mut self, hostname: Option<&str>, kind: Option<Kind>) {
        for (_, entry) in self.entries.iter_mut().filter(|(hn, _)| hostname.is_none_or(|hostname| *hn == hostname)) {
            self.last_id += 1;
            entry.access_id = self.last_id;
            if kind != Some(Kind::Net) {
                entry.cosmetic.clear();
            }
            if kind != Some(Kind::Cosmetic) {
                entry.net.clear();
            }
        }
    }
}

impl Entry {
    pub fn net(&self) -> Vec<&str> {
        self.net.keys().map(String::as_str).collect()
    }
}
