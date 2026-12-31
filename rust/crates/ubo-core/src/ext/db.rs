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

//! Strings by hostname, ported from `static-ext-filtering-db.js`. Targets are
//! one of:
//! - `example.com`: hostname
//! - `example.*`: entity
//! - `example.com>>`: any frame below this hostname
//! - `example.com/path`: hostname and path
//! - `/example\d+\.com$/`: regex for hostname
//! - `/example\d+\.com\/path\d+/`: regexes for hostname and path

use super::Site;
use crate::js::byte_at;
use crate::regex::{Compiler, LazyRegex};
use indexmap::IndexSet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Index of an item of a linked list, 0 for none.
type ListId = u32;

#[derive(Default, Serialize, Deserialize)]
struct Matcher {
    target: String,
    is_regex: bool,
    hostname: String,
    path: Option<String>,
    list: ListId,
}

impl Matcher {
    fn new(target: &str) -> Self {
        let is_regex = target.starts_with('/');
        let (hostname, path) = if !is_regex {
            let pos = target.find('/').unwrap_or(target.len());
            (target[..pos].to_owned(), Some(target[pos..].to_owned()))
        } else if let Some(pos) = target.find("\\/") {
            (format!("{}$", &target[1..pos]), Some(format!("^{}", &target[pos..target.len() - 1])))
        } else {
            (target.get(1..target.len() - 1).unwrap_or("").to_owned(), None)
        };
        Self { target: target.to_owned(), is_regex, hostname, path, list: 0 }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Data {
    size: u32,
    /// All strings, end to end
    text: String,
    ends: Vec<u32>,
    /// Items of linked lists, as an index of string or matcher followed by
    /// the next item. The most recent items come first.
    items: Vec<(u32, ListId)>,
    hostnames: HashMap<String, ListId>,
    /// Targets of the form `example.com>>`
    ancestors: Vec<String>,
    matchers: Vec<Matcher>,
    /// Hostname => matchers, regexes are all under the empty string
    matcher_lists: HashMap<String, ListId>,
}

impl Default for Data {
    fn default() -> Self {
        Self {
            size: 0,
            text: String::new(),
            ends: vec![0],
            items: vec![(0, 0)],
            hostnames: HashMap::new(),
            ancestors: vec![],
            matchers: vec![],
            matcher_lists: HashMap::new(),
        }
    }
}

impl Data {
    fn string(&self, i: u32) -> &str {
        let i = i as usize;
        &self.text[self.ends[i - 1] as usize..self.ends[i] as usize]
    }

    fn list(&self, mut id: ListId) -> impl Iterator<Item = u32> + '_ {
        std::iter::from_fn(move || {
            let (value, next) = *self.items.get(id as usize).filter(|_| id != 0)?;
            id = next;
            Some(value)
        })
    }

    fn strings(&self, id: ListId) -> impl Iterator<Item = &str> {
        self.list(id).map(|i| self.string(i))
    }

    fn strings_for(&self, target: &str) -> impl Iterator<Item = &str> {
        self.strings(self.hostnames.get(target).copied().unwrap_or(0))
    }

    /// Add to the front of a list.
    fn prepend(&mut self, value: u32, next: ListId) -> ListId {
        self.items.push((value, next));
        self.items.len() as ListId - 1
    }
}

pub struct HostnameDb {
    data: Data,
    compile_regex: Compiler,
    /// Regexes for hostname and path of each matcher
    regexes: Vec<[LazyRegex; 2]>,
    // Used only while adding strings
    string_ids: HashMap<String, u32>,
    matcher_ids: HashMap<String, u32>,
}

/// Calls `f` with the hostname then all its parents.
fn for_each_parent<'a>(hostname: &'a str, mut f: impl FnMut(&'a str)) {
    let mut current = hostname;
    loop {
        f(current);
        match current.split_once('.') {
            Some((_, parent)) => current = parent,
            None => break,
        }
    }
}

fn path_from_url(url: &str) -> &str {
    let path = url.find("://").and_then(|pos| url[pos + 3..].find('/').map(|i| &url[pos + 3 + i..]));
    path.unwrap_or("")
}

impl HostnameDb {
    pub fn new(compile_regex: Compiler) -> Self {
        Self {
            data: Data::default(),
            compile_regex,
            regexes: vec![],
            string_ids: HashMap::new(),
            matcher_ids: HashMap::new(),
        }
    }

    pub fn clear(&mut self) {
        *self = Self::new(self.compile_regex);
    }

    pub fn len(&self) -> usize {
        self.data.size as usize
    }

    pub fn data(&self) -> &Data {
        &self.data
    }

    pub fn set_data(&mut self, data: Data) {
        self.clear();
        self.regexes = data.matchers.iter().map(|_| Default::default()).collect();
        self.data = data;
    }

    /// Release what is needed only while adding strings.
    pub fn freeze(&mut self) {
        self.string_ids = HashMap::new();
        self.matcher_ids = HashMap::new();
    }

    pub fn store(&mut self, target: &str, s: &str) {
        let data = &mut self.data;
        data.size += 1;
        let string = match self.string_ids.get(s) {
            Some(&id) => id,
            None => {
                data.text.push_str(s);
                data.ends.push(data.text.len() as u32);
                let id = data.ends.len() as u32 - 1;
                self.string_ids.insert(s.to_owned(), id);
                id
            }
        };
        if !target.contains('/') {
            let next = data.hostnames.get(target).copied();
            if next.is_none() && target.ends_with(">>") {
                data.ancestors.push(target.to_owned());
            }
            let list = data.prepend(string, next.unwrap_or(0));
            match data.hostnames.get_mut(target) {
                Some(id) => *id = list,
                None => _ = data.hostnames.insert(target.to_owned(), list),
            }
            return;
        }
        if self.matcher_ids.len() != data.matchers.len() {
            let targets = data.matchers.iter().enumerate();
            self.matcher_ids = targets.map(|(i, matcher)| (matcher.target.clone(), i as u32)).collect();
        }
        let id = match self.matcher_ids.get(target) {
            Some(&id) => id,
            None => {
                let id = data.matchers.len() as u32;
                let matcher = Matcher::new(target);
                let key = if matcher.is_regex { "" } else { &matcher.hostname };
                let next = data.matcher_lists.get(key).copied().unwrap_or(0);
                let list = data.prepend(id, next);
                data.matcher_lists.insert(key.to_owned(), list);
                data.matchers.push(matcher);
                self.regexes.push(Default::default());
                self.matcher_ids.insert(target.to_owned(), id);
                id
            }
        };
        let list = data.prepend(string, data.matchers[id as usize].list);
        data.matchers[id as usize].list = list;
    }

    fn is_match(&self, id: u32, hostname: &str, path: &str) -> bool {
        let matcher = &self.data.matchers[id as usize];
        if !matcher.is_regex {
            return matcher.path.as_ref().is_some_and(|s| path.starts_with(s.as_str()));
        }
        let [for_hostname, for_path] = &self.regexes[id as usize];
        let test = |re: &LazyRegex, source: &str, s: &str| re.test(self.compile_regex, "", s, || source.to_owned());
        test(for_hostname, &matcher.hostname, hostname)
            && matcher.path.as_ref().is_none_or(|source| test(for_path, source, path))
    }

    /// Strings for a hostname or entity, and all its parents.
    pub fn lookup_hostname<'a>(&'a self, hostname: &str, out: &mut IndexSet<&'a str>) {
        if hostname.is_empty() {
            return;
        }
        for_each_parent(hostname, |hn| {
            if hn != "*" || hostname == "*" {
                out.extend(self.data.strings_for(hn));
            }
        });
    }

    /// All strings which apply to a page.
    pub fn lookup(&self, site: Site) -> IndexSet<&str> {
        let data = &self.data;
        let mut out = IndexSet::new();
        if data.size == 0 {
            return out;
        }
        self.lookup_hostname(site.hostname, &mut out);
        self.lookup_hostname(site.entity, &mut out);
        if !site.hostname.is_empty() && !data.matchers.is_empty() {
            let path = path_from_url(site.url);
            let mut add = |key: &str| {
                for id in data.list(data.matcher_lists.get(key).copied().unwrap_or(0)) {
                    if self.is_match(id, site.hostname, path) {
                        out.extend(data.strings(data.matchers[id as usize].list));
                    }
                }
            };
            for_each_parent(site.hostname, &mut add);
            add("");
        }
        out.extend(data.strings_for(""));
        out.extend(data.strings_for("*"));
        out
    }

    /// Calls `f` with each string which might apply to any page or frame of a
    /// site, along with its target.
    pub fn for_each_in_site<'a>(&'a self, hostname: &str, domain: &str, mut f: impl FnMut(&str, &'a str)) {
        let data = &self.data;
        let mut add = |target: &str, id: ListId| data.strings(id).for_each(|s| f(target, s));
        let list = |target: &str| data.hostnames.get(target).copied().unwrap_or(0);
        let suffix_len = domain.find('.').map_or(0, |pos| domain.len() - pos - 1);
        for_each_parent(hostname, |hn| {
            add(hn, list(hn));
            if suffix_len != 0
                && let Some(name) = hn.len().checked_sub(suffix_len).filter(|&n| n != 0).and_then(|n| hn.get(..n))
            {
                let entity = format!("{name}*");
                add(&entity, list(&entity));
            }
        });
        add("*", list("*"));
        add("*", list(""));
        for matcher in &data.matchers {
            add(&matcher.target, matcher.list);
        }
        for target in &data.ancestors {
            add(target, list(target));
        }
    }
}

pub fn is_exception(s: &str) -> bool {
    byte_at(s, 0) == b'-'
}
