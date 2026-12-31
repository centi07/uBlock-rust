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

//! Compact tries specialized in matching hostnames, see `src/js/hntrie.js`.
//!
//! Hostnames are stored reversed, and many tries share the same storage. Unlike
//! the JS version, cells and characters live in two separate vectors, which
//! grow on their own.

use serde::{Deserialize, Serialize};

const SEGMENT_MAX: usize = 0x1F;
const BOUNDARY: u32 = 0x20;
const OFFSET_SHIFT: u32 = 6;
const NEEDLE_MAX: usize = 255;

/// Index 0 is reserved and means "no cell".
#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
struct Cell {
    /// Next cell to try when the first character does not match.
    down: u32,
    /// Next cell once the whole segment matched. First cell for a root.
    right: u32,
    segment: u32,
}

impl Cell {
    fn len(self) -> usize {
        self.segment as usize & SEGMENT_MAX
    }
    fn offset(self) -> usize {
        (self.segment >> OFFSET_SHIFT) as usize
    }
    fn is_boundary(self) -> bool {
        self.segment & BOUNDARY != 0
    }
}

pub type TrieRef = u32;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HnTrieContainer {
    cells: Vec<Cell>,
    chars: Vec<u8>,
}

impl Default for HnTrieContainer {
    fn default() -> Self {
        Self { cells: vec![Cell::default()], chars: Vec::new() }
    }
}

impl HnTrieContainer {
    pub fn reset(&mut self) {
        self.cells.truncate(1);
        self.chars.clear();
    }

    pub fn create_trie(&mut self) -> TrieRef {
        self.push_cell(Cell::default())
    }

    pub fn create_trie_from<'a>(&mut self, hostnames: impl IntoIterator<Item = &'a str>) -> TrieRef {
        let root = self.create_trie();
        for hostname in hostnames {
            self.add(root, hostname);
        }
        root
    }

    /// Offset in `hostname` at which a stored hostname matches.
    pub fn matches(&self, root: TrieRef, hostname: &str) -> Option<usize> {
        let needle = clamp(hostname);
        let mut left = needle.len();
        let mut icell = self.cells[root as usize].right;
        while icell != 0 {
            left = left.checked_sub(1)?;
            let c = needle[left];
            let cell = loop {
                let cell = self.cells[icell as usize];
                if self.chars[cell.offset()] == c {
                    break cell;
                }
                icell = cell.down;
                if icell == 0 {
                    return None;
                }
            };
            let rest = &self.chars[cell.offset() + 1..cell.offset() + cell.len()];
            if rest.len() > left || !rest.iter().eq(needle[left - rest.len()..left].iter().rev()) {
                return None;
            }
            left -= rest.len();
            if cell.is_boundary() && (left == 0 || needle[left - 1] == b'.') {
                return Some(left);
            }
            icell = cell.right;
        }
        None
    }

    /// Returns `false` if the hostname is already covered by the trie.
    pub fn add(&mut self, root: TrieRef, hostname: &str) -> bool {
        let needle = clamp(hostname);
        if needle.is_empty() {
            return false;
        }
        let mut left = needle.len();
        let mut icell = self.cells[root as usize].right as usize;
        if icell == 0 {
            self.cells[root as usize].right = self.push_leaf(needle);
            return true;
        }
        loop {
            let cell = self.cells[icell];
            let (offset, len) = (cell.offset(), cell.len());
            if self.chars[offset] != needle[left - 1] {
                if cell.down == 0 {
                    self.cells[icell].down = self.push_leaf(&needle[..left]);
                    return true;
                }
                icell = cell.down as usize;
                continue;
            }
            let common = self.chars[offset..offset + len]
                .iter()
                .zip(needle[..left].iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            left -= common;
            if common == len {
                if left == 0 {
                    self.cells[icell].segment |= BOUNDARY;
                    return !cell.is_boundary();
                }
                // The shortest match always wins, no need for subdomains
                if cell.is_boundary() && needle[left - 1] == b'.' {
                    return false;
                }
                if cell.right != 0 {
                    icell = cell.right as usize;
                    continue;
                }
                self.cells[icell].right = self.push_leaf(&needle[..left]);
                return true;
            }
            // Split the current cell
            let down = if left != 0 { self.push_leaf(&needle[..left]) } else { 0 };
            let tail = self.push_cell(Cell {
                down,
                right: cell.right,
                segment: ((offset + common) as u32) << OFFSET_SHIFT
                    | cell.segment & BOUNDARY
                    | (len - common) as u32,
            });
            let boundary = if left == 0 { BOUNDARY } else { 0 };
            self.cells[icell].right = tail;
            self.cells[icell].segment = (offset as u32) << OFFSET_SHIFT | boundary | common as u32;
            return true;
        }
    }

    /// All hostnames in a trie, in unspecified order.
    pub fn hostnames(&self, root: TrieRef) -> Vec<String> {
        let mut out = Vec::new();
        let mut forks = vec![(self.cells[root as usize].right, Vec::new())];
        while let Some((mut icell, mut reversed)) = forks.pop() {
            while icell != 0 {
                let cell = self.cells[icell as usize];
                if cell.down != 0 {
                    forks.push((cell.down, reversed.clone()));
                }
                reversed.extend_from_slice(&self.chars[cell.offset()..cell.offset() + cell.len()]);
                if cell.is_boundary() {
                    let bytes: Vec<u8> = reversed.iter().rev().copied().collect();
                    out.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                icell = cell.right;
            }
        }
        out
    }

    pub fn shrink_to_fit(&mut self) {
        self.cells.shrink_to_fit();
        self.chars.shrink_to_fit();
    }

    fn push_cell(&mut self, cell: Cell) -> u32 {
        self.cells.push(cell);
        self.cells.len() as u32 - 1
    }

    fn push_leaf(&mut self, needle: &[u8]) -> u32 {
        let first = self.cells.len() as u32;
        let count = needle.len().div_ceil(SEGMENT_MAX);
        for (i, segment) in needle.rchunks(SEGMENT_MAX).enumerate() {
            let last = i + 1 == count;
            let offset = self.chars.len() as u32;
            self.chars.extend(segment.iter().rev());
            self.push_cell(Cell {
                down: 0,
                right: if last { 0 } else { first + i as u32 + 1 },
                segment: offset << OFFSET_SHIFT
                    | if last { BOUNDARY } else { 0 }
                    | segment.len() as u32,
            });
        }
        first
    }
}

fn clamp(hostname: &str) -> &[u8] {
    &hostname.as_bytes()[..hostname.len().min(NEEDLE_MAX)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn matching() {
        let mut container = HnTrieContainer::default();
        let trie = container.create_trie_from(["abc.com", "example.org", "ample.org"]);
        assert_eq!(container.matches(trie, "abc.com"), Some(0));
        assert_eq!(container.matches(trie, "www.abc.com"), Some(4));
        assert_eq!(container.matches(trie, "xabc.com"), None);
        assert_eq!(container.matches(trie, "com"), None);
        assert_eq!(container.matches(trie, "example.org"), Some(0));
        assert!(!container.add(trie, "sub.abc.com"));
        assert!(!container.add(trie, "abc.com"));
        assert_eq!(container.hostnames(trie).len(), 3);
    }

    #[test]
    fn agrees_with_a_set() {
        let mut seed = 1u32;
        let mut random = |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (seed >> 16) % n
        };
        let mut hostname = || {
            let mut labels = Vec::new();
            for _ in 0..=random(3) {
                let len = if random(20) == 0 { 40 } else { 1 + random(3) };
                labels.push((0..len).map(|_| if random(2) == 0 { 'a' } else { 'b' }).collect::<String>());
            }
            labels.join(".")
        };
        let mut container = HnTrieContainer::default();
        for size in [1, 5, 20, 60] {
            let trie = container.create_trie();
            let mut set = HashSet::new();
            for _ in 0..size {
                let hn = hostname();
                container.add(trie, &hn);
                set.insert(hn);
            }
            for _ in 0..5000 {
                let hn = hostname();
                let mut starts = std::iter::once(0).chain(hn.match_indices('.').map(|(i, _)| i + 1));
                let expected = starts.rfind(|&i| set.contains(&hn[i..]));
                assert_eq!(container.matches(trie, &hn), expected, "{hn} {set:?}");
            }
        }
    }
}
