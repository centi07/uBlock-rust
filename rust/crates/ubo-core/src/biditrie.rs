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

//! Bidirectional plain-string tries, see `src/js/biditrie.js`.
//!
//! Patterns are split at a pivot, the position of their token: the right part
//! is matched left to right, then the left part right to left. A match can
//! require extra conditions, which are evaluated by the caller.

use serde::{Deserialize, Serialize};

const OFFSET_MASK: u32 = 0x00FF_FFFF;

/// A cell with an empty segment is a boundary cell, for which `or` is the root
/// of the left part and `info` is the extra condition. Index 0 is reserved.
#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
struct Cell {
    and: u32,
    or: u32,
    info: u32,
}

impl Cell {
    fn len(self) -> usize {
        (self.info >> 24) as usize
    }
    fn offset(self) -> usize {
        (self.info & OFFSET_MASK) as usize
    }
    fn is_boundary(self) -> bool {
        self.info <= OFFSET_MASK
    }
}

fn segment(offset: usize, len: usize) -> u32 {
    debug_assert!(len <= 255 && offset <= OFFSET_MASK as usize);
    (len as u32) << 24 | offset as u32
}

/// Extra condition meaning "no extra condition".
pub const EXTRA_NONE: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BidiMatch {
    pub left: usize,
    pub right: usize,
    /// `None` if the pattern matched without extra condition.
    pub unit: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BidiTrieContainer {
    cells: Vec<Cell>,
    chars: Vec<u8>,
    extras: Vec<u32>,
    last: (u32, u32),
}

impl Default for BidiTrieContainer {
    fn default() -> Self {
        Self {
            cells: vec![Cell::default()],
            chars: Vec::new(),
            extras: vec![0, EXTRA_NONE],
            last: (0, 0),
        }
    }
}

impl BidiTrieContainer {
    pub fn reset(&mut self) {
        self.cells.truncate(1);
        self.chars.clear();
        self.extras.truncate(2);
        self.last = (0, 0);
    }

    pub fn create_trie(&mut self) -> u32 {
        self.push(Cell::default())
    }

    /// Store a string, reusing the previous one if identical.
    pub fn store(&mut self, s: &str) -> u32 {
        let (offset, len) = self.last;
        if self.bytes(offset, len) == s.as_bytes() {
            return offset;
        }
        self.last = (self.chars.len() as u32, s.len() as u32);
        self.chars.extend_from_slice(s.as_bytes());
        self.last.0
    }

    pub fn bytes(&self, offset: u32, len: u32) -> &[u8] {
        &self.chars[offset as usize..(offset + len) as usize]
    }

    /// Match at position `start` of the haystack. `check` receives the bounds
    /// of the match and the extra condition, and returns the matching unit.
    pub fn matches(
        &self,
        root: u32,
        haystack: &[u8],
        start: usize,
        check: &mut dyn FnMut(usize, usize, u32) -> Option<u32>,
    ) -> Option<BidiMatch> {
        let mut icell = root;
        let mut right = start;
        loop {
            let first = *haystack.get(right)?;
            let cell = self.find(icell, |cell| self.chars[cell.offset()] == first)?;
            let end = right + cell.len();
            let text = &self.chars[cell.offset()..cell.offset() + cell.len()];
            if haystack.get(right..end)? != text {
                return None;
            }
            right = end;
            icell = cell.and;
            let next = self.cells[icell as usize];
            if next.is_boundary() {
                if let Some(found) = self.check_extra(next, start, right, check) {
                    return Some(found);
                }
                if next.or != 0 {
                    if let Some(found) = self.matches_left(next.or, haystack, start, right, check) {
                        return Some(found);
                    }
                }
                icell = next.and;
                if icell == 0 {
                    return None;
                }
            }
        }
    }

    fn matches_left(
        &self,
        mut icell: u32,
        haystack: &[u8],
        mut left: usize,
        right: usize,
        check: &mut dyn FnMut(usize, usize, u32) -> Option<u32>,
    ) -> Option<BidiMatch> {
        loop {
            let last = *haystack.get(left.checked_sub(1)?)?;
            let cell = self.find(icell, |cell| self.chars[cell.offset() + cell.len() - 1] == last)?;
            let beg = left.checked_sub(cell.len())?;
            let text = &self.chars[cell.offset()..cell.offset() + cell.len()];
            if &haystack[beg..left] != text {
                return None;
            }
            left = beg;
            icell = cell.and;
            let next = self.cells[icell as usize];
            if next.is_boundary() {
                if let Some(found) = self.check_extra(next, left, right, check) {
                    return Some(found);
                }
                icell = next.and;
                if icell == 0 {
                    return None;
                }
            }
        }
    }

    fn find(&self, mut icell: u32, test: impl Fn(Cell) -> bool) -> Option<Cell> {
        while icell != 0 {
            let cell = self.cells[icell as usize];
            if cell.len() != 0 && test(cell) {
                return Some(cell);
            }
            icell = cell.or;
        }
        None
    }

    fn check_extra(
        &self,
        cell: Cell,
        left: usize,
        right: usize,
        check: &mut dyn FnMut(usize, usize, u32) -> Option<u32>,
    ) -> Option<BidiMatch> {
        let unit = match cell.info {
            0 => return None,
            EXTRA_NONE => None,
            i => Some(check(left, right, self.extras[i as usize])?),
        };
        Some(BidiMatch { left, right, unit })
    }

    /// Add a stored string, and return its boundary cell. The string must be
    /// 1 to 255 bytes long, and `pivot` must be less than its length.
    pub fn add(&mut self, root: u32, offset: u32, len: u32, pivot: u32) -> u32 {
        let (base, end, pivot) = (offset as usize, len as usize, pivot as usize);
        let mut icell = root as usize;
        let mut at = pivot;
        if self.cells[icell].info == 0 {
            self.cells[icell].info = segment(base + at, end - at);
            return self.add_left(icell, base, pivot);
        }
        loop {
            let cell = self.cells[icell];
            if cell.is_boundary() {
                icell = cell.and as usize;
                continue;
            }
            let common = self.common_prefix(cell, base + at, end - at);
            if common == 0 {
                if cell.or == 0 {
                    let new = self.push(Cell { info: segment(base + at, end - at), ..Cell::default() });
                    self.cells[icell].or = new;
                    return self.add_left(new as usize, base, pivot);
                }
                icell = cell.or as usize;
                continue;
            }
            at += common;
            if common == cell.len() {
                if at == end {
                    return self.add_left(icell, base, pivot);
                }
                let next = cell.and as usize;
                if self.cells[next].and != 0 {
                    icell = next;
                    continue;
                }
                let new = self.push(Cell { info: segment(base + at, end - at), ..Cell::default() });
                self.cells[next].and = new;
                return self.add_left(new as usize, base, pivot);
            }
            // Split the current segment
            let tail = self.push(Cell {
                and: cell.and,
                or: 0,
                info: segment(cell.offset() + common, cell.len() - common),
            });
            self.cells[icell].info = segment(cell.offset(), common);
            self.cells[icell].and = tail;
            if at == end {
                return self.add_left(icell, base, pivot);
            }
            let new = self.push(Cell { info: segment(base + at, end - at), ..Cell::default() });
            self.cells[tail as usize].or = new;
            return self.add_left(new as usize, base, pivot);
        }
    }

    fn add_left(&mut self, icell: usize, base: usize, pivot: usize) -> u32 {
        let next = self.cells[icell].and;
        let boundary = if next == 0 || !self.cells[next as usize].is_boundary() {
            let new = self.push(Cell { and: next, ..Cell::default() });
            self.cells[icell].and = new;
            new
        } else {
            next
        };
        // The shortest match without extra condition always wins
        if pivot == 0 || self.cells[boundary as usize].info == EXTRA_NONE {
            return boundary;
        }
        let mut icell = self.cells[boundary as usize].or as usize;
        if icell == 0 {
            let end = self.push(Cell::default());
            let new = self.push(Cell { and: end, or: 0, info: segment(base, pivot) });
            self.cells[boundary as usize].or = new;
            return end;
        }
        let mut at = pivot;
        loop {
            let cell = self.cells[icell];
            if cell.is_boundary() {
                if cell.and != 0 {
                    icell = cell.and as usize;
                    continue;
                }
                let end = self.push(Cell::default());
                self.cells[icell].and = self.push(Cell { and: end, or: 0, info: segment(base, at) });
                return end;
            }
            let common = self.common_suffix(cell, base, at);
            if common == 0 {
                if cell.or == 0 {
                    let end = self.push(Cell::default());
                    self.cells[icell].or = self.push(Cell { and: end, or: 0, info: segment(base, at) });
                    return end;
                }
                icell = cell.or as usize;
                continue;
            }
            at -= common;
            if common == cell.len() {
                if at != 0 {
                    // There is always a boundary or another segment here
                    icell = cell.and as usize;
                    continue;
                }
                if self.cells[cell.and as usize].is_boundary() {
                    return cell.and;
                }
                let end = self.push(Cell { and: cell.and, ..Cell::default() });
                self.cells[icell].and = end;
                return end;
            }
            // Split the current segment
            let keep = cell.len() - common;
            let tail = self.push(Cell { and: cell.and, or: 0, info: segment(cell.offset(), keep) });
            self.cells[icell].info = segment(cell.offset() + keep, common);
            let end = self.push(Cell::default());
            if at == 0 {
                self.cells[end as usize].and = tail;
                self.cells[icell].and = end;
            } else {
                self.cells[icell].and = tail;
                self.cells[tail as usize].or = self.push(Cell { and: end, or: 0, info: segment(base, at) });
            }
            return end;
        }
    }

    fn common_prefix(&self, cell: Cell, offset: usize, len: usize) -> usize {
        let a = &self.chars[cell.offset()..cell.offset() + cell.len()];
        a.iter().zip(&self.chars[offset..offset + len]).take_while(|(a, b)| a == b).count()
    }

    fn common_suffix(&self, cell: Cell, offset: usize, len: usize) -> usize {
        let a = &self.chars[cell.offset()..cell.offset() + cell.len()];
        a.iter().rev().zip(self.chars[offset..offset + len].iter().rev()).take_while(|(a, b)| a == b).count()
    }

    pub fn extra(&self, boundary: u32) -> u32 {
        self.extras[self.cells[boundary as usize].info as usize]
    }

    pub fn set_extra(&mut self, boundary: u32, value: u32) {
        let info = &mut self.cells[boundary as usize].info;
        if value <= EXTRA_NONE {
            *info = value;
        } else if *info > EXTRA_NONE {
            self.extras[*info as usize] = value;
        } else {
            *info = self.extras.len() as u32;
            self.extras.push(value);
        }
    }

    pub fn shrink_to_fit(&mut self) {
        self.cells.shrink_to_fit();
        self.chars.shrink_to_fit();
        self.extras.shrink_to_fit();
    }

    fn push(&mut self, cell: Cell) -> u32 {
        self.cells.push(cell);
        self.cells.len() as u32 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(trie: &mut BidiTrieContainer, root: u32, s: &str, pivot: usize, extra: u32) {
        let offset = trie.store(s);
        let boundary = trie.add(root, offset, s.len() as u32, pivot as u32);
        if trie.extra(boundary) != EXTRA_NONE {
            trie.set_extra(boundary, extra);
        }
    }

    #[test]
    fn documented_example() {
        let mut trie = BidiTrieContainer::default();
        let root = trie.create_trie();
        for s in ["-images/ad-", "/google_ad.", "/images_ad.", "_images/ad."] {
            add(&mut trie, root, s, s.find("ad").unwrap(), EXTRA_NONE);
        }
        let find = |s: &str| {
            trie.matches(root, s.as_bytes(), s.find("ad").unwrap(), &mut |_, _, _| None).map(|m| (m.left, m.right))
        };
        assert_eq!(find("x/google_ad.js"), Some((1, 12)));
        assert_eq!(find("my_images/ad.png"), Some((2, 13)));
        assert_eq!(find("my-images/ad-1"), Some((2, 13)));
        assert_eq!(find("my-images/ad.1"), None);
        assert_eq!(find("ad."), None);
    }

    #[test]
    fn agrees_with_naive_search() {
        let mut seed = 7u32;
        let mut random = |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (seed >> 16) % n
        };
        for round in 0..300u32 {
            let mut trie = BidiTrieContainer::default();
            let root = trie.create_trie();
            let mut patterns: Vec<(String, usize)> = Vec::new();
            for i in 0..1 + round % 25 {
                let len = 1 + random(6);
                let s: String = (0..len).map(|_| if random(2) == 0 { 'a' } else { 'b' }).collect();
                let pivot = random(len) as usize;
                if patterns.contains(&(s.clone(), pivot)) {
                    continue;
                }
                let offset = trie.store(&s);
                let boundary = trie.add(root, offset, s.len() as u32, pivot as u32);
                assert_eq!(trie.extra(boundary), 0, "{s} {pivot} {patterns:?}");
                trie.set_extra(boundary, i + 2);
                patterns.push((s, pivot));
            }
            for _ in 0..40 {
                let hay: String = (0..12).map(|_| if random(2) == 0 { 'a' } else { 'b' }).collect();
                let start = random(12) as usize;
                // Visit all candidates by rejecting each of them
                let mut seen = Vec::new();
                trie.matches(root, hay.as_bytes(), start, &mut |l, r, extra| {
                    seen.push((l, r, extra));
                    None
                });
                seen.sort();
                let naive = |(s, pivot): &(String, usize)| {
                    let l = start.checked_sub(*pivot)?;
                    hay[l..].starts_with(s.as_str()).then_some((l, l + s.len()))
                };
                let mut expected: Vec<_> = patterns.iter().filter_map(naive).collect();
                expected.sort();
                assert_eq!(seen.iter().map(|s| (s.0, s.1)).collect::<Vec<_>>(), expected, "{hay}@{start} {patterns:?}");
            }
        }
    }
}
