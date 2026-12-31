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

use super::for_each_rule;
use crate::punycode;
use crate::uri::decompose_hostname;
use indexmap::IndexMap;

const SWITCHES: [&str; 7] = [
    "no-strict-blocking",
    "no-popups",
    "no-cosmetic-filtering",
    "no-remote-fonts",
    "no-large-media",
    "no-csp-reports",
    "no-scripting",
];

fn switch_offset(name: &str) -> Option<u32> {
    SWITCHES.iter().position(|&s| s == name).map(|i| i as u32 * 2)
}

fn state_from_name(name: &str) -> Option<u32> {
    match name {
        "true" | "on" => Some(1),
        "false" | "off" => Some(2),
        _ => None,
    }
}

/// The state of a switch is one of:
/// - 0: inherited from a broader hostname, up to the default state
/// - 1: on
/// - 2: off, to override a broader hostname
#[derive(Default)]
pub struct SwitchRules {
    /// Hostname => 2 bits per switch
    switches: IndexMap<String, u32>,
    pub changed: bool,
    // Details about the last evaluation
    pub r: u32,
    pub n: String,
    pub z: String,
}

impl SwitchRules {
    pub fn reset(&mut self) {
        *self = Self { changed: true, ..Self::default() };
    }

    pub fn assign(&mut self, from: &Self) {
        let count = self.switches.len();
        self.switches.retain(|k, _| from.switches.contains_key(k));
        self.changed |= self.switches.len() != count;
        for (hostname, &bits) in &from.switches {
            if self.switches.get(hostname) != Some(&bits) {
                self.switches.insert(hostname.clone(), bits);
                self.changed = true;
            }
        }
    }

    pub fn copy_rules(&mut self, from: &Self, hostname: &str) -> bool {
        if !self.has_same_rules(from, hostname) {
            self.set_bits(hostname, from.bits(hostname));
            self.changed = true;
        }
        self.changed
    }

    pub fn has_same_rules(&self, other: &Self, hostname: &str) -> bool {
        self.bits(hostname) == other.bits(hostname)
    }

    fn bits(&self, hostname: &str) -> u32 {
        self.switches.get(hostname).copied().unwrap_or(0)
    }

    fn set_bits(&mut self, hostname: &str, bits: u32) {
        if bits == 0 {
            self.switches.shift_remove(hostname);
        } else if let Some(current) = self.switches.get_mut(hostname) {
            *current = bits;
        } else {
            self.switches.insert(hostname.to_owned(), bits);
        }
    }

    pub fn toggle(&mut self, name: &str, hostname: &str, state: u32) -> bool {
        let Some(offset) = switch_offset(name) else {
            return false;
        };
        if state == self.evaluate_one(name, hostname) {
            return false;
        }
        self.set_bits(hostname, self.bits(hostname) & !(3 << offset) | state << offset);
        self.changed = true;
        true
    }

    /// Flip the switch if there is no state.
    fn toggle_one(&mut self, name: &str, hostname: &str, state: Option<bool>) -> bool {
        let Some(offset) = switch_offset(name) else {
            return false;
        };
        let current = self.evaluate(name, hostname);
        let state = state.unwrap_or(!current);
        if state == current {
            return false;
        }
        let bits = self.bits(hostname) & !(3 << offset);
        self.set_bits(hostname, bits);
        // No need for a rule if the wanted state is inherited
        if self.evaluate(name, hostname) != state {
            self.set_bits(hostname, bits | (if state { 1 } else { 2 }) << offset);
        }
        self.changed = true;
        true
    }

    /// With `deep`, all descendants will inherit the state.
    pub fn toggle_all(&mut self, name: &str, hostname: &str, deep: bool, state: Option<bool>) -> bool {
        let toggled = self.toggle_one(name, hostname, state);
        if !deep {
            return toggled;
        }
        let is_descendant = |s: &&String| s.strip_suffix(hostname).is_some_and(|rest| rest.ends_with('.'));
        let descendants: Vec<String> = self.switches.keys().filter(is_descendant).cloned().collect();
        for descendant in descendants {
            self.toggle(name, &descendant, 0);
        }
        self.changed
    }

    pub fn evaluate_one(&self, name: &str, hostname: &str) -> u32 {
        switch_offset(name).map_or(0, |offset| self.bits(hostname) >> offset & 3)
    }

    pub fn evaluate(&mut self, name: &str, hostname: &str) -> bool {
        self.r = 0;
        let Some(offset) = switch_offset(name) else {
            return false;
        };
        name.clone_into(&mut self.n);
        if self.switches.is_empty() {
            return false;
        }
        for hostname in decompose_hostname(hostname) {
            let state = self.bits(hostname) >> offset & 3;
            if state != 0 {
                hostname.clone_into(&mut self.z);
                self.r = state;
                return state == 1;
            }
        }
        false
    }

    pub fn to_list(&self) -> Vec<String> {
        let mut out = vec![];
        for (hostname, bits) in &self.switches {
            let hostname = punycode::to_unicode(hostname);
            for (i, name) in SWITCHES.iter().enumerate() {
                match bits >> (i * 2) & 3 {
                    0 => {}
                    state => out.push(format!("{name}: {hostname} {}", state == 1)),
                }
            }
        }
        out
    }

    pub fn add_from_text(&mut self, text: &str) {
        for_each_rule(text, |parts| {
            self.add(parts);
        });
    }

    fn parse<'a>(parts: &[&'a str]) -> Option<(&'a str, String, u32)> {
        let &[name, hostname, state, ..] = parts else {
            return None;
        };
        Some((name.strip_suffix(':')?, punycode::to_ascii(hostname), state_from_name(state)?))
    }

    /// Returns `false` if this is not a known switch.
    pub fn add(&mut self, parts: &[&str]) -> bool {
        let Some((name, hostname, state)) = Self::parse(parts) else {
            return false;
        };
        if switch_offset(name).is_none() {
            return false;
        }
        self.toggle(name, &hostname, state);
        true
    }

    pub fn remove(&mut self, parts: &[&str]) -> bool {
        let Some((name, hostname, _)) = Self::parse(parts) else {
            return false;
        };
        self.toggle(name, &hostname, 0);
        true
    }
}
