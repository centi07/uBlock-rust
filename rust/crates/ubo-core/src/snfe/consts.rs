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

//! Values shared by the filter compiler and the matching engine. These are part
//! of the compiled list format.

use serde::{Deserialize, Serialize};

// Category bits:
//   0-1: block=0, allow=1, block important=2
//   3-4: party
//   5-9: type
//   10: headers-based filters
//   11-13: modifier type
pub const BLOCK: u32 = 0;
pub const ALLOW: u32 = 1;
pub const IMPORTANT: u32 = 1 << 1;
pub const ACTION_MASK: u32 = ALLOW | IMPORTANT;
pub const FIRST_PARTY: u32 = 1 << 3;
pub const THIRD_PARTY: u32 = 1 << 4;
pub const TYPE_SHIFT: u32 = 5;
pub const TYPE_MASK: u32 = 0b11111 << TYPE_SHIFT;
pub const HEADERS: u32 = 1 << 10;
pub const MODIFY_SHIFT: u32 = 11;
pub const MODIFY_MASK: u32 = 0b111 << MODIFY_SHIFT;

// Reserved token hashes, never produced by tokenizing a string.
pub const DOT_TOKEN: u32 = 0x1000_0000;
pub const ANY_TOKEN: u32 = 0x2000_0000;
pub const ANY_HTTPS_TOKEN: u32 = 0x3000_0000;
pub const ANY_HTTP_TOKEN: u32 = 0x4000_0000;
pub const NO_TOKEN: u32 = 0x5000_0000;

pub const MAX_TOKEN_LENGTH: usize = 7;

pub const OTHER_TYPE: u32 = 11;

/// Request type to type value, `None` if unknown.
pub fn type_value(name: &str) -> Option<u32> {
    Some(match name {
        "no_type" => 0,
        "stylesheet" => 1,
        "image" => 2,
        "object" | "object_subrequest" => 3,
        "script" => 4,
        "fetch" | "xmlhttprequest" => 5,
        "sub_frame" => 6,
        "font" => 7,
        "media" => 8,
        "websocket" => 9,
        "beacon" | "ping" => 10,
        "other" => OTHER_TYPE,
        "popup" => 12,
        "popunder" => 13,
        "main_frame" => 14,
        "generichide" => 15,
        "specifichide" => 16,
        "inline-font" => 17,
        "inline-script" => 18,
        "cname" => 19,
        "webrtc" => 20,
        "unsupported" => 21,
        _ => return None,
    })
}

/// Type value to filter option name.
pub const TYPE_NAMES: [&str; 24] = [
    "", "stylesheet", "image", "object", "script", "xhr", "frame", "font", "media", "websocket",
    "ping", "other", "popup", "popunder", "document", "generichide", "specifichide", "inline-font",
    "inline-script", "cname", "", "", "webrtc", "unsupported",
];

/// Indexed by position of the bit in the request method bitmap.
pub const METHOD_NAMES: [&str; 9] =
    ["", "connect", "delete", "get", "head", "options", "patch", "post", "put"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum ModifierType {
    Redirect = 1,
    RedirectRule,
    RemoveParam,
    Csp,
    Permissions,
    UriTransform,
    Replace,
    UrlSkip,
}

impl ModifierType {
    const ALL: [(Self, &'static str); 8] = [
        (Self::Redirect, "redirect"),
        (Self::RedirectRule, "redirect-rule"),
        (Self::RemoveParam, "removeparam"),
        (Self::Csp, "csp"),
        (Self::Permissions, "permissions"),
        (Self::UriTransform, "uritransform"),
        (Self::Replace, "replace"),
        (Self::UrlSkip, "urlskip"),
    ];

    pub fn from_id(id: u32) -> Option<Self> {
        Self::ALL.iter().map(|e| e.0).find(|&e| e as u32 == id)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|e| e.1 == name).map(|e| e.0)
    }

    pub fn name(self) -> &'static str {
        Self::ALL[self as usize - 1].1
    }

    /// Both redirect types share the same realm.
    pub const fn realm(self) -> u32 {
        let id = self as u32;
        (if id == 1 { 1 } else { id - 1 }) << MODIFY_SHIFT
    }
}

/// Identifiers of filter units.
pub mod fid {
    pub const ANY: u32 = 0;
    pub const IMPORTANT: u32 = 1;
    pub const PLAIN: u32 = 2;
    pub const PLAIN1: u32 = 3;
    pub const PLAIN_X: u32 = 4;
    pub const GENERIC: u32 = 5;
    pub const ANCHOR_HN_LEFT: u32 = 6;
    pub const ANCHOR_HN: u32 = 7;
    pub const ANCHOR_LEFT: u32 = 8;
    pub const ANCHOR_RIGHT: u32 = 9;
    pub const TRAILING_SEPARATOR: u32 = 10;
    pub const REGEX: u32 = 11;
    pub const METHOD: u32 = 12;
    pub const NOT_TYPE: u32 = 13;
    // Domain options have eight units each: one for a single hostname, others
    // are at the offsets below, to which 1 is added for negated domains.
    pub const FROM: u32 = 14;
    pub const TO: u32 = 22;
    pub const TOP: u32 = 30;
    pub const DOMAIN_ENTITY: u32 = 2;
    pub const DOMAIN_SET: u32 = 4;
    pub const DOMAIN_REGEX: u32 = 6;
    pub const DENY_ALLOW: u32 = 38;
    pub const MODIFIER: u32 = 39;
    pub const HIT_ANY: u32 = 41;
    pub const COMPOSITE_ALL: u32 = 42;
    pub const STRICT_PARTY: u32 = 52;
    pub const RESPONSE_HEADERS: u32 = 53;
    pub const REQUEST_HEADERS: u32 = 54;
    pub const IP_ADDRESS: u32 = 55;
    pub const MESSAGE: u32 = 56;
    pub const PLAIN_LONG: u32 = 57;
}
