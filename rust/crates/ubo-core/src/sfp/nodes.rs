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

//! Syntax tree of a line. All the values must be the same as in
//! `src/js/static-filtering-parser.js`.

// Types of nodes
pub const NOOP: u32 = 0;
pub const LINE_RAW: u32 = 1;
pub const LINE_BODY: u32 = 2;
pub const WHITESPACE: u32 = 3;
pub const COMMENT: u32 = 4;
pub const IGNORE: u32 = 5;
pub const EXT_RAW: u32 = 6;
pub const EXT_OPTIONS_ANCHOR: u32 = 7;
pub const EXT_OPTIONS: u32 = 8;
pub const EXT_DECORATION: u32 = 9;
pub const EXT_PATTERN_RAW: u32 = 10;
pub const EXT_PATTERN_COSMETIC: u32 = 11;
pub const EXT_PATTERN_HTML: u32 = 12;
pub const EXT_PATTERN_RESPONSEHEADER: u32 = 13;
pub const EXT_PATTERN_SCRIPTLET: u32 = 14;
pub const EXT_PATTERN_SCRIPTLET_TOKEN: u32 = 15;
pub const EXT_PATTERN_SCRIPTLET_ARGS: u32 = 16;
pub const EXT_PATTERN_SCRIPTLET_ARG: u32 = 17;
pub const NET_RAW: u32 = 18;
pub const NET_EXCEPTION: u32 = 19;
pub const NET_PATTERN_RAW: u32 = 20;
pub const NET_PATTERN: u32 = 21;
pub const NET_PATTERN_PART: u32 = 22;
pub const NET_PATTERN_PART_SPECIAL: u32 = 23;
pub const NET_PATTERN_PART_UNICODE: u32 = 24;
pub const NET_PATTERN_LEFT_HNANCHOR: u32 = 25;
pub const NET_PATTERN_LEFT_ANCHOR: u32 = 26;
pub const NET_PATTERN_RIGHT_ANCHOR: u32 = 27;
pub const NET_OPTIONS_ANCHOR: u32 = 28;
pub const NET_OPTIONS: u32 = 29;
pub const NET_OPTION_SEPARATOR: u32 = 30;
pub const NET_OPTION_SENTINEL: u32 = 31;
pub const NET_OPTION_RAW: u32 = 32;
pub const NET_OPTION_NAME_NOT: u32 = 33;
pub const NET_OPTION_NAME_UNKNOWN: u32 = 34;
pub const NET_OPTION_NAME_1P: u32 = 35;
pub const NET_OPTION_NAME_STRICT1P: u32 = 36;
pub const NET_OPTION_NAME_3P: u32 = 37;
pub const NET_OPTION_NAME_STRICT3P: u32 = 38;
pub const NET_OPTION_NAME_ALL: u32 = 39;
pub const NET_OPTION_NAME_BADFILTER: u32 = 40;
pub const NET_OPTION_NAME_CNAME: u32 = 41;
pub const NET_OPTION_NAME_CSP: u32 = 42;
pub const NET_OPTION_NAME_CSS: u32 = 43;
pub const NET_OPTION_NAME_DENYALLOW: u32 = 44;
pub const NET_OPTION_NAME_DOC: u32 = 45;
pub const NET_OPTION_NAME_EHIDE: u32 = 46;
pub const NET_OPTION_NAME_EMPTY: u32 = 47;
pub const NET_OPTION_NAME_FONT: u32 = 48;
pub const NET_OPTION_NAME_FRAME: u32 = 49;
pub const NET_OPTION_NAME_FROM: u32 = 50;
pub const NET_OPTION_NAME_GENERICBLOCK: u32 = 51;
pub const NET_OPTION_NAME_GHIDE: u32 = 52;
pub const NET_OPTION_NAME_RESPONSEHEADER: u32 = 53;
pub const NET_OPTION_NAME_IMAGE: u32 = 54;
pub const NET_OPTION_NAME_IMPORTANT: u32 = 55;
pub const NET_OPTION_NAME_INLINEFONT: u32 = 56;
pub const NET_OPTION_NAME_INLINESCRIPT: u32 = 57;
pub const NET_OPTION_NAME_IPADDRESS: u32 = 58;
pub const NET_OPTION_NAME_MATCHCASE: u32 = 59;
pub const NET_OPTION_NAME_MEDIA: u32 = 60;
pub const NET_OPTION_NAME_METHOD: u32 = 61;
pub const NET_OPTION_NAME_MP4: u32 = 62;
pub const NET_OPTION_NAME_NOOP: u32 = 63;
pub const NET_OPTION_NAME_OBJECT: u32 = 64;
pub const NET_OPTION_NAME_OTHER: u32 = 65;
pub const NET_OPTION_NAME_PERMISSIONS: u32 = 66;
pub const NET_OPTION_NAME_PING: u32 = 67;
pub const NET_OPTION_NAME_POPUNDER: u32 = 68;
pub const NET_OPTION_NAME_POPUP: u32 = 69;
pub const NET_OPTION_NAME_REASON: u32 = 70;
pub const NET_OPTION_NAME_REDIRECT: u32 = 71;
pub const NET_OPTION_NAME_REDIRECTRULE: u32 = 72;
pub const NET_OPTION_NAME_REMOVEPARAM: u32 = 73;
pub const NET_OPTION_NAME_REPLACE: u32 = 74;
pub const NET_OPTION_NAME_REQUESTHEADER: u32 = 75;
pub const NET_OPTION_NAME_SCRIPT: u32 = 76;
pub const NET_OPTION_NAME_SHIDE: u32 = 77;
pub const NET_OPTION_NAME_TO: u32 = 78;
pub const NET_OPTION_NAME_TOP: u32 = 79;
pub const NET_OPTION_NAME_URLSKIP: u32 = 80;
pub const NET_OPTION_NAME_URLTRANSFORM: u32 = 81;
pub const NET_OPTION_NAME_XHR: u32 = 82;
pub const NET_OPTION_NAME_WEBRTC: u32 = 83;
pub const NET_OPTION_NAME_WEBSOCKET: u32 = 84;
pub const NET_OPTION_ASSIGN: u32 = 85;
pub const NET_OPTION_QUOTE: u32 = 86;
pub const NET_OPTION_VALUE: u32 = 87;
pub const OPTION_VALUE_DOMAIN_LIST: u32 = 88;
pub const OPTION_VALUE_DOMAIN_RAW: u32 = 89;
pub const OPTION_VALUE_NOT: u32 = 90;
pub const OPTION_VALUE_DOMAIN: u32 = 91;
pub const OPTION_VALUE_SEPARATOR: u32 = 92;
pub const PREPARSE_DIRECTIVE: u32 = 93;
pub const PREPARSE_DIRECTIVE_VALUE: u32 = 94;
pub const PREPARSE_DIRECTIVE_IF: u32 = 95;
pub const PREPARSE_DIRECTIVE_IF_VALUE: u32 = 96;
pub const COMMENT_URL: u32 = 97;
pub const TYPE_COUNT: usize = 98;

// Flags of nodes
pub const FLAG_IGNORE: u32 = 1;
pub const FLAG_ERROR: u32 = 2;
pub const FLAG_IS_NEGATED: u32 = 4;
pub const FLAG_OPTION_HAS_VALUE: u32 = 8;
pub const FLAG_PATTERN_UNTOKENIZABLE: u32 = 16;

// Types of lines, then what they are more specifically
pub const AST_TYPE_NETWORK_PATTERN_ANY: u32 = 0;
pub const AST_TYPE_NONE: u32 = 0;
pub const AST_TYPE_NETWORK_PATTERN_HOSTNAME: u32 = 1;
pub const AST_TYPE_UNKNOWN: u32 = 1;
pub const AST_TYPE_COMMENT: u32 = 2;
pub const AST_TYPE_NETWORK_PATTERN_PLAIN: u32 = 2;
pub const AST_TYPE_NETWORK: u32 = 3;
pub const AST_TYPE_NETWORK_PATTERN_REGEX: u32 = 3;
pub const AST_TYPE_EXTENDED: u32 = 4;
pub const AST_TYPE_NETWORK_PATTERN_GENERIC: u32 = 4;
pub const AST_TYPE_NETWORK_PATTERN_BAD: u32 = 5;
pub const AST_TYPE_EXTENDED_COSMETIC: u32 = 6;
pub const AST_TYPE_EXTENDED_SCRIPTLET: u32 = 7;
pub const AST_TYPE_EXTENDED_HTML: u32 = 8;
pub const AST_TYPE_EXTENDED_RESPONSEHEADER: u32 = 9;
pub const AST_TYPE_COMMENT_PREPARSER: u32 = 10;

// Flags of lines
pub const AST_FLAG_UNSUPPORTED: u32 = 1;
pub const AST_FLAG_IGNORE: u32 = 2;
pub const AST_FLAG_HAS_ERROR: u32 = 4;
pub const AST_FLAG_IS_EXCEPTION: u32 = 8;
pub const AST_FLAG_EXT_STRONG: u32 = 16;
pub const AST_FLAG_EXT_STYLE: u32 = 32;
pub const AST_FLAG_EXT_SCRIPTLET_ADG: u32 = 64;
pub const AST_FLAG_NET_PATTERN_LEFT_HNANCHOR: u32 = 128;
pub const AST_FLAG_NET_PATTERN_RIGHT_PATHANCHOR: u32 = 256;
pub const AST_FLAG_NET_PATTERN_LEFT_ANCHOR: u32 = 512;
pub const AST_FLAG_NET_PATTERN_RIGHT_ANCHOR: u32 = 1024;
pub const AST_FLAG_HAS_OPTIONS: u32 = 2048;

// Errors
pub const AST_ERROR_NONE: u32 = 1;
pub const AST_ERROR_REGEX: u32 = 2;
pub const AST_ERROR_PATTERN: u32 = 4;
pub const AST_ERROR_DOMAIN_NAME: u32 = 8;
pub const AST_ERROR_OPTION_DUPLICATE: u32 = 16;
pub const AST_ERROR_OPTION_UNKNOWN: u32 = 32;
pub const AST_ERROR_OPTION_BADVALUE: u32 = 64;
pub const AST_ERROR_OPTION_EXCLUDED: u32 = 128;
pub const AST_ERROR_IF_TOKEN_UNKNOWN: u32 = 256;
pub const AST_ERROR_UNTRUSTED_SOURCE: u32 = 512;
pub const AST_ERROR_CAPABILITY: u32 = 1024;

/// Type of the node for a network filter option.
pub fn from_option_name(name: &str) -> Option<u32> {
    Some(match name {
        "1p" | "first-party" => NET_OPTION_NAME_1P,
        "strict1p" | "strict-first-party" => NET_OPTION_NAME_STRICT1P,
        "3p" | "third-party" => NET_OPTION_NAME_3P,
        "strict3p" | "strict-third-party" => NET_OPTION_NAME_STRICT3P,
        "all" => NET_OPTION_NAME_ALL,
        "badfilter" => NET_OPTION_NAME_BADFILTER,
        "cname" => NET_OPTION_NAME_CNAME,
        "csp" => NET_OPTION_NAME_CSP,
        "css" | "stylesheet" => NET_OPTION_NAME_CSS,
        "denyallow" => NET_OPTION_NAME_DENYALLOW,
        "doc" | "document" => NET_OPTION_NAME_DOC,
        "ehide" | "elemhide" => NET_OPTION_NAME_EHIDE,
        "empty" => NET_OPTION_NAME_EMPTY,
        "font" => NET_OPTION_NAME_FONT,
        "frame" | "subdocument" => NET_OPTION_NAME_FRAME,
        "from" | "domain" => NET_OPTION_NAME_FROM,
        "genericblock" => NET_OPTION_NAME_GENERICBLOCK,
        "ghide" | "generichide" => NET_OPTION_NAME_GHIDE,
        "image" => NET_OPTION_NAME_IMAGE,
        "important" => NET_OPTION_NAME_IMPORTANT,
        "inline-font" => NET_OPTION_NAME_INLINEFONT,
        "inline-script" => NET_OPTION_NAME_INLINESCRIPT,
        "ipaddress" => NET_OPTION_NAME_IPADDRESS,
        "match-case" => NET_OPTION_NAME_MATCHCASE,
        "media" => NET_OPTION_NAME_MEDIA,
        "method" => NET_OPTION_NAME_METHOD,
        "mp4" => NET_OPTION_NAME_MP4,
        "_" => NET_OPTION_NAME_NOOP,
        "object" | "object-subrequest" => NET_OPTION_NAME_OBJECT,
        "other" => NET_OPTION_NAME_OTHER,
        "permissions" => NET_OPTION_NAME_PERMISSIONS,
        "ping" | "beacon" => NET_OPTION_NAME_PING,
        "popunder" => NET_OPTION_NAME_POPUNDER,
        "popup" => NET_OPTION_NAME_POPUP,
        "reason" => NET_OPTION_NAME_REASON,
        "redirect" | "rewrite" => NET_OPTION_NAME_REDIRECT,
        "redirect-rule" => NET_OPTION_NAME_REDIRECTRULE,
        "removeparam" | "queryprune" => NET_OPTION_NAME_REMOVEPARAM,
        "replace" => NET_OPTION_NAME_REPLACE,
        "requestheader" => NET_OPTION_NAME_REQUESTHEADER,
        "responseheader" | "header" => NET_OPTION_NAME_RESPONSEHEADER,
        "script" => NET_OPTION_NAME_SCRIPT,
        "shide" | "specifichide" => NET_OPTION_NAME_SHIDE,
        "to" => NET_OPTION_NAME_TO,
        "top" => NET_OPTION_NAME_TOP,
        "urlskip" => NET_OPTION_NAME_URLSKIP,
        "uritransform" => NET_OPTION_NAME_URLTRANSFORM,
        "xhr" | "xmlhttprequest" => NET_OPTION_NAME_XHR,
        "webrtc" => NET_OPTION_NAME_WEBRTC,
        "websocket" => NET_OPTION_NAME_WEBSOCKET,
        _ => return None,
    })
}
