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

use super::nodes::*;
use super::selector::{SelectorCompiler, SelectorOptions};
use super::{Host, preparser, values};
use crate::arglist::ArglistParser;
use crate::js::{
    Utf16Offsets, byte_at, encode_uri_component, find_from, is_space, is_word, leading_space, regex_literal_body,
    regex_source, slice, slice_from, trailing_space, trim,
};
use crate::regex::Regex;
use std::cell::OnceCell;
use std::collections::HashSet;

#[derive(Clone, Debug, Default)]
pub struct ParserOptions {
    /// Create all the nodes useful to an editor.
    pub interactive: bool,
    pub trusted_source: bool,
    /// Resources which can be used only by trusted sources.
    pub trusted_tokens: Option<HashSet<String>>,
    pub native_css_has: bool,
    pub can_filter_response_body: bool,
    /// Types of nodes which are not supported.
    pub bad_types: Vec<u32>,
}

/// Index of a node, 0 for none.
pub type NodeId = u32;

#[derive(Clone, Copy, Debug, Default)]
struct Node {
    right: NodeId,
    kind: u32,
    down: NodeId,
    beg: u32,
    end: u32,
    flags: u32,
    /// Index of normalized content, 0 for none
    transform: u32,
}

const NODE_SIZE: u32 = 7;

/// Compiled selector of an extended filter.
#[derive(Clone, Debug, Default)]
pub struct ExtResult {
    pub exception: bool,
    pub raw: String,
    pub compiled: Option<String>,
    pub error: Option<String>,
}

pub struct Ast {
    pub raw: String,
    nodes: Vec<Node>,
    transforms: Vec<String>,
    /// Node of each type listed in `register`, others are stale.
    lookup: [NodeId; TYPE_COUNT],
    register: Vec<u32>,
    pub kind: u32,
    pub flavor: u32,
    pub flags: u32,
    pub error: u32,
    pub result: ExtResult,
}

/// Items of a domain list.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DomainEntry<'a> {
    pub hn: &'a str,
    pub not: bool,
    pub bad: bool,
}

impl Ast {
    fn new() -> Self {
        Self {
            raw: String::new(),
            nodes: vec![Node::default()],
            transforms: vec![String::new()],
            lookup: [0; TYPE_COUNT],
            register: vec![],
            kind: AST_TYPE_NONE,
            flavor: AST_TYPE_NONE,
            flags: 0,
            error: 0,
            result: ExtResult::default(),
        }
    }

    fn reset(&mut self, raw: &str) {
        self.raw.clear();
        self.raw.push_str(raw);
        self.nodes.truncate(1);
        self.transforms.truncate(1);
        self.register.clear();
        self.kind = AST_TYPE_NONE;
        self.flavor = AST_TYPE_NONE;
        self.flags = 0;
        self.error = 0;
    }

    fn alloc(&mut self, kind: u32, beg: usize, end: usize) -> NodeId {
        self.nodes.push(Node { kind, beg: beg as u32, end: end as u32, ..Node::default() });
        self.nodes.len() as NodeId - 1
    }

    fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id as usize]
    }

    fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id as usize]
    }

    fn add_node_flags(&mut self, id: NodeId, flags: u32) {
        if id != 0 {
            self.node_mut(id).flags |= flags;
        }
    }

    fn has_node_flags(&self, id: NodeId, flags: u32) -> bool {
        self.node(id).flags & flags != 0
    }

    fn set_transform(&mut self, id: NodeId, value: String) {
        self.node_mut(id).transform = self.transforms.len() as u32;
        self.transforms.push(value);
    }

    fn register(&mut self, kind: u32, id: NodeId) {
        self.register.push(kind);
        self.lookup[kind as usize] = id;
    }

    /// A bad filter because of one of its nodes.
    fn reject(&mut self, id: NodeId) {
        self.add_node_flags(id, FLAG_ERROR);
        self.flags |= AST_FLAG_HAS_ERROR;
    }

    /// Types of the most significant nodes, in the order they were found.
    pub fn node_types(&self) -> &[u32] {
        &self.register
    }

    pub fn branch(&self, kind: u32) -> NodeId {
        if self.register.contains(&kind) { self.lookup[kind as usize] } else { 0 }
    }

    pub fn has_options(&self) -> bool {
        self.flags & AST_FLAG_HAS_OPTIONS != 0
    }

    pub fn has_error(&self) -> bool {
        self.flags & AST_FLAG_HAS_ERROR != 0
    }

    pub fn is_exception(&self) -> bool {
        self.flags & AST_FLAG_IS_EXCEPTION != 0
    }

    pub fn is_negated(&self, kind: u32) -> bool {
        self.has_node_flags(self.branch(kind), FLAG_IS_NEGATED)
    }

    pub fn is_network_filter(&self) -> bool {
        self.kind == AST_TYPE_NETWORK
    }

    /// Normalized content of a node.
    pub fn text(&self, id: NodeId) -> &str {
        let node = self.node(id);
        if node.transform != 0 {
            return &self.transforms[node.transform as usize];
        }
        slice(&self.raw, node.beg as usize, node.end as usize)
    }

    fn descendants(&self, root: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        let mut stack = vec![self.node(root).down];
        std::iter::from_fn(move || {
            loop {
                let id = stack.pop()?;
                if id != 0 {
                    stack.extend([self.node(id).right, self.node(id).down]);
                    return Some(id);
                }
            }
        })
    }

    pub fn option_value(&self, kind: u32) -> &str {
        let mut nodes = self.descendants(self.branch(kind));
        nodes.find(|&id| self.node(id).kind == NET_OPTION_VALUE).map_or("", |id| self.text(id))
    }

    pub fn network_pattern(&self) -> &str {
        self.text(self.branch(NET_PATTERN))
    }

    /// Name of a scriptlet followed by its arguments.
    pub fn scriptlet_args(&self) -> Vec<&str> {
        let nodes = self.descendants(self.branch(EXT_PATTERN_SCRIPTLET));
        nodes
            .filter(|&id| matches!(self.node(id).kind, EXT_PATTERN_SCRIPTLET_TOKEN | EXT_PATTERN_SCRIPTLET_ARG))
            .map(|id| self.text(id))
            .collect()
    }

    /// Hostnames, entities, regular expressions, etc. in a filter option.
    pub fn domains(&self, kind: u32) -> impl Iterator<Item = DomainEntry<'_>> {
        let (mut not, mut bad) = (false, false);
        self.descendants(self.branch(kind)).filter_map(move |id| {
            match self.node(id).kind {
                OPTION_VALUE_DOMAIN_RAW => {
                    not = false;
                    bad = self.has_node_flags(id, FLAG_ERROR);
                }
                OPTION_VALUE_NOT => not = true,
                OPTION_VALUE_DOMAIN => return Some(DomainEntry { hn: self.text(id), not, bad }),
                _ => {}
            }
            None
        })
    }

    /// Flat list of nodes, with offsets as UTF-16 units. A node is referred to
    /// by its position in the list.
    pub fn export_nodes(&self) -> Vec<u32> {
        let offsets = Utf16Offsets::new(&self.raw);
        let export = |n: &Node| {
            let (right, down) = (n.right * NODE_SIZE, n.down * NODE_SIZE);
            [right, n.kind, down, offsets.get(n.beg), offsets.get(n.end), n.flags, n.transform]
        };
        self.nodes.iter().flat_map(export).collect()
    }

    /// Pairs of type and node.
    pub fn export_register(&self) -> Vec<u32> {
        self.register.iter().flat_map(|&kind| [kind, self.lookup[kind as usize] * NODE_SIZE]).collect()
    }

    pub fn transforms(&self) -> &[String] {
        &self.transforms
    }
}

/// Siblings, in order.
#[derive(Clone, Copy, Default)]
struct Chain {
    first: NodeId,
    last: NodeId,
}

impl Chain {
    /// No-op if there is no node to add.
    fn push(&mut self, ast: &mut Ast, id: NodeId) -> NodeId {
        if id == 0 {
            return 0;
        }
        if self.first == 0 {
            self.first = id;
        } else {
            ast.node_mut(self.last).right = id;
        }
        self.last = id;
        id
    }

    fn add(&mut self, ast: &mut Ast, kind: u32, beg: usize, end: usize) -> NodeId {
        let id = ast.alloc(kind, beg, end);
        self.push(ast, id)
    }
}

/// What is allowed in a list of domains.
#[derive(Clone, Copy, Default)]
struct DomainRules {
    wildcard: bool,
    entity: bool,
    single_wildcard: bool,
    negated: bool,
    regex: bool,
    ancestor: bool,
    path: bool,
}

const DENYALLOW_LIST: DomainRules = DomainRules {
    wildcard: false,
    entity: false,
    single_wildcard: false,
    negated: false,
    regex: false,
    ancestor: false,
    path: false,
};
const FROMTO_LIST: DomainRules = DomainRules { entity: true, negated: true, regex: true, ..DENYALLOW_LIST };
const EXT_LIST: DomainRules = DomainRules { single_wildcard: true, ancestor: true, path: true, ..FROMTO_LIST };
const WILDCARD: DomainRules = DomainRules { wildcard: true, ..DENYALLOW_LIST };

#[derive(Debug, PartialEq)]
enum Normalized {
    Unchanged,
    Invalid,
    Changed(String),
}

/// HTTP headers which can be removed by a filter.
pub const REMOVABLE_HEADERS: [&str; 4] = ["location", "refresh", "report-to", "set-cookie"];

pub struct Parser {
    pub options: ParserOptions,
    pub host: Host,
    pub ast: Ast,
    selector_compiler: SelectorCompiler,
    unicode_hostname: OnceCell<Option<Box<dyn Regex>>>,
    // About the current line
    has_whitespace: bool,
    has_unicode: bool,
    has_uppercase: bool,
}

impl Parser {
    pub fn new(host: Host, options: ParserOptions) -> Self {
        Self {
            selector_compiler: SelectorCompiler::new(host, options.native_css_has),
            options,
            host,
            ast: Ast::new(),
            unicode_hostname: OnceCell::new(),
            has_whitespace: false,
            has_unicode: false,
            has_uppercase: false,
        }
    }

    pub fn parse(&mut self, raw: &str) {
        self.ast.reset(raw);
        self.ast.result.error = None;
        let root = self.ast.alloc(LINE_RAW, 0, raw.len());
        if raw.is_empty() {
            return;
        }
        let mut down = self.parse_common(raw);
        if down == 0 {
            self.has_whitespace = raw.contains(is_space);
            down = self.parse_raw(raw);
        }
        self.ast.node_mut(root).down = down;
    }

    /// Fast-track very common simple filters, without validation.
    fn parse_common(&mut self, raw: &str) -> NodeId {
        let len = raw.len();
        match byte_at(raw, 0) {
            b'|' => {
                let anchors = AST_FLAG_NET_PATTERN_LEFT_HNANCHOR | AST_FLAG_NET_PATTERN_RIGHT_PATHANCHOR;
                // ||example.com^
                if is_hostname_pattern(raw) {
                    self.ast.flags = anchors;
                    return self.common_network(AST_TYPE_NETWORK_PATTERN_HOSTNAME, 2, len - 1, len, false);
                }
                // ||example.com^$third-party
                if let Some(pattern) = raw.strip_suffix("$third-party")
                    && is_hostname_pattern(pattern)
                {
                    self.ast.flags = anchors | AST_FLAG_HAS_OPTIONS;
                    let end = pattern.len();
                    return self.common_network(AST_TYPE_NETWORK_PATTERN_HOSTNAME, 2, end - 1, end, true);
                }
                // ||example.com/path/to/resource
                let is_plain = |b: u8| is_plain_char(b) || b == b',';
                if len > 2 && raw.starts_with("||") && raw.bytes().skip(2).all(is_plain) {
                    self.ast.flags = AST_FLAG_NET_PATTERN_LEFT_HNANCHOR;
                    return self.common_network(AST_TYPE_NETWORK_PATTERN_PLAIN, 2, len, len, false);
                }
            }
            b'#' if is_plain_generic_cosmetic(raw) => return self.common_cosmetic(raw),
            c @ (b'0' | b'1') => {
                // 127.0.0.1 example.com
                // 0.0.0.0 example.com
                let prefix = if c == b'1' { "127.0.0.1 " } else { "0.0.0.0 " };
                if raw.strip_prefix(prefix).is_some_and(is_hosts_entry) {
                    return self.common_network(AST_TYPE_NETWORK_PATTERN_HOSTNAME, prefix.len(), len, len, false);
                }
            }
            // example.com
            // -resource.
            _ if len > 1 && raw.bytes().all(is_plain_char) && regex_delimiters(raw).is_none() => {
                let flavor =
                    if is_hostname(raw) { AST_TYPE_NETWORK_PATTERN_HOSTNAME } else { AST_TYPE_NETWORK_PATTERN_PLAIN };
                return self.common_network(flavor, 0, len, len, false);
            }
            _ => {}
        }
        0
    }

    fn common_network(&mut self, flavor: u32, beg: usize, end: usize, raw_end: usize, third_party: bool) -> NodeId {
        let ast = &mut self.ast;
        ast.kind = AST_TYPE_NETWORK;
        ast.flavor = flavor;
        let len = ast.raw.len();
        let body = ast.alloc(LINE_BODY, 0, len);
        let net = ast.alloc(NET_RAW, 0, len);
        ast.node_mut(body).down = net;
        let mut top = Chain::default();
        // As in the original, the options are part of the raw pattern here.
        let pattern_raw = top.add(ast, NET_PATTERN_RAW, 0, len);
        ast.node_mut(net).down = pattern_raw;
        ast.register(NET_PATTERN_RAW, pattern_raw);
        let mut parts = Chain::default();
        if beg == 2 {
            parts.add(ast, NET_PATTERN_LEFT_HNANCHOR, 0, beg);
        } else if beg != 0 {
            parts.add(ast, IGNORE, 0, beg);
        }
        let pattern = parts.add(ast, NET_PATTERN, beg, end);
        ast.register(NET_PATTERN, pattern);
        if end != raw_end {
            parts.add(ast, NET_PATTERN_PART_SPECIAL, end, raw_end);
        }
        ast.node_mut(pattern_raw).down = parts.first;
        if third_party {
            let beg = raw_end + 1;
            top.add(ast, NET_OPTIONS_ANCHOR, raw_end, beg);
            let options = top.add(ast, NET_OPTIONS, beg, len);
            ast.register(NET_OPTIONS, options);
            let option = ast.alloc(NET_OPTION_RAW, beg, len);
            ast.node_mut(options).down = option;
            let name = ast.alloc(NET_OPTION_NAME_3P, beg, len);
            ast.node_mut(option).down = name;
            ast.register(NET_OPTION_NAME_3P, name);
        }
        body
    }

    /// ##.ads-container
    fn common_cosmetic(&mut self, raw: &str) -> NodeId {
        let ast = &mut self.ast;
        ast.kind = AST_TYPE_EXTENDED;
        ast.flavor = AST_TYPE_EXTENDED_COSMETIC;
        let body = ast.alloc(LINE_BODY, 0, raw.len());
        let ext = ast.alloc(EXT_RAW, 0, raw.len());
        ast.node_mut(body).down = ext;
        let mut chain = Chain::default();
        let anchor = chain.add(ast, EXT_OPTIONS_ANCHOR, 0, 2);
        ast.register(EXT_OPTIONS_ANCHOR, anchor);
        let pattern = chain.add(ast, EXT_PATTERN_RAW, 2, raw.len());
        ast.register(EXT_PATTERN_RAW, pattern);
        ast.node_mut(ext).down = chain.first;
        let selector = ast.alloc(EXT_PATTERN_COSMETIC, 2, raw.len());
        ast.register(EXT_PATTERN_COSMETIC, selector);
        ast.node_mut(pattern).down = selector;
        ast.result.exception = false;
        ast.result.raw = raw[2..].to_owned();
        ast.result.compiled = Some(raw[2..].to_owned());
        body
    }

    fn parse_raw(&mut self, raw: &str) -> NodeId {
        let mut chain = Chain::default();
        let beg = leading_space(raw);
        if beg != 0 {
            chain.add(&mut self.ast, WHITESPACE, 0, beg);
            if beg == raw.len() {
                return chain.first;
            }
        }
        let end = raw.len() - trailing_space(raw);
        let body = chain.add(&mut self.ast, LINE_BODY, beg, end);
        let down = self.parse_filter(raw, beg, end);
        self.ast.node_mut(body).down = down;
        if end != raw.len() {
            chain.add(&mut self.ast, WHITESPACE, end, raw.len());
        }
        chain.first
    }

    fn parse_filter(&mut self, raw: &str, beg: usize, end: usize) -> NodeId {
        let s = &raw[beg..end];
        if is_comment(s) {
            let head = self.ast.alloc(COMMENT, beg, end);
            self.ast.kind = AST_TYPE_COMMENT;
            if self.options.interactive {
                let down = self.parse_comment(s, beg);
                self.ast.node_mut(head).down = down;
            }
            return head;
        }
        // An extended filter? (or rarely, a comment)
        if let Some((pos, len)) = find_ext_anchor(s) {
            let head = self.ast.alloc(EXT_RAW, beg, end);
            let down = self.parse_ext(raw, (beg, end), beg + pos, len);
            self.ast.node_mut(head).down = down;
            return head;
        }
        if s.starts_with('#') {
            self.ast.kind = AST_TYPE_COMMENT;
            return self.ast.alloc(COMMENT, beg, end);
        }
        // Good to know in advance to avoid costly tests later on
        self.has_uppercase = s.bytes().any(|b| b.is_ascii_uppercase());
        self.has_unicode = !s.is_ascii();
        // A network filter (probably)
        self.ast.kind = AST_TYPE_NETWORK;
        let comment = if self.has_whitespace { find_inline_comment(s) } else { None };
        let tail_beg = comment.map_or(end, |pos| beg + pos);
        let mut chain = Chain::default();
        let head = chain.add(&mut self.ast, NET_RAW, beg, tail_beg);
        let down = self.parse_net(raw, beg, tail_beg);
        self.ast.node_mut(head).down = down;
        if down == 0 {
            self.ast.kind = AST_TYPE_UNKNOWN;
            self.ast.flags |= AST_FLAG_UNSUPPORTED | AST_FLAG_HAS_ERROR;
        }
        if comment.is_some() {
            chain.add(&mut self.ast, COMMENT, tail_beg, end);
        }
        head
    }

    fn parse_comment(&mut self, s: &str, beg: usize) -> NodeId {
        let mut chain = Chain::default();
        let end = beg + s.len();
        let directive = ["!#else", "!#endif", "!#if ", "!#include "].into_iter().find(|d| s.starts_with(d));
        if let Some(directive) = directive {
            self.ast.flavor = AST_TYPE_COMMENT_PREPARSER;
            let value_beg = beg + directive.len();
            chain.add(&mut self.ast, PREPARSE_DIRECTIVE, beg, value_beg);
            if value_beg != end {
                let is_if = directive == "!#if ";
                let kind = if is_if { PREPARSE_DIRECTIVE_IF_VALUE } else { PREPARSE_DIRECTIVE_VALUE };
                let value = chain.add(&mut self.ast, kind, value_beg, end);
                self.ast.register(kind, value);
                if is_if && preparser::evaluate(trim(&s[directive.len()..]), &[]).is_none() {
                    self.ast.reject(value);
                    self.ast.error = AST_ERROR_IF_TOKEN_UNKNOWN;
                }
            }
            return chain.first;
        }
        let Some((url_beg, url_end)) = find_url(s) else {
            return 0;
        };
        chain.add(&mut self.ast, COMMENT, beg, beg + url_beg);
        chain.add(&mut self.ast, COMMENT_URL, beg + url_beg, beg + url_end);
        if url_end != s.len() {
            chain.add(&mut self.ast, COMMENT, beg + url_end, end);
        }
        chain.first
    }

    /***************************************************************************

      Network filters

    */

    fn parse_net(&mut self, raw: &str, beg: usize, end: usize) -> NodeId {
        let s = &raw[beg..end];
        let mut chain = Chain::default();
        let mut pattern_beg = beg;
        if s.starts_with("@@") {
            self.ast.flags |= AST_FLAG_IS_EXCEPTION;
            chain.add(&mut self.ast, NET_EXCEPTION, beg, beg + 2);
            pattern_beg += 2;
        }
        let Some(anchor) = find_net_anchor(s) else {
            return 0;
        };
        let anchor = beg + anchor;
        let mut tail = Chain::default();
        if anchor != end {
            tail.add(&mut self.ast, NET_OPTIONS_ANCHOR, anchor, anchor + 1);
            let options = tail.add(&mut self.ast, NET_OPTIONS, anchor + 1, end);
            self.ast.flags |= AST_FLAG_HAS_OPTIONS;
            self.ast.register(NET_OPTIONS, options);
            let down = self.parse_net_options(raw, anchor + 1, end);
            self.ast.node_mut(options).down = down;
        }
        let pattern = chain.add(&mut self.ast, NET_PATTERN_RAW, pattern_beg, anchor);
        self.ast.register(NET_PATTERN_RAW, pattern);
        let down = self.parse_net_pattern(slice(raw, pattern_beg, anchor), pattern_beg);
        self.ast.node_mut(pattern).down = down;
        chain.push(&mut self.ast, tail.first);
        if self.ast.kind == AST_TYPE_NETWORK {
            self.validate_net();
        }
        chain.first
    }

    fn validate_net(&mut self) {
        let host = self.host;
        let ast = &self.ast;
        let is_exception = ast.is_exception();
        let (mut abstract_types, mut behavior_types, mut doc_types) = (false, false, false);
        let (mut unredirectable_types, mut request_types) = (false, false);
        let mut modifier = 0;
        let mut is_badfilter = false;
        let mut error = ast.error;
        let mut has_error = false;
        let mut bad_nodes = vec![];
        for &kind in &ast.register {
            let node = ast.lookup[kind as usize];
            if self.options.bad_types.contains(&kind) {
                has_error = true;
                error = AST_ERROR_OPTION_EXCLUDED;
            }
            if ast.has_node_flags(node, FLAG_ERROR) {
                continue;
            }
            let negated = ast.has_node_flags(node, FLAG_IS_NEGATED);
            let has_value = ast.has_node_flags(node, FLAG_OPTION_HAS_VALUE);
            let has_modifier = modifier != 0;
            let mut unsupported = false;
            let bad = match kind {
                NET_OPTION_NAME_ALL => negated || has_value || has_modifier,
                NET_OPTION_NAME_1P | NET_OPTION_NAME_3P => has_value,
                NET_OPTION_NAME_BADFILTER => {
                    is_badfilter = true;
                    negated || has_value
                }
                NET_OPTION_NAME_NOOP | NET_OPTION_NAME_STRICT1P | NET_OPTION_NAME_STRICT3P => negated || has_value,
                NET_OPTION_NAME_CSS
                | NET_OPTION_NAME_FONT
                | NET_OPTION_NAME_IMAGE
                | NET_OPTION_NAME_MEDIA
                | NET_OPTION_NAME_OTHER
                | NET_OPTION_NAME_SCRIPT
                | NET_OPTION_NAME_XHR => {
                    request_types |= !has_value;
                    has_value
                }
                NET_OPTION_NAME_CNAME => {
                    let bad = !is_exception || negated || has_value;
                    if !bad {
                        modifier = kind;
                    }
                    bad
                }
                NET_OPTION_NAME_CSP | NET_OPTION_NAME_PERMISSIONS => {
                    let directives: &[&str] =
                        if kind == NET_OPTION_NAME_CSP { &["report-to", "report-uri"] } else { &["report-to"] };
                    let bad = !(has_value || is_exception)
                        || has_modifier
                        || has_directive(ast.option_value(kind), directives);
                    if !bad {
                        modifier = kind;
                    }
                    bad
                }
                NET_OPTION_NAME_DENYALLOW => negated || !has_value || ast.branch(NET_OPTION_NAME_FROM) == 0,
                NET_OPTION_NAME_DOC | NET_OPTION_NAME_FRAME | NET_OPTION_NAME_OBJECT => {
                    doc_types |= !has_value;
                    has_value
                }
                NET_OPTION_NAME_EHIDE | NET_OPTION_NAME_GHIDE | NET_OPTION_NAME_SHIDE => {
                    let bad = negated || has_value || has_modifier;
                    behavior_types |= !bad;
                    unredirectable_types |= !bad;
                    bad
                }
                NET_OPTION_NAME_EMPTY | NET_OPTION_NAME_MP4 => {
                    let bad = negated || has_value || has_modifier;
                    if !bad {
                        modifier = kind;
                    }
                    bad
                }
                NET_OPTION_NAME_FROM
                | NET_OPTION_NAME_METHOD
                | NET_OPTION_NAME_TO
                | NET_OPTION_NAME_TOP
                | NET_OPTION_NAME_REQUESTHEADER
                | NET_OPTION_NAME_RESPONSEHEADER => negated || !has_value,
                NET_OPTION_NAME_GENERICBLOCK => {
                    unsupported = true;
                    !is_exception || negated || has_value
                }
                NET_OPTION_NAME_IMPORTANT => is_exception || negated || has_value,
                NET_OPTION_NAME_INLINEFONT | NET_OPTION_NAME_INLINESCRIPT => {
                    if !has_value {
                        modifier = kind;
                        unredirectable_types = true;
                    }
                    has_value
                }
                NET_OPTION_NAME_IPADDRESS => {
                    // Slashes are part of the expression, this affects flags only.
                    let value = ast.option_value(kind);
                    regex_literal_body(value).is_some() && (host.compile_regex)(value, "").is_none()
                }
                NET_OPTION_NAME_MATCHCASE => ast.flavor != AST_TYPE_NETWORK_PATTERN_REGEX,
                NET_OPTION_NAME_PING | NET_OPTION_NAME_WEBSOCKET => {
                    request_types |= !has_value;
                    unredirectable_types |= !has_value && !negated;
                    has_value
                }
                NET_OPTION_NAME_POPUNDER | NET_OPTION_NAME_POPUP => {
                    abstract_types |= !has_value;
                    unredirectable_types |= !has_value;
                    has_value
                }
                NET_OPTION_NAME_REASON => !has_value,
                NET_OPTION_NAME_REDIRECT
                | NET_OPTION_NAME_REDIRECTRULE
                | NET_OPTION_NAME_REPLACE
                | NET_OPTION_NAME_URLSKIP
                | NET_OPTION_NAME_URLTRANSFORM
                | NET_OPTION_NAME_REMOVEPARAM => {
                    let needs_value = kind != NET_OPTION_NAME_REMOVEPARAM && !is_exception;
                    let bad = negated || needs_value && !has_value || has_modifier;
                    if !bad {
                        modifier = kind;
                    }
                    bad
                }
                NET_OPTION_NAME_UNKNOWN => {
                    error = AST_ERROR_OPTION_UNKNOWN;
                    true
                }
                NET_OPTION_NAME_WEBRTC => true,
                NET_PATTERN_RAW => !ast.has_options() && ast.network_pattern().encode_utf16().nth(1).is_none(),
                _ => false,
            };
            if bad || unsupported {
                bad_nodes.push(node);
            }
            has_error |= bad;
        }
        let not_a_request = abstract_types || behavior_types;
        let bad = match modifier {
            NET_OPTION_NAME_CNAME | NET_OPTION_NAME_CSP | NET_OPTION_NAME_PERMISSIONS => not_a_request || request_types,
            NET_OPTION_NAME_INLINEFONT | NET_OPTION_NAME_INLINESCRIPT => behavior_types,
            NET_OPTION_NAME_EMPTY | NET_OPTION_NAME_REMOVEPARAM => not_a_request,
            NET_OPTION_NAME_MP4 => not_a_request || doc_types || request_types,
            NET_OPTION_NAME_REDIRECT
            | NET_OPTION_NAME_REDIRECTRULE
            | NET_OPTION_NAME_REPLACE
            | NET_OPTION_NAME_URLSKIP
            | NET_OPTION_NAME_URLTRANSFORM => {
                if not_a_request || unredirectable_types {
                    true
                } else if is_exception || is_badfilter {
                    false
                } else {
                    let problem = self.modifier_problem(modifier);
                    error = problem.unwrap_or(error);
                    problem.is_some()
                }
            }
            _ => false,
        };
        if bad {
            bad_nodes.push(ast.branch(modifier));
            has_error = true;
        }
        self.ast.error = error;
        if has_error {
            self.ast.flags |= AST_FLAG_HAS_ERROR;
        }
        bad_nodes.into_iter().for_each(|node| self.ast.add_node_flags(node, FLAG_ERROR));
    }

    /// Validate the value of modifiers which could be harmful.
    fn modifier_problem(&self, modifier: u32) -> Option<u32> {
        let value = self.ast.option_value(modifier);
        let regex = self.host.compile_regex;
        let is_redirect = matches!(modifier, NET_OPTION_NAME_REDIRECT | NET_OPTION_NAME_REDIRECTRULE);
        if modifier == NET_OPTION_NAME_REPLACE && !self.options.can_filter_response_body {
            return Some(AST_ERROR_CAPABILITY);
        }
        if !self.options.trusted_source && (!is_redirect || self.is_trusted_token(values::redirect_token(value))) {
            return Some(AST_ERROR_UNTRUSTED_SOURCE);
        }
        let valid = match modifier {
            NET_OPTION_NAME_REPLACE => values::is_valid_replace(value, regex),
            NET_OPTION_NAME_URLSKIP => value.encode_utf16().nth(1).is_some(),
            NET_OPTION_NAME_URLTRANSFORM => value.is_empty() || values::is_valid_replace_by_regex(value, regex, true),
            _ => true,
        };
        (!valid).then_some(AST_ERROR_OPTION_BADVALUE)
    }

    fn is_trusted_token(&self, token: &str) -> bool {
        self.options.trusted_tokens.as_ref().is_some_and(|tokens| tokens.contains(token))
    }

    fn parse_net_pattern(&mut self, s: &str, beg: usize) -> NodeId {
        let end = beg + s.len();
        let mut chain = Chain::default();
        if s.is_empty() {
            self.ast.flavor = AST_TYPE_NETWORK_PATTERN_ANY;
            let node = self.ast.alloc(NET_PATTERN, beg, end);
            self.ast.register(NET_PATTERN, node);
            self.ast.set_transform(node, "*".into());
            return node;
        }
        let has_wildcard = s.contains('*');

        // Common case: Easylist syntax-based hostname
        if !has_wildcard && s.starts_with("||") && s.ends_with('^') && self.is_adblock_hostname(s) {
            self.ast.flavor = AST_TYPE_NETWORK_PATTERN_HOSTNAME;
            self.ast.flags |= AST_FLAG_NET_PATTERN_LEFT_HNANCHOR | AST_FLAG_NET_PATTERN_RIGHT_PATHANCHOR;
            chain.add(&mut self.ast, NET_PATTERN_LEFT_HNANCHOR, beg, beg + 2);
            let node = chain.add(&mut self.ast, NET_PATTERN, beg + 2, end - 1);
            if self.has_unicode {
                match self.normalize_hostname(&s[2..s.len() - 1], DENYALLOW_LIST) {
                    Normalized::Unchanged => {}
                    Normalized::Invalid => self.ast.set_transform(node, String::new()),
                    Normalized::Changed(hn) => self.ast.set_transform(node, hn),
                }
            }
            self.ast.register(NET_PATTERN, node);
            chain.add(&mut self.ast, NET_PATTERN_PART_SPECIAL, end - 1, end);
            return chain.first;
        }

        // Hosts file entry?
        if self.has_whitespace
            && !self.ast.is_exception()
            && !self.ast.has_options()
            && let Some(len) = hosts_sink_len(s)
        {
            let pattern_beg = beg + len;
            // The JS version uses the position in the line.
            let pattern = slice_from(s, pattern_beg);
            chain.add(&mut self.ast, IGNORE, beg, pattern_beg);
            if has_hosts_redirect(pattern) || !is_hostname(pattern) {
                self.ast.kind = AST_TYPE_NONE;
                self.ast.flags |= AST_FLAG_IGNORE;
                chain.add(&mut self.ast, IGNORE, pattern_beg, end);
                return chain.first;
            }
            self.ast.flavor = AST_TYPE_NETWORK_PATTERN_HOSTNAME;
            self.ast.flags |= AST_FLAG_NET_PATTERN_LEFT_HNANCHOR | AST_FLAG_NET_PATTERN_RIGHT_PATHANCHOR;
            let node = chain.add(&mut self.ast, NET_PATTERN, pattern_beg, end);
            self.ast.register(NET_PATTERN, node);
            return chain.first;
        }

        if regex_literal_body(s).is_some() {
            let node = chain.add(&mut self.ast, NET_PATTERN, beg, end);
            self.ast.register(NET_PATTERN, node);
            if let Some(source) = self.normalize_regex(s) {
                self.ast.flavor = AST_TYPE_NETWORK_PATTERN_REGEX;
                self.ast.set_transform(node, source);
            } else {
                self.ast.flavor = AST_TYPE_NETWORK_PATTERN_BAD;
                self.ast.error = AST_ERROR_REGEX;
                self.ast.reject(node);
            }
            return chain.first;
        }

        self.parse_plain_pattern(s, beg, has_wildcard)
    }

    fn parse_plain_pattern(&mut self, s: &str, beg: usize, has_wildcard: bool) -> NodeId {
        let ast = &mut self.ast;
        let mut chain = Chain::default();
        // Nodes after the pattern, last one first
        let mut tail: Vec<(u32, usize, usize, u32)> = vec![];
        let (mut beg, mut end) = (beg, beg + s.len());
        let mut pattern = s;

        // Left anchor
        if pattern.starts_with('|') {
            let len = if pattern.starts_with("||") { 2 } else { 1 };
            let (kind, flag) = if len == 2 {
                (NET_PATTERN_LEFT_HNANCHOR, AST_FLAG_NET_PATTERN_LEFT_HNANCHOR)
            } else {
                (NET_PATTERN_LEFT_ANCHOR, AST_FLAG_NET_PATTERN_LEFT_ANCHOR)
            };
            let is_useful = is_token_char(byte_at(pattern, len));
            let node = chain.add(ast, if is_useful { kind } else { IGNORE }, beg, beg + len);
            if is_useful {
                ast.flags |= flag;
            }
            beg += len;
            pattern = &pattern[len..];
            if beg == end {
                ast.add_node_flags(node, FLAG_IGNORE);
            }
        }

        // Right anchor
        if let Some(rest) = pattern.strip_suffix('|') {
            let is_useful = !rest.ends_with('*');
            if is_useful {
                ast.flags |= AST_FLAG_NET_PATTERN_RIGHT_ANCHOR;
            }
            let kind = if is_useful { NET_PATTERN_RIGHT_ANCHOR } else { IGNORE };
            tail.push((kind, end - 1, end, if rest.is_empty() { FLAG_IGNORE } else { 0 }));
            end -= 1;
            pattern = rest;
        }

        // Ignore pointless leading wildcards
        if has_wildcard {
            let len = pointless_leading_wildcards(pattern);
            if len != 0 {
                chain.add(ast, IGNORE, beg, beg + len);
                beg += len;
                pattern = &pattern[len..];
            }
        }

        // Ignore pointless trailing separators
        if let Some(rest) = pattern.trim_end_matches('*').strip_suffix('^')
            && rest.ends_with('*')
        {
            let len = pattern.len() - rest.len();
            tail.push((IGNORE, end - len, end, 0));
            end -= len;
            pattern = rest;
        }

        // Ignore pointless trailing wildcards. Exception: when removing the
        // trailing wildcard make the pattern look like a regex.
        if has_wildcard {
            let len = pointless_trailing_wildcards(pattern);
            if len != 0 {
                let rest = &pattern[..pattern.len() - len];
                let is_needed = usize::from(pattern.starts_with('/') && rest.ends_with('/'));
                let good = end - len;
                let bad = good + is_needed;
                if bad != end {
                    tail.push((IGNORE, bad, end, 0));
                }
                if good != bad {
                    tail.push((NET_PATTERN_PART_SPECIAL, good, bad, 0));
                }
                end = good;
                pattern = rest;
            }
        }

        let has_whitespace = self.has_whitespace && pattern.contains(is_space);
        let needs_normalization = pattern.is_empty() || self.has_uppercase || self.has_unicode;
        let normal = if needs_normalization { self.normalize_pattern(pattern) } else { None };
        let is_bad = has_whitespace || needs_normalization && normal.is_none();
        let node = chain.add(&mut self.ast, NET_PATTERN, beg, end);
        if is_bad {
            self.ast.flavor = AST_TYPE_NETWORK_PATTERN_BAD;
            self.ast.error = AST_ERROR_PATTERN;
            self.ast.reject(node);
        } else {
            self.ast.flavor = match normal.as_deref().unwrap_or(pattern) {
                "*" => AST_TYPE_NETWORK_PATTERN_ANY,
                s if is_hostname(s) => AST_TYPE_NETWORK_PATTERN_HOSTNAME,
                s if s.contains(['*', '^']) => AST_TYPE_NETWORK_PATTERN_GENERIC,
                _ => AST_TYPE_NETWORK_PATTERN_PLAIN,
            };
        }
        self.ast.register(NET_PATTERN, node);
        if let Some(normal) = normal {
            self.ast.set_transform(node, normal);
        }
        if self.options.interactive {
            let down = self.parse_pattern_parts(pattern, beg);
            self.ast.node_mut(node).down = down;
        }
        for (kind, beg, end, flags) in tail.into_iter().rev() {
            let node = chain.add(&mut self.ast, kind, beg, end);
            self.ast.add_node_flags(node, flags);
        }
        chain.first
    }

    fn is_adblock_hostname(&self, s: &str) -> bool {
        if !self.has_unicode {
            return is_hostname_pattern(s);
        }
        let regex = self.unicode_hostname.get_or_init(|| {
            let label = r"[\p{L}\p{N}][\p{L}\p{N}\u{2d}]*\.";
            let source = format!(r"^\|\|(?:{label})*[\p{{L}}\p{{N}}\u{{2d}}]*[\p{{L}}\p{{N}}]\^$");
            (self.host.compile_regex)(&source, "u")
        });
        regex.as_ref().is_some_and(|re| re.test(s))
    }

    fn parse_pattern_parts(&mut self, s: &str, beg: usize) -> NodeId {
        let mut chain = Chain::default();
        let class = |c: char| match c {
            '*' | '^' => NET_PATTERN_PART_SPECIAL,
            _ if c.is_ascii() => NET_PATTERN_PART,
            _ => NET_PATTERN_PART_UNICODE,
        };
        let mut pos = 0;
        while let Some(c) = s[pos..].chars().next() {
            let kind = class(c);
            let len = s[pos..].find(|c| class(c) != kind).unwrap_or(s.len() - pos);
            chain.add(&mut self.ast, kind, beg + pos, beg + pos + len);
            pos += len;
        }
        chain.first
    }

    // https://github.com/uBlockOrigin/uBlock-issues/issues/1118#issuecomment-650730158
    //   Be ready to deal with non-punycode-able Unicode characters.
    // https://github.com/uBlockOrigin/uBlock-issues/issues/772
    //   Encode Unicode characters beyond the hostname part.
    // Prepend with '*' character to prevent the browser API from refusing to
    // punycode -- this occurs when the extracted label starts with a dash.
    fn normalize_pattern(&self, s: &str) -> Option<String> {
        if s.is_empty() {
            return Some("*".into());
        }
        if s.contains(is_invalid_char) {
            return None;
        }
        let normal = s.to_lowercase();
        if !self.has_unicode {
            return Some(normal);
        }
        // Punycode hostname part of the pattern.
        let end = normal.find(is_not_hostname_char).unwrap_or(normal.len());
        let (hostname, rest) = normal.split_at(end);
        let labels = hostname.split('.').map(|label| {
            if label.is_ascii() {
                return label.to_owned();
            }
            let label = if label.starts_with('-') { format!("*{label}") } else { label.to_owned() };
            match self.normalize_hostname(&label, WILDCARD) {
                Normalized::Changed(hn) => hn,
                _ => label,
            }
        });
        let normal = labels.collect::<Vec<_>>().join(".") + rest;
        if normal.is_ascii() {
            return Some(normal);
        }
        // Percent-encode remaining Unicode characters.
        let mut out = String::with_capacity(normal.len() * 2);
        for c in normal.chars() {
            if c.is_ascii() {
                out.push(c);
            } else {
                out.push_str(&encode_uri_component(c.encode_utf8(&mut [0; 4])).to_ascii_lowercase());
            }
        }
        Some(out)
    }

    fn parse_net_options(&mut self, raw: &str, beg: usize, end: usize) -> NodeId {
        let mut chain = Chain::default();
        if beg == end {
            return 0;
        }
        let s = &raw[beg..end];
        let mut pos = 0;
        while pos != s.len() {
            // The end is known only once parsed.
            let node = chain.add(&mut self.ast, NET_OPTION_RAW, beg + pos, end);
            let (down, len) = self.parse_net_option(node, &s[pos..], beg + pos);
            let option_end = pos + len;
            let node = self.ast.node_mut(node);
            node.down = down;
            node.end = (beg + option_end) as u32;
            if option_end == s.len() {
                break;
            }
            // Whatever follows an option is deemed a separator.
            let separator_len = s[option_end..].chars().next().map_or(0, char::len_utf8);
            pos = option_end + separator_len;
            let separator = chain.add(&mut self.ast, NET_OPTION_SEPARATOR, beg + option_end, beg + pos);
            if len == 0 || pos == s.len() {
                self.ast.reject(separator);
            }
            // The original splits surrogate pairs, the second half of which is
            // not a valid name.
            if separator_len == 4 {
                self.ast.reject(separator);
                self.ast.error = AST_ERROR_OPTION_UNKNOWN;
                break;
            }
        }
        chain.add(&mut self.ast, NET_OPTION_SENTINEL, end, end);
        chain.first
    }

    /// Returns the first child, and the length of the option.
    fn parse_net_option(&mut self, parent: NodeId, s: &str, beg: usize) -> (NodeId, usize) {
        let negated = usize::from(s.starts_with('~'));
        let name_char = |b: &u8| matches!(b, b'1' | b'3' | b'4' | b'a'..=b'z' | b'_' | b'-');
        let name_end = negated + s.as_bytes()[negated..].iter().take_while(|b| name_char(b)).count();
        if name_end == negated {
            self.ast.reject(parent);
            self.ast.error = AST_ERROR_OPTION_UNKNOWN;
            return (0, s.len());
        }
        let ast = &mut self.ast;
        let mut chain = Chain::default();
        if negated != 0 {
            ast.add_node_flags(parent, FLAG_IS_NEGATED);
            chain.add(ast, NET_OPTION_NAME_NOT, beg, beg + 1);
        }
        let name = &s[negated..name_end];
        let is_noop = name.bytes().all(|b| b == b'_');
        let kind =
            from_option_name(name).unwrap_or(if is_noop { NET_OPTION_NAME_NOOP } else { NET_OPTION_NAME_UNKNOWN });
        chain.add(ast, kind, beg + negated, beg + name_end);
        if kind != NET_OPTION_NAME_NOOP && ast.branch(kind) != 0 {
            ast.reject(parent);
            ast.error = AST_ERROR_OPTION_DUPLICATE;
        } else {
            ast.register(kind, parent);
        }
        if byte_at(s, name_end) != b'=' {
            return (chain.first, name_end);
        }
        let value_beg = name_end + 1;
        chain.add(ast, NET_OPTION_ASSIGN, beg + name_end, beg + value_beg);
        ast.add_node_flags(parent, FLAG_OPTION_HAS_VALUE);
        let mut arg = ArglistParser::new(',');
        arg.next_arg(s, value_beg);
        if arg.quote_beg != arg.arg_beg {
            chain.add(ast, NET_OPTION_QUOTE, beg + arg.quote_beg, beg + arg.arg_beg);
        } else {
            arg.arg_end = end_of_net_option(s, value_beg);
            arg.quote_end = arg.arg_end;
        }
        let (arg_beg, arg_end) = (beg + arg.arg_beg, beg + arg.arg_end);
        let value = chain.add(ast, NET_OPTION_VALUE, arg_beg, arg_end);
        if arg_beg == arg_end {
            ast.reject(parent);
            ast.error = AST_ERROR_OPTION_BADVALUE;
        } else if arg.transform {
            let normal = arg.normalize_arg(slice(s, arg.arg_beg, arg.arg_end));
            ast.set_transform(value, normal);
        }
        let rules = match kind {
            NET_OPTION_NAME_DENYALLOW => Some(DENYALLOW_LIST),
            NET_OPTION_NAME_FROM | NET_OPTION_NAME_TO | NET_OPTION_NAME_TOP => Some(FROMTO_LIST),
            _ => None,
        };
        if let Some(rules) = rules {
            let down = self.parse_domain_list(arg_beg, arg_end, '|', rules);
            self.ast.node_mut(value).down = down;
        }
        if arg.quote_end != arg.arg_end {
            chain.add(&mut self.ast, NET_OPTION_QUOTE, arg_end, beg + arg.quote_end);
        }
        (chain.first, arg.quote_end)
    }

    /***************************************************************************

      Lists of domains

    */

    fn parse_domain_list(&mut self, beg: usize, end: usize, separator: char, rules: DomainRules) -> NodeId {
        let container = self.ast.alloc(OPTION_VALUE_DOMAIN_LIST, beg, end);
        let raw = std::mem::take(&mut self.ast.raw);
        let list_end = if beg < end { end } else { beg };
        let mut chain = Chain::default();
        let mut dangling_separator = 0;
        let mut pos = beg;
        while pos < list_end {
            let node = self.ast.alloc(OPTION_VALUE_DOMAIN_RAW, pos, list_end);
            let (down, mut item_end) = self.parse_domain(node, &raw, pos, list_end, separator, rules);
            let is_separator = |pos: usize| pos < list_end && byte_at(&raw, pos) == separator as u8;
            let bad_separator = item_end < list_end && !is_separator(item_end);
            if bad_separator {
                item_end = raw[..list_end].get(item_end..).and_then(|s| s.find(separator)).map_or(list_end, |i| i + item_end);
            }
            self.ast.node_mut(node).end = item_end as u32;
            let is_empty = item_end == pos;
            if !is_empty {
                self.ast.node_mut(node).down = down;
                chain.push(&mut self.ast, node);
                if bad_separator {
                    self.ast.reject(node);
                }
            } else if dangling_separator != 0 {
                self.ast.reject(dangling_separator);
            }
            pos = item_end;
            dangling_separator = 0;
            if is_separator(item_end) {
                pos += 1;
                dangling_separator = chain.add(&mut self.ast, OPTION_VALUE_SEPARATOR, item_end, pos);
                if is_empty {
                    self.ast.reject(dangling_separator);
                }
            }
        }
        if dangling_separator != 0 {
            self.ast.reject(dangling_separator);
        }
        self.ast.raw = raw;
        self.ast.node_mut(container).down = chain.first;
        container
    }

    /// Returns the first child, and where the domain ends.
    fn parse_domain(
        &mut self,
        parent: NodeId,
        raw: &str,
        mut beg: usize,
        list_end: usize,
        separator: char,
        rules: DomainRules,
    ) -> (NodeId, usize) {
        let mut chain = Chain::default();
        if byte_at(raw, beg) == b'~' {
            self.ast.add_node_flags(parent, FLAG_IS_NEGATED);
            chain.add(&mut self.ast, OPTION_VALUE_NOT, beg, beg + 1);
            if !rules.negated {
                self.ast.add_node_flags(parent, FLAG_ERROR);
            }
            beg += 1;
        }
        let mut is_regex = false;
        let mut end = None;
        if byte_at(raw, beg) == b'/' {
            let mut parser = ArglistParser::new('/');
            parser.next_arg(raw, beg + 1);
            if parser.separator_end <= list_end {
                is_regex = true;
                end = Some(parser.separator_end);
            }
        } else if slice_from(raw, beg).starts_with("[$domain=/") {
            is_regex = true;
            end = find_from(&raw[..list_end], "/]", beg + 10).map(|pos| pos + 2);
        } else {
            end = raw[..list_end].get(beg..).and_then(|s| s.find(separator)).map(|pos| pos + beg);
        }
        let end = end.unwrap_or(list_end);
        if beg == end {
            self.ast.reject(parent);
            return (chain.first, end);
        }
        let node = chain.add(&mut self.ast, OPTION_VALUE_DOMAIN, beg, end);
        match self.normalize_domain(slice(raw, beg, end), is_regex, rules) {
            Normalized::Unchanged => {}
            Normalized::Changed(hn) => self.ast.set_transform(node, hn),
            Normalized::Invalid => {
                self.ast.reject(parent);
                self.ast.error = AST_ERROR_DOMAIN_NAME;
            }
        }
        (chain.first, end)
    }

    fn normalize_domain(&self, s: &str, is_regex: bool, rules: DomainRules) -> Normalized {
        if is_regex {
            return if rules.regex { self.normalize_domain_regex(s) } else { Normalized::Invalid };
        }
        // Common: Assume plain hostname
        let normal = self.normalize_hostname(s, rules);
        if normal != Normalized::Invalid {
            return normal;
        }
        // Rare: Maybe advanced syntax is used
        let Some((hostname, is_ancestor, path)) = split_advanced_domain(s) else {
            return Normalized::Invalid;
        };
        if is_ancestor && !rules.ancestor || !path.is_empty() && (!rules.path || is_ancestor) {
            return Normalized::Invalid;
        }
        match self.normalize_hostname(hostname, rules) {
            Normalized::Changed(hn) => Normalized::Changed(format!("{hn}{}{path}", if is_ancestor { ">>" } else { "" })),
            other => other,
        }
    }

    fn normalize_domain_regex(&self, s: &str) -> Normalized {
        let regex = if s.starts_with("[$domain=/") { slice(s, 9, s.len() - 1) } else { s };
        // TODO: Remove unescaping of `|` once AdGuard filters no longer unduly
        // escape. In the mean time, if a literal `|` is needed in a path-based
        // regex, the solution is to use `\x7C` instead of `\|`.
        match self.normalize_regex(&regex.replace("\\|", "|")) {
            None => Normalized::Invalid,
            Some(source) => {
                let normal = format!("/{source}/");
                if normal == s { Normalized::Unchanged } else { Normalized::Changed(normal) }
            }
        }
    }

    fn normalize_regex(&self, s: &str) -> Option<String> {
        let source = regex_literal_body(s).unwrap_or(s);
        (self.host.compile_regex)(source, "").map(|_| regex_source(source))
    }

    /// Ultimately, let the host do the hostname normalization, after making
    /// some other trivial checks.
    fn normalize_hostname(&self, s: &str, rules: DomainRules) -> Normalized {
        if is_hostname(s) {
            return Normalized::Unchanged;
        }
        if s.contains(is_bad_hostname_char) {
            return Normalized::Invalid;
        }
        let has_wildcard = s.contains('*');
        if has_wildcard {
            if s.len() == 1 {
                return if rules.single_wildcard { Normalized::Unchanged } else { Normalized::Invalid };
            }
            if rules.entity {
                if is_plain_entity(s) {
                    return Normalized::Unchanged;
                }
                if !s.strip_suffix(".*").is_some_and(|name| !name.is_empty() && !name.contains('*')) {
                    return Normalized::Invalid;
                }
            } else if !rules.wildcard {
                return Normalized::Invalid;
            }
        }
        let normal = if has_wildcard {
            (self.host.normalize_hostname)(&s.replace('*', "__asterisk__")).map(|hn| hn.replace("__asterisk__", "*"))
        } else {
            (self.host.normalize_hostname)(s)
        };
        match normal {
            None => Normalized::Invalid,
            Some(hn) if hn.is_empty() || hn == "_" => Normalized::Invalid,
            Some(hn) if !rules.wildcard && (hn.starts_with('.') || hn.ends_with('.')) => Normalized::Invalid,
            Some(hn) => Normalized::Changed(hn),
        }
    }

    /***************************************************************************

      Extended filters

    */

    fn parse_ext(&mut self, raw: &str, (beg, end): (usize, usize), anchor: usize, anchor_len: usize) -> NodeId {
        let mut chain = Chain::default();
        self.ast.kind = AST_TYPE_EXTENDED;
        self.ast.flags |= ext_flags(&raw[anchor + 1..]);
        if anchor > beg {
            let options = chain.add(&mut self.ast, EXT_OPTIONS, beg, anchor);
            self.ast.flags |= AST_FLAG_HAS_OPTIONS;
            self.ast.register(EXT_OPTIONS, options);
            let down = self.parse_domain_list(beg, anchor, ',', EXT_LIST);
            self.ast.node_mut(options).down = down;
        }
        let pattern_beg = anchor + anchor_len;
        let node = chain.add(&mut self.ast, EXT_OPTIONS_ANCHOR, anchor, pattern_beg);
        self.ast.register(EXT_OPTIONS_ANCHOR, node);
        let node = chain.add(&mut self.ast, EXT_PATTERN_RAW, pattern_beg, end);
        self.ast.register(EXT_PATTERN_RAW, node);
        let down = self.parse_ext_pattern(node, &raw[pattern_beg..end], pattern_beg);
        self.ast.node_mut(node).down = down;
        if down == 0 {
            self.ast.reject(node);
        }
        self.validate_ext();
        chain.first
    }

    fn validate_ext(&mut self) {
        let is_exception = self.ast.is_exception();
        // Zero if there is nothing left to validate
        let candidate = |ast: &Ast, kind: u32| {
            let node = ast.branch(kind);
            if ast.has_node_flags(node, FLAG_ERROR) { 0 } else { node }
        };
        let header = candidate(&self.ast, EXT_PATTERN_RESPONSEHEADER);
        if header != 0 {
            let name = self.ast.text(header);
            let valid = if name.is_empty() { is_exception } else { REMOVABLE_HEADERS.contains(&name) };
            if !valid {
                self.ast.reject(header);
            }
        }
        let token = candidate(&self.ast, EXT_PATTERN_SCRIPTLET_TOKEN);
        if token != 0
            && !is_exception
            && !self.options.trusted_source
            && self.is_trusted_token(self.ast.text(token))
        {
            self.ast.error = AST_ERROR_UNTRUSTED_SOURCE;
            self.ast.reject(token);
        }
    }

    fn parse_ext_pattern(&mut self, parent: NodeId, s: &str, beg: usize) -> NodeId {
        // ##+js(...)
        if s.starts_with("+js(") && s.ends_with(')') {
            return self.parse_scriptlet(s, beg, 4);
        }
        // #%#//scriptlet(...)
        if self.ast.flags & AST_FLAG_EXT_SCRIPTLET_ADG != 0 {
            if s.starts_with("//scriptlet(") && s.ends_with(')') {
                return self.parse_scriptlet(s, beg, 12);
            }
            return 0;
        }
        // ##^... | ##^responseheader(...)
        if s.starts_with('^') {
            if s.starts_with("^responseheader(") && s.ends_with(')') {
                return self.parse_response_header(parent, s, beg);
            }
            self.ast.flavor = AST_TYPE_EXTENDED_HTML;
            if !self.options.can_filter_response_body {
                self.ast.error = AST_ERROR_CAPABILITY;
                return 0;
            }
            return self.parse_html(parent, s, beg);
        }
        // ##...
        self.ast.flavor = AST_TYPE_EXTENDED_COSMETIC;
        let node = self.ast.alloc(EXT_PATTERN_COSMETIC, beg, beg + s.len());
        self.ast.register(EXT_PATTERN_COSMETIC, node);
        let adg_style_syntax = self.ast.flags & AST_FLAG_EXT_STYLE != 0;
        self.compile_selector(node, s, adg_style_syntax);
        node
    }

    fn compile_selector(&mut self, node: NodeId, s: &str, adg_style_syntax: bool) {
        let as_procedural = self.ast.flags & AST_FLAG_EXT_STRONG != 0;
        let options = SelectorOptions { as_procedural, adg_style_syntax };
        self.selector_compiler.error = None;
        let compiled = self.selector_compiler.compile(s, options);
        let result = &mut self.ast.result;
        result.exception = self.ast.flags & AST_FLAG_IS_EXCEPTION != 0;
        result.raw = s.to_owned();
        result.error = self.selector_compiler.error.take().filter(|_| compiled.is_none());
        result.compiled = compiled;
        if result.compiled.is_none() {
            self.ast.reject(node);
        }
    }

    fn parse_html(&mut self, parent: NodeId, s: &str, beg: usize) -> NodeId {
        let mut chain = Chain::default();
        chain.add(&mut self.ast, EXT_DECORATION, beg, beg + 1);
        let node = chain.add(&mut self.ast, EXT_PATTERN_HTML, beg + 1, beg + s.len());
        if !self.ast.has_options() && !self.ast.is_exception() {
            self.ast.reject(parent);
        } else {
            self.compile_selector(node, &s[1..], false);
        }
        chain.first
    }

    fn parse_response_header(&mut self, parent: NodeId, s: &str, beg: usize) -> NodeId {
        self.ast.flavor = AST_TYPE_EXTENDED_RESPONSEHEADER;
        let end = beg + s.len();
        let (name_beg, name_end) = (beg + 16, end - 1);
        let mut chain = Chain::default();
        chain.add(&mut self.ast, EXT_DECORATION, beg, name_beg);
        let node = chain.add(&mut self.ast, EXT_PATTERN_RESPONSEHEADER, name_beg, name_end);
        self.ast.register(EXT_PATTERN_RESPONSEHEADER, node);
        if name_beg == name_end && !self.ast.is_exception() {
            self.ast.reject(parent);
        }
        chain.add(&mut self.ast, EXT_DECORATION, name_end, end);
        chain.first
    }

    fn parse_scriptlet(&mut self, s: &str, beg: usize, prefix_len: usize) -> NodeId {
        self.ast.flavor = AST_TYPE_EXTENDED_SCRIPTLET;
        let end = beg + s.len();
        let (args_beg, args_end) = (beg + prefix_len, end - 1);
        let mut chain = Chain::default();
        chain.add(&mut self.ast, EXT_DECORATION, beg, args_beg);
        let node = chain.add(&mut self.ast, EXT_PATTERN_SCRIPTLET, args_beg, args_end);
        self.ast.register(EXT_PATTERN_SCRIPTLET, node);
        let down = self.parse_scriptlet_token(slice(s, prefix_len, s.len() - 1), args_beg);
        self.ast.node_mut(node).down = down;
        chain.add(&mut self.ast, EXT_DECORATION, args_end, end);
        chain.first
    }

    fn parse_scriptlet_token(&mut self, s: &str, beg: usize) -> NodeId {
        if s.is_empty() {
            return 0;
        }
        let ast = &mut self.ast;
        let mut chain = Chain::default();
        let mut arg = ArglistParser::new(',');
        arg.must_quote = ast.flags & AST_FLAG_EXT_SCRIPTLET_ADG != 0;
        arg.next_arg(s, 0);
        if arg.arg_beg > 0 {
            chain.add(ast, EXT_DECORATION, beg, beg + arg.arg_beg);
        }
        let suffix_len = if slice(s, arg.arg_beg, arg.arg_end).ends_with(".js") { 3 } else { 0 };
        let token_end = arg.arg_end - suffix_len;
        let node = chain.add(ast, EXT_PATTERN_SCRIPTLET_TOKEN, beg + arg.arg_beg, beg + token_end);
        ast.register(EXT_PATTERN_SCRIPTLET_TOKEN, node);
        if arg.failed {
            ast.reject(node);
        }
        if suffix_len != 0 {
            chain.add(ast, IGNORE, beg + token_end, beg + arg.arg_end);
        }
        if arg.quote_end < s.len() {
            chain.add(ast, EXT_DECORATION, beg + arg.arg_end, beg + arg.separator_end);
        }
        let args_beg = arg.separator_end;
        let node = chain.add(ast, EXT_PATTERN_SCRIPTLET_ARGS, beg + args_beg, beg + s.len());
        let down = self.parse_scriptlet_args(slice_from(s, args_beg), beg + args_beg, arg);
        self.ast.node_mut(node).down = down;
        chain.first
    }

    fn parse_scriptlet_args(&mut self, s: &str, beg: usize, mut arg: ArglistParser) -> NodeId {
        if s.is_empty() {
            return 0;
        }
        let ast = &mut self.ast;
        let mut chain = Chain::default();
        let mut decoration_beg = 0;
        let mut pos = 0;
        loop {
            arg.next_arg(s, pos);
            if decoration_beg < arg.arg_beg {
                chain.add(ast, EXT_DECORATION, beg + decoration_beg, beg + arg.arg_beg);
            }
            if pos == s.len() {
                return chain.first;
            }
            let node = chain.add(ast, EXT_PATTERN_SCRIPTLET_ARG, beg + arg.arg_beg, beg + arg.arg_end);
            if arg.transform {
                let normal = arg.normalize_arg(slice(s, arg.arg_beg, arg.arg_end));
                ast.set_transform(node, normal);
            }
            if arg.failed {
                ast.reject(node);
            }
            decoration_beg = arg.arg_end;
            pos = arg.separator_end;
        }
    }
}

/*******************************************************************************

  Text matching

*/

/// Characters found in plain patterns and nowhere else in the syntax.
fn is_plain_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b"%&-./:;=?_".contains(&b)
}

fn is_token_char(b: u8) -> bool {
    b == b'%' || b.is_ascii_alphanumeric()
}

fn is_label_start(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Any label but the last one.
fn is_label(s: &str) -> bool {
    is_label_start(byte_at(s, 0)) && s.bytes().all(|b| is_label_start(b) || b == b'_' || b == b'-')
}

/// Split the last label from others, which must be valid.
fn split_hostname(s: &str) -> Option<&str> {
    match s.rsplit_once('.') {
        None => Some(s),
        Some((labels, last)) => labels.split('.').all(is_label).then_some(last),
    }
}

/// Normalized hostname, for which there is nothing else to do.
fn is_hostname(s: &str) -> bool {
    split_hostname(s).is_some_and(|last| {
        let last = last.as_bytes();
        last.len() > 1
            && is_label_start(last[0])
            && is_label_start(last[last.len() - 1])
            && last.iter().all(|&b| is_label_start(b) || b == b'-')
    })
}

/// `||example.com^`
fn is_hostname_pattern(s: &str) -> bool {
    let hostname = s.strip_prefix("||").and_then(|s| s.strip_suffix('^'));
    hostname.and_then(split_hostname).is_some_and(|last| {
        is_label_start(last.bytes().last().unwrap_or(0))
            && last.bytes().all(|b| is_label_start(b) || b == b'_' || b == b'-')
    })
}

/// Hostname in a hosts file: at least two labels, the last one ends with a
/// letter.
fn is_hosts_entry(s: &str) -> bool {
    s.contains('.')
        && split_hostname(s).is_some_and(|last| {
            last.bytes().last().is_some_and(|b| b.is_ascii_lowercase())
                && last.bytes().all(|b| is_label_start(b) || b == b'-')
        })
}

/// `example.*`
fn is_plain_entity(s: &str) -> bool {
    s.strip_suffix(".*").is_some_and(|s| s.split('.').all(is_label))
}

/// `##.class` or `###id`
fn is_plain_generic_cosmetic(s: &str) -> bool {
    let name = s.strip_prefix("##").and_then(|s| s.strip_prefix(['.', '#']));
    name.is_some_and(|name| {
        let first = byte_at(name, 0);
        is_word(first) && !first.is_ascii_digit() && name.bytes().all(|b| is_word(b) || b == b'-')
    })
}

/// Whether both ends are the delimiters of a regular expression, which can be
/// the same character.
fn regex_delimiters(s: &str) -> Option<()> {
    (s.starts_with('/') && s.ends_with('/')).then_some(())
}

fn is_comment(s: &str) -> bool {
    s.starts_with('!')
        || s.starts_with("####")
        || s.strip_prefix('#').is_some_and(|rest| rest.starts_with(is_space))
        || s.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("[adblock"))
}

/// Returns position and length of what separates domains from the pattern.
fn find_ext_anchor(s: &str) -> Option<(usize, usize)> {
    s.match_indices('#').find_map(|(pos, _)| {
        let rest = &s[pos + 1..];
        let rest = rest.strip_prefix('@').unwrap_or(rest);
        let rest = ["$?", "$", "%", "?"].into_iter().find_map(|t| rest.strip_prefix(t)).unwrap_or(rest);
        let rest = rest.strip_prefix('#').filter(|rest| !rest.is_empty())?;
        Some((pos, s.len() - rest.len() - pos))
    })
}

/// What follows the first `#` of an anchor.
fn ext_flags(s: &str) -> u32 {
    match s.as_bytes() {
        [b'#', ..] => 0,
        [b'%', ..] => AST_FLAG_EXT_SCRIPTLET_ADG,
        [b'?', ..] => AST_FLAG_EXT_STRONG,
        [b'$', b'#', ..] => AST_FLAG_EXT_STYLE,
        [b'$', b'?', ..] => AST_FLAG_EXT_STYLE | AST_FLAG_EXT_STRONG,
        [b'@', ..] => AST_FLAG_IS_EXCEPTION | ext_flags(&s[1..]),
        _ => AST_FLAG_UNSUPPORTED | AST_FLAG_HAS_ERROR,
    }
}

/// Whitespace followed by `#`
fn find_inline_comment(s: &str) -> Option<usize> {
    s.match_indices('#').find_map(|(pos, _)| {
        let len = trailing_space(&s[..pos]);
        (len != 0).then_some(pos - len)
    })
}

fn find_url(s: &str) -> Option<(usize, usize)> {
    s.match_indices("http").find_map(|(beg, _)| {
        if beg != 0 && is_word(byte_at(s, beg - 1)) {
            return None;
        }
        let rest = &s[beg + 4..];
        let rest = rest.strip_prefix('s').unwrap_or(rest).strip_prefix("://")?;
        let len = rest.find(is_space).unwrap_or(rest.len());
        (len != 0).then(|| (beg, s.len() - rest.len() + len))
    })
}

/// Position of the `$` before the options, the end if there is no option.
/// `None` if this looks like an unsupported HTML filter.
fn find_net_anchor(s: &str) -> Option<usize> {
    let mut is_html_filter = false;
    for (pos, _) in s.rmatch_indices('$') {
        is_html_filter |= pos != 0 && byte_at(s, pos - 1) == b'$';
        if starts_with_option(&s[pos + 1..]) {
            return Some(pos);
        }
    }
    (!is_html_filter).then_some(s.len())
}

fn starts_with_option(s: &str) -> bool {
    let s = s.strip_prefix('~').unwrap_or(s);
    // `-` ends a word, hence try all what could be a name.
    let len = s.bytes().take_while(|&b| is_word(b) || b == b'-').count();
    (1..=len).rev().any(|i| (i == s.len() || !is_word(byte_at(s, i))) && from_option_name(&s[..i]).is_some())
}

/// Commas can be part of a value, only those followed by an option matter.
fn end_of_net_option(s: &str, beg: usize) -> usize {
    let is_option = |s: &str| {
        let ends = |s: &str| s.is_empty() || s.starts_with(',');
        let name = s.strip_prefix('~').unwrap_or(s);
        let rest = name.trim_start_matches(|c| matches!(c, '1' | '3' | 'a'..='z' | '-'));
        if rest.len() != name.len() && (ends(rest) || rest.starts_with('=')) {
            return true;
        }
        let rest = s.trim_start_matches('_');
        rest.len() != s.len() && ends(rest)
    };
    let s = &s[beg..];
    beg + s.match_indices(',').find(|(i, _)| is_option(&s[i + 1..])).map_or(s.len(), |(i, _)| i)
}

/// Length of the first field in a hosts file, along with the whitespace.
fn hosts_sink_len(s: &str) -> Option<usize> {
    let len = s.bytes().take_while(|&b| is_word(b) || b"%.:[]-".contains(&b)).count();
    let space = leading_space(&s[len..]);
    (len != 0 && space != 0).then_some(len + space)
}

/// Whether a hosts file entry is for the local machine.
fn has_hosts_redirect(s: &str) -> bool {
    let ends = |s: &str| !s.starts_with(|c: char| c == '.' || c == '-' || u8::try_from(c).is_ok_and(is_word));
    s.char_indices().any(|(i, _)| {
        let s = &s[i..];
        let starts = |prefix: &str| s.strip_prefix(prefix).is_some_and(ends);
        starts("0.0.0.0")
            || starts("broadcasthost")
            || starts("local")
            || starts("localhost")
            || starts("localhost.localdomain")
            || s.strip_prefix("ip6-").is_some_and(|name| {
                let rest = name.trim_start_matches(|c| u8::try_from(c).is_ok_and(is_word));
                rest.len() != name.len() && ends(rest)
            })
    })
}

/// Wildcards are not pointless when these prevent a token from being used.
fn pointless_leading_wildcards(s: &str) -> usize {
    let len = s.len() - s.trim_start_matches('*').len();
    match s[len..].chars().next() {
        Some(c) if !(c == '%' || c.is_ascii_alphanumeric() || c >= '\u{a0}') => len,
        _ => len.saturating_sub(1),
    }
}

fn pointless_trailing_wildcards(s: &str) -> usize {
    let rest = s.trim_end_matches('*');
    let len = s.len() - rest.len();
    let token_len = rest.bytes().rev().take_while(|&b| is_token_char(b)).count();
    let is_pointless = token_len >= 7 || token_len == 0 && !rest.is_empty();
    if is_pointless { len } else { len.saturating_sub(1) }
}

/// Names of directives are at the start, or after a separator.
fn has_directive(s: &str, names: &[&str]) -> bool {
    let s = s.to_ascii_lowercase();
    s.split([';', ',']).any(|s| {
        let s = s.trim_start_matches(is_space);
        names.iter().any(|name| s.strip_prefix(name).is_some_and(|rest| !is_word(byte_at(rest, 0))))
    })
}

/// `hostname`, followed by `>>`, or `/path`
fn split_advanced_domain(s: &str) -> Option<(&str, bool, &str)> {
    let first = s.chars().next().filter(|&c| c != '>')?.len_utf8();
    let end = s[first..].find(['>', '/']).map_or(s.len(), |i| i + first);
    let (hostname, rest) = s.split_at(end);
    match rest.strip_prefix(">>") {
        Some(path) => (path.is_empty() || path.starts_with('/')).then_some((hostname, true, path)),
        None => (!rest.starts_with('>')).then_some((hostname, false, rest)),
    }
}

fn is_bad_hostname_char(c: char) -> bool {
    matches!(c,
        '\0'..='$' | '&'..=')' | '+' | ',' | '/' | ';'..='@' | '\\' | '^' | '`' | '{'..='\x7f')
}

fn is_not_hostname_char(c: char) -> bool {
    matches!(c,
        '\0'..='$' | '&'..=')' | '+' | ',' | '/' | ':'..='@' | '['..='^' | '`' | '{'..='\x7f')
}

// https://github.com/uBlockOrigin/uBlock-issues/issues/1146
//   From https://codemirror.net/doc/manual.html#option_specialChars
fn is_invalid_char(c: char) -> bool {
    matches!(c,
        '\0'..='\x1f' | '\x7f'..='\u{9f}' | '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'
        | '\u{2029}' | '\u{feff}' | '\u{fff9}'..='\u{fffc}')
}
