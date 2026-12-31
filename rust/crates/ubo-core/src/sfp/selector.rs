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

//! Compiler for selectors in cosmetic and HTML filters, including procedural
//! operators.

use super::Host;
use crate::css::{self, Node, Nth};
use crate::js::{byte_at, is_space, is_word, leading_space, regex_literal_body, trim};
use crate::regex;
use serde_json::json;

#[derive(Clone, Copy, Debug, Default)]
pub struct SelectorOptions {
    /// The filter explicitly uses the procedural syntax.
    pub as_procedural: bool,
    pub adg_style_syntax: bool,
}

/// Each level is a nested call, and running out of stack is fatal to the whole
/// module.
const MAX_DEPTH: usize = 20;

pub struct SelectorCompiler {
    host: Host,
    native_css_has: bool,
    as_procedural: bool,
    /// Of the selectors which are arguments of operators
    depth: usize,
    /// Why the last selector was rejected, if known.
    pub error: Option<String>,
}

const PSEUDO_CLASSES: &[&str] = &[
    "active", "any-link", "autofill", "blank", "checked", "current", "default", "defined", "dir",
    "disabled", "empty", "enabled", "first", "first-child", "first-of-type", "fullscreen",
    "future", "focus", "focus-visible", "focus-within", "has", "host", "host-context", "hover",
    "indeterminate", "in-range", "invalid", "is", "lang", "last-child", "last-of-type", "left",
    "link", "local-link", "modal", "not", "nth-child", "nth-col", "nth-last-child",
    "nth-last-col", "nth-last-of-type", "nth-of-type", "only-child", "only-of-type", "optional",
    "out-of-range", "past", "picture-in-picture", "placeholder-shown", "paused", "playing",
    "read-only", "read-write", "required", "right", "root", "scope", "state", "target",
    "target-within", "user-invalid", "valid", "visited", "where",
];
const PSEUDO_CLASSES_WITH_ARGS: &[&str] = &[
    "dir", "has", "host-context", "is", "lang", "not", "nth-child", "nth-col", "nth-last-child",
    "nth-last-col", "nth-last-of-type", "nth-of-type", "state", "where",
];
const PSEUDO_ELEMENTS: &[&str] = &[
    "after", "backdrop", "before", "cue", "cue-region", "first-letter", "first-line",
    "file-selector-button", "grammar-error", "marker", "part", "placeholder", "selection",
    "slotted", "spelling-error", "target-text",
];
const PSEUDO_ELEMENTS_WITH_ARGS: &[&str] = &["part", "slotted"];
const PROCEDURAL_OPERATORS: &[&str] = &[
    "content", "has-text", "if", "if-not", "matches-attr", "matches-css", "matches-css-after",
    "matches-css-before", "matches-media", "matches-path", "matches-prop", "min-text-length",
    "others", "shadow", "upward", "watch-attr", "xpath",
];
const ACTION_OPERATORS: &[&str] = &["remove", "remove-attr", "remove-class", "style"];

fn normalized_operator(name: &str) -> &str {
    match name {
        "-abp-has" => "has",
        "-abp-contains" | "contains" => "has-text",
        "nth-ancestor" => "upward",
        "watch-attrs" => "watch-attr",
        _ => name,
    }
}

/*******************************************************************************

  Selectors are flattened: the content of a selector list follows it, except
  for the arguments of functions.

*/

#[derive(Clone, Debug, PartialEq)]
enum Kind {
    SelectorList,
    Selector,
    Attribute { name: String, matcher: Option<css::Matcher>, flags: Option<String> },
    Class(String),
    Combinator(String),
    Id(String),
    Type(String),
    PseudoClass(String),
    PseudoElement(String),
    Procedural(String),
    Action(String),
    Nth(Nth),
    Identifier(String),
    Raw(String),
    Error,
}

struct Part {
    kind: Kind,
    args: Option<Vec<Part>>,
}

fn any(parts: &[Part], test: &dyn Fn(&Kind) -> bool) -> bool {
    parts.iter().any(|part| test(&part.kind) || part.args.as_ref().is_some_and(|args| any(args, test)))
}

fn has_error(parts: &[Part]) -> bool {
    any(parts, &|kind| *kind == Kind::Error)
}

fn has_procedural(parts: &[Part]) -> bool {
    any(parts, &|kind| matches!(kind, Kind::Procedural(_)))
}

fn has_action(parts: &[Part]) -> bool {
    any(parts, &|kind| matches!(kind, Kind::Action(_)))
}

fn has_pseudo_element(parts: &[Part]) -> bool {
    any(parts, &|kind| matches!(kind, Kind::PseudoElement(_)))
}

fn has_name(parts: &[Part], name: &str) -> bool {
    any(parts, &|kind| match kind {
        Kind::Class(s) | Kind::Combinator(s) | Kind::Id(s) | Kind::Type(s) | Kind::PseudoClass(s)
        | Kind::PseudoElement(s) | Kind::Procedural(s) | Kind::Action(s) | Kind::Identifier(s) => s == name,
        _ => false,
    })
}

/// Selectors can't be empty, nor start or end with a combinator.
fn is_valid_list(parts: &[Part]) -> bool {
    let [list, selector, rest @ ..] = parts else {
        return false;
    };
    if list.kind != Kind::SelectorList || selector.kind != Kind::Selector {
        return false;
    }
    let is_combinator = |part: Option<&Part>| part.is_none_or(|part| matches!(part.kind, Kind::Combinator(_)));
    let mut selectors = rest.split(|part| part.kind == Kind::Selector);
    selectors.all(|parts| !is_combinator(parts.first()) && !is_combinator(parts.last()))
}

fn is_valid_name(s: &str) -> bool {
    !byte_at(s, 0).is_ascii_digit()
}

fn is_known_pseudo(name: &str, known: &[&str], with_args: &[&str], has_args: bool) -> bool {
    name.starts_with('-') || known.contains(&name) && (has_args || !with_args.contains(&name))
}

fn serialize_part(part: &Part) -> Option<String> {
    let named = |prefix: &str, name: &String| is_valid_name(name).then(|| format!("{prefix}{name}"));
    let with_args = |prefix: &str, name: &String, trimmed: bool| {
        let Some(args) = &part.args else {
            return Some(format!("{prefix}{name}"));
        };
        let args = serialize(args, true)?;
        Some(format!("{prefix}{name}({})", if trimmed { trim(&args) } else { &args }))
    };
    let has_args = part.args.is_some();
    match &part.kind {
        Kind::Attribute { name, matcher, flags } => serialize_attribute(name, matcher.as_ref(), flags.as_deref()),
        Kind::Class(name) => named(".", name),
        Kind::Id(name) => named("#", name),
        Kind::Identifier(name) | Kind::Type(name) => named("", name),
        Kind::Combinator(s) | Kind::Raw(s) => Some(s.clone()),
        Kind::Nth(Nth::Identifier(name)) => Some(name.clone()),
        Kind::Nth(Nth::AnPlusB { a, b }) => Some(serialize_nth(a.as_deref(), b.as_deref())),
        Kind::PseudoElement(name) => {
            if !is_known_pseudo(name, PSEUDO_ELEMENTS, PSEUDO_ELEMENTS_WITH_ARGS, has_args) {
                return None;
            }
            with_args("::", name, false)
        }
        Kind::PseudoClass(name) => {
            if !is_known_pseudo(name, PSEUDO_CLASSES, PSEUDO_CLASSES_WITH_ARGS, has_args) {
                return None;
            }
            with_args(":", name, true)
        }
        _ => Some(String::new()),
    }
}

// https://github.com/uBlockOrigin/uBlock-issues/issues/2300
//   Unquoted attribute values are parsed as Identifier instead of String.
// https://github.com/uBlockOrigin/uBlock-issues/issues/3127
//   Escape [\t\n\v\f\r]
fn serialize_attribute(name: &str, matcher: Option<&css::Matcher>, flags: Option<&str>) -> Option<String> {
    if !is_valid_name(name) {
        return None;
    }
    let Some(css::Matcher { operator, value }) = matcher else {
        return Some(format!("[{name}]"));
    };
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' | '\\' => escaped.extend(['\\', c]),
            '\t'..='\r' => escaped.push_str(&format!("\\{:X} ", c as u32)),
            _ => escaped.push(c),
        }
    }
    let flags = match flags {
        None => String::new(),
        Some(flags @ ("i" | "is" | "s" | "si")) => format!(" {flags}"),
        Some(_) => return None,
    };
    Some(format!("[{name}{operator}\"{escaped}\"{flags}]"))
}

fn serialize_nth(a: Option<&str>, b: Option<&str>) -> String {
    let parse = |s: Option<&str>| s.and_then(|s| s.parse::<i64>().ok()).filter(|&n| n != 0);
    match (parse(a), parse(b)) {
        (Some(a), Some(b)) => format!("{a}n{b:+}"),
        (Some(a), None) => format!("{a}n"),
        (None, Some(b)) => b.to_string(),
        (None, None) => String::new(),
    }
}

fn serialize(parts: &[Part], plain_css: bool) -> Option<String> {
    let mut out: Vec<String> = vec![];
    for part in parts {
        match &part.kind {
            Kind::Combinator(s) => {
                if !out.is_empty() {
                    out.push(" ".into());
                }
                if s != " " {
                    out.push(format!("{s} "));
                }
            }
            Kind::Type(_) => {
                let s = serialize_part(part)?;
                if out.last().is_some_and(|before| !before.ends_with(' ')) {
                    return None;
                }
                out.push(s);
            }
            Kind::Raw(_) if plain_css => return None,
            Kind::Selector => {
                if !out.is_empty() {
                    out.push(", ".into());
                }
            }
            Kind::SelectorList => {}
            Kind::Procedural(_) | Kind::Action(_) | Kind::Error => return None,
            _ => out.push(serialize_part(part)?),
        }
    }
    Some(out.concat())
}

/*******************************************************************************

  Compiled selectors

*/

enum Compiled {
    Css(String),
    Procedural(Procedural),
}

/// Arguments are already serialized as JSON.
struct Procedural {
    selector: String,
    action: Option<(String, String)>,
    tasks: Vec<(String, String)>,
    cssable: bool,
}

impl Compiled {
    fn to_json(&self) -> String {
        match self {
            Self::Css(s) => quote(s),
            Self::Procedural(details) => details.to_json(None),
        }
    }
}

impl Procedural {
    /// The order of properties is part of the compiled format, since filters
    /// are compared as strings.
    fn to_json(&self, raw: Option<&str>) -> String {
        let mut out = format!("{{\"selector\":{}", quote(&self.selector));
        let pair = |(name, arg): &(String, String)| format!("[{},{arg}]", quote(name));
        if let Some(action) = &self.action {
            out.push_str(&format!(",\"action\":{}", pair(action)));
        }
        if !self.tasks.is_empty() {
            let tasks: Vec<String> = self.tasks.iter().map(pair).collect();
            out.push_str(&format!(",\"tasks\":[{}]", tasks.join(",")));
        }
        if self.cssable {
            out.push_str(",\"cssable\":true");
        }
        if let Some(raw) = raw {
            out.push_str(&format!(",\"raw\":{}", quote(raw)));
        }
        out.push('}');
        out
    }

    /// Whether the filter can be enforced with a stylesheet.
    fn is_cssable(&self) -> bool {
        if self.action.as_ref().is_some_and(|(name, _)| name != "style") {
            return false;
        }
        match &self.tasks[..] {
            [] => true,
            [(name, _), rest @ ..] if name == "matches-media" => match rest {
                [] => true,
                [(name, _)] => self.selector.is_empty() && name == "spath",
                _ => false,
            },
            _ => false,
        }
    }
}

fn quote(s: &str) -> String {
    json!(s).to_string()
}

impl SelectorCompiler {
    pub fn new(host: Host, native_css_has: bool) -> Self {
        Self { host, native_css_has, as_procedural: false, depth: 0, error: None }
    }

    /// Returns a CSS selector, or a JSON object if it is not enough.
    pub fn compile(&mut self, raw: &str, options: SelectorOptions) -> Option<String> {
        self.as_procedural = options.as_procedural;
        // https://github.com/gorhill/uBlock/issues/952
        //   Find out whether we are dealing with an Adguard-specific cosmetic
        //   filter, and if so, translate it if supported, or discard it if not
        //   supported.
        let mut raw = raw.to_owned();
        if raw.ends_with('}') {
            raw = translate_style_injection(&raw)?;
        } else if options.adg_style_syntax {
            return None;
        }
        if self.as_procedural {
            if find_attribute_operator(&raw, 0).is_some() {
                raw = normalize_attribute_operators(&raw);
            } else {
                (raw, self.as_procedural) = normalize_abp_operators(&raw);
            }
        }
        // Relative selectors not allowed at top level.
        if matches!(byte_at(&raw, leading_space(&raw)), b'+' | b'>' | b'~') {
            return None;
        }
        if is_common_selector(&raw) {
            return Some(raw);
        }
        self.error = None;
        self.depth = 0;
        match self.compile_selector(&raw)? {
            Compiled::Css(s) => Some(s),
            Compiled::Procedural(details) => Some(details.to_json(Some(&raw))),
        }
    }

    fn parse(&mut self, raw: &str) -> Option<Vec<Part>> {
        match css::parse_selector_list(raw) {
            Ok(node) => {
                let mut parts = vec![];
                self.flatten(node, &mut parts);
                Some(parts)
            }
            Err(error) => {
                self.error = Some(error.describe(raw));
                None
            }
        }
    }

    fn compile_selector(&mut self, raw: &str) -> Option<Compiled> {
        let parts = self.parse(raw)?;
        if has_error(&parts) || !is_valid_list(&parts) {
            return None;
        }
        if has_procedural(&parts) {
            if has_pseudo_element(&parts) {
                return None;
            }
        } else if !has_action(&parts) {
            return serialize(&parts, true).map(Compiled::Css);
        }
        let mut compiled = self.compile_parts(&parts, true)?;
        if let Compiled::Procedural(details) = &mut compiled {
            details.cssable = details.is_cssable();
        }
        Some(compiled)
    }

    fn flatten_args(&mut self, children: Option<Vec<Node>>) -> Option<Vec<Part>> {
        let children = children.filter(|nodes| !nodes.is_empty())?;
        let mut args = vec![];
        children.into_iter().for_each(|node| self.flatten(node, &mut args));
        Some(args)
    }

    fn flatten(&mut self, node: Node, out: &mut Vec<Part>) {
        let mut args = None;
        let kind = match node {
            Node::SelectorList(children) => {
                out.push(Part { kind: Kind::SelectorList, args: None });
                children.into_iter().for_each(|node| self.flatten(node, out));
                return;
            }
            Node::Selector(children) => {
                out.push(Part { kind: Kind::Selector, args: None });
                children.into_iter().for_each(|node| self.flatten(node, out));
                return;
            }
            Node::Attribute { name, matcher, flags } => Kind::Attribute { name, matcher, flags },
            Node::Class(name) => Kind::Class(name),
            Node::Combinator(name) => Kind::Combinator(name),
            Node::Id(name) => Kind::Id(name),
            Node::Type(name) => Kind::Type(name),
            Node::Nth(nth) => Kind::Nth(nth),
            Node::Identifier(name) => Kind::Identifier(name),
            Node::Raw(s) => Kind::Raw(s),
            Node::PseudoElement { name, children } => {
                args = self.flatten_args(children);
                Kind::PseudoElement(name)
            }
            Node::PseudoClass { name, children } => {
                args = self.flatten_args(children);
                self.classify(name, args.as_deref().unwrap_or(&[]))
            }
            Node::Other => return,
        };
        out.push(Part { kind, args });
    }

    /// Find out what is behind the syntax of a pseudo-class. Mind:
    /// - https://w3c.github.io/csswg-drafts/selectors-4/#has-pseudo
    /// - https://w3c.github.io/csswg-drafts/selectors-4/#negation
    fn classify(&mut self, name: String, args: &[Part]) -> Kind {
        if name.starts_with("-abp-") && !self.as_procedural {
            self.error = Some(format!("{name} requires '#?#' separator syntax"));
            return Kind::PseudoClass(name);
        }
        let name = normalized_operator(&name).to_owned();
        if PROCEDURAL_OPERATORS.contains(&name.as_str()) {
            return Kind::Procedural(name);
        }
        if ACTION_OPERATORS.contains(&name.as_str()) {
            return Kind::Action(name);
        }
        if name.starts_with("-abp-") {
            self.error = Some(format!("{name} is not supported"));
            return Kind::Error;
        }
        if name != "has" && name != "not" {
            return Kind::PseudoClass(name);
        }
        if has_action(args) {
            self.error = Some("invalid use of action operator".into());
            return Kind::Error;
        }
        if has_procedural(args) {
            return Kind::Procedural(name);
        }
        if name == "has" {
            if self.as_procedural || !self.native_css_has || has_name(args, "has") {
                return Kind::Procedural(name);
            }
            if has_pseudo_element(args) {
                return Kind::Error;
            }
        } else if args.iter().any(|part| matches!(part.kind, Kind::Combinator(_))) && !is_valid_list(args) {
            return Kind::Error;
        }
        Kind::PseudoClass(name)
    }

    fn compile_parts(&mut self, parts: &[Part], allow_action: bool) -> Option<Compiled> {
        if parts.first()?.kind != Kind::SelectorList {
            return None;
        }
        let mut out = Procedural { selector: String::new(), action: None, tasks: vec![], cssable: false };
        let mut prelude = String::new();
        let mut start_of_selector = true;
        let spath = |s: &str| ("spath".to_owned(), quote(s));
        for part in parts {
            if out.action.is_some() {
                return None;
            }
            match &part.kind {
                Kind::Action(name) => {
                    if !allow_action {
                        return None;
                    }
                    if !prelude.is_empty() {
                        if out.tasks.is_empty() {
                            out.selector = std::mem::take(&mut prelude);
                        } else {
                            out.tasks.push(spath(&std::mem::take(&mut prelude)));
                        }
                    }
                    let arg = self.compile_argument(name, part.args.as_deref())?;
                    out.action = Some((name.clone(), arg));
                }
                Kind::Combinator(s) => {
                    if !start_of_selector || !prelude.is_empty() {
                        prelude.push(' ');
                    }
                    if s != " " {
                        prelude.push_str(s);
                        prelude.push(' ');
                    }
                    start_of_selector = false;
                }
                Kind::Procedural(name) => {
                    if !prelude.is_empty() {
                        if prelude.ends_with(' ') {
                            prelude.push('*');
                        }
                        if out.tasks.is_empty() {
                            out.selector = std::mem::take(&mut prelude);
                        } else {
                            out.tasks.push(spath(&std::mem::take(&mut prelude)));
                        }
                    }
                    let arg = self.compile_argument(name, part.args.as_deref())?;
                    out.tasks.push((name.clone(), arg));
                    start_of_selector = false;
                }
                Kind::Selector => {
                    if !prelude.is_empty() {
                        prelude.push_str(", ");
                    }
                    start_of_selector = true;
                }
                Kind::SelectorList => start_of_selector = true,
                Kind::Nth(_) | Kind::Identifier(_) | Kind::Raw(_) | Kind::Error => return None,
                _ => {
                    prelude.push_str(&serialize_part(part)?);
                    start_of_selector = false;
                }
            }
        }
        if out.tasks.is_empty() && out.action.is_none() {
            return (!prelude.is_empty()).then(|| Compiled::Css(trim(&prelude).to_owned()));
        }
        if !prelude.is_empty() {
            out.tasks.push(spath(&prelude));
        }
        Some(Compiled::Procedural(out))
    }

    /// Returns JSON.
    fn compile_argument(&mut self, operator: &str, args: Option<&[Part]>) -> Option<String> {
        let args = args.unwrap_or(&[]);
        match operator {
            "has" => {
                return Some(match self.compile_parts(args, false)? {
                    Compiled::Css(s) => {
                        let selector = match s.trim_start_matches(is_space).strip_prefix(":scope") {
                            Some(rest) => rest.trim_start_matches(is_space),
                            None => &s,
                        };
                        json!({ "selector": selector }).to_string()
                    }
                    compiled => compiled.to_json(),
                });
            }
            "not" => return self.compile_parts(args, false).map(|compiled| compiled.to_json()),
            _ => {}
        }
        let arg = serialize(args, false)?;
        match operator {
            "content" | "if" | "if-not" | "shadow" => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    self.error = Some("too many nested selectors".into());
                    return None;
                }
                let compiled = self.compile_selector(&arg)?;
                self.depth -= 1;
                Some(compiled.to_json())
            }
            "has-text" | "matches-path" | "remove-attr" | "remove-class" => {
                if arg.is_empty() {
                    self.error = Some("argument missing".into());
                }
                unquote_all(&arg).map(|s| quote(&s))
            }
            "matches-attr" | "matches-prop" => compile_attribute_matcher(&arg),
            "matches-css" => self.compile_css_matcher(&arg),
            "matches-css-after" => self.compile_css_matcher(&format!("after, {arg}")),
            "matches-css-before" => self.compile_css_matcher(&format!("before, {arg}")),
            "matches-media" => self.compile_media_query(&arg),
            "min-text-length" => compile_integer(&arg, 0, 0x7FFF_FFFF),
            "others" | "remove" => arg.is_empty().then(|| quote("")),
            "style" => is_valid_style(&arg).then(|| quote(&arg)),
            "upward" => compile_integer(&arg, 1, 256).or_else(|| self.compile_plain_selector(&arg)),
            "watch-attr" => Some(compile_attribute_list(&arg)),
            "xpath" => unquote_all(&arg).filter(|s| (self.host.is_valid_xpath)(s)).map(|s| quote(&s)),
            _ => None,
        }
    }

    fn compile_css_matcher(&self, s: &str) -> Option<String> {
        let name_len = s.bytes().take_while(|&b| b.is_ascii_lowercase() || b == b'-').count();
        let (pseudo, s) = match s[name_len..].strip_prefix(',') {
            Some(rest) if name_len != 0 => (Some(&s[..name_len]), trim(rest)),
            _ => (None, s),
        };
        let (name, value) = s.split_once(':')?;
        let value = trim(value);
        let value = match regex_with_flags(value) {
            Some((source, flags)) => {
                (self.host.compile_regex)(source, "")?;
                if flags.is_empty() { quote(source) } else { json!([source, flags]).to_string() }
            }
            None => quote(&format!("^{}$", regex::escape(value))),
        };
        let pseudo = pseudo.map_or(String::new(), |s| format!("\"pseudo\":{},", quote(s)));
        Some(format!("{{\"name\":{},{pseudo}\"value\":{value}}}", quote(trim(name))))
    }

    fn compile_media_query(&mut self, s: &str) -> Option<String> {
        match css::parse_media_query_list(s) {
            Ok(0) => None,
            Ok(_) => Some(quote(s)),
            Err(error) => {
                self.error = Some(error.describe(s));
                None
            }
        }
    }

    fn compile_plain_selector(&mut self, s: &str) -> Option<String> {
        let parts = self.parse(s)?;
        let valid = is_valid_list(&parts) && !has_procedural(&parts) && !has_action(&parts) && !has_error(&parts);
        valid.then(|| quote(s))
    }
}

/*******************************************************************************

  Arguments

*/

/// Returns the string, and where it ends if it could be parsed.
fn unquote(s: &str) -> (String, Option<usize>) {
    let quote = byte_at(s, 0);
    if quote != b'"' && quote != b'\'' {
        return (s.to_owned(), (!s.is_empty()).then_some(s.len()));
    }
    if s.len() == 1 {
        return (String::new(), None);
    }
    let quote = char::from(quote);
    let mut out = String::new();
    let mut chars = s.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        if c == quote {
            return (out, Some(i + 1));
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some((_, c)) = chars.next() else {
            break;
        };
        if c != '\\' && c != quote {
            out.push('\\');
        }
        out.push(c);
    }
    (out, Some(s.len()))
}

/// Remove potentially present quotes, nothing can follow the closing one.
fn unquote_all(s: &str) -> Option<String> {
    let (out, end) = unquote(s);
    (end == Some(s.len())).then_some(out)
}

fn compile_attribute_matcher(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    let (unquoted, end) = unquote(s);
    let (name, value) = if end == Some(s.len()) {
        match unquoted.split_once('=') {
            Some((name, value)) => (name.to_owned(), value.to_owned()),
            None => (unquoted, String::new()),
        }
    } else {
        (unquoted, s[end?..].strip_prefix('=')?.to_owned())
    };
    if name.is_empty() {
        return None;
    }
    let value = if value.is_empty() { value } else { unquote_all(&value)? };
    Some(format!("{{\"attr\":{},\"value\":{}}}", quote(&name), quote(&value)))
}

/// Returns an array, or a string if there is no argument.
fn compile_attribute_list(s: &str) -> String {
    if s.is_empty() {
        return quote(s);
    }
    // Only the whitespace around commas is ignored.
    let count = s.split(',').count();
    let attributes = s.split(',').enumerate().map(|(i, s)| {
        let s = if i != 0 { s.trim_start_matches(is_space) } else { s };
        if i + 1 != count { s.trim_end_matches(is_space) } else { s }
    });
    json!(attributes.filter(|s| !s.is_empty()).collect::<Vec<_>>()).to_string()
}

fn compile_integer(s: &str, min: u32, max: u32) -> Option<String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = s.parse::<u32>().ok()?;
    (min..max).contains(&n).then(|| n.to_string())
}

/// `/source/flags`
fn regex_with_flags(s: &str) -> Option<(&str, &str)> {
    let end = s.rfind('/')?;
    let flags = &s[end + 1..];
    let source = regex_literal_body(&s[..=end])?;
    flags.bytes().all(|b| b"imu".contains(&b)).then_some((source, flags))
}

// https://github.com/uBlockOrigin/uBlock-issues/issues/668
// https://github.com/uBlockOrigin/uBlock-issues/issues/1693
// https://github.com/uBlockOrigin/uBlock-issues/issues/1811
//   Forbid instances of:
//   - `image-set(`
//   - `url(`
//   - any instance of `//`
//   - backslashes `\`
//   - opening comment `/*`
fn is_valid_style(s: &str) -> bool {
    let lowercase = s.to_ascii_lowercase();
    if ["image-set(", "url(", "\\", "/*"].iter().any(|needle| lowercase.contains(needle)) {
        return false;
    }
    let mut after_slashes = s.split('/').skip(1);
    // The last part has no slash after it.
    let count = after_slashes.clone().count();
    if after_slashes.by_ref().take(count.saturating_sub(1)).any(|s| trim(s).is_empty()) {
        return false;
    }
    css::parse_declaration_list(s) != 0
}

/*******************************************************************************

  Syntax of other blockers

*/

/// `selector { style }`
fn translate_style_injection(raw: &str) -> Option<String> {
    let body = raw.strip_suffix('}')?;
    // The last opening bracket which is followed by something
    let mut beg = body.rfind('{')?;
    if beg + 1 == body.len() {
        beg = body[..beg].rfind('{')?;
    }
    let (selector, style) = (&body[..beg], &body[beg + 1..]);
    if selector.is_empty() || style.contains('}') {
        return None;
    }
    let (selector, style) = (trim(selector), trim(style));
    // Special style directive `remove: true` is converted into a `:remove()`
    // operator.
    let is_remove = style.strip_prefix("remove:").is_some_and(|value| {
        let end = value.trim_start_matches(is_space).strip_prefix("true");
        end.is_some_and(|end| end.bytes().all(|b| b == b';' || b == b' '))
    });
    if is_remove {
        return Some(format!("{selector}:remove()"));
    }
    // For some reasons, many of Adguard's plain cosmetic filters are
    // "disguised" as style-based cosmetic filters: convert such filters to
    // plain cosmetic filters.
    if is_display_none(style) {
        return Some(selector.to_owned());
    }
    Some(format!("{selector}:style({style})"))
}

/// Whether the last declaration is `display: none !important`.
fn is_display_none(style: &str) -> bool {
    let style = style.strip_suffix(';').unwrap_or(style);
    let mut rest = style;
    for token in ["!important", "none", ":", "display"] {
        match rest.trim_end_matches(is_space).strip_suffix(token) {
            Some(s) if token != "!important" || rest.ends_with(token) => rest = s,
            _ => return false,
        }
    }
    true
}

struct AttributeOperator<'a> {
    beg: usize,
    end: usize,
    name: &'a str,
    arg: &'a str,
}

/// `[-ext-name="arg"]` or `[-abp-name="arg"]`
fn find_attribute_operator(s: &str, from: usize) -> Option<AttributeOperator<'_>> {
    s[from..].match_indices("[-").map(|(i, _)| i + from).find_map(|beg| {
        let rest = &s[beg + 2..];
        let rest = rest.strip_prefix("abp-").or_else(|| rest.strip_prefix("ext-"))?;
        let (name, rest) = rest.split_once('=')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            return None;
        }
        let closing = match byte_at(rest, 0) {
            b'"' => "\"]",
            b'\'' => "']",
            _ => return None,
        };
        let rest = &rest[1..];
        let first = rest.chars().next()?.len_utf8();
        let len = first + rest[first..].find(closing)?;
        let end = s.len() - rest.len() + len + closing.len();
        Some(AttributeOperator { beg, end, name, arg: &rest[..len] })
    })
}

// https://github.com/gorhill/uBlock/issues/2624
//   Convert Adguard's `-ext-has='...'` into uBO's `:has(...)`.
fn normalize_attribute_operators(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0;
    while let Some(found) = find_attribute_operator(s, pos) {
        out.push_str(&s[pos..found.beg]);
        match found.name {
            "contains" => out.push_str(&format!(":has-text({})", found.arg)),
            "has" => out.push_str(&format!(":has({})", found.arg)),
            _ => out.push_str(&s[found.beg..found.end]),
        }
        pos = found.end;
    }
    out.push_str(&s[pos..]);
    out
}

/// Returns whether there are operators which could not be normalized.
fn normalize_abp_operators(s: &str) -> (String, bool) {
    let mut unknown = false;
    let mut out = String::with_capacity(s.len());
    let mut parts = s.split(":-abp-");
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        let len = part.bytes().take_while(u8::is_ascii_lowercase).count();
        let is_function = len != 0 && byte_at(part, len) == b'(';
        let (prefix, rest) = match &part[..len] {
            "contains" if is_function => (":has-text", &part[len..]),
            "has" if is_function => (":has", &part[len..]),
            _ => {
                unknown |= is_function;
                (":-abp-", part)
            }
        };
        out.push_str(prefix);
        out.push_str(rest);
    }
    (out, unknown)
}

/// Most common selectors, known to be valid in any context.
fn is_common_selector(s: &str) -> bool {
    let mut pos = 0;
    loop {
        match simple_selector_end(s, pos) {
            Some(end) => pos = end,
            None => return false,
        }
        if pos == s.len() {
            return true;
        }
        if byte_at(s, pos) != b' ' {
            return false;
        }
        pos += 1;
        if matches!(byte_at(s, pos), b'+' | b'>' | b'~') && byte_at(s, pos + 1) == b' ' {
            pos += 2;
        }
    }
}

fn simple_selector_end(s: &str, beg: usize) -> Option<usize> {
    let identifier = |pos: usize| {
        let first = byte_at(s, pos);
        if first.is_ascii_digit() || !is_word(first) {
            return None;
        }
        Some(pos + s.as_bytes()[pos..].iter().take_while(|&&b| is_word(b) || b == b'-').count())
    };
    let mut pos = identifier(beg).unwrap_or(beg);
    while matches!(byte_at(s, pos), b'.' | b'#') {
        pos = identifier(pos + 1)?;
    }
    while byte_at(s, pos) == b'[' {
        pos = identifier(pos + 1)?;
        if byte_at(s, pos) != b']' {
            pos += usize::from(matches!(byte_at(s, pos), b'*' | b'^' | b'$'));
            let value = s.get(pos..)?.strip_prefix("=\"")?;
            let len = value.find(['"', ']', '\\', '\t', '\n', '\u{b}', '\u{c}', '\r'])?;
            pos += 2 + len;
            if len == 0 || byte_at(s, pos) != b'"' || byte_at(s, pos + 1) != b']' {
                return None;
            }
            pos += 1;
        }
        pos += 1;
    }
    (pos != beg).then_some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(raw: &str) -> Option<String> {
        let host = Host::permissive();
        SelectorCompiler::new(host, true).compile(raw, SelectorOptions::default())
    }

    #[test]
    fn plain_selectors() {
        assert_eq!(compile("a.b > [c^=\"d\"]").as_deref(), Some("a.b > [c^=\"d\"]"));
        assert_eq!(compile("a>b:not( .c )").as_deref(), Some("a > b:not(.c)"));
        assert_eq!(compile("a { display: none !important; }").as_deref(), Some("a"));
        assert_eq!(compile("> a"), None);
        assert_eq!(compile("a:unknown"), None);
    }

    #[test]
    fn nesting() {
        for operator in ["not", "has", "is", "if", "host"] {
            let nested = |n| format!("{}b{}", format!("a:{operator}(").repeat(n), ")".repeat(n));
            assert!(compile(&nested(20_000)).is_none(), "{operator}");
        }
        assert!(compile(&format!("a{}b{}", ":not(".repeat(20), ")".repeat(20))).is_some());
    }

    #[test]
    fn procedural_selectors() {
        assert_eq!(
            compile("a:has-text(/b/i):upward(2) c:style(color: red)").as_deref(),
            Some(concat!(
                r#"{"selector":"a","action":["style","color: red"],"#,
                r#""tasks":[["has-text","/b/i"],["upward",2],["spath"," c"]],"#,
                r#""raw":"a:has-text(/b/i):upward(2) c:style(color: red)"}"#
            ))
        );
        assert_eq!(compile("a:style(background: url(b))"), None);
    }
}
