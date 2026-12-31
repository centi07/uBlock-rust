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

//! `!#if` directives: evaluation of expressions, removal of what does not apply.

use crate::js::{is_space, is_word, trim};
use std::borrow::Cow;

/// Known tokens and the capability these stand for, `false` if never
/// satisfied. The first token of each capability is suggested in the editor.
///
/// https://adguard.com/kb/general/ad-filtering/create-own-filters/#conditions-directive
const TOKENS: [(&str, &str); 28] = [
    ("ext_ublock", "ublock"),
    ("ext_ubol", "ubol"),
    ("ext_devbuild", "devbuild"),
    ("env_brave", "brave"),
    ("env_chromium", "chromium"),
    ("env_edge", "edge"),
    ("env_firefox", "firefox"),
    ("env_legacy", "legacy"),
    ("env_mobile", "mobile"),
    ("env_mv3", "mv3"),
    ("env_safari", "safari"),
    ("cap_html_filtering", "html_filtering"),
    ("cap_ipaddress", "ipaddress"),
    ("false", "false"),
    // Hoping ABP-only list maintainers can at least make use of it to
    // help non-ABP content blockers better deal with filters benefiting
    // only ABP.
    ("ext_abp", "false"),
    // Compatibility with other blockers
    ("adguard", "adguard"),
    ("adguard_app_android", "false"),
    ("adguard_app_cli", "false"),
    ("adguard_app_ios", "false"),
    ("adguard_app_mac", "false"),
    ("adguard_app_windows", "false"),
    ("adguard_ext_android_cb", "false"),
    ("adguard_ext_chromium", "chromium"),
    ("adguard_ext_chromium_mv3", "mv3"),
    ("adguard_ext_edge", "edge"),
    ("adguard_ext_firefox", "firefox"),
    ("adguard_ext_opera", "chromium"),
    ("adguard_ext_safari", "false"),
];

fn capability(token: &str) -> Option<&'static str> {
    let known = TOKENS.iter().find(|(name, _)| *name == token);
    known.map(|(_, capability)| *capability).or(token.starts_with("cap_").then_some("false"))
}

/// One token for each capability.
pub fn hints() -> Vec<&'static str> {
    let is_first = |i: usize| TOKENS[..i].iter().all(|other| other.1 != TOKENS[i].1);
    (0..TOKENS.len()).filter(|&i| is_first(i)).map(|i| TOKENS[i].0).collect()
}

fn evaluate_token(token: &str, env: &[&str]) -> Option<bool> {
    let (not, token) = match token.strip_prefix('!') {
        Some(token) => (true, token),
        None => (false, token),
    };
    let capability = capability(token)?;
    Some(capability == "false" && not || env.contains(&capability) != not)
}

/// `None` if the expression is not valid.
pub fn evaluate(expr: &str, env: &[&str]) -> Option<bool> {
    let expr = match expr.strip_prefix('(') {
        Some(inner) if expr.ends_with(')') => inner.strip_suffix(')').unwrap_or(""),
        _ => expr,
    };
    let mut tokens = expr.split(is_space).filter(|s| !s.is_empty());
    let first = tokens.next()?;
    if first.starts_with(['|', '&']) {
        return None;
    }
    let mut result = evaluate_token(first, env);
    while let Some(operator) = tokens.next() {
        if operator != "||" && operator != "&&" {
            return None;
        }
        let state = evaluate_token(tokens.next()?, env)?;
        result = match (operator, result) {
            ("||", Some(true)) => result,
            ("||", _) | ("&&", Some(true)) => Some(state),
            _ => result,
        };
    }
    result
}

struct Directive<'a> {
    beg: usize,
    /// Includes the line breaks which follow
    end: usize,
    name: &'static str,
    expr: &'a str,
}

fn find_directive(content: &str, from: usize) -> Option<Directive<'_>> {
    let mut pos = from;
    loop {
        let beg = pos + content[pos..].find("!#")?;
        pos = beg + 2;
        if !content[..beg].chars().next_back().is_none_or(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')) {
            continue;
        }
        let rest = &content[pos..];
        let Some(name) = ["if", "else", "endif"].into_iter().find(|name| {
            rest.strip_prefix(name).is_some_and(|rest| !rest.bytes().next().is_some_and(is_word))
        }) else {
            continue;
        };
        let expr = &rest[name.len()..];
        let expr = &expr[..expr.find('\n').unwrap_or(expr.len())];
        let end = pos + name.len() + expr.len();
        let breaks = content[end..].bytes().take_while(|b| matches!(b, b'\n' | b'\r')).count();
        return Some(Directive { beg, end: end + breaks, name, expr: trim(expr) });
    }
}

struct Block {
    /// `None` if the expression is not valid
    discard: Option<bool>,
    beg: usize,
}

/// Positions in the content: slices found between these must alternatively be
/// kept and discarded.
pub fn split(content: &str, env: &[&str]) -> Vec<usize> {
    fn begin(block: Block, stack: &mut Vec<Block>, parts: &mut Vec<usize>, discard: &mut bool) {
        if !*discard && block.discard == Some(true) {
            parts.push(block.beg);
            *discard = true;
        }
        stack.push(block);
    }
    let mut stack: Vec<Block> = vec![];
    let mut parts = vec![0];
    let mut discard = false;
    let mut pos = 0;
    while let Some(directive) = find_directive(content, pos) {
        pos = directive.end;
        if directive.name == "if" {
            let block = Block { discard: evaluate(directive.expr, env).map(|b| !b), beg: directive.beg };
            begin(block, &mut stack, &mut parts, &mut discard);
            continue;
        }
        let block = stack.pop();
        if discard && stack.iter().all(|block| block.discard != Some(true)) {
            parts.push(directive.end);
            discard = false;
        }
        if directive.name == "else"
            && let Some(block) = block
        {
            let block = Block { discard: block.discard.map(|b| !b), beg: directive.beg };
            begin(block, &mut stack, &mut parts, &mut discard);
        }
    }
    parts.push(content.len());
    parts
}

/// Remove what must be discarded.
pub fn prune<'a>(content: &'a str, env: &[&str]) -> Cow<'a, str> {
    let parts = split(content, env);
    if parts.len() == 2 {
        return Cow::Borrowed(content);
    }
    let kept: Vec<&str> =
        parts.chunks(2).map(|part| &content[part[0]..part.get(1).copied().unwrap_or(part[0])]).collect();
    Cow::Owned(kept.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expressions() {
        let env = ["firefox"];
        assert_eq!(evaluate("env_firefox", &env), Some(true));
        assert_eq!(evaluate("(env_mobile || !env_chromium)", &env), Some(true));
        assert_eq!(evaluate("env_firefox && !cap_unknown", &env), Some(true));
        assert_eq!(evaluate("env_firefox && nope", &env), None);
        assert_eq!(evaluate("&& env_firefox", &env), None);
    }

    #[test]
    fn pruning() {
        let env = ["firefox"];
        let list = "a\n!#if env_firefox\nb\n!#else\nc\n!#endif\nd\n!#if env_mobile\ne\n!#endif\nf";
        assert_eq!(prune(list, &env), "a\n!#if env_firefox\nb\n\nd\n\nf");
        assert_eq!(prune("a\n!#if nope\nb\n!#endif", &env), "a\n!#if nope\nb\n!#endif");
        assert_eq!(prune("a\n!#if env_mobile\nb", &env), "a\n\n");
    }
}
