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

//! Extraction of literal characters from regular expressions, so as to find
//! tokens in them.
//!
//! The syntax tree is the one built by RegexAnalyzer, quirks included since
//! these affect which token is assigned to a filter:
//! https://github.com/foo123/RegexAnalyzer

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Sequence(Vec<Node>),
    Alternation(Vec<Node>),
    Group(GroupKind, Box<Node>),
    CharGroup { negative: bool, nodes: Vec<Node> },
    /// No maximum if `None`.
    Quantifier { min: u32, max: Option<u32>, node: Box<Node> },
    UnicodeChar,
    HexChar(char),
    Special(char),
    BackReference,
    Chars(Vec<char>),
    CharRange,
    String(Vec<char>),
    Comment,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GroupKind {
    Plain,
    LookAhead,
    NegativeLookAhead,
    LookBehind,
    NegativeLookBehind,
}

/// Syntax tree of a regular expression, `None` if it is not supported.
pub fn parse(source: &str) -> Option<Node> {
    let chars = source.chars().collect();
    Parser { chars, pos: 0, depth: 0 }.sequence(false)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

/// The stack is limited, and running out of it is fatal to the whole module.
const MAX_DEPTH: usize = 100;

/// Escape sequences with a special meaning, inside and outside brackets.
const SPECIAL_ESCAPED: &str = "\\0fnrtvbBsSwWdD";
const SPECIAL: &str = ".|*+?^${}()[]";

impl Parser {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek(0);
        self.pos += 1;
        c
    }

    fn starts_with(&self, s: &str) -> bool {
        s.chars().enumerate().all(|(i, c)| self.peek(i) == Some(c))
    }

    fn eat(&mut self, s: &str) -> bool {
        let found = self.starts_with(s);
        if found {
            self.pos += s.len();
        }
        found
    }

    fn skip_until(&mut self, end: char) {
        while self.next().is_some_and(|c| c != end) {}
    }

    /// Hexadecimal digits at current position, as many as `max`.
    fn hex_digits(&self, max: usize) -> usize {
        (0..max).take_while(|&i| self.peek(i).is_some_and(|c| c.is_ascii_hexdigit())).count()
    }

    /// Two digits are expected, though a third one is accepted.
    fn hex_char(&mut self) -> Option<Node> {
        if self.hex_digits(3) < 2 {
            return None;
        }
        let code: String = self.chars[self.pos..self.pos + 2].iter().collect();
        self.pos += 2;
        u32::from_str_radix(&code, 16).ok().and_then(char::from_u32).map(Node::HexChar)
    }

    /// Four digits are expected, a fifth one is consumed if present.
    fn unicode_char(&mut self) -> Option<Node> {
        let len = self.hex_digits(5);
        if len < 4 {
            return None;
        }
        self.pos += len;
        Some(Node::UnicodeChar)
    }

    fn sequence(&mut self, in_group: bool) -> Option<Node> {
        let mut kind = GroupKind::Plain;
        if in_group {
            if self.eat("?P=") {
                self.skip_until(')');
                return Some(Node::BackReference);
            } else if self.eat("?#") {
                self.skip_until(')');
                return Some(Node::Comment);
            } else if self.eat("?=") {
                kind = GroupKind::LookAhead;
            } else if self.eat("?!") {
                kind = GroupKind::NegativeLookAhead;
            } else if self.eat("?<=") {
                kind = GroupKind::LookBehind;
            } else if self.eat("?<!") {
                kind = GroupKind::NegativeLookBehind;
            } else if self.eat("?<") || self.eat("?P<") {
                self.skip_until('>');
            } else {
                self.eat("?:");
            }
        }
        let mut alternation = vec![];
        let mut sequence = vec![];
        let mut word = vec![];
        let flush = |word: &mut Vec<char>, sequence: &mut Vec<Node>| {
            if !word.is_empty() {
                sequence.push(Node::String(std::mem::take(word)));
            }
        };
        while let Some(c) = self.next() {
            if c == '\\' {
                let Some(c) = self.next() else {
                    break;
                };
                let node = match c {
                    'u' => self.unicode_char(),
                    'x' => self.hex_char(),
                    'k' if self.peek(0) == Some('<') => {
                        self.skip_until('>');
                        Some(Node::BackReference)
                    }
                    '1'..='9' => {
                        while self.peek(0).is_some_and(|c| c.is_ascii_digit()) {
                            self.pos += 1;
                        }
                        Some(Node::BackReference)
                    }
                    c if SPECIAL_ESCAPED.contains(c) => Some(Node::Special(c)),
                    _ => None,
                };
                match node {
                    Some(node) => {
                        flush(&mut word, &mut sequence);
                        sequence.push(node);
                    }
                    None => word.push(c),
                }
                continue;
            }
            if !SPECIAL.contains(c) {
                word.push(c);
                continue;
            }
            flush(&mut word, &mut sequence);
            match c {
                ')' if in_group => {
                    let sequence = Node::Sequence(sequence);
                    let node = if alternation.is_empty() {
                        sequence
                    } else {
                        alternation.push(sequence);
                        Node::Alternation(alternation)
                    };
                    return Some(Node::Group(kind, Box::new(node)));
                }
                '|' => alternation.push(Node::Sequence(std::mem::take(&mut sequence))),
                '[' => sequence.push(self.char_group()),
                '(' => {
                    self.depth += 1;
                    if self.depth > MAX_DEPTH {
                        return None;
                    }
                    sequence.push(self.sequence(true)?);
                    self.depth -= 1;
                }
                '{' => {
                    let (min, max) = self.repeats()?;
                    self.quantifier(&mut sequence, min, max)?;
                }
                '*' => self.quantifier(&mut sequence, 0, None)?,
                '+' => self.quantifier(&mut sequence, 1, None)?,
                '?' => self.quantifier(&mut sequence, 0, Some(1))?,
                _ => sequence.push(Node::Special(c)),
            }
        }
        flush(&mut word, &mut sequence);
        let sequence = Node::Sequence(sequence);
        if alternation.is_empty() {
            return Some(sequence);
        }
        alternation.push(sequence);
        Some(Node::Alternation(alternation))
    }

    /// Applies only to the last character of a string.
    fn quantifier(&mut self, sequence: &mut Vec<Node>, min: u32, max: Option<u32>) -> Option<()> {
        self.eat("?");
        let mut node = sequence.pop()?;
        if let Node::String(chars) = &mut node
            && chars.len() > 1
        {
            let last = chars.split_off(chars.len() - 1);
            sequence.push(node);
            node = Node::String(last);
        }
        sequence.push(Node::Quantifier { min, max, node: Box::new(node) });
        Some(())
    }

    fn repeats(&mut self) -> Option<(u32, Option<u32>)> {
        let min = self.repeats_number()?;
        let mut max = Some(min);
        if self.eat(",") {
            max = self.repeats_number();
        } else {
            self.repeats_number();
        }
        self.eat("}").then_some((min, max))
    }

    /// Number surrounded by optional whitespace.
    fn repeats_number(&mut self) -> Option<u32> {
        let space = |c: char| matches!(c, ' ' | '\t' | '\u{b}');
        while self.peek(0).is_some_and(space) {
            self.pos += 1;
        }
        let mut number = None;
        while let Some(digit) = self.peek(0).and_then(|c| c.to_digit(10)) {
            number = Some(number.unwrap_or(0u32).saturating_mul(10).saturating_add(digit));
            self.pos += 1;
        }
        while self.peek(0).is_some_and(space) {
            self.pos += 1;
        }
        number
    }

    fn char_group(&mut self) -> Node {
        #[derive(Clone)]
        enum Item {
            Char(char),
            Node(Node),
        }
        let is_class = |item: &Item| matches!(item, Item::Node(Node::Special('s' | 'S' | 'd' | 'D' | 'w' | 'W')));
        let negative = self.eat("^");
        let mut nodes = vec![];
        let mut all_chars = vec![];
        let mut chars = vec![];
        let mut previous: Option<Item> = None;
        let mut range: Option<Item> = None;
        while let Some(c) = self.next() {
            let escaped = c == '\\';
            let mut item = Item::Char(c);
            if escaped {
                let Some(c) = self.next() else {
                    break;
                };
                let node = match c {
                    'u' => self.unicode_char(),
                    'x' => self.hex_char(),
                    c if SPECIAL_ESCAPED.contains(c) => Some(Node::Special(c)),
                    _ => None,
                };
                item = node.map_or(Item::Char(c), Item::Node);
            }
            let before = previous.replace(item.clone());
            if let Some(first) = range.take() {
                if is_class(&item) {
                    match first {
                        Item::Char(c) => chars.push(c),
                        Item::Node(node) => nodes.push(node),
                    }
                    chars.push('-');
                    if let Item::Node(node) = item {
                        nodes.push(node);
                    }
                } else {
                    all_chars.append(&mut chars);
                    nodes.push(Node::CharRange);
                }
                continue;
            }
            match item {
                Item::Node(node) => {
                    all_chars.append(&mut chars);
                    nodes.push(node);
                }
                Item::Char(']') if !escaped => break,
                Item::Char('-') if !escaped => match before {
                    Some(before) if self.peek(0) != Some(']') && !is_class(&before) => {
                        match before {
                            Item::Char(_) => drop(chars.pop()),
                            Item::Node(_) => drop(nodes.pop()),
                        }
                        range = Some(before);
                    }
                    _ => chars.push('-'),
                },
                Item::Char(c) => chars.push(c),
            }
        }
        all_chars.append(&mut chars);
        if !all_chars.is_empty() {
            nodes.push(Node::Chars(all_chars));
        }
        Node::CharGroup { negative, nodes }
    }
}

// What a node is made of, from the point of view of tokens:
//   \x00: no token character
//   \x01: token character
//   \x02, \x03: same as above, but optional
const OTHER: char = '\0';
const TOKEN: char = '\x01';

fn is_token_char(c: char) -> bool {
    c == '%' || c.is_ascii_alphanumeric()
}

fn class_of(c: Option<&char>) -> bool {
    c.is_some_and(|&c| c == TOKEN || c == '\x03' || is_token_char(c))
}

fn marker(token: bool, optional: bool) -> char {
    char::from(u8::from(token) | u8::from(optional) << 1)
}

fn literals(node: &Node, out: &mut Vec<char>) -> Option<()> {
    match node {
        Node::Sequence(nodes) => {
            for node in nodes {
                literals(node, out)?;
            }
        }
        Node::CharGroup { negative: true, .. } => out.push(TOKEN),
        Node::Alternation(nodes) | Node::CharGroup { nodes, .. } => {
            let (mut first, mut last) = (false, false);
            for node in nodes {
                let mut chars = vec![];
                literals(node, &mut chars)?;
                first |= class_of(chars.first());
                last |= class_of(chars.last());
                if first && last {
                    break;
                }
            }
            out.extend([marker(first, false), marker(last, false)]);
        }
        Node::Group(GroupKind::NegativeLookAhead | GroupKind::NegativeLookBehind, _) | Node::Comment => {}
        Node::Group(_, node) => literals(node, out)?,
        Node::Quantifier { max: Some(0), .. } => {}
        Node::Quantifier { min, node, .. } => {
            let mut chars = vec![];
            literals(node, &mut chars)?;
            let optional = *min == 0;
            out.extend([marker(class_of(chars.first()), optional), marker(class_of(chars.last()), optional)]);
        }
        Node::HexChar('\x01'..='\x03') => out.push(OTHER),
        Node::HexChar(c) => out.push(*c),
        // Unmatched bracket
        Node::Special(']' | ')' | '}') => return None,
        Node::Special('^' | '$' | 'b') => out.push(OTHER),
        Node::Chars(chars) => {
            out.push(if chars.iter().any(|c| class_of(Some(c))) { TOKEN } else { OTHER });
        }
        Node::String(chars) => out.extend(chars),
        Node::Special(_) | Node::BackReference | Node::CharRange | Node::UnicodeChar => out.push(TOKEN),
    }
    Some(())
}

/// Reduce a regular expression to a string where whatever is not a literal
/// is replaced with `\x01` if it could be part of a token, `\x00` otherwise.
pub fn tokenizable_string(source: &str) -> String {
    let mut chars = vec![];
    if parse(source).and_then(|tree| literals(&tree, &mut chars)).is_none() {
        return String::new();
    }
    let is_optional = |c: &char| matches!(c, '\x02' | '\x03');
    while let Some(beg) = chars.iter().position(is_optional) {
        let len = chars[beg..].iter().take_while(|c| is_optional(c)).count();
        let end = beg + len;
        let right = class_of(chars.get(end)) || class_of(chars.get(beg));
        let left = class_of(beg.checked_sub(1).map(|i| &chars[i])) || class_of(chars.get(end - 1));
        chars.splice(beg..end, [marker(right, false), marker(left, false)]);
    }
    chars.into_iter().collect()
}

/// The longest literal part of a regular expression, preferably one which is
/// not found in most URLs. Empty if there is none.
pub fn literal_string(source: &str) -> String {
    let all = tokenizable_string(source);
    let mut literals: Vec<&str> = all.split(['\0', '\x01']).filter(|s| !s.is_empty()).collect();
    if literals.len() > 1 {
        literals.retain(|s| !matches!(*s, "com" | ".com" | "net" | ".net" | "www" | "www."));
    }
    // The first one if many are the longest
    let longest = literals.into_iter().rev().max_by_key(|s| s.encode_utf16().count());
    longest.unwrap_or("").to_owned()
}

/// Whether a regular expression is supported by RE2, i.e. there are no
/// lookaround assertions.
pub fn is_re2(source: &str) -> bool {
    fn is_supported(node: &Node) -> bool {
        match node {
            Node::Group(kind, node) => *kind == GroupKind::Plain && is_supported(node),
            Node::Quantifier { node, .. } => is_supported(node),
            Node::Sequence(nodes) | Node::Alternation(nodes) => nodes.iter().all(is_supported),
            _ => true,
        }
    }
    parse(source).is_some_and(|tree| is_supported(&tree))
}

/// Convert to a pattern where only the wildcard is special, if possible.
pub fn to_header_pattern(source: &str) -> Option<String> {
    fn convert(node: &Node, out: &mut String) -> Option<()> {
        match node {
            Node::Sequence(nodes) => nodes.iter().try_for_each(|node| convert(node, out))?,
            Node::Group(GroupKind::NegativeLookAhead | GroupKind::NegativeLookBehind, _) => return None,
            Node::Group(_, node) => convert(node, out)?,
            Node::HexChar(c) => out.push(*c),
            Node::String(chars) => out.extend(chars),
            Node::Special('^' | '$') | Node::Comment => {}
            _ => return None,
        }
        Some(())
    }
    let tree = parse(source)?;
    let mut out = String::new();
    convert(&tree, &mut out)?;
    if let Node::Sequence(nodes) = &tree
        && let (Some(first), Some(last)) = (nodes.first(), nodes.last())
    {
        if *first != Node::Special('^') {
            out.insert(0, '*');
        }
        if *last != Node::Special('$') {
            out.push('*');
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_literals() {
        assert_eq!(literal_string(r"^https?:\/\/www\.ads\d+\.com"), "://www.ads");
        assert_eq!(literal_string(r"ab\d\.com"), "ab");
        assert_eq!(literal_string(r"\.com$"), ".com");
        assert_eq!(literal_string(r"\d+"), "");
    }

    #[test]
    fn nesting() {
        let nested = |n| format!("{}a{}", "(".repeat(n), ")".repeat(n));
        assert!(parse(&nested(MAX_DEPTH)).is_some());
        assert!(parse(&nested(200_000)).is_none());
    }

    #[test]
    fn literal_strings() {
        assert_eq!(tokenizable_string(r"\bads\b"), "\0ads\0");
        assert_eq!(tokenizable_string(r"^https?:\/\/[a-z]+\.com\/"), "\0http\x01\x01://\x01\x01.com/");
        assert_eq!(tokenizable_string("a{b"), "");
        assert_eq!(tokenizable_string("(?!x)y"), "y");
    }
}
