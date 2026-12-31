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

//! Parser for the parts of CSS found in filters: selectors, media queries and
//! declarations.
//!
//! Ported from CSSTree, (C) 2016-present Roman Dvornov, MIT license, see
//! `src/lib/csstree/LICENSE`. Whether a filter is valid depends on what this
//! parser accepts, hence its leniency must be the same.
//! https://github.com/csstree/csstree

use crate::js::byte_at;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Eof,
    Ident,
    Function,
    AtKeyword,
    Hash,
    String,
    BadString,
    Url,
    BadUrl,
    Delim,
    Number,
    Percentage,
    Dimension,
    WhiteSpace,
    Cdo,
    Cdc,
    Colon,
    Semicolon,
    Comma,
    LeftSquareBracket,
    RightSquareBracket,
    LeftParenthesis,
    RightParenthesis,
    LeftCurlyBracket,
    RightCurlyBracket,
    Comment,
}

impl Token {
    fn closing(self) -> Option<Self> {
        match self {
            Self::Function | Self::LeftParenthesis => Some(Self::RightParenthesis),
            Self::LeftSquareBracket => Some(Self::RightSquareBracket),
            Self::LeftCurlyBracket => Some(Self::RightCurlyBracket),
            _ => None,
        }
    }

    fn is_blank(self) -> bool {
        matches!(self, Self::WhiteSpace | Self::Comment)
    }
}

/*******************************************************************************

  Characters. Since UTF-8 units of non-ASCII characters are all valid in names,
  the source can be read one byte at a time.

*/

fn is_name_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c >= 0x80 || c == b'_'
}

fn is_name(c: u8) -> bool {
    is_name_start(c) || c.is_ascii_digit() || c == b'-'
}

fn is_non_printable(c: u8) -> bool {
    matches!(c, 0..=8 | 0xB | 0xE..=0x1F | 0x7F)
}

fn is_newline(c: u8) -> bool {
    matches!(c, b'\n' | b'\r' | 0xC)
}

fn is_white_space(c: u8) -> bool {
    is_newline(c) || c == b' ' || c == b'\t'
}

fn is_valid_escape(first: u8, second: u8) -> bool {
    first == b'\\' && !is_newline(second) && second != 0
}

fn is_identifier_start(first: u8, second: u8, third: u8) -> bool {
    match first {
        b'-' => is_name_start(second) || second == b'-' || is_valid_escape(second, third),
        b'\\' => is_valid_escape(first, second),
        _ => is_name_start(first),
    }
}

fn is_number_start(first: u8, second: u8, third: u8) -> bool {
    match first {
        b'+' | b'-' => second.is_ascii_digit() || second == b'.' && third.is_ascii_digit(),
        b'.' => second.is_ascii_digit(),
        _ => first.is_ascii_digit(),
    }
}

/// End of the run of characters which satisfy the condition.
fn skip_while(s: &str, pos: usize, f: impl Fn(u8) -> bool) -> usize {
    let bytes = s.as_bytes().get(pos..).unwrap_or(&[]);
    pos + bytes.iter().take_while(|&&c| f(c)).count()
}

fn newline_len(s: &str, pos: usize) -> usize {
    1 + usize::from(byte_at(s, pos) == b'\r' && byte_at(s, pos + 1) == b'\n')
}

/// `pos` is the position of the backslash.
fn skip_escaped(s: &str, pos: usize) -> usize {
    let mut pos = pos + 1;
    if !byte_at(s, pos).is_ascii_hexdigit() {
        return pos + s[pos..].chars().next().map_or(1, char::len_utf8);
    }
    pos += s.as_bytes()[pos..].iter().take(6).take_while(|c| c.is_ascii_hexdigit()).count();
    if is_white_space(byte_at(s, pos)) {
        pos += newline_len(s, pos);
    }
    pos
}

fn skip_name(s: &str, mut pos: usize) -> usize {
    while pos < s.len() {
        let c = byte_at(s, pos);
        if is_name(c) {
            pos += 1;
        } else if is_valid_escape(c, byte_at(s, pos + 1)) {
            pos = skip_escaped(s, pos);
        } else {
            break;
        }
    }
    pos
}

fn skip_number(s: &str, mut pos: usize) -> usize {
    let digits = |pos| skip_while(s, pos, |c| c.is_ascii_digit());
    if matches!(byte_at(s, pos), b'+' | b'-') {
        pos += 1;
    }
    pos = digits(pos);
    if byte_at(s, pos) == b'.' && byte_at(s, pos + 1).is_ascii_digit() {
        pos = digits(pos + 1);
    }
    if byte_at(s, pos).eq_ignore_ascii_case(&b'e') {
        let sign = usize::from(matches!(byte_at(s, pos + 1), b'+' | b'-'));
        if byte_at(s, pos + 1 + sign).is_ascii_digit() {
            pos = digits(pos + 1 + sign);
        }
    }
    pos
}

fn skip_bad_url(s: &str, mut pos: usize) -> usize {
    while pos < s.len() {
        let c = byte_at(s, pos);
        if c == b')' {
            return pos + 1;
        }
        if is_valid_escape(c, byte_at(s, pos + 1)) {
            pos = skip_escaped(s, pos);
        }
        // The character after an escape sequence is skipped too.
        pos += 1;
    }
    pos.min(s.len())
}

fn decode_escaped(escaped: &str) -> char {
    if !byte_at(escaped, 0).is_ascii_hexdigit() {
        return escaped.chars().next().unwrap_or_default();
    }
    let digits = &escaped[..skip_while(escaped, 0, |c| c.is_ascii_hexdigit())];
    let code = u32::from_str_radix(digits, 16).unwrap_or(0);
    char::from_u32(code).filter(|&c| c != '\0').unwrap_or('\u{fffd}')
}

/// Value of a string token.
fn decode_string(s: &str) -> String {
    let first = byte_at(s, 0);
    let quoted = matches!(first, b'"' | b'\'');
    let mut end = s.len();
    if quoted && s.len() > 1 && byte_at(s, s.len() - 1) == first {
        end -= 1;
    }
    let mut pos = usize::from(quoted);
    let mut out = String::new();
    while pos < end {
        if byte_at(s, pos) != b'\\' {
            let next = pos + s[pos..end].find('\\').unwrap_or(end - pos);
            out.push_str(&s[pos..next]);
            pos = next;
            continue;
        }
        if pos + 1 == end {
            // The closing quote is escaped. CSSTree keeps only that quote.
            if end != s.len() {
                out = s[end..].to_owned();
            }
            break;
        }
        if is_newline(byte_at(s, pos + 1)) {
            pos += 1 + newline_len(s, pos + 1);
            continue;
        }
        let next = skip_escaped(s, pos);
        out.push(decode_escaped(&s[pos + 1..next]));
        pos = next;
    }
    out
}

fn tokenize(s: &str, start: usize) -> Vec<(Token, usize)> {
    let mut tokens = vec![];
    let mut pos = start;
    while pos < s.len() {
        let token = next_token(s, &mut pos);
        tokens.push((token, pos));
    }
    tokens
}

fn next_token(s: &str, pos: &mut usize) -> Token {
    let start = *pos;
    let at = |i: usize| byte_at(s, start + i);
    let numeric = is_number_start(at(0), at(1), at(2));
    *pos += 1;
    match at(0) {
        c if is_white_space(c) => {
            *pos = skip_while(s, *pos, is_white_space);
            Token::WhiteSpace
        }
        b'"' | b'\'' => string_token(s, pos),
        b'#' if is_name(at(1)) || is_valid_escape(at(1), at(2)) => {
            *pos = skip_name(s, *pos);
            Token::Hash
        }
        b'(' => Token::LeftParenthesis,
        b')' => Token::RightParenthesis,
        b',' => Token::Comma,
        b':' => Token::Colon,
        b';' => Token::Semicolon,
        b'[' => Token::LeftSquareBracket,
        b']' => Token::RightSquareBracket,
        b'{' => Token::LeftCurlyBracket,
        b'}' => Token::RightCurlyBracket,
        b'/' if at(1) == b'*' => {
            *pos = s[start + 2..].find("*/").map_or(s.len(), |i| start + 2 + i + 2);
            Token::Comment
        }
        b'-' if !numeric && at(1) == b'-' && at(2) == b'>' => {
            *pos = start + 3;
            Token::Cdc
        }
        b'<' if s[start..].starts_with("<!--") => {
            *pos = start + 4;
            Token::Cdo
        }
        b'@' if is_identifier_start(at(1), at(2), at(3)) => {
            *pos = skip_name(s, *pos);
            Token::AtKeyword
        }
        _ if numeric => {
            *pos = skip_number(s, start);
            let next = |i: usize| byte_at(s, *pos + i);
            if is_identifier_start(next(0), next(1), next(2)) {
                *pos = skip_name(s, *pos);
                Token::Dimension
            } else if next(0) == b'%' {
                *pos += 1;
                Token::Percentage
            } else {
                Token::Number
            }
        }
        _ if is_identifier_start(at(0), at(1), at(2)) => ident_token(s, start, pos),
        _ => Token::Delim,
    }
}

fn ident_token(s: &str, start: usize, pos: &mut usize) -> Token {
    *pos = skip_name(s, start);
    if byte_at(s, *pos) != b'(' {
        return Token::Ident;
    }
    if s[start..*pos].eq_ignore_ascii_case("url") {
        let value = skip_while(s, *pos + 1, is_white_space);
        if !matches!(byte_at(s, value), b'"' | b'\'') {
            *pos = value;
            return url_token(s, pos);
        }
    }
    *pos += 1;
    Token::Function
}

fn string_token(s: &str, pos: &mut usize) -> Token {
    let quote = byte_at(s, *pos - 1);
    while *pos < s.len() {
        let c = byte_at(s, *pos);
        if c == quote {
            *pos += 1;
            return Token::String;
        }
        if is_newline(c) {
            *pos += newline_len(s, *pos);
            return Token::BadString;
        }
        if c == b'\\' && *pos + 1 != s.len() {
            if is_newline(byte_at(s, *pos + 1)) {
                *pos += newline_len(s, *pos + 1);
            } else if is_valid_escape(c, byte_at(s, *pos + 1)) {
                *pos = skip_escaped(s, *pos);
                continue;
            }
        }
        *pos += 1;
    }
    Token::String
}

fn url_token(s: &str, pos: &mut usize) -> Token {
    while *pos < s.len() {
        let c = byte_at(s, *pos);
        if c == b')' {
            *pos += 1;
            return Token::Url;
        }
        if is_white_space(c) {
            *pos = skip_while(s, *pos, is_white_space);
            if *pos == s.len() {
                return Token::Url;
            }
            if byte_at(s, *pos) == b')' {
                *pos += 1;
                return Token::Url;
            }
        } else if is_valid_escape(c, byte_at(s, *pos + 1)) {
            *pos = skip_escaped(s, *pos);
            continue;
        } else if !matches!(c, b'"' | b'\'' | b'(' | b'\\') && !is_non_printable(c) {
            *pos += 1;
            continue;
        }
        *pos = skip_bad_url(s, *pos);
        return Token::BadUrl;
    }
    Token::Url
}

/******************************************************************************/

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    SelectorList(Vec<Node>),
    Selector(Vec<Node>),
    Attribute { name: String, matcher: Option<Matcher>, flags: Option<String> },
    Class(String),
    Combinator(String),
    Id(String),
    Type(String),
    PseudoClass { name: String, children: Option<Vec<Node>> },
    PseudoElement { name: String, children: Option<Vec<Node>> },
    Nth(Nth),
    Identifier(String),
    Raw(String),
    /// Parsed, though not of any use to filters.
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Matcher {
    pub operator: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Nth {
    Identifier(String),
    AnPlusB { a: Option<String>, b: Option<String> },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    message: String,
    offset: usize,
}

impl Error {
    /// Describe the error, along with where it is in the source.
    pub fn describe(&self, source: &str) -> String {
        const MAX_LINE_LENGTH: usize = 100;
        let is_break = |c| matches!(c, '\n' | '\r' | '\u{c}');
        let offset = self.offset.min(source.len());
        let line_beg = source[..offset].rfind(is_break).map_or(0, |i| i + 1);
        let line_end = source[offset..].find(is_break).map_or(source.len(), |i| i + offset);
        let expand = |s: &str| s.replace('\t', "    ");
        let line: Vec<u16> = expand(&source[line_beg..line_end]).encode_utf16().collect();
        let mut column = expand(&source[line_beg..offset]).encode_utf16().count() + 1;
        let mut cut = 0;
        if column > MAX_LINE_LENGTH {
            cut = column - 57;
            column = 58;
        }
        let mut out = format!("{}\n\n", self.message);
        if cut > 0 && line.len() > cut {
            out.push('…');
        }
        let excerpt = &line[cut.min(line.len())..(cut + MAX_LINE_LENGTH - 2).min(line.len())];
        out.push_str(&String::from_utf16_lossy(excerpt));
        if line.len() > cut + MAX_LINE_LENGTH - 1 {
            out.push('…');
        }
        out.push('\n');
        out.push_str(&"-".repeat(column - 1));
        out.push('^');
        out
    }
}

type Result<T> = std::result::Result<T, Error>;

pub fn parse_selector_list(source: &str) -> Result<Node> {
    let mut parser = Parser::new(source);
    let list = parser.selector_list()?;
    parser.expect_eof()?;
    Ok(list)
}

/// Returns the number of media queries. Their content is barely validated.
pub fn parse_media_query_list(source: &str) -> Result<usize> {
    let mut parser = Parser::new(source);
    let mut count = 0;
    parser.skip_blank();
    while !parser.eof {
        parser.media_query()?;
        count += 1;
        if parser.token != Token::Comma {
            break;
        }
        parser.next();
    }
    parser.expect_eof()?;
    Ok(count)
}

/// Returns the number of valid declarations, others are ignored.
pub fn parse_declaration_list(source: &str) -> usize {
    let mut parser = Parser::new(source);
    let mut count = 0;
    while !parser.eof {
        match parser.token {
            Token::WhiteSpace | Token::Comment | Token::Semicolon => parser.next(),
            Token::AtKeyword => parser.skip_rule(),
            Token::Delim if parser.is_delim(b'&') => parser.skip_rule(),
            _ => {
                let start = parser.index;
                if parser.declaration().is_ok() {
                    count += 1;
                } else {
                    parser.seek(start);
                    parser.skip_until_balanced(|c| c == b';', true);
                }
            }
        }
    }
    count
}

/// The stack is limited, and running out of it is fatal to the whole module.
const MAX_DEPTH: usize = 100;

struct Parser<'a> {
    source: &'a str,
    first_offset: usize,
    /// Types and end offsets
    tokens: Vec<(Token, usize)>,
    /// For each token, index of the token which closes the block it is in. For
    /// closing tokens, index of the opening one.
    balance: Vec<usize>,
    index: usize,
    token: Token,
    start: usize,
    end: usize,
    /// Not unset by `seek`, as in CSSTree.
    eof: bool,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Self {
        let first_offset = if source.starts_with('\u{feff}') { 3 } else { 0 };
        let tokens = tokenize(source, first_offset);
        let mut parser = Self {
            source,
            first_offset,
            balance: balance(&tokens),
            tokens,
            index: 0,
            token: Token::Eof,
            start: first_offset,
            end: first_offset,
            eof: false,
            depth: 0,
        };
        parser.seek(0);
        parser
    }

    fn offset_of(&self, index: usize) -> usize {
        match index.checked_sub(1) {
            _ if index >= self.tokens.len() => self.source.len(),
            Some(previous) => self.tokens[previous].1,
            None => self.first_offset,
        }
    }

    fn seek(&mut self, index: usize) {
        self.index = index.min(self.tokens.len());
        self.start = self.offset_of(index);
        (self.token, self.end) = match self.tokens.get(index) {
            Some(&token) => token,
            None => {
                self.eof = true;
                (Token::Eof, self.source.len())
            }
        };
    }

    fn next(&mut self) {
        self.seek(self.index + 1);
    }

    fn skip_blank(&mut self) {
        while self.token.is_blank() {
            self.next();
        }
    }

    /// Type of the token at some distance of the current one.
    fn peek(&self, distance: usize) -> Token {
        self.tokens.get(self.index + distance).map_or(Token::Eof, |t| t.0)
    }

    /// Same as above, ignoring white spaces and comments.
    fn peek_significant(&self, distance: usize) -> Token {
        let mut types = self.tokens[self.index..].iter().map(|t| t.0).filter(|t| !t.is_blank());
        types.nth(distance).unwrap_or(Token::Eof)
    }

    fn since(&self, start: usize) -> &'a str {
        self.source.get(start..self.start).unwrap_or("")
    }

    fn byte(&self) -> u8 {
        byte_at(self.source, self.start)
    }

    fn is_delim(&self, c: u8) -> bool {
        self.is_delim_at(0, c)
    }

    fn is_delim_at(&self, distance: usize, c: u8) -> bool {
        self.peek(distance) == Token::Delim && byte_at(self.source, self.offset_of(self.index + distance)) == c
    }

    fn is_ident(&self, name: &str) -> bool {
        self.source[self.start..self.end].eq_ignore_ascii_case(name)
    }

    fn error<T>(&self, message: &str) -> Result<T> {
        let offset = if self.eof {
            self.source.trim_end_matches(|c: char| u8::try_from(c).is_ok_and(is_white_space)).len()
        } else {
            self.start
        };
        Err(Error { message: message.into(), offset })
    }

    fn error_at<T>(&self, message: &str, offset: usize) -> Result<T> {
        if offset >= self.source.len() {
            return self.error(message);
        }
        Err(Error { message: message.into(), offset })
    }

    fn expect_eof(&self) -> Result<()> {
        if self.eof { Ok(()) } else { self.error("Unexpected input") }
    }

    /// Consume a token, returns its text.
    fn eat(&mut self, token: Token) -> Result<&'a str> {
        if self.token != token {
            return self.unexpected(token);
        }
        let text = &self.source[self.start..self.end];
        self.next();
        Ok(text)
    }

    fn unexpected<T>(&mut self, expected: Token) -> Result<T> {
        let message = match expected {
            Token::Ident if matches!(self.token, Token::Function | Token::Url) => {
                return self.error_at("Identifier is expected but function found", self.end - 1);
            }
            Token::Ident => "Identifier is expected",
            Token::Hash if self.is_delim(b'#') => {
                let offset = self.start + 1;
                self.next();
                return self.error_at("Name is expected", offset);
            }
            Token::Hash => "Hash is expected",
            Token::Colon => "Colon is expected",
            Token::RightParenthesis => "\")\" is expected",
            Token::RightSquareBracket => "\"]\" is expected",
            _ => "Unexpected input",
        };
        self.error(message)
    }

    fn eat_delim(&mut self, c: u8) -> Result<()> {
        if !self.is_delim(c) {
            return self.error(&format!("Delim \"{}\" is expected", char::from(c)));
        }
        self.next();
        Ok(())
    }

    fn eat_ident(&mut self, name: &str) -> Result<()> {
        if self.token != Token::Ident || !self.is_ident(name) {
            return self.error(&format!("Identifier \"{name}\" is expected"));
        }
        self.next();
        Ok(())
    }

    /// Skip to the end of the current block, or to one of the characters.
    fn skip_until_balanced(&mut self, stop: impl Fn(u8) -> bool, inclusive: bool) {
        let start = self.index;
        let mut cursor = start;
        while cursor < self.tokens.len() {
            let end = self.balance[cursor];
            if end < start {
                break;
            }
            if stop(byte_at(self.source, self.offset_of(cursor))) {
                cursor += usize::from(inclusive);
                break;
            }
            if self.tokens[cursor].0.closing().is_some() {
                cursor = end;
            }
            cursor += 1;
        }
        self.seek(cursor);
    }

    fn raw(&mut self) -> Node {
        let start = self.start;
        self.skip_until_balanced(|_| false, false);
        Node::Raw(self.since(start).to_owned())
    }

    /***************************************************************************

      Selectors

    */

    fn selector_list(&mut self) -> Result<Node> {
        let mut children = vec![];
        while !self.eof {
            children.push(self.selector()?);
            if self.token != Token::Comma {
                break;
            }
            self.next();
        }
        Ok(Node::SelectorList(children))
    }

    fn selector(&mut self) -> Result<Node> {
        let mut children: Vec<Node> = vec![];
        let mut space = false;
        while !self.eof {
            if self.token.is_blank() {
                space |= self.token == Token::WhiteSpace;
                self.next();
                continue;
            }
            let Some(child) = self.simple_selector()? else {
                break;
            };
            let is_combinator = |node: &Node| matches!(node, Node::Combinator(_));
            if space && children.last().is_some_and(|last| !is_combinator(last)) && !is_combinator(&child) {
                children.push(Node::Combinator(" ".into()));
            }
            space = false;
            children.push(child);
        }
        if children.is_empty() {
            return self.error("Selector is expected");
        }
        Ok(Node::Selector(children))
    }

    fn simple_selector(&mut self) -> Result<Option<Node>> {
        let node = match self.token {
            Token::LeftSquareBracket => self.attribute_selector()?,
            Token::Hash => self.id_selector()?,
            Token::Colon => self.pseudo_selector()?,
            Token::Ident => self.type_selector()?,
            Token::Number | Token::Percentage => {
                // Only percentages are expected.
                if self.token == Token::Number {
                    return self.error_at("Percent sign is expected", self.end);
                }
                self.next();
                Node::Other
            }
            Token::Dimension if self.byte() == b'.' => {
                return self.error_at("Identifier is expected", self.start + 1);
            }
            Token::Delim => match self.byte() {
                b'+' | b'>' | b'~' | b'/' => self.combinator()?,
                b'.' => {
                    self.next();
                    Node::Class(self.eat(Token::Ident)?.into())
                }
                b'*' | b'|' => self.type_selector()?,
                b'#' => self.id_selector()?,
                b'&' => {
                    self.next();
                    Node::Other
                }
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };
        Ok(Some(node))
    }

    fn combinator(&mut self) -> Result<Node> {
        let start = self.start;
        let deep = self.is_delim(b'/');
        self.next();
        if deep {
            self.eat_ident("deep")?;
            self.eat_delim(b'/')?;
        }
        Ok(Node::Combinator(self.since(start).into()))
    }

    fn id_selector(&mut self) -> Result<Node> {
        Ok(Node::Id(self.eat(Token::Hash)?[1..].into()))
    }

    fn type_selector(&mut self) -> Result<Node> {
        let start = self.start;
        if !self.is_delim(b'|') {
            self.eat_ident_or_asterisk()?;
        }
        if self.is_delim(b'|') {
            self.next();
            self.eat_ident_or_asterisk()?;
        }
        Ok(Node::Type(self.since(start).into()))
    }

    fn eat_ident_or_asterisk(&mut self) -> Result<()> {
        if self.token != Token::Ident && !self.is_delim(b'*') {
            return self.error("Identifier or asterisk is expected");
        }
        self.next();
        Ok(())
    }

    fn attribute_selector(&mut self) -> Result<Node> {
        self.eat(Token::LeftSquareBracket)?;
        self.skip_blank();
        let name = self.attribute_name()?;
        self.skip_blank();
        let (mut matcher, mut flags) = (None, None);
        if self.token != Token::RightSquareBracket {
            if self.token != Token::Ident {
                let operator = self.attribute_operator()?;
                self.skip_blank();
                let value = if self.token == Token::String {
                    decode_string(self.eat(Token::String)?)
                } else {
                    self.eat(Token::Ident)?.into()
                };
                matcher = Some(Matcher { operator, value });
                self.skip_blank();
            }
            if self.token == Token::Ident {
                flags = Some(self.eat(Token::Ident)?.into());
                self.skip_blank();
            }
        }
        self.eat(Token::RightSquareBracket)?;
        Ok(Node::Attribute { name, matcher, flags })
    }

    fn attribute_name(&mut self) -> Result<String> {
        if self.eof {
            return self.error("Unexpected end of input");
        }
        let start = self.start;
        let any_namespace = self.is_delim(b'*');
        if any_namespace {
            self.next();
        } else if !self.is_delim(b'|') {
            self.eat(Token::Ident)?;
        }
        if self.is_delim(b'|') {
            if byte_at(self.source, self.start + 1) != b'=' {
                self.next();
                self.eat(Token::Ident)?;
            } else if any_namespace {
                return self.error_at("Identifier is expected", self.end);
            }
        } else if any_namespace {
            return self.error("Vertical line is expected");
        }
        Ok(self.since(start).into())
    }

    fn attribute_operator(&mut self) -> Result<String> {
        let start = self.start;
        let c = self.byte();
        if !matches!(c, b'=' | b'~' | b'^' | b'$' | b'*' | b'|') {
            return self.error("Attribute selector (=, ~=, ^=, $=, *=, |=) is expected");
        }
        self.next();
        if c != b'=' {
            if !self.is_delim(b'=') {
                return self.error("Equal sign is expected");
            }
            self.next();
        }
        Ok(self.since(start).into())
    }

    fn pseudo_selector(&mut self) -> Result<Node> {
        self.eat(Token::Colon)?;
        let is_element = self.token == Token::Colon;
        if is_element {
            self.next();
        }
        let (name, children) = if self.token == Token::Function {
            let name = self.eat(Token::Function)?;
            let name = &name[..name.len() - 1];
            let children = self.pseudo_arguments(&name.to_lowercase())?;
            self.eat(Token::RightParenthesis)?;
            (name.into(), Some(children))
        } else {
            (self.eat(Token::Ident)?.into(), None)
        };
        Ok(if is_element { Node::PseudoElement { name, children } } else { Node::PseudoClass { name, children } })
    }

    fn pseudo_arguments(&mut self, name: &str) -> Result<Vec<Node>> {
        if self.peek_significant(0) == Token::RightParenthesis {
            return Ok(vec![]);
        }
        let parse: fn(&mut Self) -> Result<Vec<Node>> = match name {
            "dir" => |p| p.eat(Token::Ident).map(|s| vec![Node::Identifier(s.into())]),
            "has" | "matches" | "is" | "-moz-any" | "-webkit-any" | "where" | "not" => {
                |p| p.selector_list().map(|n| vec![n])
            }
            "slotted" | "host" | "host-context" => |p| p.selector().map(|n| vec![n]),
            "nth-child" | "nth-last-child" | "nth-last-of-type" | "nth-of-type" => |p| p.nth().map(|n| vec![n]),
            "lang" => Self::languages,
            _ => return Ok(vec![self.raw()]),
        };
        self.skip_blank();
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.error("Too many nested selectors");
        }
        let children = parse(self)?;
        self.depth -= 1;
        self.skip_blank();
        Ok(children)
    }

    fn languages(&mut self) -> Result<Vec<Node>> {
        let mut children = vec![];
        self.skip_blank();
        while !self.eof {
            match self.token {
                Token::Ident => children.push(Node::Identifier(self.source[self.start..self.end].into())),
                Token::String | Token::Comma => children.push(Node::Other),
                Token::RightParenthesis => break,
                _ => return self.error("Identifier, string or comma is expected"),
            }
            self.next();
            self.skip_blank();
        }
        Ok(children)
    }

    fn nth(&mut self) -> Result<Node> {
        self.skip_blank();
        let nth = if self.is_ident("odd") || self.is_ident("even") {
            Nth::Identifier(self.eat(Token::Ident)?.into())
        } else {
            self.an_plus_b()?
        };
        self.skip_blank();
        if self.is_ident("of") {
            self.next();
            self.selector_list()?;
        }
        Ok(Node::Nth(nth))
    }

    /// https://www.w3.org/TR/css-syntax-3/#anb
    fn an_plus_b(&mut self) -> Result<Nth> {
        let without_plus = |s: String| s.strip_prefix('+').map_or(s.clone(), str::to_owned);
        if self.token == Token::Number {
            self.check_integer(0, true)?;
            let b = self.eat(Token::Number)?.to_owned();
            return Ok(Nth::AnPlusB { a: None, b: Some(without_plus(b)) });
        }
        // Position of `n` in the current token
        let n;
        let a: String;
        if self.token == Token::Ident && self.byte() == b'-' {
            n = 1;
            a = "-1".into();
        } else if self.token == Token::Ident || self.is_delim(b'+') && self.peek(1) == Token::Ident {
            if self.is_delim(b'+') {
                self.next();
            }
            n = 0;
            a = "1".into();
        } else if self.token == Token::Dimension {
            let sign = usize::from(matches!(self.byte(), b'+' | b'-'));
            let digits = skip_while(self.source, self.start + sign, |c| c.is_ascii_digit());
            if digits == self.start + sign {
                return self.error_at("Integer is expected", digits);
            }
            n = digits - self.start;
            a = without_plus(self.source[self.start..digits].into());
        } else {
            return self.error("Unexpected input");
        }
        self.expect_char(n, b'n')?;
        let b = match self.end - self.start - n {
            1 => {
                self.next();
                self.nth_offset()?
            }
            2 => {
                self.expect_char(n + 1, b'-')?;
                self.next();
                self.skip_blank();
                self.check_integer(0, false)?;
                Some(format!("-{}", self.eat(Token::Number)?))
            }
            _ => {
                self.expect_char(n + 1, b'-')?;
                self.check_integer(n + 2, false)?;
                let start = self.start + n + 1;
                self.next();
                Some(self.since(start).into())
            }
        };
        Ok(Nth::AnPlusB { a: Some(a), b: b.map(without_plus) })
    }

    fn nth_offset(&mut self) -> Result<Option<String>> {
        let blank = |p: &Self, from: usize| (from..).take_while(|&i| p.peek(i).is_blank()).count();
        let mut distance = blank(self, 0);
        let mut sign = 0;
        if self.peek(distance) != Token::Number {
            sign = match () {
                () if self.is_delim_at(distance, b'+') => b'+',
                () if self.is_delim_at(distance, b'-') => b'-',
                () => return Ok(None),
            };
            distance += 1;
            distance += blank(self, distance);
        }
        self.seek(self.index + distance);
        if sign == 0 && !matches!(self.byte(), b'+' | b'-') {
            return self.error("Number sign is expected");
        }
        self.check_integer(0, sign == 0)?;
        let number = self.eat(Token::Number)?;
        Ok(Some(if sign == b'-' { format!("-{number}") } else { number.into() }))
    }

    fn check_integer(&self, offset: usize, allow_sign: bool) -> Result<()> {
        let mut pos = self.start + offset;
        if matches!(byte_at(self.source, pos), b'+' | b'-') {
            if !allow_sign {
                return self.error("Number sign is not allowed");
            }
            pos += 1;
        }
        let end = skip_while(self.source, pos, |c| c.is_ascii_digit());
        if end < self.end { self.error_at("Integer is expected", end) } else { Ok(()) }
    }

    fn expect_char(&self, offset: usize, c: u8) -> Result<()> {
        if byte_at(self.source, self.start + offset).eq_ignore_ascii_case(&c) {
            return Ok(());
        }
        let message = if c == b'n' { "N is expected" } else { "HyphenMinus is expected" };
        self.error_at(message, self.start + offset)
    }

    /***************************************************************************

      Media queries

    */

    fn media_query(&mut self) -> Result<()> {
        self.skip_blank();
        if self.token == Token::Ident && self.peek_significant(1) != Token::LeftParenthesis {
            let has_modifier = self.is_ident("not") || self.is_ident("only");
            self.next();
            if has_modifier {
                self.skip_blank();
                self.eat(Token::Ident)?;
            }
            return match self.peek_significant(0) {
                Token::Ident => {
                    self.skip_blank();
                    self.eat_ident("and")?;
                    self.media_condition()
                }
                Token::LeftCurlyBracket | Token::Semicolon | Token::Comma | Token::Eof => Ok(()),
                _ => self.error("Identifier or parenthesis is expected"),
            };
        }
        match self.token {
            Token::Ident | Token::LeftParenthesis | Token::Function => self.media_condition(),
            Token::LeftCurlyBracket | Token::Semicolon | Token::Eof => Ok(()),
            _ => self.error("Identifier or parenthesis is expected"),
        }
    }

    /// CSSTree falls back to accepting whatever is inside parentheses when it
    /// can't be parsed as a media feature.
    fn media_condition(&mut self) -> Result<()> {
        let mut is_empty = true;
        while !self.eof {
            match self.token {
                Token::WhiteSpace | Token::Comment => {
                    self.next();
                    continue;
                }
                Token::Ident => self.next(),
                Token::LeftParenthesis | Token::Function => self.seek(self.balance[self.index] + 1),
                _ => break,
            }
            is_empty = false;
        }
        if is_empty { self.error("Condition is expected") } else { Ok(()) }
    }

    /***************************************************************************

      Declarations

    */

    fn declaration(&mut self) -> Result<()> {
        let first = self.index;
        let start = self.start;
        if self.token == Token::Delim {
            match self.byte() {
                b'*' | b'$' | b'+' | b'#' | b'&' => self.next(),
                b'/' => {
                    self.next();
                    if self.is_delim(b'/') {
                        self.next();
                    }
                }
                _ => {}
            }
        }
        self.eat(if self.token == Token::Hash { Token::Hash } else { Token::Ident })?;
        let is_custom = self.since(start).starts_with("--");
        self.skip_blank();
        self.eat(Token::Colon)?;
        if !is_custom {
            self.skip_blank();
        }
        self.skip_until_balanced(|c| c == b'!' || c == b';', false);
        if self.is_delim(b'!') {
            self.next();
            self.skip_blank();
            self.eat(Token::Ident)?;
            self.skip_blank();
        }
        let at_edge = self.balance.get(self.index).is_some_and(|&end| end < first);
        if !self.eof && self.token != Token::Semicolon && !at_edge {
            return self.error("Unexpected input");
        }
        Ok(())
    }

    /// Rules have no purpose in the style applied to an element.
    fn skip_rule(&mut self) {
        self.skip_until_balanced(|c| c == b';' || c == b'{', false);
        if self.token == Token::LeftCurlyBracket {
            self.seek(self.balance[self.index]);
        }
        self.next();
    }
}

fn balance(tokens: &[(Token, usize)]) -> Vec<usize> {
    let count = tokens.len();
    let mut out = vec![count; count];
    let mut enclosing = vec![None; count];
    let mut open: Vec<usize> = vec![];
    for (i, &(token, _)) in tokens.iter().enumerate() {
        if let Some(&start) = open.last()
            && tokens[start].0.closing() == Some(token)
        {
            open.pop();
            out[start] = i;
            out[i] = start;
            continue;
        }
        enclosing[i] = open.last().copied();
        if token.closing().is_some() {
            open.push(i);
        }
    }
    for i in 0..count {
        if let Some(start) = enclosing[i]
            && out[i] == count
        {
            out[i] = out[start];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors() {
        assert!(parse_selector_list("a > b:not(.c, [d=\"e\" i])::before").is_ok());
        assert!(parse_selector_list(":nth-child(2n + 1 of a)").is_ok());
        assert!(parse_selector_list("a { }").is_err());
        let error = parse_selector_list("a,,b").unwrap_err();
        assert_eq!(error.describe("a,,b"), "Selector is expected\n\na,,b\n--^");
    }

    #[test]
    fn media_queries() {
        assert_eq!(parse_media_query_list("screen and (min-width: 1px), (foo[)").ok(), Some(2));
        assert!(parse_media_query_list("screen or (a)").is_err());
    }

    #[test]
    fn declarations() {
        assert_eq!(parse_declaration_list("color: red !important; foo; --a:;"), 2);
    }

    #[test]
    fn strings() {
        assert_eq!(decode_string(r#""a\62 c\"""#), "abc\"");
    }
}
