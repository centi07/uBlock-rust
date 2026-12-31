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

//! Compilation of whole filter lists.

use crate::ext;
use crate::js::trim;
use crate::sfp::nodes::{AST_TYPE_EXTENDED, AST_TYPE_NETWORK};
use crate::sfp::{Parser, preparser};
use crate::snfe::compiler::{self, Error, Section};
use std::borrow::Cow;
use std::collections::HashMap;

/// Lines end with a line feed, or a carriage return where there is no line
/// feed left.
pub struct Lines<'a>(&'a str);

impl<'a> Lines<'a> {
    pub fn new(text: &'a str) -> Self {
        Self(text)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<&'a str> {
        if self.0.is_empty() {
            return None;
        }
        let end = self.0.find('\n').or_else(|| self.0.find('\r')).unwrap_or(self.0.len());
        let line = &self.0[..end];
        self.0 = self.0.get(end + 1..).unwrap_or("");
        Some(line)
    }

    /// Long filters can be split into many indented lines.
    pub fn next_logical(&mut self) -> Option<Cow<'a, str>> {
        let mut line = Cow::from(self.next()?);
        while line.ends_with(" \\") && self.0.starts_with("    ") {
            let next = self.next().unwrap_or("");
            line = [trim(&line[..line.len() - 2]), trim(next)].concat().into();
        }
        Some(line)
    }
}

/// Lines of a compiled list, by section.
#[derive(Default)]
pub struct ListWriter {
    sections: Vec<(&'static str, String)>,
    current: usize,
}

impl ListWriter {
    pub fn select(&mut self, name: &'static str) -> &mut Self {
        let pos = self.sections.iter().position(|section| section.0 == name);
        self.current = pos.unwrap_or_else(|| {
            self.sections.push((name, String::new()));
            self.sections.len() - 1
        });
        self
    }

    /// `line` must be serialized already.
    pub fn push(&mut self, line: &str) {
        let content = &mut self.sections[self.current].1;
        content.push_str(line);
        content.push('\n');
    }

    pub fn finish(self) -> String {
        let mut out = String::with_capacity(self.sections.iter().map(|section| section.1.len() + 128).sum());
        for (name, content) in self.sections.iter().filter(|section| !section.1.is_empty()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.extend(["#block-start-", name, "\n", content, "#block-end-", name]);
        }
        out
    }
}

#[derive(Default)]
pub struct ListOptions<'a> {
    /// Name of the list, to report errors
    pub name: &'a str,
    /// Capabilities to evaluate `!#if` directives with
    pub env: &'a [&'a str],
    /// Alias of a scriptlet => name
    pub scriptlet_aliases: HashMap<&'a str, &'a str>,
    pub generic_procedural: bool,
}

#[derive(Default)]
pub struct CompiledList {
    pub content: String,
    pub errors: Vec<String>,
}

pub fn compile_list(parser: &mut Parser, text: &str, options: &ListOptions) -> CompiledList {
    let mut writer = ListWriter::default();
    let mut errors = vec![];
    let name = options.name;
    let text = preparser::prune(text, options.env);
    let mut lines = Lines::new(&text);

    while let Some(line) = lines.next_logical() {
        parser.parse(&line);
        let ast = &parser.ast;
        if ast.kind != AST_TYPE_NETWORK && ast.kind != AST_TYPE_EXTENDED {
            continue;
        }
        if ast.has_error() {
            errors.push(format!("Invalid filter ({name}): {}", ast.raw));
            continue;
        }
        if ast.kind == AST_TYPE_EXTENDED {
            if let Err(error) = ext::compile(ast, options, &mut writer) {
                errors.push(error);
            }
            continue;
        }
        match compiler::compile(parser, false) {
            Ok(lines) => {
                for (section, line) in lines {
                    let section = match section {
                        Section::Good => "NETWORK_FILTERS:GOOD",
                        Section::Bad => "NETWORK_FILTERS:BAD",
                        Section::RequestHeader => "NETWORK_FILTERS:REQUESTHEADER",
                    };
                    writer.select(section).push(&line);
                }
            }
            Err(Error::Invalid) => {}
            Err(Error::Unsupported) => {
                errors.push(format!("Invalid network filter in {name}: {}", parser.ast.raw));
            }
        }
    }

    CompiledList { content: writer.finish(), errors }
}

/// Lines of a section in a compiled list.
pub fn section<'a>(compiled: &'a str, name: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    let start = format!("#block-start-{name}\n");
    let body = compiled.find(&start).map_or("", |i| {
        let body = &compiled[i + start.len()..];
        &body[..body.find(&format!("\n#block-end-{name}")).unwrap_or(body.len())]
    });
    body.lines()
}
