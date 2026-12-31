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

//! Bindings to the parser. See `src/js/static-filtering-parser.js` for the JS
//! side.

use super::compile_regex;
use ubo_core::js::Utf16Offsets;
use ubo_core::list::{compile_list, ListOptions};
use ubo_core::sfp::{self, preparser, Host, Parser, ParserOptions, SelectorOptions};
use ubo_core::snfe::compiler::{self, Error, Section};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    type URL;
    #[wasm_bindgen(constructor)]
    fn new(url: &str) -> URL;
    #[wasm_bindgen(method, getter)]
    fn hostname(this: &URL) -> String;
    #[wasm_bindgen(method, setter)]
    fn set_hostname(this: &URL, hostname: &str);

    type Document;
    #[wasm_bindgen(thread_local_v2, js_namespace = globalThis, js_name = document)]
    static DOCUMENT: Option<Document>;
    #[wasm_bindgen(method, catch, js_name = createExpression)]
    fn create_expression(this: &Document, expression: &str) -> Result<XPathExpression, JsValue>;

    type XPathExpression;
    #[wasm_bindgen(method, catch)]
    fn evaluate(this: &XPathExpression, node: &Document, result_type: u16) -> Result<JsValue, JsValue>;
}

thread_local! {
    static PUNYCODER: URL = URL::new("https://ublock0.invalid/");
}

pub(crate) const HOST: Host = Host { compile_regex, normalize_hostname, is_valid_xpath };

/// The hostname is left as is when an attempt is made to set an invalid one.
fn normalize_hostname(hostname: &str) -> Option<String> {
    PUNYCODER.with(|url| {
        url.set_hostname("_");
        url.set_hostname(hostname);
        Some(url.hostname()).filter(|s| !s.is_empty() && s != "_")
    })
}

/// Any expression is accepted where there is no way to know.
fn is_valid_xpath(expression: &str) -> bool {
    const ANY_UNORDERED_NODE_TYPE: u16 = 8;
    DOCUMENT.with(|document| {
        document.as_ref().is_none_or(|document| {
            let expression = document.create_expression(expression);
            expression.is_ok_and(|e| e.evaluate(document, ANY_UNORDERED_NODE_TYPE).is_ok())
        })
    })
}

#[wasm_bindgen]
pub struct FilterParser(Parser);

#[wasm_bindgen]
impl FilterParser {
    #[wasm_bindgen(constructor)]
    pub fn new(
        interactive: bool,
        native_css_has: bool,
        can_filter_response_body: bool,
        bad_types: Vec<u32>,
    ) -> Self {
        let options = ParserOptions {
            interactive,
            native_css_has,
            can_filter_response_body,
            bad_types,
            ..Default::default()
        };
        Self(Parser::new(HOST, options))
    }

    #[wasm_bindgen(js_name = setTrustedSource)]
    pub fn set_trusted_source(&mut self, trusted: bool) {
        self.0.options.trusted_source = trusted;
    }

    #[wasm_bindgen(js_name = setTrustedTokens)]
    pub fn set_trusted_tokens(&mut self, tokens: Option<Vec<String>>) {
        self.0.options.trusted_tokens = tokens.map(|tokens| tokens.into_iter().collect());
    }

    pub fn parse(&mut self, raw: &str) {
        self.0.parse(raw);
    }

    #[wasm_bindgen(getter, js_name = astType)]
    pub fn ast_type(&self) -> u32 {
        self.0.ast.kind
    }

    #[wasm_bindgen(getter, js_name = astTypeFlavor)]
    pub fn ast_type_flavor(&self) -> u32 {
        self.0.ast.flavor
    }

    #[wasm_bindgen(getter, js_name = astFlags)]
    pub fn ast_flags(&self) -> u32 {
        self.0.ast.flags
    }

    #[wasm_bindgen(getter, js_name = astError)]
    pub fn ast_error(&self) -> u32 {
        self.0.ast.error
    }

    pub fn nodes(&self) -> Vec<u32> {
        self.0.ast.export_nodes()
    }

    #[wasm_bindgen(js_name = nodeTypes)]
    pub fn node_types(&self) -> Vec<u32> {
        self.0.ast.export_register()
    }

    pub fn transforms(&self) -> Vec<String> {
        self.0.ast.transforms().to_vec()
    }

    #[wasm_bindgen(getter, js_name = resultException)]
    pub fn result_exception(&self) -> bool {
        self.0.ast.result.exception
    }

    #[wasm_bindgen(getter, js_name = resultRaw)]
    pub fn result_raw(&self) -> String {
        self.0.ast.result.raw.clone()
    }

    #[wasm_bindgen(getter, js_name = resultCompiled)]
    pub fn result_compiled(&self) -> Option<String> {
        self.0.ast.result.compiled.clone()
    }

    #[wasm_bindgen(getter, js_name = resultError)]
    pub fn result_error(&self) -> Option<String> {
        self.0.ast.result.error.clone()
    }

    /// Returns names of sections, each followed by the lines to add to it.
    /// Nothing if the filter is not valid, an empty array if not supported.
    #[wasm_bindgen(js_name = compileNetworkFilter)]
    pub fn compile_network_filter(&self, to_dnr: bool) -> Option<Vec<String>> {
        let lines = match compiler::compile(&self.0, to_dnr) {
            Ok(lines) => lines,
            Err(Error::Invalid) => return None,
            Err(Error::Unsupported) => return Some(vec![]),
        };
        let mut out = vec![];
        for lines in lines.chunk_by(|a, b| a.0 == b.0) {
            let section = match lines[0].0 {
                Section::Good => "GOOD",
                Section::Bad => "BAD",
                Section::RequestHeader => "REQUESTHEADER",
            };
            let lines: Vec<&str> = lines.iter().map(|line| line.1.as_str()).collect();
            out.extend([section.to_owned(), lines.join("\n")]);
        }
        Some(out)
    }
}

#[wasm_bindgen]
pub struct SelectorCompiler(sfp::SelectorCompiler);

#[wasm_bindgen]
impl SelectorCompiler {
    #[wasm_bindgen(constructor)]
    pub fn new(native_css_has: bool) -> Self {
        Self(sfp::SelectorCompiler::new(HOST, native_css_has))
    }

    pub fn compile(&mut self, raw: &str, as_procedural: bool, adg_style_syntax: bool) -> Option<String> {
        self.0.error = None;
        self.0.compile(raw, SelectorOptions { as_procedural, adg_style_syntax })
    }

    #[wasm_bindgen(getter)]
    pub fn error(&self) -> Option<String> {
        self.0.error.clone()
    }
}

fn as_strs(strings: &[String]) -> Vec<&str> {
    strings.iter().map(String::as_str).collect()
}

/// Returns the compiled list, followed by errors. `aliases` is a flat list of
/// alias and name of scriptlets.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(js_name = compileList)]
pub fn compile_filter_list(
    text: &str,
    name: &str,
    trusted_source: bool,
    trusted_tokens: Vec<String>,
    native_css_has: bool,
    can_filter_response_body: bool,
    generic_procedural: bool,
    aliases: Vec<String>,
    env: Vec<String>,
) -> Vec<String> {
    let options = ParserOptions {
        trusted_source,
        trusted_tokens: Some(trusted_tokens.into_iter().collect()),
        native_css_has,
        can_filter_response_body,
        ..Default::default()
    };
    let aliases = aliases.as_chunks::<2>().0.iter();
    let list_options = ListOptions {
        name,
        env: &as_strs(&env),
        scriptlet_aliases: aliases.map(|[alias, name]| (alias.as_str(), name.as_str())).collect(),
        generic_procedural,
    };
    let compiled = compile_list(&mut Parser::new(HOST, options), text, &list_options);
    [vec![compiled.content], compiled.errors].concat()
}

/// `undefined` if the expression is not valid.
#[wasm_bindgen(js_name = evaluateDirective)]
pub fn evaluate_directive(expr: &str, env: Vec<String>) -> Option<bool> {
    preparser::evaluate(expr, &as_strs(&env))
}

/// Positions between which content must alternatively be kept and discarded.
#[wasm_bindgen(js_name = splitDirectives)]
pub fn split_directives(content: &str, env: Vec<String>) -> Vec<u32> {
    let offsets = Utf16Offsets::new(content);
    preparser::split(content, &as_strs(&env)).into_iter().map(|pos| offsets.get(pos as u32)).collect()
}

#[wasm_bindgen(js_name = pruneDirectives)]
pub fn prune_directives(content: &str, env: Vec<String>) -> String {
    preparser::prune(content, &as_strs(&env)).into_owned()
}

#[wasm_bindgen(js_name = directiveHints)]
pub fn directive_hints() -> Vec<String> {
    preparser::hints().into_iter().map(str::to_owned).collect()
}
