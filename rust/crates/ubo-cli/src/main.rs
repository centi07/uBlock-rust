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

//! Line-oriented access to the core, used to compare it with the JS version.

use serde_json::{json, Value};
use std::io::{self, BufWriter, Read, Write};
use std::rc::Rc;
use std::time::Instant;
use ubo_core::psl::PublicSuffixList;
use ubo_core::regex::Regex;
use ubo_core::sfp::{Host, Parser, ParserOptions};
use ubo_core::snfe::compiler::{self, Section};
use ubo_core::snfe::{type_value, Engine, ModifierType, RequestDetails, METHOD_NAMES};
use ubo_core::uri;

struct NativeRegex(regress::Regex);

impl Regex for NativeRegex {
    fn match_end(&self, text: &str) -> Option<usize> {
        self.0.find(text).map(|m| text[..m.end()].encode_utf16().count())
    }
    fn test(&self, text: &str) -> bool {
        self.0.find(text).is_some()
    }
}

fn compile_regex(source: &str, flags: &str) -> Option<Box<dyn Regex>> {
    // Unknown flags are ignored by the crate, while these are errors in JS.
    let is_valid = |(i, c): (usize, char)| "dgimsuvy".contains(c) && !flags[..i].contains(c);
    if !flags.char_indices().all(is_valid) || flags.contains('u') && flags.contains('v') {
        return None;
    }
    let re = regress::Regex::with_flags(source, flags).ok()?;
    Some(Box::new(NativeRegex(re)))
}

fn normalize_hostname(s: &str) -> Option<String> {
    // Not a separator in this context
    if s.contains(':') && !s.starts_with('[') {
        return None;
    }
    url::Host::parse(s).ok().map(|host| host.to_string())
}

const HOST: Host = Host { compile_regex, normalize_hostname, is_valid_xpath: |_| true };

const MODIFIERS: [&str; 7] =
    ["redirect-rule", "removeparam", "csp", "permissions", "uritransform", "replace", "urlskip"];

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let mut out = BufWriter::new(io::stdout().lock());
    let read_psl = |path: &str| io::Result::Ok(PublicSuffixList::parse(&std::fs::read_to_string(path)?));
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["uri", psl] => {
            let psl = read_psl(psl)?;
            for url in input.lines() {
                let hostname = uri::hostname_from_uri(url);
                let domain = uri::domain_from_hostname(&psl, &hostname);
                let origin = uri::origin_from_uri(url);
                let parts = uri::decompose_hostname(&hostname).join(",");
                writeln!(out, "{hostname}\t{domain}\t{origin}\t{parts}")?;
            }
        }
        ["match", psl, compiled, optimize] => {
            let psl = Rc::new(read_psl(psl)?);
            let for_engine = Rc::clone(&psl);
            let domain_of = move |hn: &str| uri::domain_from_hostname(&for_engine, hn).to_owned();
            let mut engine = Engine::new(compile_regex, Box::new(domain_of));
            let compiled = std::fs::read_to_string(compiled)?;
            let start = Instant::now();
            engine.add_compiled(&compiled);
            engine.freeze();
            if optimize == "optimize" {
                engine.optimize(usize::MAX);
            }
            if optimize == "selfie" {
                let selfie = engine.to_selfie();
                let start = Instant::now();
                assert!(engine.from_selfie(&selfie));
                eprintln!("selfie: {} bytes, {:?}", selfie.len(), start.elapsed());
            }
            eprintln!("load: {:?}, {} filters", start.elapsed(), engine.filter_count());
            let requests: Vec<Value> = input.lines().filter_map(|s| serde_json::from_str(s).ok()).collect();
            for request in &requests {
                writeln!(out, "{}", evaluate(&mut engine, &psl, request))?;
            }
        }
        ["parse", mode] => {
            let trusted = mode != "untrusted";
            let options = ParserOptions {
                interactive: mode == "interactive",
                trusted_source: trusted,
                trusted_tokens: (!trusted).then(|| ["noop.js", "trusted-set.js", "trusted-set"].map(String::from).into()),
                native_css_has: mode != "interactive",
                can_filter_response_body: trusted,
                ..Default::default()
            };
            let mut parser = Parser::new(HOST, options);
            let start = Instant::now();
            for line in input.lines() {
                parser.parse(line);
                writeln!(out, "{}", describe(&parser))?;
            }
            eprintln!("parse: {:?}", start.elapsed());
        }
        ["compile"] => {
            let options = ParserOptions { trusted_source: true, ..Default::default() };
            let mut parser = Parser::new(HOST, options);
            let mut sections = [(Section::Good, "GOOD"), (Section::Bad, "BAD"), (Section::RequestHeader, "REQUESTHEADER")]
                .map(|(section, name)| (section, name, Vec::new()));
            let start = Instant::now();
            for line in input.lines() {
                parser.parse(line);
                if !parser.ast.is_network_filter() {
                    continue;
                }
                for (section, line) in compiler::compile(&parser, false).into_iter().flatten() {
                    sections.iter_mut().filter(|s| s.0 == section).for_each(|s| s.2.push(line.clone()));
                }
            }
            eprintln!("compile: {:?}", start.elapsed());
            for (_, name, lines) in sections.iter().filter(|s| !s.2.is_empty()) {
                let content = lines.join("\n");
                writeln!(out, "#block-start-NETWORK_FILTERS:{name}\n{content}\n#block-end-NETWORK_FILTERS:{name}")?;
            }
        }
        _ => {
            eprintln!("usage: ubo-cli uri <psl> < urls\n       ubo-cli match <psl> <compiled> optimize|raw|selfie < requests\n       ubo-cli compile < list\n       ubo-cli parse trusted|untrusted|interactive < list");
            std::process::exit(2);
        }
    }
    out.flush()
}

fn evaluate(engine: &mut Engine, psl: &PublicSuffixList, request: &Value) -> Value {
    let text = |name: &str| request[name].as_str().unwrap_or_default();
    let host = |url: &str| uri::hostname_from_uri(&uri::origin_from_uri(url)).into_owned();
    let hostname = uri::hostname_from_uri(text("url"));
    let (doc_hostname, top_hostname) = (host(text("doc")), host(text("top")));
    let doc_domain = match uri::domain_from_hostname(psl, &doc_hostname) {
        "" => doc_hostname.as_str(),
        domain => domain,
    };
    let first_party =
        hostname.strip_suffix(doc_domain).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
    let method = METHOD_NAMES.iter().position(|&m| !m.is_empty() && m == text("method"));
    let details = RequestDetails {
        url: text("url"),
        hostname: &hostname,
        doc_hostname: &doc_hostname,
        top_hostname: &top_hostname,
        ip_address: text("ip"),
        type_value: type_value(text("type")),
        method: method.map_or(0, |i| 1 << i),
        third_party: !first_party,
    };
    let log = |engine: &Engine| engine.log_data().map(|d| json!([d.raw, d.regex, d.token_hash, d.reason]));
    let verdict = engine.match_request(&details, false, false) as u32;
    let mut result = vec![json!([verdict, engine.is_block_important(), log(engine)])];
    let verdict = engine.match_request(&details, false, true) as u32;
    result.push(json!([verdict, engine.is_block_important(), log(engine)]));
    let headers = request["headers"].as_array().into_iter().flatten();
    let headers = headers
        .map(|h| (h["name"].as_str().unwrap_or_default().into(), h["value"].as_str().unwrap_or_default().into()))
        .collect();
    let verdict = engine.match_headers(&details, headers) as u32;
    result.push(json!([verdict, engine.is_block_important(), log(engine)]));
    for kind in MODIFIERS.into_iter().filter_map(ModifierType::from_name) {
        let found = engine.match_modifiers(&details, kind);
        let logs: Vec<Value> = found
            .iter()
            .map(|m| {
                let d = engine.modifier_log_data(m);
                json!([d.result, m.value, d.raw, d.regex])
            })
            .collect();
        result.push(json!(logs));
    }
    Value::Array(result)
}

/// Syntax tree along with the compiled filter, if any.
fn describe(parser: &Parser) -> Value {
    let ast = &parser.ast;
    let nodes = ast.export_nodes();
    let mut tree = Vec::new();
    // Skip the first node, which stands for the absence of node.
    let mut stack = vec![(7, 0)];
    while let Some((id, depth)) = stack.pop() {
        if id == 0 {
            continue;
        }
        let [right, kind, down, beg, end, flags, transform] = nodes[id..id + 7] else {
            unreachable!()
        };
        let text = (transform != 0).then(|| ast.transforms()[transform as usize].as_str());
        tree.push(json!([depth, kind, beg, end, flags, text]));
        stack.extend([(right as usize, depth), (down as usize, depth + 1)]);
    }
    let mut out = json!([ast.kind, ast.flavor, ast.flags, ast.error, tree]);
    let result = out.as_array_mut().expect("an array");
    if ast.is_network_filter() {
        for to_dnr in [false, true] {
            let compiled = compiler::compile(parser, to_dnr);
            result.push(match compiled {
                Ok(lines) => lines.into_iter().map(|(section, line)| json!([format!("{section:?}"), line])).collect(),
                Err(error) => json!(format!("{error:?}")),
            });
        }
    } else if ast.kind == 4 {
        result.push(json!([ast.result.exception, ast.result.raw, ast.result.compiled, ast.result.error]));
    }
    out
}
