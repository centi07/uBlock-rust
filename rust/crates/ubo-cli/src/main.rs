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
use ubo_core::snfe::{type_value, Engine, ModifierType, RequestDetails, METHOD_NAMES};
use ubo_core::uri;

struct NativeRegex(regress::Regex);

impl Regex for NativeRegex {
    fn test(&self, text: &str) -> bool {
        self.0.find(text).is_some()
    }
}

fn compile_regex(source: &str, flags: &str) -> Option<Box<dyn Regex>> {
    let re = regress::Regex::with_flags(source, flags).ok()?;
    Some(Box::new(NativeRegex(re)))
}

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
        _ => {
            eprintln!("usage: ubo-cli uri <psl> < urls\n       ubo-cli match <psl> <compiled> optimize|raw|selfie < requests");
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
