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

use super::*;
use crate::list::compile_list;
use crate::regex::Regex;
use crate::sfp::{Host, Parser, ParserOptions};

/// Only for literal text and anchors.
struct Literal(String);

impl Regex for Literal {
    fn match_end(&self, text: &str) -> Option<usize> {
        let s = self.0.replace('\\', "");
        match (s.strip_prefix('^'), s.strip_suffix('$')) {
            (Some(s), _) => text.starts_with(s).then_some(s.len()),
            (_, Some(s)) => text.ends_with(s).then_some(text.len()),
            _ => text.find(&s).map(|i| i + s.len()),
        }
    }
}

fn compile_regex(source: &str, _: &str) -> Option<Box<dyn Regex>> {
    Some(Box::new(Literal(source.to_owned())))
}

const LIST: &str = r"
example.com##.ad
example.*##.entity
~www.example.com,example.com##.not-www
example.com/path##.path
/ample\.com/##.regex
#@#.excepted
##.generic
##.excepted
##div.generic > a
##[href]
*##.everywhere
example.com##+js(set, a, 1)
example.com>>##+js(set, b, 2)
example.com#@#+js(nope)
example.com##^responseheader(refresh)
www.example.com#@#^responseheader(refresh)
example.com##^script:has-text(x)
!#if env_mobile
example.com##.mobile
!#endif
example.com##.lo \
    ng
";

fn engine() -> ExtEngine {
    let host = Host { compile_regex, normalize_hostname: |s| Some(s.to_owned()), is_valid_xpath: |_| true };
    let options = ParserOptions { trusted_source: true, can_filter_response_body: true, ..Default::default() };
    let compiled = compile_list(&mut Parser::new(host, options), LIST, &ListOptions::default());
    assert_eq!(compiled.errors, Vec::<String>::new());
    let mut engine = ExtEngine::new(compile_regex);
    engine.add_compiled(&compiled.content, LoadOptions { cosmetic: true, generic_cosmetic: true, html: true });
    engine.freeze();
    engine
}

const SITE: Site = Site { hostname: "www.example.com", entity: "www.example.*", url: "https://www.example.com/path/a" };

fn check(engine: &mut ExtEngine) {
    let (specific, injected) = engine.cosmetic.for_site(SITE, SiteOptions::default());
    assert_eq!(specific.exception_filters, [".not-www", ".excepted"]);
    assert_eq!(specific.excepted_filters, [".not-www"]);
    let hide = "\n{display:none!important;}";
    assert_eq!(injected.cosmetic, format!(".long,\n.ad,\n.entity,\n.path,\n.regex,\n.everywhere{hide}\n\n[href]{hide}"));

    let scriptlets = engine.scriptlets(SITE, &["example.com".to_owned()]);
    assert_eq!(scriptlets.unwrap(), ["##+js(set, a, 1)", "##+js(set, b, 2)"]);
    assert_eq!(engine.headers(SITE), ["-refresh"]);
    assert_eq!(engine.html(SITE).len(), 1);
}

#[test]
fn lookup() {
    let mut engine = engine();
    check(&mut engine);
    let selfie = engine.to_selfie();
    let counts = engine.counts();
    engine.reset();
    assert!(!engine.from_selfie(&selfie[..selfie.len() / 2]));
    assert!(engine.from_selfie(&selfie));
    assert_eq!(engine.counts(), counts);
    check(&mut engine);
}
