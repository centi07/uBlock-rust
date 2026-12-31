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
use crate::sfp::{Host, Parser, ParserOptions};
use serde_json::{Value, json};

fn build(text: &str) -> Output {
    let mut builder = Builder::new(Host::permissive(), vec!["native_css_has".into()], Some("s".into()), Default::default());
    builder.add_list("test", text, false);
    builder.finish(&[("noop.js".to_owned(), "/war/noop.js".to_owned())].into())
}

fn custom(text: &str) -> Value {
    let options = CustomOptions { redirects: [("noopjs".into(), "noop.js".into())].into(), ..Default::default() };
    let mut parser = Parser::new(Host::permissive(), ParserOptions { trusted_source: true, ..Default::default() });
    json!(parse_network_filters(&mut parser, text, &options))
}

#[test]
fn network_filters() {
    let out = build("||a.com^\n||b.com^\n||c.com^\n||c.com^$badfilter\n/x/y$script,3p,domain=d.com|e.*");
    let expected = json!([
        { "action": { "type": "block" }, "condition": { "requestDomains": ["a.com", "b.com"] }, "id": 1, "priority": 10 },
        {
            "_warning": ["Salvaged rule by ignoring 1 unsupported domain= option: d.com|e.*"],
            "action": { "type": "block" },
            "condition": {
                "domainType": "thirdParty",
                "initiatorDomains": ["d.com"],
                "resourceTypes": ["script"],
                "urlFilter": "/x/y",
            },
            "id": 2,
            "priority": 10,
        },
    ]);
    assert_eq!(json!(out.network.ruleset), expected);
    assert_eq!(build("||a.com^$popunder").network.ruleset, []);
    assert_eq!((out.network.filter_count, out.network.accepted_filter_count), (4, 3));
}

#[test]
fn modifiers() {
    let kinds = |text: &str| {
        let ruleset = build(text).network.ruleset;
        ruleset.into_iter().map(|rule| (rule.action.kind, rule.priority, rule.error.len())).collect::<Vec<_>>()
    };
    assert_eq!(kinds("||a.com/x$script,redirect=noop.js:5"), [("redirect".to_owned(), Some(16), 0)]);
    assert_eq!(kinds("||a.com/x$script,redirect=nope"), [("redirect".to_owned(), Some(11), 1)]);
    assert_eq!(kinds("||a.com/x$removeparam=y,important"), [("redirect".to_owned(), Some(31), 0)]);
    assert_eq!(kinds("@@||a.com/x$removeparam=y"), [("allow".to_owned(), None, 0)]);
}

#[test]
fn extended_filters() {
    let out = build("a.com##.x\n##.y\na.com,~b.a.com##+js(foo, 1)\n!#trusted on s\nb.com##+js(foo, 2)");
    let out = json!(out);
    assert_eq!(out["genericCosmeticFilters"], json!([{ "key": ".y", "selector": ".y" }]));
    assert_eq!(out["specificCosmetic"], json!([[".x", { "key": ".x", "matches": ["a.com"] }]]));
    assert_eq!(out["scriptlet"][0][1]["excludeMatches"], json!(["b.a.com"]));
    assert_eq!(out["scriptlet"][1][1]["trustedSource"], json!(true));
}

#[test]
fn custom_filters() {
    assert_eq!(
        custom("||a.com^$script\n||b.com^$image\n||www.x.a.com^$script"),
        json!([
            { "action": { "type": "block" }, "condition": { "requestDomains": ["a.com"], "resourceTypes": ["script"] }, "priority": 10 },
            { "action": { "type": "block" }, "condition": { "requestDomains": ["b.com"], "resourceTypes": ["image"] }, "priority": 10 },
        ])
    );
    assert_eq!(custom("||a.com/x$redirect=noopjs")[0]["action"]["redirect"]["extensionPath"], "/web_accessible_resources/noop.js");
    assert_eq!(custom("||a.com^$badfilter\n||a.com^$popup"), json!([]));
}

#[test]
fn transform_exceptions() {
    let action = json!({ "type": "allow" });
    assert_eq!(custom("@@/x(y)/$uritransform=//z/")[0]["action"], action);
    assert_eq!(json!(build("!#trusted on s\n@@/x(y)/$uritransform=//z/").network.ruleset[0])["action"], action);
}

#[test]
fn rules_with_unknown_properties() {
    let rule = json!({ "action": { "type": "allowAllRequests" }, "condition": { "tabIds": [1] }, "id": 7 });
    let rules = minimize(vec![serde_json::from_value(rule.clone()).unwrap()]);
    assert_eq!(json!(rules), json!([rule]));
}
