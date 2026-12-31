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

fn domain_of(hostname: &str) -> String {
    let labels: Vec<&str> = hostname.rsplitn(3, '.').collect();
    labels[..labels.len().min(2)].iter().rev().copied().collect::<Vec<_>>().join(".")
}

#[test]
fn host_rules() {
    let mut rules = HostRules::default();
    rules.add_from_text("* * 3p block\nexample.com * 3p noop\n* cdn.example.net * allow\nno-popups: * true\na b 3p block");
    assert_eq!(rules.to_list(), ["* * 3p block", "example.com * 3p noop", "* cdn.example.net * allow"]);
    assert_eq!(rules.evaluate("www.example.com", "ads.example.org", "image", &domain_of), NOOP);
    assert_eq!(rules.last_rule(), "example.com * 3p");
    assert_eq!(rules.evaluate("example.org", "a.cdn.example.net", "script", &domain_of), ALLOW);
    assert_eq!(rules.last_rule(), "* cdn.example.net *");
    assert_eq!(rules.evaluate("example.org", "anotherexample.org", "script", &domain_of), BLOCK);
    assert_eq!(rules.evaluate("example.org", "www.example.org", "script", &domain_of), 0);
}

#[test]
fn url_rules() {
    let mut rules = UrlRules::default();
    rules.add_from_text("* https://a.example/ * block\n* https://a.example/b/ * allow\n* https://a.example/ main_frame block");
    assert_eq!(rules.evaluate("site.example", "https://a.example/b/c", "image"), ALLOW);
    assert_eq!(rules.evaluate("site.example", "https://a.example/c", "image"), BLOCK);
    assert!(rules.set("*", "https://a.example/b/", "*", 0));
    assert_eq!(rules.evaluate("site.example", "https://a.example/b/c", "image"), BLOCK);
}

#[test]
fn switches() {
    let mut rules = SwitchRules::default();
    rules.add_from_text("no-popups: * true\nno-popups: bücher.example false\nnope: * true");
    assert_eq!(rules.to_list(), ["no-popups: * true", "no-popups: bücher.example false"]);
    assert!(!rules.evaluate("no-popups", "www.xn--bcher-kva.example"));
    assert!(rules.toggle_all("no-popups", "xn--bcher-kva.example", false, None));
    assert_eq!(rules.to_list(), ["no-popups: * true"]);
}
