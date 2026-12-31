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

//! Evaluation of the expression in `!#if` directives.

use crate::js::is_space;

/// Capability a token stands for, `false` if never satisfied.
///
/// https://adguard.com/kb/general/ad-filtering/create-own-filters/#conditions-directive
fn capability(token: &str) -> Option<&'static str> {
    Some(match token {
        "ext_ublock" => "ublock",
        "ext_ubol" => "ubol",
        "ext_devbuild" => "devbuild",
        "env_brave" => "brave",
        "env_chromium" | "adguard_ext_chromium" | "adguard_ext_opera" => "chromium",
        "env_edge" | "adguard_ext_edge" => "edge",
        "env_firefox" | "adguard_ext_firefox" => "firefox",
        "env_legacy" => "legacy",
        "env_mobile" => "mobile",
        "env_mv3" | "adguard_ext_chromium_mv3" => "mv3",
        "env_safari" => "safari",
        "cap_html_filtering" => "html_filtering",
        "cap_ipaddress" => "ipaddress",
        "adguard" => "adguard",
        // Hoping ABP-only list maintainers can at least make use of it to
        // help non-ABP content blockers better deal with filters benefiting
        // only ABP.
        "false" | "ext_abp" | "adguard_app_android" | "adguard_app_cli" | "adguard_app_ios"
        | "adguard_app_mac" | "adguard_app_windows" | "adguard_ext_android_cb" | "adguard_ext_safari" => "false",
        _ if token.starts_with("cap_") => "false",
        _ => return None,
    })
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
}
