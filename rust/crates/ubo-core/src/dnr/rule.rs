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

//! See https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Whatever has no dedicated field, which is possible with rules which were
/// not created out of filters.
type Extra = Map<String, Value>;

type List = Option<Vec<String>>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Rule {
    pub action: Action,
    pub condition: Condition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,

    // Not part of a final rule
    /// Why the rule can't be used
    #[serde(rename = "_error", skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
    #[serde(rename = "_warning", skip_serializing_if = "Vec::is_empty")]
    pub warning: Vec<String>,
    #[serde(rename = "__important", skip_serializing_if = "std::ops::Not::not")]
    pub important: bool,
    #[serde(rename = "__modifierAction", skip_serializing_if = "Option::is_none")]
    pub modifier_action: Option<u32>,
    #[serde(rename = "__modifierType", skip_serializing_if = "Option::is_none")]
    pub modifier_type: Option<String>,
    #[serde(rename = "__modifierValue", skip_serializing_if = "Option::is_none")]
    pub modifier_value: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Action {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<Redirect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<Vec<Header>>,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Redirect {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regex_substitution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transform: Option<Transform>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Transform {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_transform: Option<QueryTransform>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct QueryTransform {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_params: List,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A header to modify, or to test.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Header {
    pub header: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: List,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Condition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_initiator_domains: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_request_domains: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_request_methods: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_resource_types: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_response_headers: Option<Vec<Header>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_top_domains: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator_domains: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_url_filter_case_sensitive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regex_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_domains: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_methods: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_types: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<Vec<Header>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_domains: List,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_filter: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl Rule {
    pub fn remove_params(&mut self) -> Option<&mut List> {
        let transform = self.action.redirect.as_mut()?.transform.as_mut()?;
        Some(&mut transform.query_transform.as_mut()?.remove_params)
    }
}

impl Header {
    pub fn append(header: &str, value: String) -> Self {
        let operation = Some("append".into());
        Self { header: header.into(), operation, value: Some(value), ..Self::default() }
    }
}

impl Redirect {
    pub fn to_extension(path: String) -> Self {
        Self { extension_path: Some(path), ..Self::default() }
    }

    /// Placeholders are `$1` in filters, `\1` in rules.
    pub fn by_regex(replacement: &str) -> Self {
        let mut out = String::with_capacity(replacement.len());
        let mut chars = replacement.chars().peekable();
        while let Some(c) = chars.next() {
            let is_placeholder = c == '$' && chars.peek().is_some_and(char::is_ascii_digit);
            out.push(if is_placeholder { '\\' } else { c });
        }
        Self { regex_substitution: Some(out), ..Self::default() }
    }

    /// Remove the whole query if `None`.
    pub fn remove_params(params: Option<Vec<String>>) -> Self {
        let transform = match params {
            Some(params) => Transform {
                query_transform: Some(QueryTransform { remove_params: Some(params), ..Default::default() }),
                ..Default::default()
            },
            None => Transform { query: Some(String::new()), ..Default::default() },
        };
        Self { transform: Some(transform), ..Self::default() }
    }
}
