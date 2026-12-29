// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

/// Parsed INI configuration for Alibaba Cloud and OSS credential files.
#[derive(Debug, Default)]
pub(crate) struct Ini {
    sections: BTreeMap<String, BTreeMap<String, String>>,
}

/// Syntax error returned when parsing an INI credentials file.
///
/// The error carries only a fixed reason and 1-based line number so secret
/// values in the file never leak into logs or diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParseError {
    line: usize,
    reason: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.reason)
    }
}

impl std::error::Error for ParseError {}

impl Ini {
    pub(crate) fn parse(input: &str) -> Result<Self, ParseError> {
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);
        let mut ini = Self::default();
        let mut current_section = None;

        for (index, raw_line) in input.lines().enumerate() {
            let line_no = index + 1;
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }

            if let Some(rest) = line.strip_prefix('[') {
                let Some((name, trailing)) = rest.split_once(']') else {
                    return Err(ParseError {
                        line: line_no,
                        reason: "unclosed section header",
                    });
                };
                let trailing = trailing.trim();
                if !trailing.is_empty() && !trailing.starts_with('#') && !trailing.starts_with(';')
                {
                    return Err(ParseError {
                        line: line_no,
                        reason: "unexpected trailing content after section header",
                    });
                }
                let name = name.trim();
                if name.is_empty() {
                    return Err(ParseError {
                        line: line_no,
                        reason: "empty section header",
                    });
                }
                // Only the first section is visible. Still validate lines in later sections.
                current_section = match ini.sections.entry(name.to_string()) {
                    Entry::Vacant(entry) => Some(entry.insert(BTreeMap::new())),
                    Entry::Occupied(_) => None,
                };
                continue;
            }

            let Some((raw_key, raw_value)) = line.split_once([':', '=']) else {
                return Err(ParseError {
                    line: line_no,
                    reason: "expected key = value or key: value entry",
                });
            };
            let key = raw_key.trim();
            if key.is_empty() {
                return Err(ParseError {
                    line: line_no,
                    reason: "empty property key",
                });
            }
            let value = strip_matching_quotes(raw_value.trim());
            if let Some(properties) = &mut current_section {
                properties
                    .entry(key.to_string())
                    .or_insert_with(|| value.to_string());
            }
        }

        Ok(ini)
    }

    pub(crate) fn section(&self, name: &str) -> Option<&BTreeMap<String, String>> {
        self.sections.get(name)
    }
}

fn strip_matching_quotes(value: &str) -> &str {
    if value.len() >= 2 {
        if let Some(inner) = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return inner;
        }
        if let Some(inner) = value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            return inner;
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_comments_quotes_bom_and_crlf() {
        let input = "\u{feff}# Alibaba credentials\r\n\
            ; another comment\r\n\
            [default]\r\n\
            enable = true\r\n\
            access_key_id = \"ak_quoted\"\r\n\
            access_key_secret = 'sk_quoted'\r\n\
            session_token : a=b==c\r\n";

        let ini = Ini::parse(input).expect("valid ini must parse");
        let default = ini.section("default").expect("default section must exist");
        assert_eq!(default.get("enable").map(String::as_str), Some("true"));
        assert_eq!(
            default.get("access_key_id").map(String::as_str),
            Some("ak_quoted")
        );
        assert_eq!(
            default.get("access_key_secret").map(String::as_str),
            Some("sk_quoted")
        );
        assert_eq!(
            default.get("session_token").map(String::as_str),
            Some("a=b==c")
        );
    }

    #[test]
    fn selects_the_first_section_and_first_key() {
        let ini = Ini::parse(
            "[oss]\naccessKeyId=first\naccessKeyId:second\n[oss]\naccessKeySecret=later\n",
        )
        .unwrap();
        let oss = ini.section("oss").unwrap();
        assert_eq!(oss["accessKeyId"], "first");
        assert!(!oss.contains_key("accessKeySecret"));
    }

    #[test]
    fn rejects_malformed_lines_without_leaking_values() {
        for (input, expected_line) in [
            ("[default\naccess_key_secret=top-secret\n", 1),
            ("[default] extra\naccess_key_secret=top-secret\n", 1),
            ("[]\naccess_key_secret=top-secret\n", 1),
            ("[default]\ninvalid-top-secret-line\n", 2),
            ("[default]\n=top-secret\n", 2),
            ("[default]\n:top-secret==\n", 2),
        ] {
            let err = Ini::parse(input).expect_err("malformed ini must fail");
            assert_eq!(err.line, expected_line);
            assert!(!err.to_string().contains("secret"));
        }
    }
}
