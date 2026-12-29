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
use std::fmt;

/// Parsed OCI INI configuration with literal property values.
#[derive(Debug, Default)]
pub(crate) struct Ini {
    sections: BTreeMap<Option<String>, BTreeMap<String, String>>,
}

/// Syntax error returned when parsing an OCI INI configuration file.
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
    /// Parse an OCI INI file preserving literal backslashes and quotes in values.
    pub(crate) fn parse(input: &str) -> Result<Self, ParseError> {
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);
        let mut sections: BTreeMap<Option<String>, BTreeMap<String, String>> = BTreeMap::new();
        let mut current_section: Option<String> = None;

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
                current_section = Some(name.to_string());
                sections.entry(current_section.clone()).or_default();
                continue;
            }

            let Some((raw_key, raw_value)) = line.split_once('=') else {
                return Err(ParseError {
                    line: line_no,
                    reason: "expected key = value entry",
                });
            };
            let key = raw_key.trim();
            if key.is_empty() {
                return Err(ParseError {
                    line: line_no,
                    reason: "empty property key",
                });
            }
            let value = raw_value.trim();
            sections
                .entry(current_section.clone())
                .or_default()
                .insert(key.to_string(), value.to_string());
        }

        Ok(Self { sections })
    }

    pub(crate) fn section(&self, name: &str) -> Option<&BTreeMap<String, String>> {
        self.sections.get(&Some(name.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_comments_bom_and_crlf() {
        let input = "\u{feff}# leading comment\r\n\
            general_key = ignored_by_named_sections\r\n\
            ; semicolon comment\r\n\
            [DEFAULT] # inline section comment\r\n\
            user = ocid1.user\r\n\
            key_file = C:\\new\\test\\api_key.pem\r\n\
            empty_value =\r\n\
            [ADMIN]\r\n\
            user = admin-user\r\n";

        let ini = Ini::parse(input).expect("valid ini must parse");
        let default = ini.section("DEFAULT").expect("DEFAULT section must exist");
        assert_eq!(default.get("user").map(String::as_str), Some("ocid1.user"));
        assert_eq!(
            default.get("key_file").map(String::as_str),
            Some(r"C:\new\test\api_key.pem")
        );
        assert_eq!(default.get("empty_value").map(String::as_str), Some(""));
        assert!(!default.contains_key("general_key"));

        let admin = ini.section("ADMIN").expect("ADMIN section must exist");
        assert_eq!(admin.get("user").map(String::as_str), Some("admin-user"));
    }

    #[test]
    fn preserves_quotes_and_equals_in_values() {
        let input = "[DEFAULT]\n\
            quoted = \"/keys/owner's api_key.pem\"\n\
            token = a=b==c\n";
        let ini = Ini::parse(input).expect("valid ini must parse");
        let default = ini.section("DEFAULT").unwrap();
        assert_eq!(
            default.get("quoted").map(String::as_str),
            Some("\"/keys/owner's api_key.pem\"")
        );
        assert_eq!(default.get("token").map(String::as_str), Some("a=b==c"));
    }

    #[test]
    fn merges_duplicate_sections_and_uses_last_key() {
        let input = "[DEFAULT]\nuser = first\n[DEFAULT]\nuser = second\nregion = us-phoenix-1\n";
        let ini = Ini::parse(input).expect("valid ini must parse");
        let default = ini.section("DEFAULT").unwrap();
        assert_eq!(default.get("user").map(String::as_str), Some("second"));
        assert_eq!(
            default.get("region").map(String::as_str),
            Some("us-phoenix-1")
        );
    }

    #[test]
    fn rejects_malformed_lines_without_leaking_values() {
        for (input, expected_line) in [
            ("[DEFAULT\nuser=secret-value\n", 1),
            ("[DEFAULT] trailing\nuser=secret-value\n", 1),
            ("[]\nuser=secret-value\n", 1),
            ("[DEFAULT]\nnot-a-key-value-secret\n", 2),
            ("[DEFAULT]\n=secret-value\n", 2),
        ] {
            let err = Ini::parse(input).expect_err("malformed ini must fail");
            assert_eq!(err.line, expected_line);
            assert!(!err.to_string().contains("secret"));
        }
    }
}
