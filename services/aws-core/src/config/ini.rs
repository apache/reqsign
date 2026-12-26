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

//! AWS shared config and credentials syntax. File-specific profile selection
//! and merging happen in `SharedConfig` after all sections have been read.

use super::{Properties, Sections};
use reqsign_core::{Error, Result};
use std::collections::HashMap;

#[derive(Default)]
struct Section {
    lowercase: Properties,
    other: Properties,
}

pub(super) fn parse(bytes: &[u8]) -> Result<Sections> {
    let content = std::str::from_utf8(bytes)
        .map_err(|_| Error::config_invalid("AWS shared configuration is not UTF-8"))?;
    let mut lines = content
        .strip_prefix('\u{feff}')
        .unwrap_or(content)
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            let line = line.trim_start();
            !line.is_empty() && !line.starts_with(['#', ';'])
        })
        .peekable();

    let mut sections = HashMap::<String, Section>::new();
    let mut current = None;
    while let Some((index, line)) = lines.next() {
        // Report only the location and a fixed reason. Any part of a line may be sensitive.
        let invalid = |reason: &'static str| {
            Error::config_invalid(format!(
                "invalid AWS shared configuration on line {}: {reason}",
                index + 1
            ))
        };
        if let Some(header) = line.strip_prefix('[') {
            let name = section_name(header).ok_or_else(|| invalid("invalid section header"))?;
            current = Some(sections.entry(name).or_default());
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(invalid("continuation without a property"));
        }
        let section = current
            .as_deref_mut()
            .ok_or_else(|| invalid("property before first section"))?;
        let (key, value) = strip_comment(line)
            .split_once('=')
            .ok_or_else(|| invalid("missing '='"))?;
        let key = key.trim();
        if key.is_empty() {
            return Err(invalid("empty property name"));
        }

        // Consume the entire block before resolving duplicates so a discarded
        // property can never contribute a continuation to the winning value.
        let mut value = value.trim().to_owned();
        // An empty first value introduces nested properties. In ordinary
        // multiline values, inline comment markers are literal text.
        let nested = value.is_empty();
        while let Some((_, continuation)) = lines.next_if(|(_, line)| line.starts_with([' ', '\t']))
        {
            value.push('\n');
            let continuation = if nested {
                strip_comment(continuation)
            } else {
                continuation
            };
            value.push_str(continuation.trim());
        }
        let name = key.to_ascii_lowercase();
        if name == key {
            section.lowercase.insert(name, value);
        } else {
            section.other.insert(name, value);
        }
    }

    // Last occurrence wins within each group. Only use other spellings
    // when no block in the section supplied the exact lowercase key.
    Ok(sections
        .into_iter()
        .map(|(name, mut section)| {
            for (key, value) in section.other {
                section.lowercase.entry(key).or_insert(value);
            }
            (name, section.lowercase)
        })
        .collect())
}

fn section_name(header: &str) -> Option<String> {
    let (name, trailing) = header.split_once(']')?;
    let name = name.trim();
    let trailing = trailing.trim_start();
    if name.is_empty() || !(trailing.is_empty() || trailing.starts_with(['#', ';'])) {
        return None;
    }
    // Only the separator is insignificant. Preserve case and whitespace in the name.
    match name.split_once([' ', '\t']) {
        Some((prefix @ ("profile" | "services" | "sso-session"), suffix)) => {
            Some(format!("{prefix} {}", suffix.trim_start()))
        }
        _ => Some(name.to_owned()),
    }
}

/// Quotes and backslashes have no special meaning, even in credential_process.
fn strip_comment(line: &str) -> &str {
    for (index, _) in line.match_indices(['#', ';']) {
        if line[..index].ends_with([' ', '\t']) {
            return &line[..index];
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::ErrorKind;

    #[test]
    fn invalid_input_never_echoes_file_contents() {
        for input in [
            &b"[sensitive-section]\nsensitive-key=sensitive-value\xff"[..],
            b"[sensitive-section",
            b"[] # sensitive-comment",
            b"[  \t ] ; sensitive-comment",
            b"[sensitive-section] sensitive-trailer",
            b"sensitive-key=sensitive-value\n[default]",
            b"[sensitive-section]\nsensitive-key # = sensitive-value",
            b"[sensitive-section]\n= sensitive-value",
            b" sensitive-key=sensitive-value",
            b"[sensitive-section]\n\tsensitive-key=sensitive-value",
            b"[first]\nkey=value\n[next]\n  sensitive-continuation",
        ] {
            let error = parse(input).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConfigInvalid);
            assert!(!format!("{error:?} {error}").contains("sensitive"));
        }
    }

    #[test]
    fn duplicates_replace_whole_values_across_sections() {
        let sections = parse(
            b"[dev]
key=old
  old line
REGION=west
[other]
key=other
[dev]
key=new
\tfirst\t# comment
  ; ignored
  second ; comment
Region=east
KEY=ignored
  ignored line",
        )
        .unwrap();
        assert_eq!(
            sections["dev"]["key"],
            "new\nfirst\t# comment\nsecond ; comment"
        );
        assert_eq!(sections["dev"]["region"], "east");
        assert_eq!(sections["other"]["key"], "other");
    }

    #[test]
    fn comments_need_a_space_or_tab_even_in_quoted_values() {
        let sections = parse(
            b"[default]\nempty=\nblank= \t\ncomment= # ignored\n\
              literal=#one;two=three\ncredential_process=helper \"text # comment\"\n",
        )
        .unwrap();
        let values = &sections["default"];
        assert_eq!(values["empty"], "");
        assert_eq!(values["blank"], "");
        assert_eq!(values["comment"], "");
        assert_eq!(values["literal"], "#one;two=three");
        assert_eq!(values["credential_process"], "helper \"text");
    }
}
