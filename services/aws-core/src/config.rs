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

use crate::IMDSv2RegionProvider;
use ini::{Ini, ParseOption};
use reqsign_core::{Context, Error, Result};
use std::collections::HashMap;
use std::fmt;

/// Loads AWS shared configuration without acquiring credentials or making HTTP requests.
///
/// Selection precedence is explicit profile/path, the corresponding `AWS_PROFILE`,
/// `AWS_CONFIG_FILE`, or `AWS_SHARED_CREDENTIALS_FILE` environment variable, then
/// `default`, `~/.aws/config`, or `~/.aws/credentials`. Named config sections use
/// `[profile name]`; credentials sections use `[name]`. A named profile does not
/// inherit `[default]`. In the config file, `[profile default]` fully replaces
/// `[default]`. Property names are case-insensitive and stored in lower case.
/// Credentials-file properties override config-file properties individually, while
/// properties present in only one file are retained.
///
/// Unreadable files (including missing files) and unavailable home directories are
/// treated as absent, as in the credential providers. Malformed readable files are
/// errors. No credential processes, SSO sessions, or role chains are executed.
#[derive(Clone, Debug, Default)]
pub struct SharedConfig {
    profile: Option<String>,
    config_file: Option<String>,
    credentials_file: Option<String>,
    region: Option<String>,
    endpoint_url: Option<String>,
    sigv4a_signing_region_set: Option<String>,
    imds: Option<IMDSv2RegionProvider>,
}

impl SharedConfig {
    /// Create a loader. Metadata discovery is disabled by default.
    pub fn new() -> Self {
        Self::default()
    }

    /// Select a profile, overriding `AWS_PROFILE`.
    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Override `AWS_CONFIG_FILE` and the default config path.
    pub fn with_config_file(mut self, path: impl Into<String>) -> Self {
        self.config_file = Some(path.into());
        self
    }

    /// Override `AWS_SHARED_CREDENTIALS_FILE` and the default credentials path.
    pub fn with_credentials_file(mut self, path: impl Into<String>) -> Self {
        self.credentials_file = Some(path.into());
        self
    }

    /// Override region environment variables and profile settings.
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Override `AWS_ENDPOINT_URL` and the profile's global `endpoint_url`.
    pub fn with_endpoint_url(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint_url = Some(endpoint.into());
        self
    }

    /// Override `AWS_SIGV4A_SIGNING_REGION_SET` and the profile's `sigv4a_signing_region_set`.
    /// A list with no nonempty entries clears the setting.
    pub fn with_sigv4a_signing_region_set(mut self, region_set: impl Into<String>) -> Self {
        self.sigv4a_signing_region_set = Some(region_set.into());
        self
    }

    /// Enable metadata fallback for [`Self::resolve_region`] only.
    pub fn with_imds(mut self, provider: IMDSv2RegionProvider) -> Self {
        self.imds = Some(provider);
        self
    }

    pub(crate) fn profile_name(&self, ctx: &Context) -> String {
        self.profile
            .clone()
            .or_else(|| ctx.env_var("AWS_PROFILE"))
            .unwrap_or_else(|| "default".into())
    }

    fn configured_region(&self, ctx: &Context) -> Option<String> {
        self.region
            .clone()
            .or_else(|| ctx.env_var("AWS_REGION"))
            .or_else(|| ctx.env_var("AWS_DEFAULT_REGION"))
    }

    pub(crate) fn config_file_path(&self, ctx: &Context) -> Option<String> {
        file_path(
            ctx,
            self.config_file.as_deref(),
            "AWS_CONFIG_FILE",
            "~/.aws/config",
        )
    }

    pub(crate) async fn load_config_file(&self, ctx: &Context) -> Result<Ini> {
        let mut config = read_ini(ctx, self.config_file_path(ctx)).await?;
        // As in the AWS SDKs, `[profile default]` fully replaces `[default]`.
        // `delete` ignores case if `rust-ini/case-insensitive` is enabled, but
        // `[profile Default]` is another profile.
        let has_prefixed = config.sections().any(|s| s == Some("profile default"));
        let prefixed = has_prefixed.then(|| config.delete(Some("profile default")));
        if let Some(profile) = prefixed.flatten() {
            config.delete(Some("default"));
            config.entry(Some("default".into())).or_insert(profile);
        }
        Ok(config)
    }

    pub(crate) async fn load_credentials_file(&self, ctx: &Context) -> Result<Ini> {
        let path = file_path(
            ctx,
            self.credentials_file.as_deref(),
            "AWS_SHARED_CREDENTIALS_FILE",
            "~/.aws/credentials",
        );
        read_ini(ctx, path).await
    }

    /// Read and merge the selected profile. This never contacts IMDS, even when enabled.
    ///
    /// Region resolution checks the explicit override, `AWS_REGION`, `AWS_DEFAULT_REGION`,
    /// and the merged profile in that order. The endpoint and SigV4a signing region set each
    /// use their explicit override first, then `AWS_ENDPOINT_URL` or
    /// `AWS_SIGV4A_SIGNING_REGION_SET`, respectively, then the merged profile. Missing
    /// values remain `None`.
    ///
    /// The selected signing region set is split at commas. Each entry is trimmed and
    /// empty entries are discarded. A selected value with no entries resolves to `None`
    /// and takes precedence over lower-priority values.
    ///
    /// Service-specific endpoint settings, `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`,
    /// and endpoint rules are not interpreted. Callers decide how to use the setting.
    pub async fn load(&self, ctx: &Context) -> Result<Profile> {
        let name = self.profile_name(ctx);
        let config = self.load_config_file(ctx).await?;
        let credentials = self.load_credentials_file(ctx).await?;
        let mut properties = HashMap::new();
        for section in [
            config.section(Some(config_section(&name))),
            credentials.section(Some(&name)),
        ]
        .into_iter()
        .flatten()
        {
            properties.extend(section.iter().map(|(k, v)| (k.to_owned(), v.to_owned())));
        }
        let region = self
            .configured_region(ctx)
            .or_else(|| properties.get("region").cloned());
        let endpoint_url = self
            .endpoint_url
            .clone()
            .or_else(|| ctx.env_var("AWS_ENDPOINT_URL"))
            .or_else(|| properties.get("endpoint_url").cloned());
        let sigv4a_signing_region_set = self
            .sigv4a_signing_region_set
            .clone()
            .or_else(|| ctx.env_var("AWS_SIGV4A_SIGNING_REGION_SET"))
            .or_else(|| properties.get("sigv4a_signing_region_set").cloned())
            .and_then(|value| {
                let regions = value
                    .split(',')
                    .map(str::trim)
                    .filter(|region| !region.is_empty())
                    .collect::<Vec<_>>();
                (!regions.is_empty()).then(|| regions.join(","))
            });
        Ok(Profile {
            name,
            properties,
            region,
            endpoint_url,
            sigv4a_signing_region_set,
        })
    }

    /// Read another profile with the same explicit and environment file selection.
    ///
    /// This keeps the caller's configuration overrides and reads only the shared files.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn load_profile(&self, ctx: &Context, name: &str) -> Result<Profile> {
        self.clone().with_profile(name).load(ctx).await
    }

    /// Resolve region independently of credentials, optionally falling back to IMDSv2.
    ///
    /// Explicit/environment regions skip file reads. A profile region skips metadata.
    /// Disabled discovery or an absent region returns `None`; configuration, metadata,
    /// and timeout errors are returned to the caller without an application fallback.
    pub async fn resolve_region(&self, ctx: &Context) -> Result<Option<String>> {
        if let Some(region) = self.configured_region(ctx) {
            return Ok(Some(region));
        }
        if let Some(region) = self.load(ctx).await?.region {
            return Ok(Some(region));
        }
        match &self.imds {
            Some(imds) => imds.resolve_region(ctx).await,
            None => Ok(None),
        }
    }
}

/// Endpoint settings of the selected profile for one service, read from the shared config file only.
///
/// Values are raw: no environment variable or explicit override is applied, and
/// `ignore_configured_endpoint_urls` is not interpreted. Empty values are absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProfileEndpointSettings {
    /// The profile's `ignore_configured_endpoint_urls`.
    pub(crate) ignore_configured_endpoint_urls: Option<String>,
    /// `endpoint_url` under the service's key in the `[services ...]` section the profile names.
    pub(crate) service_endpoint_url: Option<String>,
    /// The profile's global `endpoint_url`.
    pub(crate) endpoint_url: Option<String>,
}

impl SharedConfig {
    /// Read the selected profile's endpoint settings for `service_key` (for example `sts`).
    ///
    /// This reads only the shared config file, with the same profile and path selection as
    /// [`Self::load`], and parses it as the AWS SDKs do: `[profile default]` fully replaces
    /// `[default]`, a `#` or `;` preceded by whitespace starts a comment in a property line, and
    /// property names are case-insensitive. A missing file, profile, or `services` section yields
    /// absent values.
    pub(crate) async fn load_endpoint_settings(
        &self,
        ctx: &Context,
        service_key: &str,
    ) -> Result<ProfileEndpointSettings> {
        let name = self.profile_name(ctx);
        let Some(path) = self.config_file_path(ctx) else {
            return Ok(ProfileEndpointSettings::default());
        };
        let Ok(content) = ctx.file_read(&path).await else {
            return Ok(ProfileEndpointSettings::default());
        };
        let content = std::str::from_utf8(&content)
            .map_err(|_| Error::config_invalid("AWS shared configuration is not UTF-8"))?;
        let sections = parse_config_sections(content);
        let profile_section = if name == "default" && sections.contains_key("profile default") {
            "profile default".to_owned()
        } else {
            config_section(&name)
        };
        let Some(profile) = sections.get(&profile_section) else {
            return Ok(ProfileEndpointSettings::default());
        };
        let service_endpoint_url = profile
            .get("services")
            .and_then(|services| non_empty(Some(services.as_str())))
            .and_then(|services| sections.get(&format!("services {services}")))
            .and_then(|section| section.get(service_key))
            .and_then(|nested| nested_setting(nested, "endpoint_url"));
        Ok(ProfileEndpointSettings {
            ignore_configured_endpoint_urls: non_empty(
                profile
                    .get("ignore_configured_endpoint_urls")
                    .map(String::as_str),
            ),
            service_endpoint_url,
            endpoint_url: non_empty(profile.get("endpoint_url").map(String::as_str)),
        })
    }
}

/// Parse an AWS shared config file into its sections, following the AWS SDK for Rust's
/// profile-file parser: sections keyed by their normalized header (`default`, `profile name`,
/// `services name`), property names lower-cased, a sub-property block kept as its lines.
fn parse_config_sections(content: &str) -> HashMap<String, HashMap<String, String>> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut section: Option<String> = None;
    let mut property: Option<String> = None;
    for line in content.lines() {
        if line.trim().is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            let header = strip_comment(line, false);
            property = None;
            section = header
                .strip_prefix('[')
                .and_then(|header| header.strip_suffix(']'))
                .map(|header| header.split_whitespace().collect::<Vec<_>>().join(" "));
            if let Some(name) = &section {
                sections.entry(name.clone()).or_default();
            }
        } else if line.starts_with([' ', '\t']) {
            // A continuation line: part of the previous property's value or sub-properties.
            if let (Some(name), Some(key)) = (&section, &property) {
                if let Some(value) = sections.get_mut(name).and_then(|s| s.get_mut(key)) {
                    value.push('\n');
                    value.push_str(line.trim());
                }
            }
        } else {
            let line = strip_comment(line, true);
            let Some((key, value)) = line.split_once('=') else {
                property = None;
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            if let Some(name) = &section {
                sections
                    .entry(name.clone())
                    .or_default()
                    .insert(key.clone(), value.trim().to_owned());
                property = Some(key);
            }
        }
    }
    sections
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Read `key` from a nested setting block such as `sts =\n  endpoint_url = ...`.
fn nested_setting(block: &str, key: &str) -> Option<String> {
    block
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(name, _)| name.trim() == key)
        .and_then(|(_, value)| non_empty(Some(value)))
}

/// Trim a line and drop a trailing comment. In a property line a `#` or `;` starts a comment only
/// when preceded by whitespace; in a section header it always does.
fn strip_comment(line: &str, comments_need_whitespace: bool) -> &str {
    let line = line.trim();
    let mut previous_whitespace = false;
    for (idx, chr) in line.char_indices() {
        if matches!(chr, '#' | ';') && (previous_whitespace || !comments_need_whitespace) {
            return line[..idx].trim();
        }
        previous_whitespace = chr.is_whitespace();
    }
    line
}

/// A selected AWS profile with resolved region, global endpoint, and SigV4a signing region set.
///
/// Raw properties may contain secrets. Debug output omits all property values.
#[derive(Clone)]
pub struct Profile {
    name: String,
    properties: HashMap<String, String>,
    region: Option<String>,
    endpoint_url: Option<String>,
    sigv4a_signing_region_set: Option<String>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Profile {
    /// Selected profile name.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Merged file property, before explicit or environment overrides. The case of
    /// `key` is ignored.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.properties
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }
    /// Region after explicit and environment overrides, without metadata discovery.
    pub fn region(&self) -> Option<&str> {
        self.region.as_deref()
    }
    /// Global endpoint after explicit and environment overrides. No service rules are applied.
    pub fn endpoint_url(&self) -> Option<&str> {
        self.endpoint_url.as_deref()
    }
    /// Resolved SigV4a signing region set as a comma-separated string.
    ///
    /// Pass this value to `reqsign_aws_v4a::SigningRegionSet::new` to use it for signing.
    pub fn sigv4a_signing_region_set(&self) -> Option<&str> {
        self.sigv4a_signing_region_set.as_deref()
    }
    /// Return whether the selected profile section exists in either shared file.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.properties.is_empty()
    }
}

pub(crate) fn config_section(profile: &str) -> String {
    if profile == "default" {
        "default".into()
    } else {
        format!("profile {profile}")
    }
}

fn aws_parse_options() -> ParseOption {
    // Preserve literal commands and keep nested settings distinct from profile properties.
    ParseOption {
        enabled_quote: false,
        enabled_escape: false,
        enabled_indented_mutiline_value: true,
        ..Default::default()
    }
}

async fn read_ini(ctx: &Context, path: Option<String>) -> Result<Ini> {
    let Some(path) = path else {
        return Ok(Ini::new());
    };
    let Ok(content) = ctx.file_read(&path).await else {
        return Ok(Ini::new());
    };
    let content = std::str::from_utf8(&content)
        .map_err(|_| Error::config_invalid("AWS shared configuration is not UTF-8"))?;
    let mut ini = Ini::load_from_str_opt(content, aws_parse_options())
        .map_err(|_| Error::config_invalid("failed to parse AWS shared configuration"))?;
    // AWS property names are case-insensitive. If a name is also present in lower
    // case, that one is used, whatever the order.
    // `contains_key` ignores case if `rust-ini/case-insensitive` is enabled.
    for (_, properties) in ini.iter_mut() {
        let original = std::mem::take(properties);
        for (key, value) in original.iter() {
            let name = key.to_ascii_lowercase();
            if name == key {
                properties.append(name, value);
            } else if !original.iter().any(|(other, _)| other == name) {
                properties.insert(name, value);
            }
        }
    }
    Ok(ini)
}

fn file_path(ctx: &Context, explicit: Option<&str>, env: &str, default: &str) -> Option<String> {
    let path = explicit
        .map(str::to_owned)
        .or_else(|| ctx.env_var(env))
        .unwrap_or_else(|| default.into());
    ctx.expand_home_dir(&path)
}
