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

use reqsign_core::{Error, Result, SigningCredential as KeyTrait, time::Timestamp, utils::Redact};
use std::fmt::{self, Debug};
use std::sync::Arc;
use std::time::Duration;

use crate::provide_credential::vm_metadata::MetadataSource;

const TOKEN_REFRESH_BUFFER: Duration = Duration::from_secs(120);

const DEFAULT_UNIVERSE_DOMAIN: &str = "googleapis.com";

#[derive(Clone, Debug, Default, serde::Deserialize)]
pub(crate) struct CredentialMetadata {
    pub(crate) quota_project_id: Option<String>,
    pub(crate) universe_domain: Option<String>,
}

/// Service-account key and associated credential-file metadata.
#[derive(Clone, serde::Deserialize)]
#[non_exhaustive]
pub struct ServiceAccount {
    private_key: String,
    client_email: String,
    private_key_id: Option<String>,
    token_uri: Option<String>,
    #[serde(flatten)]
    metadata: CredentialMetadata,
}

impl Debug for ServiceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceAccount")
            .field("client_email", &self.client_email)
            .field("private_key", &Redact::from(&self.private_key))
            .field("private_key_id", &self.private_key_id)
            .finish_non_exhaustive()
    }
}

impl ServiceAccount {
    /// Create a service-account key from its client email and PEM private key.
    pub fn new(client_email: impl Into<String>, private_key: impl Into<String>) -> Self {
        Self {
            private_key: private_key.into(),
            client_email: client_email.into(),
            private_key_id: None,
            token_uri: None,
            metadata: CredentialMetadata::default(),
        }
    }

    /// Set the key ID to use in JWT headers.
    pub fn with_private_key_id(mut self, kid: impl Into<String>) -> Self {
        self.private_key_id = Some(kid.into());
        self
    }

    /// Return the service account's client email.
    pub fn client_email(&self) -> &str {
        &self.client_email
    }

    /// Return the PEM private key.
    pub fn private_key(&self) -> &str {
        &self.private_key
    }

    /// Return the key ID, if supplied.
    pub fn private_key_id(&self) -> Option<&str> {
        self.private_key_id.as_deref()
    }

    /// Return the credential file's token URI metadata, if present.
    ///
    /// Exchanges use the default endpoint or an explicitly configured trusted URI.
    pub fn token_uri(&self) -> Option<&str> {
        self.token_uri.as_deref()
    }

    pub(crate) fn metadata(&self) -> &CredentialMetadata {
        &self.metadata
    }

    pub(crate) fn is_valid(&self) -> bool {
        !self.private_key.is_empty() && !self.client_email.is_empty()
    }
}

/// ImpersonatedServiceAccount holds the source credentials for impersonation.
#[derive(Clone, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ImpersonatedServiceAccount {
    /// The URL to obtain the access token for the impersonated service account.
    pub service_account_impersonation_url: String,
    /// The source credential to exchange for an IAM access token.
    #[serde(deserialize_with = "ImpersonationSource::deserialize_with_legacy_user")]
    pub(crate) source_credentials: ImpersonationSource,
    /// Optional delegates for the impersonation.
    #[serde(default)]
    pub delegates: Vec<String>,
    #[serde(flatten)]
    pub(crate) metadata: CredentialMetadata,
}

impl Debug for ImpersonatedServiceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImpersonatedServiceAccount")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ImpersonationSource {
    AuthorizedUser(OAuth2Credentials),
    ServiceAccount(ServiceAccount),
    ExternalAccount(Box<ExternalAccount>),
    ImpersonatedServiceAccount,
}

impl ImpersonationSource {
    fn deserialize_with_legacy_user<'de, D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Source {
            Typed(ImpersonationSource),
            Legacy {
                // A present tag must never fall back to an authorized-user exchange.
                #[serde(
                    rename = "type",
                    default,
                    deserialize_with = "reject_legacy_source_type"
                )]
                _source_type: (),
                #[serde(flatten)]
                credentials: OAuth2Credentials,
            },
        }

        let source: Source = serde::Deserialize::deserialize(deserializer)?;
        match source {
            Source::Typed(source) => Ok(source),
            Source::Legacy { credentials, .. } => Ok(Self::AuthorizedUser(credentials)),
        }
    }
}

fn reject_legacy_source_type<'de, D>(_: D) -> std::result::Result<(), D::Error>
where
    D: serde::Deserializer<'de>,
{
    Err(serde::de::Error::custom(
        "legacy impersonation source must omit type",
    ))
}

/// OAuth2 user credentials (for authorized users and impersonation sources).
#[derive(Clone, serde::Deserialize)]
#[non_exhaustive]
pub struct OAuth2Credentials {
    client_id: String,
    client_secret: String,
    refresh_token: String,
    #[serde(flatten)]
    metadata: CredentialMetadata,
}

impl OAuth2Credentials {
    /// Create credentials for the OAuth2 refresh-token exchange.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        refresh_token: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            refresh_token: refresh_token.into(),
            metadata: CredentialMetadata::default(),
        }
    }

    /// Return the OAuth2 client ID.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Return the OAuth2 client secret.
    pub fn client_secret(&self) -> &str {
        &self.client_secret
    }

    /// Return the OAuth2 refresh token.
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    pub(crate) fn metadata(&self) -> &CredentialMetadata {
        &self.metadata
    }
}

impl Debug for OAuth2Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Credentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &Redact::from(&self.client_secret))
            .field("refresh_token", &Redact::from(&self.refresh_token))
            .finish()
    }
}

/// External account for workload identity federation.
#[derive(Clone, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ExternalAccount {
    /// The audience for the external account.
    pub audience: String,
    /// The subject token type.
    pub subject_token_type: String,
    /// The token URL to exchange tokens.
    pub token_url: String,
    /// The credential source.
    pub credential_source: external_account::Source,
    /// Optional service account impersonation URL.
    pub service_account_impersonation_url: Option<String>,
    /// Optional service account impersonation options.
    pub service_account_impersonation: Option<external_account::ImpersonationOptions>,
    /// Optional delegation chain for the impersonation request.
    pub(crate) delegates: Option<Vec<String>>,
    pub(crate) workforce_pool_user_project: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) client_secret: Option<String>,
    #[serde(flatten)]
    pub(crate) metadata: CredentialMetadata,
}

impl Debug for ExternalAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAccount").finish_non_exhaustive()
    }
}

/// External account specific types.
pub mod external_account {
    use reqsign_core::Result;
    use serde::Deserialize;

    /// Where to obtain the external account credentials from.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(untagged)]
    pub enum Source {
        /// AWS provider-specific credential source.
        #[serde(rename_all = "snake_case")]
        Aws(AwsSource),
        /// URL-based credential source.
        #[serde(rename_all = "snake_case")]
        Url(UrlSource),
        /// File-based credential source.
        #[serde(rename_all = "snake_case")]
        File(FileSource),
        /// Executable-based credential source.
        #[serde(rename_all = "snake_case")]
        Executable(ExecutableSource),
    }

    /// Configuration for fetching credentials from a URL.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    pub struct UrlSource {
        /// The URL to fetch credentials from.
        pub url: String,
        /// The format of the response. Defaults to plain text when omitted.
        #[serde(default)]
        pub format: Format,
        /// Optional headers to include in the request.
        pub headers: Option<std::collections::HashMap<String, String>>,
    }

    /// Configuration for reading credentials from a file.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    pub struct FileSource {
        /// The file path to read credentials from.
        pub file: String,
        /// The format of the file. Defaults to plain text when omitted.
        #[serde(default)]
        pub format: Format,
    }

    /// Configuration for AWS provider-specific workload identity federation.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    pub struct AwsSource {
        /// The environment identifier, currently `aws1`.
        pub environment_id: String,
        /// Metadata URL used to derive the region when env vars are absent.
        pub region_url: Option<String>,
        /// Metadata URL used to retrieve the role name and credentials.
        pub url: Option<String>,
        /// Regional GetCallerIdentity verification URL template.
        pub regional_cred_verification_url: String,
        /// Optional IMDSv2 token URL.
        pub imdsv2_session_token_url: Option<String>,
    }

    /// Configuration for executing a command to load credentials.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    pub struct ExecutableSource {
        /// The executable configuration.
        pub executable: ExecutableConfig,
    }

    /// Executable-based credential configuration.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    pub struct ExecutableConfig {
        /// The full command to run.
        pub command: String,
        /// Optional timeout in milliseconds.
        pub timeout_millis: Option<u64>,
        /// Optional output file used to cache the executable response.
        pub output_file: Option<String>,
    }

    /// Format for parsing credentials.
    #[derive(Clone, Default, Deserialize, Debug)]
    #[serde(tag = "type", rename_all = "snake_case")]
    pub enum Format {
        /// JSON format.
        Json {
            /// The JSON path to extract the subject token.
            subject_token_field_name: String,
        },
        /// Plain text format.
        #[default]
        Text,
    }

    impl Format {
        /// Parse a slice of bytes as the expected format.
        pub fn parse(&self, slice: &[u8]) -> Result<String> {
            match &self {
                Self::Text => std::str::from_utf8(slice)
                    .map(str::to_owned)
                    .map_err(|_| reqsign_core::Error::unexpected("invalid UTF-8 in subject token")),
                Self::Json {
                    subject_token_field_name,
                } => {
                    let value: serde_json::Value = serde_json::from_slice(slice).map_err(|_| {
                        reqsign_core::Error::unexpected("failed to parse subject token JSON")
                    })?;
                    match value.get(subject_token_field_name) {
                        Some(serde_json::Value::String(access_token)) => Ok(access_token.clone()),
                        _ => Err(reqsign_core::Error::unexpected(format!(
                            "JSON missing token field {subject_token_field_name}"
                        ))),
                    }
                }
            }
        }
    }

    /// Service account impersonation options.
    #[derive(Clone, Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    pub struct ImpersonationOptions {
        /// The lifetime in seconds for the impersonated token.
        pub token_lifetime_seconds: Option<usize>,
    }
}

/// An OAuth2 access token with an optional absolute expiration.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Token {
    access_token: String,
    expires_at: Option<Timestamp>,
}

impl Token {
    /// Create an OAuth2 access token with its known expiration, if available.
    pub fn new(access_token: impl Into<String>, expires_at: Option<Timestamp>) -> Self {
        Self {
            access_token: access_token.into(),
            expires_at,
        }
    }

    /// Return the OAuth2 access token.
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// Return the token's absolute expiration, if known.
    pub fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }
}

impl Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("access_token", &Redact::from(&self.access_token))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl KeyTrait for Token {
    fn is_valid(&self) -> bool {
        self.is_valid_at(Timestamp::now() + TOKEN_REFRESH_BUFFER)
    }

    fn is_valid_at(&self, timestamp: Timestamp) -> bool {
        if self.access_token.is_empty() {
            return false;
        }

        self.expires_at
            .is_none_or(|expires_at| expires_at > timestamp)
    }
}

#[derive(Clone, Default)]
enum CredentialKind {
    #[default]
    Empty,
    ServiceAccount {
        key: ServiceAccount,
        token: Option<Token>,
    },
    OAuth(Token),
    IdToken {
        bearer: ExpiringBearer,
        audience: String,
    },
    SelfSignedJwt(ExpiringBearer),
    ApiKey(String),
}

#[derive(Clone)]
struct ExpiringBearer {
    value: String,
    expires_at: Timestamp,
}

impl ExpiringBearer {
    fn is_valid_at(&self, timestamp: Timestamp) -> bool {
        !self.value.is_empty() && self.expires_at > timestamp
    }
}

/// A Google credential for request signing or use as a grant source.
///
/// A local service-account key can carry an OAuth access token for header
/// authentication while the key signs GCS URLs. An OAuth-only credential can
/// authorize an IAM grant, CAB exchange or remote GCS signature. ID tokens,
/// self-signed JWTs and API keys are distinct credentials for header authentication.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Credential {
    kind: CredentialKind,
    signer_email: Option<String>,
    metadata: CredentialMetadata,
    metadata_source: Option<Arc<MetadataSource>>,
}

impl Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut output = f.debug_struct("Credential");
        match &self.kind {
            CredentialKind::Empty => output.field("kind", &"empty"),
            CredentialKind::ServiceAccount { key, token } => {
                output.field("service_account", key).field("token", token)
            }
            CredentialKind::OAuth(token) => output.field("token", token),
            CredentialKind::IdToken { bearer, audience } => output
                .field("kind", &"ID token")
                .field("audience", audience)
                .field("expires_at", &bearer.expires_at),
            CredentialKind::SelfSignedJwt(bearer) => output
                .field("kind", &"self-signed JWT")
                .field("expires_at", &bearer.expires_at),
            CredentialKind::ApiKey(_) => output.field("kind", &"API key"),
        };
        output
            .field("signer_email", &self.signer_email)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl Credential {
    /// Create a credential with a local service-account key.
    pub fn with_service_account(service_account: ServiceAccount) -> Self {
        Self::from_local_key(service_account, None)
    }

    /// Create a local-key credential with an OAuth access token for header authentication.
    pub fn with_service_account_and_token(service_account: ServiceAccount, token: Token) -> Self {
        Self::from_local_key(service_account, Some(token))
    }

    fn from_local_key(key: ServiceAccount, token: Option<Token>) -> Self {
        Self {
            metadata: key.metadata.clone(),
            kind: CredentialKind::ServiceAccount { key, token },
            ..Self::default()
        }
    }

    /// Create an OAuth-only credential.
    pub fn with_token(token: Token) -> Self {
        Self {
            kind: CredentialKind::OAuth(token),
            ..Self::default()
        }
    }

    /// Create an ID-token credential with its exact audience and absolute expiration.
    pub fn with_id_token(
        value: impl Into<String>,
        audience: impl Into<String>,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            kind: CredentialKind::IdToken {
                bearer: ExpiringBearer {
                    value: value.into(),
                    expires_at,
                },
                audience: audience.into(),
            },
            ..Self::default()
        }
    }

    /// Create an API-key credential for header authentication.
    pub fn with_api_key(key: impl Into<String>) -> Self {
        Self {
            kind: CredentialKind::ApiKey(key.into()),
            ..Self::default()
        }
    }

    /// Set the service account email authorized to sign with this credential's OAuth token.
    pub fn with_signer_email(mut self, signer_email: impl Into<String>) -> Self {
        self.signer_email = Some(signer_email.into());
        self
    }

    /// Set the quota project metadata used for header authentication.
    pub fn with_quota_project_id(mut self, project: impl Into<String>) -> Self {
        self.metadata.quota_project_id = Some(project.into());
        self
    }

    /// Set the universe domain metadata. This value does not select network endpoints.
    pub fn with_universe_domain(mut self, domain: impl Into<String>) -> Self {
        self.metadata.universe_domain = Some(domain.into());
        self
    }

    /// Return the local service-account key, if present.
    pub fn service_account(&self) -> Option<&ServiceAccount> {
        match &self.kind {
            CredentialKind::ServiceAccount { key, .. } => Some(key),
            _ => None,
        }
    }

    /// Return the OAuth access token, if present.
    pub fn token(&self) -> Option<&Token> {
        match &self.kind {
            CredentialKind::ServiceAccount { token, .. } => token.as_ref(),
            CredentialKind::OAuth(token) => Some(token),
            _ => None,
        }
    }

    /// Return the OAuth token's known signing identity, if available.
    pub fn signer_email(&self) -> Option<&str> {
        self.signer_email.as_deref()
    }

    /// Return the ID token's audience, if this is an ID-token credential.
    pub fn id_token_audience(&self) -> Option<&str> {
        self.id_token().map(|(_, audience)| audience)
    }

    /// Return the quota project metadata, if available.
    pub fn quota_project_id(&self) -> Option<&str> {
        self.metadata.quota_project_id.as_deref()
    }

    /// Return the universe domain metadata, defaulting to `googleapis.com`.
    pub fn universe_domain(&self) -> &str {
        self.metadata
            .universe_domain
            .as_deref()
            .unwrap_or(DEFAULT_UNIVERSE_DOMAIN)
    }

    /// Check whether the credential contains a local service-account key.
    pub fn has_service_account(&self) -> bool {
        self.service_account().is_some()
    }

    /// Check whether the credential contains an OAuth access token.
    pub fn has_token(&self) -> bool {
        self.token().is_some()
    }

    /// Check whether the OAuth access token is outside its refresh window.
    pub fn has_valid_token(&self) -> bool {
        self.token().is_some_and(KeyTrait::is_valid)
    }

    pub(crate) fn with_metadata(mut self, metadata: CredentialMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    pub(crate) fn metadata(&self) -> &CredentialMetadata {
        &self.metadata
    }

    pub(crate) fn with_metadata_source(mut self, source: Arc<MetadataSource>) -> Self {
        self.metadata_source = Some(source);
        self
    }

    pub(crate) fn metadata_source(&self) -> Option<&MetadataSource> {
        self.metadata_source.as_deref()
    }

    pub(crate) fn require_oauth_token(&self, operation: &str) -> Result<&Token> {
        match &self.kind {
            CredentialKind::OAuth(token) => Ok(token),
            _ => Err(Error::credential_invalid(format!(
                "{operation} requires an OAuth-only source credential"
            ))),
        }
    }

    pub(crate) fn id_token(&self) -> Option<(&str, &str)> {
        match &self.kind {
            CredentialKind::IdToken { bearer, audience } => Some((&bearer.value, audience)),
            _ => None,
        }
    }

    pub(crate) fn with_self_signed_jwt(value: String, expires_at: Timestamp) -> Self {
        Self {
            kind: CredentialKind::SelfSignedJwt(ExpiringBearer { value, expires_at }),
            ..Self::default()
        }
    }

    pub(crate) fn self_signed_jwt(&self) -> Option<&str> {
        match &self.kind {
            CredentialKind::SelfSignedJwt(bearer) => Some(&bearer.value),
            _ => None,
        }
    }

    pub(crate) fn api_key(&self) -> Option<&str> {
        match &self.kind {
            CredentialKind::ApiKey(key) => Some(key),
            _ => None,
        }
    }
}

pub(crate) fn parse_service_account_impersonation_url(url: &str) -> Result<String> {
    let marker = "/serviceAccounts/";
    let start = url.find(marker).ok_or_else(|| {
        reqsign_core::Error::config_invalid(format!(
            "service_account_impersonation_url missing {marker}"
        ))
    })?;
    let rest = &url[start + marker.len()..];
    let end = rest.find(':').ok_or_else(|| {
        Error::config_invalid("service_account_impersonation_url missing action separator")
    })?;

    let email = percent_encoding::percent_decode_str(&rest[..end])
        .decode_utf8()
        .map_err(|e| {
            reqsign_core::Error::config_invalid(
                "service_account_impersonation_url contains invalid UTF-8 email",
            )
            .with_source(e)
        })?;
    if email.is_empty() {
        return Err(reqsign_core::Error::config_invalid(
            "service_account_impersonation_url resolved empty service account email",
        ));
    }

    Ok(email.into_owned())
}

impl KeyTrait for Credential {
    fn is_valid(&self) -> bool {
        match &self.kind {
            CredentialKind::ServiceAccount { key, .. } if key.is_valid() => true,
            CredentialKind::ServiceAccount { .. } | CredentialKind::OAuth(_) => {
                self.has_valid_token()
            }
            CredentialKind::IdToken { .. } | CredentialKind::SelfSignedJwt(_) => {
                self.is_valid_at(Timestamp::now() + TOKEN_REFRESH_BUFFER)
            }
            CredentialKind::ApiKey(key) => !key.is_empty(),
            CredentialKind::Empty => false,
        }
    }

    fn is_valid_at(&self, timestamp: Timestamp) -> bool {
        match &self.kind {
            CredentialKind::ServiceAccount { key, token } => {
                key.is_valid()
                    || token
                        .as_ref()
                        .is_some_and(|token| token.is_valid_at(timestamp))
            }
            CredentialKind::OAuth(token) => token.is_valid_at(timestamp),
            CredentialKind::IdToken { bearer, audience } => {
                !audience.is_empty() && bearer.is_valid_at(timestamp)
            }
            CredentialKind::SelfSignedJwt(bearer) => bearer.is_valid_at(timestamp),
            CredentialKind::ApiKey(key) => !key.is_empty(),
            CredentialKind::Empty => false,
        }
    }
}

/// CredentialFile represents the different types of Google credential files.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CredentialFile {
    /// Service account with private key.
    ServiceAccount(ServiceAccount),
    /// External account for workload identity federation.
    ExternalAccount(ExternalAccount),
    /// Impersonated service account.
    ImpersonatedServiceAccount(ImpersonatedServiceAccount),
    /// OAuth2 authorized user credentials.
    AuthorizedUser(OAuth2Credentials),
}

impl CredentialFile {
    /// Parse credential file from bytes.
    pub fn from_slice(v: &[u8]) -> Result<Self> {
        serde_json::from_slice(v).map_err(|_| Error::unexpected("failed to parse credential file"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_external_account_format_parse_text() {
        let format = external_account::Format::Text;
        let data = b"test-token";
        let result = format.parse(data).unwrap();
        assert_eq!("test-token", result);
    }

    #[test]
    fn test_external_account_format_parse_json() {
        let format = external_account::Format::Json {
            subject_token_field_name: "access_token".to_string(),
        };
        let data = br#"{"access_token": "test-token", "expires_in": 3600}"#;
        let result = format.parse(data).unwrap();
        assert_eq!("test-token", result);
    }

    #[test]
    fn test_external_account_format_parse_json_missing_field() {
        let format = external_account::Format::Json {
            subject_token_field_name: "access_token".to_string(),
        };
        let data = br#"{"wrong_field": "test-token"}"#;
        let result = format.parse(data);
        assert!(result.is_err());
    }

    #[test]
    fn test_external_account_source_explicit_format() {
        for source in [
            serde_json::json!({"file": "/path/to/token"}),
            serde_json::json!({"url": "http://localhost/token"}),
        ] {
            for (format, data) in [
                (serde_json::json!({"type": "text"}), "test-token"),
                (
                    serde_json::json!({"type": "json", "subject_token_field_name": "id_token"}),
                    r#"{"id_token":"test-token"}"#,
                ),
            ] {
                let mut source = source.clone();
                source["format"] = format;
                let source: external_account::Source = serde_json::from_value(source).unwrap();
                let format = match source {
                    external_account::Source::File(source) => source.format,
                    external_account::Source::Url(source) => source.format,
                    _ => panic!("expected file or URL source"),
                };
                assert_eq!(format.parse(data.as_bytes()).unwrap(), "test-token");
            }

            for invalid_format in [
                serde_json::Value::Null,
                serde_json::json!({"type": "unsupported"}),
                serde_json::json!({"type": "json"}),
            ] {
                let mut source = source.clone();
                source["format"] = invalid_format;
                assert!(serde_json::from_value::<external_account::Source>(source).is_err());
            }
        }
    }

    #[test]
    fn test_parse_service_account_impersonation_url() {
        let url = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/signer%40example.com:generateAccessToken";
        assert_eq!(
            parse_service_account_impersonation_url(url).unwrap(),
            "signer@example.com"
        );
    }

    #[test]
    fn test_token_is_valid() {
        let mut token = Token::new("test", None);
        assert!(token.is_valid());

        // Token with future expiration
        token.expires_at = Some(Timestamp::now() + Duration::from_secs(3600));
        assert!(token.is_valid());

        // Token that expires within 2 minutes
        token.expires_at = Some(Timestamp::now() + Duration::from_secs(30));
        assert!(!token.is_valid());
        assert!(token.is_valid_at(Timestamp::now() + Duration::from_secs(10)));

        // Expired token
        token.expires_at = Some(Timestamp::now() - Duration::from_secs(3600));
        assert!(!token.is_valid());
        assert!(!token.is_valid_at(Timestamp::now()));

        // Empty access token
        token.access_token = String::new();
        assert!(!token.is_valid());
    }

    #[test]
    fn test_credential_file_deserialize() {
        // Test service account
        let sa_json = r#"{
            "type": "service_account",
            "private_key": "test_key",
            "client_email": "test@example.com"
        }"#;
        let cred = CredentialFile::from_slice(sa_json.as_bytes()).unwrap();
        match cred {
            CredentialFile::ServiceAccount(sa) => {
                assert_eq!(sa.client_email(), "test@example.com");
            }
            _ => panic!("Expected ServiceAccount"),
        }

        // Test external account
        let ea_json = r#"{
            "type": "external_account",
            "audience": "test_audience",
            "subject_token_type": "test_type",
            "token_url": "https://example.com/token",
            "credential_source": {
                "file": "/path/to/file",
                "format": {
                    "type": "text"
                }
            }
        }"#;
        let cred = CredentialFile::from_slice(ea_json.as_bytes()).unwrap();
        assert!(matches!(cred, CredentialFile::ExternalAccount(_)));

        let aws_ea_json = r#"{
            "type": "external_account",
            "audience": "test_audience",
            "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request",
            "token_url": "https://example.com/token",
            "credential_source": {
                "environment_id": "aws1",
                "region_url": "http://169.254.169.254/latest/meta-data/placement/availability-zone",
                "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials",
                "regional_cred_verification_url": "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15",
                "imdsv2_session_token_url": "http://169.254.169.254/latest/api/token"
            }
        }"#;
        let cred = CredentialFile::from_slice(aws_ea_json.as_bytes()).unwrap();
        match cred {
            CredentialFile::ExternalAccount(external_account) => match external_account
                .credential_source
            {
                external_account::Source::Aws(source) => {
                    assert_eq!(source.environment_id, "aws1");
                    assert_eq!(
                        source.region_url.as_deref(),
                        Some("http://169.254.169.254/latest/meta-data/placement/availability-zone")
                    );
                    assert_eq!(
                        source.url.as_deref(),
                        Some("http://169.254.169.254/latest/meta-data/iam/security-credentials")
                    );
                    assert_eq!(
                        source.regional_cred_verification_url,
                        "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
                    );
                    assert_eq!(
                        source.imdsv2_session_token_url.as_deref(),
                        Some("http://169.254.169.254/latest/api/token")
                    );
                }
                _ => panic!("Expected Aws source"),
            },
            _ => panic!("Expected ExternalAccount"),
        }

        let exec_ea_json = r#"{
            "type": "external_account",
            "audience": "test_audience",
            "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
            "token_url": "https://example.com/token",
            "credential_source": {
                "executable": {
                    "command": "/usr/bin/fetch-token --flag",
                    "timeout_millis": 5000,
                    "output_file": "/tmp/token-cache.json"
                }
            }
        }"#;
        let cred = CredentialFile::from_slice(exec_ea_json.as_bytes()).unwrap();
        match cred {
            CredentialFile::ExternalAccount(external_account) => {
                match external_account.credential_source {
                    external_account::Source::Executable(source) => {
                        assert_eq!(source.executable.command, "/usr/bin/fetch-token --flag");
                        assert_eq!(source.executable.timeout_millis, Some(5000));
                        assert_eq!(
                            source.executable.output_file.as_deref(),
                            Some("/tmp/token-cache.json")
                        );
                    }
                    _ => panic!("Expected Executable source"),
                }
            }
            _ => panic!("Expected ExternalAccount"),
        }

        // Test authorized user
        let au_json = r#"{
            "type": "authorized_user",
            "client_id": "test_id",
            "client_secret": "test_secret",
            "refresh_token": "test_token"
        }"#;
        let cred = CredentialFile::from_slice(au_json.as_bytes()).unwrap();
        match cred {
            CredentialFile::AuthorizedUser(oauth2) => {
                assert_eq!(oauth2.client_id(), "test_id");
                assert_eq!(oauth2.client_secret(), "test_secret");
                assert_eq!(oauth2.refresh_token(), "test_token");
            }
            _ => panic!("Expected AuthorizedUser"),
        }
    }

    #[test]
    fn test_credential_is_valid() {
        let sa = ServiceAccount::new("test@example.com", "key");
        let now = Timestamp::now();
        let token = Token::new("test", Some(now + Duration::from_secs(3600)));
        let local = Credential::with_service_account(sa.clone());
        assert!(local.is_valid());
        assert!(local.has_service_account());
        assert!(!local.has_token());

        let incomplete = Credential::with_service_account(ServiceAccount::new("", "key"));
        assert!(!incomplete.is_valid());
        assert!(!incomplete.is_valid_at(now));

        let oauth = Credential::with_token(token.clone());
        assert!(oauth.is_valid());
        assert!(!oauth.has_service_account());
        assert!(oauth.has_token());
        assert!(oauth.has_valid_token());
        assert!(oauth.signer_email().is_none());
        assert_eq!(
            oauth.with_signer_email("signer@example.com").signer_email(),
            Some("signer@example.com")
        );

        let empty_oauth = Credential::with_token(Token::default());
        assert!(!empty_oauth.is_valid());
        assert!(!empty_oauth.has_valid_token());
        assert!(!Credential::default().is_valid());

        let mixed = Credential::with_service_account_and_token(sa.clone(), token);
        assert!(mixed.is_valid());
        assert!(mixed.has_service_account());
        assert!(mixed.has_valid_token());

        let expired = Token::new("test", Some(now - Duration::from_secs(3600)));
        let mixed = Credential::with_service_account_and_token(sa, expired);
        assert!(mixed.is_valid());
        assert!(!mixed.has_valid_token());
    }
}
