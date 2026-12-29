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
use std::fmt::{Debug, Formatter};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use form_urlencoded::Serializer;
use http::Method;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use log::{debug, error};
use reqsign_aws_v4::{
    Credential as AwsCredential, EnvCredentialProvider as AwsEnvCredentialProvider,
    RequestSigner as AwsRequestSigner,
};
use serde::{Deserialize, Serialize};

use crate::constants::IAM_SCOPE;
use crate::credential::{
    Credential, CredentialMetadata, ExternalAccount, Token, external_account,
    parse_service_account_impersonation_url,
};
use crate::service_account_impersonation::generate_access_token;
use reqsign_core::hash::base64_encode;
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, Error, ProvideCredential, Result, SignRequest};

/// The maximum impersonated token lifetime allowed, 1 hour.
const MAX_LIFETIME: Duration = Duration::from_secs(3600);
/// Default timeout declared by AIP-4117 for executable sources.
const DEFAULT_EXECUTABLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Gate required by AIP-4117 before executable sources may be used.
const GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES: &str = "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES";
const GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE: &str = "GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE";
const GOOGLE_EXTERNAL_ACCOUNT_TOKEN_TYPE: &str = "GOOGLE_EXTERNAL_ACCOUNT_TOKEN_TYPE";
const GOOGLE_EXTERNAL_ACCOUNT_IMPERSONATED_EMAIL: &str =
    "GOOGLE_EXTERNAL_ACCOUNT_IMPERSONATED_EMAIL";
const GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE: &str = "GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE";
const EXECUTABLE_RESPONSE_VERSION: u64 = 1;
const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const TOKEN_TYPE_SAML2: &str = "urn:ietf:params:oauth:token-type:saml2";
const TOKEN_TYPE_AWS4_REQUEST: &str = "urn:ietf:params:aws:token-type:aws4_request";
const AWS_REGION: &str = "AWS_REGION";
const AWS_DEFAULT_REGION: &str = "AWS_DEFAULT_REGION";
#[cfg(test)]
const AWS_ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
#[cfg(test)]
const AWS_SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";
#[cfg(test)]
const AWS_SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";
const AWS_EC2_METADATA_DISABLED: &str = "AWS_EC2_METADATA_DISABLED";
const AWS_IMDSV2_TOKEN_HEADER: &str = "x-aws-ec2-metadata-token";
const AWS_IMDSV2_TTL_HEADER: &str = "x-aws-ec2-metadata-token-ttl-seconds";
const AWS_IMDSV2_TTL_SECONDS: &str = "300";
/// STS token response.
#[derive(Deserialize)]
struct StsTokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct ExecutableResponse {
    version: u64,
    success: bool,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    saml_response: Option<String>,
    #[serde(default)]
    expiration_time: Option<i64>,
}

struct ExecutableSubjectToken {
    token: String,
    expires_at: Option<Timestamp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AwsMetadataCredentialResponse {
    #[serde(default)]
    access_key_id: String,
    #[serde(default)]
    secret_access_key: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    expiration: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Serialize)]
struct AwsSignedRequest {
    url: String,
    method: String,
    headers: Vec<AwsSignedHeader>,
    body: String,
}

#[derive(Serialize)]
struct AwsSignedHeader {
    key: String,
    value: String,
}

/// Google configuration for exchanging an external subject token.
#[derive(Clone)]
pub struct ExternalAccountConfig {
    audience: String,
    subject_token_type: String,
    token_url: String,
    service_account_impersonation_url: Option<String>,
    service_account_impersonation_lifetime: Option<Duration>,
    delegates: Option<Vec<String>>,
    workforce_pool_user_project: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

impl Debug for ExternalAccountConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAccountConfig")
            .finish_non_exhaustive()
    }
}

impl ExternalAccountConfig {
    /// Create the service-owned configuration for an external-account exchange.
    pub fn new(
        audience: impl Into<String>,
        subject_token_type: impl Into<String>,
        token_url: impl Into<String>,
    ) -> Self {
        Self {
            audience: audience.into(),
            subject_token_type: subject_token_type.into(),
            token_url: token_url.into(),
            service_account_impersonation_url: None,
            service_account_impersonation_lifetime: None,
            delegates: None,
            workforce_pool_user_project: None,
            client_id: None,
            client_secret: None,
        }
    }

    /// Configure service-account impersonation after the STS exchange.
    pub fn with_service_account_impersonation_url(mut self, url: impl Into<String>) -> Self {
        self.service_account_impersonation_url = Some(url.into());
        self
    }

    /// Configure the requested service-account impersonation token lifetime.
    pub fn with_service_account_impersonation_lifetime(mut self, lifetime: Duration) -> Self {
        self.service_account_impersonation_lifetime = Some(lifetime);
        self
    }

    fn from_external_account(external_account: &ExternalAccount) -> Self {
        Self {
            audience: external_account.audience.clone(),
            subject_token_type: external_account.subject_token_type.clone(),
            token_url: external_account.token_url.clone(),
            service_account_impersonation_url: external_account
                .service_account_impersonation_url
                .clone(),
            service_account_impersonation_lifetime: external_account
                .service_account_impersonation
                .as_ref()
                .and_then(|options| options.token_lifetime_seconds)
                .map(|seconds| Duration::from_secs(seconds as u64)),
            delegates: external_account.delegates.clone(),
            workforce_pool_user_project: external_account.workforce_pool_user_project.clone(),
            client_id: external_account.client_id.clone(),
            client_secret: external_account.client_secret.clone(),
        }
    }
}

#[derive(Clone)]
enum ExternalAccountSubjectTokenSource {
    CredentialSource(external_account::Source),
    Direct(LoadedSubjectToken),
}

#[derive(Clone)]
struct LoadedSubjectToken {
    token: String,
    expires_at: Option<Timestamp>,
}

impl LoadedSubjectToken {
    fn new(token: impl Into<String>, expires_at: Option<Timestamp>) -> Self {
        Self {
            token: token.into(),
            expires_at,
        }
    }

    fn validate(&self) -> Result<()> {
        if self.token.trim().is_empty() {
            return Err(Error::credential_invalid("subject token is empty"));
        }
        if self
            .expires_at
            .is_some_and(|expires_at| expires_at <= Timestamp::now())
        {
            return Err(Error::credential_invalid("subject token has expired"));
        }
        Ok(())
    }
}

/// Exchanges an external subject token for a Google access token.
#[derive(Clone)]
pub struct ExternalAccountCredentialProvider {
    config: ExternalAccountConfig,
    subject_token_source: ExternalAccountSubjectTokenSource,
    scope: Option<String>,
    metadata: CredentialMetadata,
}

impl Debug for ExternalAccountCredentialProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let subject_token_source = match &self.subject_token_source {
            ExternalAccountSubjectTokenSource::CredentialSource(_) => "credential_source",
            ExternalAccountSubjectTokenSource::Direct(_) => "direct",
        };
        f.debug_struct("ExternalAccountCredentialProvider")
            .field("config", &self.config)
            .field("subject_token_source", &subject_token_source)
            .field("scope", &self.scope)
            .finish()
    }
}

impl ExternalAccountCredentialProvider {
    pub(crate) fn new(external_account: ExternalAccount) -> Self {
        let config = ExternalAccountConfig::from_external_account(&external_account);
        Self {
            config,
            subject_token_source: ExternalAccountSubjectTokenSource::CredentialSource(
                external_account.credential_source,
            ),
            scope: None,
            metadata: external_account.metadata,
        }
    }

    /// Create a provider for one caller-bound subject token.
    pub fn from_subject_token(
        config: ExternalAccountConfig,
        subject_token: impl Into<String>,
    ) -> Self {
        Self {
            config,
            subject_token_source: ExternalAccountSubjectTokenSource::Direct(
                LoadedSubjectToken::new(subject_token, None),
            ),
            scope: None,
            metadata: CredentialMetadata::default(),
        }
    }

    /// Create a provider for a caller-bound subject token with absolute expiration.
    pub fn from_subject_token_and_expiration(
        config: ExternalAccountConfig,
        subject_token: impl Into<String>,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            config,
            subject_token_source: ExternalAccountSubjectTokenSource::Direct(
                LoadedSubjectToken::new(subject_token, Some(expires_at)),
            ),
            scope: None,
            metadata: CredentialMetadata::default(),
        }
    }

    /// Set the OAuth2 scope.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    fn resolve_scope(&self, ctx: &Context) -> String {
        self.scope
            .clone()
            .or_else(|| ctx.env_var(crate::constants::GOOGLE_SCOPE))
            .unwrap_or_else(|| crate::constants::DEFAULT_SCOPE.to_string())
    }

    /// Scope for the STS token exchange.
    ///
    /// When service account impersonation follows, the STS token is only used to call
    /// IAM Credentials and must carry `iam` (or `cloud-platform`). The caller's business
    /// scopes are requested later via `generateAccessToken`. Without impersonation, STS
    /// returns the final token and therefore uses the caller scope directly.
    fn resolve_sts_scope(&self, ctx: &Context) -> String {
        if self.config.service_account_impersonation_url.is_some() {
            IAM_SCOPE.to_string()
        } else {
            self.resolve_scope(ctx)
        }
    }

    #[cfg(test)]
    async fn load_oidc_token(&self, ctx: &Context) -> Result<String> {
        Ok(self.load_subject_token(ctx).await?.token)
    }

    async fn load_subject_token(&self, ctx: &Context) -> Result<LoadedSubjectToken> {
        let subject_token = match &self.subject_token_source {
            ExternalAccountSubjectTokenSource::Direct(subject_token) => subject_token.clone(),
            ExternalAccountSubjectTokenSource::CredentialSource(source) => {
                let token = match source {
                    external_account::Source::Aws(source) => {
                        self.load_aws_subject_token(ctx, source).await?
                    }
                    external_account::Source::File(source) => {
                        self.load_file_sourced_token(ctx, source).await?
                    }
                    external_account::Source::Url(source) => {
                        self.load_url_sourced_token(ctx, source).await?
                    }
                    external_account::Source::Executable(source) => {
                        self.load_executable_sourced_token(ctx, source).await?
                    }
                };
                LoadedSubjectToken::new(token, None)
            }
        };
        subject_token.validate()?;
        Ok(subject_token)
    }

    async fn load_file_sourced_token(
        &self,
        ctx: &Context,
        source: &external_account::FileSource,
    ) -> Result<String> {
        let file = resolve_template(ctx, &source.file)?;
        debug!("loading OIDC token from file: {}", file);

        let content = ctx.file_read(&file).await?;
        let token = source.format.parse(&content)?;
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err(reqsign_core::Error::credential_invalid(
                "OIDC token loaded from file is empty",
            ));
        }

        Ok(token)
    }

    async fn load_url_sourced_token(
        &self,
        ctx: &Context,
        source: &external_account::UrlSource,
    ) -> Result<String> {
        let url = resolve_template(ctx, &source.url)?;
        debug!("loading OIDC token from the configured URL");

        let mut req = http::Request::get(&url);

        // Add custom headers if any
        if let Some(headers) = &source.headers {
            for (key, value) in headers {
                let value = resolve_template(ctx, value)?;
                let mut value = http::HeaderValue::from_str(&value).map_err(|_| {
                    Error::config_invalid("invalid external account subject-token request header")
                })?;
                value.set_sensitive(true);
                req = req.header(key, value);
            }
        }

        let req = req.body(bytes::Bytes::new()).map_err(|_| {
            Error::unexpected("failed to build external account subject-token request")
        })?;
        let resp = ctx.http_send(req).await.map_err(|err| {
            Error::new(err.kind(), "external account subject-token request failed")
                .set_retryable(err.is_retryable())
        })?;

        if resp.status() != http::StatusCode::OK {
            let status = resp.status();
            error!("external account subject-token URL returned {status}");
            return Err(reqsign_core::Error::unexpected(
                "external account subject-token request failed",
            )
            .with_context(format!("http_status: {status}")));
        }

        let token = source.format.parse(resp.body())?;
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err(reqsign_core::Error::credential_invalid(
                "OIDC token loaded from URL is empty",
            ));
        }

        Ok(token)
    }

    fn resolved_subject_token_type(&self, ctx: &Context) -> Result<String> {
        resolve_template(ctx, &self.config.subject_token_type)
    }

    fn validate_aws_source(
        &self,
        ctx: &Context,
        source: &external_account::AwsSource,
    ) -> Result<ResolvedAwsSource> {
        if source.environment_id != "aws1" {
            return Err(reqsign_core::Error::config_invalid(format!(
                "unsupported AWS external_account environment_id: {}",
                source.environment_id
            )));
        }

        let region_url = source
            .region_url
            .as_deref()
            .map(|v| resolve_template(ctx, v))
            .transpose()?;
        let url = source
            .url
            .as_deref()
            .map(|v| resolve_template(ctx, v))
            .transpose()?;
        let regional_cred_verification_url =
            resolve_template(ctx, &source.regional_cred_verification_url)?;
        let imdsv2_session_token_url = source
            .imdsv2_session_token_url
            .as_deref()
            .map(|v| resolve_template(ctx, v))
            .transpose()?;

        for (field, value) in [
            ("credential_source.region_url", region_url.as_deref()),
            ("credential_source.url", url.as_deref()),
            (
                "credential_source.imdsv2_session_token_url",
                imdsv2_session_token_url.as_deref(),
            ),
        ] {
            if let Some(value) = value {
                validate_aws_metadata_url(field, value)?;
            }
        }

        Ok(ResolvedAwsSource {
            region_url,
            url,
            regional_cred_verification_url,
            imdsv2_session_token_url,
        })
    }

    async fn load_aws_subject_token(
        &self,
        ctx: &Context,
        source: &external_account::AwsSource,
    ) -> Result<String> {
        let subject_token_type = self.resolved_subject_token_type(ctx)?;
        if subject_token_type != TOKEN_TYPE_AWS4_REQUEST {
            return Err(reqsign_core::Error::config_invalid(format!(
                "AWS credential_source requires subject_token_type {TOKEN_TYPE_AWS4_REQUEST}, got {subject_token_type}"
            )));
        }

        let source = self.validate_aws_source(ctx, source)?;
        let metadata_token = self.load_aws_imdsv2_token_if_needed(ctx, &source).await?;
        let region = self
            .resolve_aws_region(ctx, &source, metadata_token.as_deref())
            .await?;
        let credential = self
            .resolve_aws_credential(ctx, &source, metadata_token.as_deref())
            .await?;
        self.build_aws_subject_token(ctx, &source, &region, credential)
            .await
    }

    async fn resolve_aws_region(
        &self,
        ctx: &Context,
        source: &ResolvedAwsSource,
        metadata_token: Option<&str>,
    ) -> Result<String> {
        if let Some(region) = ctx
            .env_var(AWS_REGION)
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                ctx.env_var(AWS_DEFAULT_REGION)
                    .filter(|v| !v.trim().is_empty())
            })
        {
            return Ok(region);
        }

        let region_url = source.region_url.as_deref().ok_or_else(|| {
            reqsign_core::Error::config_invalid(
                "credential_source.region_url is required when AWS region env vars are absent",
            )
        })?;
        let zone = fetch_aws_metadata_text(ctx, region_url, metadata_token).await?;
        availability_zone_to_region(zone.trim())
    }

    async fn resolve_aws_credential(
        &self,
        ctx: &Context,
        source: &ResolvedAwsSource,
        metadata_token: Option<&str>,
    ) -> Result<AwsCredential> {
        if let Some(credential) = AwsEnvCredentialProvider::new()
            .provide_credential(ctx)
            .await?
        {
            return Ok(credential);
        }

        let credentials_url = source.url.as_deref().ok_or_else(|| {
            reqsign_core::Error::config_invalid(
                "credential_source.url is required when AWS credential env vars are absent",
            )
        })?;
        let role_name = fetch_aws_metadata_text(ctx, credentials_url, metadata_token).await?;
        let role_name = role_name.trim();
        if role_name.is_empty() {
            return Err(reqsign_core::Error::credential_invalid(
                "AWS metadata credentials role name is empty",
            ));
        }

        let credentials_url = format!("{}/{}", credentials_url.trim_end_matches('/'), role_name);
        let content = fetch_aws_metadata_text(ctx, &credentials_url, metadata_token).await?;
        let response: AwsMetadataCredentialResponse = serde_json::from_str(content.trim())
            .map_err(|_| Error::unexpected("failed to parse AWS metadata credentials response"))?;

        if response
            .code
            .as_deref()
            .is_some_and(|code| code != "Success")
        {
            return Err(Error::credential_invalid(
                "AWS metadata credential request was rejected",
            ));
        }
        if response.access_key_id.is_empty() || response.secret_access_key.is_empty() {
            return Err(reqsign_core::Error::credential_invalid(
                "AWS metadata credentials response is missing access key id or secret access key",
            ));
        }

        Ok(AwsCredential {
            access_key_id: response.access_key_id,
            secret_access_key: response.secret_access_key,
            session_token: response.token.filter(|v| !v.trim().is_empty()),
            expires_in: response
                .expiration
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| {
                    v.parse().map_err(|e| {
                        reqsign_core::Error::unexpected(
                            "failed to parse AWS metadata credential expiration",
                        )
                        .with_source(e)
                    })
                })
                .transpose()?,
        })
    }

    async fn load_aws_imdsv2_token_if_needed(
        &self,
        ctx: &Context,
        source: &ResolvedAwsSource,
    ) -> Result<Option<String>> {
        let needs_metadata_region = ctx
            .env_var(AWS_REGION)
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                ctx.env_var(AWS_DEFAULT_REGION)
                    .filter(|v| !v.trim().is_empty())
            })
            .is_none()
            && source.region_url.is_some();
        let needs_metadata_cred = AwsEnvCredentialProvider::new()
            .provide_credential(ctx)
            .await?
            .is_none()
            && source.url.is_some();

        let Some(token_url) = source.imdsv2_session_token_url.as_deref() else {
            return Ok(None);
        };
        if !needs_metadata_region && !needs_metadata_cred {
            return Ok(None);
        }
        if ctx
            .env_var(AWS_EC2_METADATA_DISABLED)
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            return Err(reqsign_core::Error::config_invalid(
                "AWS metadata access is disabled by AWS_EC2_METADATA_DISABLED",
            ));
        }
        let req = http::Request::builder()
            .method(Method::PUT)
            .uri(token_url)
            .header(CONTENT_LENGTH, "0")
            .header(AWS_IMDSV2_TTL_HEADER, AWS_IMDSV2_TTL_SECONDS)
            .body(Vec::<u8>::new().into())
            .map_err(|e| {
                reqsign_core::Error::unexpected("failed to build AWS IMDSv2 token request")
                    .with_source(e)
            })?;
        let resp = ctx.http_send_as_string(req).await.map_err(|err| {
            Error::new(err.kind(), "AWS IMDSv2 session token request failed")
                .set_retryable(err.is_retryable())
        })?;
        if resp.status() != http::StatusCode::OK {
            return Err(
                Error::unexpected("failed to fetch AWS IMDSv2 session token")
                    .with_context(format!("http_status: {}", resp.status().as_u16())),
            );
        }
        let token = resp.into_body();
        if token.trim().is_empty() {
            return Err(reqsign_core::Error::credential_invalid(
                "AWS IMDSv2 session token is empty",
            ));
        }
        Ok(Some(token))
    }

    async fn build_aws_subject_token(
        &self,
        ctx: &Context,
        source: &ResolvedAwsSource,
        region: &str,
        credential: AwsCredential,
    ) -> Result<String> {
        let audience = resolve_template(ctx, &self.config.audience)?;
        let verification_url = source
            .regional_cred_verification_url
            .replace("{region}", region);

        let req = http::Request::builder()
            .method(Method::POST)
            .uri(&verification_url)
            .header("x-goog-cloud-target-resource", audience)
            .body(())
            .map_err(|e| {
                reqsign_core::Error::unexpected("failed to build AWS subject token request")
                    .with_source(e)
            })?;
        let (mut parts, _body) = req.into_parts();
        AwsRequestSigner::new("sts", region)
            .sign_request(ctx, &mut parts, Some(&credential), None)
            .await?;

        let mut headers = parts
            .headers
            .iter()
            .map(|(key, value)| {
                Ok(AwsSignedHeader {
                    key: aws_subject_header_name(key.as_str()),
                    value: value
                        .to_str()
                        .map_err(|e| {
                            reqsign_core::Error::unexpected("AWS signed header is not valid UTF-8")
                                .with_source(e)
                        })?
                        .to_string(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        headers.sort_by(|a, b| a.key.cmp(&b.key));

        serde_json::to_string(&AwsSignedRequest {
            url: parts.uri.to_string(),
            method: parts.method.as_str().to_string(),
            headers,
            body: String::new(),
        })
        .map_err(|e| {
            reqsign_core::Error::unexpected("failed to serialize AWS subject token").with_source(e)
        })
    }

    fn build_executable_env(
        &self,
        ctx: &Context,
        output_file: Option<&str>,
    ) -> Result<BTreeMap<String, String>> {
        let mut envs = BTreeMap::new();
        envs.insert(
            GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE.to_string(),
            resolve_template(ctx, &self.config.audience)?,
        );
        envs.insert(
            GOOGLE_EXTERNAL_ACCOUNT_TOKEN_TYPE.to_string(),
            self.resolved_subject_token_type(ctx)?,
        );

        if let Some(url) = &self.config.service_account_impersonation_url {
            let url = resolve_template(ctx, url)?;
            let email = parse_service_account_impersonation_url(&url)?;
            envs.insert(
                GOOGLE_EXTERNAL_ACCOUNT_IMPERSONATED_EMAIL.to_string(),
                email,
            );
        }

        if let Some(path) = output_file {
            envs.insert(
                GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE.to_string(),
                path.to_string(),
            );
        }

        Ok(envs)
    }

    fn validate_executable_usage(
        &self,
        ctx: &Context,
        source: &external_account::ExecutableSource,
    ) -> Result<(String, Duration, Option<String>)> {
        if ctx
            .env_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES)
            .as_deref()
            != Some("1")
        {
            return Err(reqsign_core::Error::config_invalid(
                "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES must be set to 1 to use executable-sourced external accounts",
            ));
        }

        let command = resolve_template(ctx, &source.executable.command)?;
        let command = command.trim().to_string();
        if command.is_empty() {
            return Err(reqsign_core::Error::config_invalid(
                "credential_source.executable.command must not be empty",
            ));
        }

        let timeout = match source.executable.timeout_millis {
            Some(0) => {
                return Err(reqsign_core::Error::config_invalid(
                    "credential_source.executable.timeout_millis must be positive",
                ));
            }
            Some(v) => Duration::from_millis(v),
            None => DEFAULT_EXECUTABLE_TIMEOUT,
        };

        let output_file = source
            .executable
            .output_file
            .as_deref()
            .map(|v| resolve_template(ctx, v))
            .transpose()?;

        Ok((command, timeout, output_file))
    }

    fn parse_executable_response(
        &self,
        ctx: &Context,
        body: &[u8],
        require_expiration: bool,
        require_unexpired: bool,
    ) -> Result<ExecutableSubjectToken> {
        let response: ExecutableResponse = serde_json::from_slice(body)
            .map_err(|_| Error::unexpected("failed to parse executable response"))?;

        if response.version != EXECUTABLE_RESPONSE_VERSION {
            return Err(reqsign_core::Error::credential_invalid(format!(
                "unsupported executable response version: {}",
                response.version
            )));
        }

        if !response.success {
            return Err(Error::credential_invalid(
                "executable credential source reported failure",
            ));
        }

        let token_type = response.token_type.as_deref().ok_or_else(|| {
            reqsign_core::Error::credential_invalid(
                "successful executable response missing token_type",
            )
        })?;
        if !matches!(
            token_type,
            TOKEN_TYPE_JWT | TOKEN_TYPE_ID_TOKEN | TOKEN_TYPE_SAML2
        ) {
            return Err(Error::credential_invalid(
                "unsupported executable response token_type",
            ));
        }

        let expected = self.resolved_subject_token_type(ctx)?;
        if token_type != expected {
            return Err(Error::credential_invalid(
                "executable response token_type does not match configured subject_token_type",
            ));
        }

        let token = if token_type == TOKEN_TYPE_SAML2 {
            response.saml_response.as_deref().ok_or_else(|| {
                reqsign_core::Error::credential_invalid(
                    "successful SAML executable response missing saml_response",
                )
            })?
        } else {
            response.id_token.as_deref().ok_or_else(|| {
                reqsign_core::Error::credential_invalid(
                    "successful executable response missing id_token",
                )
            })?
        };
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err(reqsign_core::Error::credential_invalid(
                "executable response subject token is empty",
            ));
        }

        let expires_at = response
            .expiration_time
            .map(Timestamp::from_second)
            .transpose()?;

        if require_expiration && expires_at.is_none() {
            return Err(reqsign_core::Error::credential_invalid(
                "executable response missing expiration_time required by output_file",
            ));
        }

        if let Some(expires_at) = expires_at {
            if require_unexpired && Timestamp::now() >= expires_at {
                return Err(reqsign_core::Error::credential_invalid(
                    "executable response is expired",
                ));
            }
        }

        Ok(ExecutableSubjectToken { token, expires_at })
    }

    async fn load_executable_sourced_token(
        &self,
        ctx: &Context,
        source: &external_account::ExecutableSource,
    ) -> Result<String> {
        let (command, timeout, output_file) = self.validate_executable_usage(ctx, source)?;

        if let Some(path) = output_file.as_deref() {
            if let Ok(content) = ctx.file_read(path).await {
                debug!("loading executable credential response from output file: {path}");
                let subject = self.parse_executable_response(ctx, &content, true, false)?;
                if subject
                    .expires_at
                    .is_some_and(|expires_at| Timestamp::now() < expires_at)
                {
                    return Ok(subject.token);
                }
            }
        }

        let envs = self.build_executable_env(ctx, output_file.as_deref())?;
        debug!(
            "executing external account credential command with declared timeout {:?}",
            timeout
        );
        let output = execute_command_with_env(ctx, &command, &envs, timeout).await?;
        let parsed =
            self.parse_executable_response(ctx, &output.stdout, output_file.is_some(), true);
        let subject = match parsed {
            result if output.success() => result?,
            Err(err) if err.kind() == reqsign_core::ErrorKind::CredentialInvalid => {
                return Err(err);
            }
            _ => {
                return Err(Error::credential_invalid(format!(
                    "executable credential source failed with exit status {}",
                    output.status,
                )));
            }
        };
        Ok(subject.token)
    }

    async fn exchange_sts_token(&self, ctx: &Context) -> Result<Token> {
        let audience = resolve_template(ctx, &self.config.audience)?;
        let workforce_user_project = self
            .config
            .workforce_pool_user_project
            .as_deref()
            .filter(|project| !project.is_empty());
        if workforce_user_project.is_some() && !is_workforce_pool_audience(&audience) {
            return Err(Error::config_invalid(
                "workforce_pool_user_project requires a workforce pool audience",
            ));
        }

        let subject_token = self.load_subject_token(ctx).await?;
        debug!("exchanging external subject token for STS access token");

        let scope = self.resolve_sts_scope(ctx);
        let token_url = resolve_template(ctx, &self.config.token_url)?;
        let subject_token_type = resolve_template(ctx, &self.config.subject_token_type)?;
        let client_id = self.config.client_id.as_deref().filter(|id| !id.is_empty());
        // Client authentication already identifies the user project to STS.
        let options = workforce_user_project
            .filter(|_| client_id.is_none())
            .map(|project| {
                (
                    "options",
                    serde_json::json!({"userProject": project}).to_string(),
                )
            });

        let body = Serializer::new(String::new())
            .append_pair(
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            )
            .append_pair(
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            )
            .append_pair("audience", &audience)
            .append_pair("scope", &scope)
            .append_pair("subject_token", &subject_token.token)
            .append_pair("subject_token_type", &subject_token_type)
            .extend_pairs(options)
            .finish();

        let mut req = http::Request::builder()
            .method(http::Method::POST)
            .uri(token_url)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(client_id) = client_id {
            let client_secret = self.config.client_secret.as_deref().unwrap_or_default();
            let encoded = base64_encode(format!("{client_id}:{client_secret}").as_bytes());
            let mut authorization = http::HeaderValue::from_str(&format!("Basic {encoded}"))
                .map_err(|_| {
                    Error::config_invalid("invalid Google STS client authentication header")
                })?;
            authorization.set_sensitive(true);
            req = req.header(AUTHORIZATION, authorization);
        }
        let req = req.body(body.into_bytes().into()).map_err(|e| {
            reqsign_core::Error::unexpected("failed to build HTTP request").with_source(e)
        })?;

        let resp = ctx.http_send(req).await.map_err(|err| {
            Error::new(err.kind(), "Google STS token exchange request failed")
                .set_retryable(err.is_retryable())
        })?;

        if resp.status() != http::StatusCode::OK {
            let status = resp.status();
            error!("Google STS token exchange returned {status}");
            return Err(
                reqsign_core::Error::unexpected("Google STS token exchange failed")
                    .with_context(format!("http_status: {status}")),
            );
        }

        let token_resp: StsTokenResponse = serde_json::from_slice(resp.body())
            .map_err(|_| Error::unexpected("failed to parse STS response"))?;

        let expires_at = sts_expiration(token_resp.expires_in, Timestamp::now())?;

        Ok(Token::new(token_resp.access_token, expires_at))
    }

    async fn impersonate_service_account(
        &self,
        ctx: &Context,
        access_token: &str,
    ) -> Result<Option<Token>> {
        let Some(url) = &self.config.service_account_impersonation_url else {
            return Ok(None);
        };

        debug!("impersonating service account");

        let scope = self.resolve_scope(ctx);
        let lifetime = self
            .config
            .service_account_impersonation_lifetime
            .unwrap_or(MAX_LIFETIME);

        let lifetime = if lifetime.is_zero() {
            return Err(reqsign_core::Error::config_invalid(
                "service_account_impersonation.token_lifetime_seconds must be positive",
            ));
        } else {
            lifetime.min(MAX_LIFETIME)
        };

        // Split only at the IAM boundary; STS accepts the configured scope string directly.
        let scopes = scope
            .split_ascii_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        generate_access_token(
            ctx,
            url,
            access_token,
            &scopes,
            self.config.delegates.as_deref(),
            Some(lifetime),
        )
        .await
        .map(Some)
    }
}
impl ProvideCredential for ExternalAccountCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let signer_email = self
            .config
            .service_account_impersonation_url
            .as_deref()
            .and_then(|url| parse_service_account_impersonation_url(url).ok());

        let sts_token = self.exchange_sts_token(ctx).await?;

        // Try to impersonate service account if configured
        let final_token = if let Some(token) = self
            .impersonate_service_account(ctx, sts_token.access_token())
            .await?
        {
            token
        } else {
            sts_token
        };

        let credential = Credential::with_token(final_token).with_metadata(self.metadata.clone());
        Ok(Some(match signer_email {
            Some(signer_email) => credential.with_signer_email(signer_email),
            None => credential,
        }))
    }
}

fn is_workforce_pool_audience(audience: &str) -> bool {
    let Some((location, rest)) = audience
        .strip_prefix("//iam.googleapis.com/locations/")
        .and_then(|path| path.split_once("/workforcePools/"))
    else {
        return false;
    };
    let Some((pool, provider)) = rest.split_once("/providers/") else {
        return false;
    };
    [location, pool, provider]
        .into_iter()
        .all(|segment| !segment.is_empty() && !segment.contains('/'))
}

fn resolve_template(ctx: &Context, input: &str) -> Result<String> {
    // Google external account credentials commonly contain `${VAR}` placeholders that must be
    // substituted using process environment variables (e.g. GitHub Actions OIDC).
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    loop {
        let Some(start) = rest.find("${") else {
            out.push_str(rest);
            return Ok(out);
        };

        out.push_str(&rest[..start]);
        rest = &rest[start + 2..];

        let Some(end) = rest.find('}') else {
            return Err(reqsign_core::Error::config_invalid(format!(
                "invalid template syntax in value: {input}"
            )));
        };

        let var = &rest[..end];
        rest = &rest[end + 1..];

        if var.is_empty() {
            return Err(reqsign_core::Error::config_invalid(format!(
                "empty template variable in value: {input}"
            )));
        }

        let value = ctx.env_var(var).filter(|v| !v.is_empty()).ok_or_else(|| {
            reqsign_core::Error::config_invalid(format!(
                "missing environment variable {var} required by template: {input}"
            ))
        })?;
        out.push_str(&value);
    }
}

struct ResolvedAwsSource {
    region_url: Option<String>,
    url: Option<String>,
    regional_cred_verification_url: String,
    imdsv2_session_token_url: Option<String>,
}

fn validate_aws_metadata_url(field: &str, value: &str) -> Result<()> {
    let uri: http::Uri = value.parse().map_err(|e| {
        reqsign_core::Error::config_invalid(format!("{field} is not a valid URI")).with_source(e)
    })?;
    let host = uri.host().ok_or_else(|| {
        reqsign_core::Error::config_invalid(format!("{field} is missing a host: {value}"))
    })?;
    if !matches!(host, "169.254.169.254" | "fd00:ec2::254") {
        return Err(reqsign_core::Error::config_invalid(format!(
            "{field} host must be 169.254.169.254 or fd00:ec2::254, got {host}"
        )));
    }
    Ok(())
}

fn availability_zone_to_region(zone: &str) -> Result<String> {
    let mut chars = zone.chars();
    let last = chars
        .next_back()
        .ok_or_else(|| reqsign_core::Error::credential_invalid("AWS availability zone is empty"))?;
    if !last.is_ascii_alphabetic() {
        return Err(reqsign_core::Error::credential_invalid(format!(
            "AWS availability zone must end with an alphabetic suffix, got {zone}"
        )));
    }
    let region = chars.as_str();
    if region.is_empty() {
        return Err(reqsign_core::Error::credential_invalid(format!(
            "failed to derive AWS region from availability zone {zone}"
        )));
    }
    Ok(region.to_string())
}

async fn fetch_aws_metadata_text(
    ctx: &Context,
    url: &str,
    session_token: Option<&str>,
) -> Result<String> {
    let mut req = http::Request::builder().method(Method::GET).uri(url);
    if let Some(token) = session_token {
        let mut value = http::HeaderValue::from_str(token)
            .map_err(|_| Error::credential_invalid("invalid AWS IMDSv2 session token"))?;
        value.set_sensitive(true);
        req = req.header(AWS_IMDSV2_TOKEN_HEADER, value);
    }
    let req = req.body(Vec::<u8>::new().into()).map_err(|e| {
        reqsign_core::Error::unexpected("failed to build AWS metadata request").with_source(e)
    })?;
    let resp = ctx.http_send_as_string(req).await.map_err(|err| {
        Error::new(err.kind(), "AWS metadata request failed").set_retryable(err.is_retryable())
    })?;
    if resp.status() != http::StatusCode::OK {
        return Err(Error::unexpected("AWS metadata request failed")
            .with_context(format!("http_status: {}", resp.status().as_u16())));
    }
    Ok(resp.into_body())
}

fn aws_subject_header_name(name: &str) -> String {
    if name.eq_ignore_ascii_case("authorization") {
        "Authorization".to_string()
    } else {
        name.to_string()
    }
}

async fn execute_command_with_env(
    ctx: &Context,
    command: &str,
    envs: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<reqsign_core::CommandOutput> {
    #[cfg(windows)]
    let (program, flag, script) = {
        let mut script = String::new();
        for (k, v) in envs {
            script.push_str("set \"");
            script.push_str(k);
            script.push('=');
            script.push_str(&quote_for_cmd_set(v));
            script.push_str("\" && ");
        }
        script.push_str(command);

        ("cmd", "/C", script)
    };

    #[cfg(not(windows))]
    let (program, flag, script) = {
        let mut script = String::new();
        for (k, v) in envs {
            script.push_str(k);
            script.push('=');
            script.push_str(&quote_for_sh(v));
            script.push(' ');
        }
        script.push_str("exec ");
        script.push_str(command);

        ("sh", "-c", script)
    };

    let args = [flag, script.as_str()];
    let mut execution = pin!(ctx.command_execute(program, &args));
    let mut timer = pin!(ctx.sleep(timeout));
    poll_fn(|cx| {
        if let Poll::Ready(result) = execution.as_mut().poll(cx) {
            return Poll::Ready(result.map_err(|err| {
                Error::new(
                    err.kind(),
                    "could not execute external account credential command",
                )
                .set_retryable(err.is_retryable())
            }));
        }
        match timer.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Err(Error::credential_invalid(format!(
                "executable credential source timed out after {}ms",
                timeout.as_millis()
            )))),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

fn sts_expiration(expires_in: Option<u64>, started_at: Timestamp) -> Result<Option<Timestamp>> {
    expires_in
        .map(|expires_in| {
            started_at
                .checked_add(Duration::from_secs(expires_in))
                .ok_or_else(|| Error::unexpected("OAuth token expiration is invalid"))
        })
        .transpose()
}

#[cfg(windows)]
fn quote_for_cmd_set(value: &str) -> String {
    value.replace('^', "^^").replace('"', "^\"")
}

#[cfg(not(windows))]
fn quote_for_sh(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::header::{AUTHORIZATION, CONTENT_TYPE};
    use reqsign_core::{CommandExecute, CommandOutput, Env, FileRead, HttpSend};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Default)]
    struct MockEnv {
        vars: HashMap<String, String>,
    }

    impl MockEnv {
        fn with_var(mut self, k: &str, v: &str) -> Self {
            self.vars.insert(k.to_string(), v.to_string());
            self
        }
    }

    impl Env for MockEnv {
        fn var(&self, key: &str) -> Option<String> {
            self.vars.get(key).cloned()
        }

        fn vars(&self) -> HashMap<String, String> {
            self.vars.clone()
        }

        fn home_dir(&self) -> Option<PathBuf> {
            None
        }
    }

    #[derive(Debug, Default)]
    struct MockFileRead {
        files: HashMap<String, Vec<u8>>,
    }

    impl MockFileRead {
        fn with_file(mut self, path: &str, content: impl Into<Vec<u8>>) -> Self {
            self.files.insert(path.to_string(), content.into());
            self
        }
    }
    impl FileRead for MockFileRead {
        async fn file_read(&self, path: &str) -> Result<Vec<u8>> {
            self.files.get(path).cloned().ok_or_else(|| {
                reqsign_core::Error::config_invalid(format!("file not found: {path}"))
            })
        }
    }

    #[derive(Debug, Default)]
    struct RecordedCommand {
        program: Option<String>,
        args: Vec<String>,
    }

    #[derive(Clone, Debug)]
    struct MockCommandExecute {
        recorded: Arc<Mutex<RecordedCommand>>,
        output: CommandOutput,
    }

    impl MockCommandExecute {
        fn success(stdout: impl Into<Vec<u8>>) -> Self {
            Self {
                recorded: Arc::new(Mutex::new(RecordedCommand::default())),
                output: CommandOutput {
                    status: 0,
                    stdout: stdout.into(),
                    stderr: Vec::new(),
                },
            }
        }

        fn failure(stderr: impl Into<Vec<u8>>) -> Self {
            Self {
                recorded: Arc::new(Mutex::new(RecordedCommand::default())),
                output: CommandOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: stderr.into(),
                },
            }
        }

        fn with_status(
            status: i32,
            stdout: impl Into<Vec<u8>>,
            stderr: impl Into<Vec<u8>>,
        ) -> Self {
            Self {
                recorded: Arc::new(Mutex::new(RecordedCommand::default())),
                output: CommandOutput {
                    status,
                    stdout: stdout.into(),
                    stderr: stderr.into(),
                },
            }
        }
    }

    impl CommandExecute for MockCommandExecute {
        async fn command_execute(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            let mut recorded = self.recorded.lock().expect("lock must succeed");
            recorded.program = Some(program.to_string());
            recorded.args = args.iter().map(|v| (*v).to_string()).collect();
            Ok(self.output.clone())
        }
    }

    #[derive(Debug)]
    struct CaptureStsHttpSend {
        expected_url: String,
        expected_scope: String,
        expected_subject_token: String,
        expected_audience: String,
        expected_subject_token_type: String,
        access_token: String,
        expires_in: u64,
    }
    impl HttpSend for CaptureStsHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.uri().to_string(), self.expected_url);
            assert_eq!(
                req.headers()
                    .get(CONTENT_TYPE)
                    .expect("content-type must exist")
                    .to_str()
                    .expect("content-type must be valid string"),
                "application/x-www-form-urlencoded"
            );

            let pairs: HashMap<String, String> = form_urlencoded::parse(req.body().as_ref())
                .into_owned()
                .collect();
            assert_eq!(
                pairs.get("grant_type").map(String::as_str),
                Some("urn:ietf:params:oauth:grant-type:token-exchange")
            );
            assert_eq!(
                pairs.get("requested_token_type").map(String::as_str),
                Some("urn:ietf:params:oauth:token-type:access_token")
            );
            assert_eq!(
                pairs.get("audience").map(String::as_str),
                Some(self.expected_audience.as_str())
            );
            assert_eq!(
                pairs.get("scope").map(String::as_str),
                Some(self.expected_scope.as_str())
            );
            assert_eq!(
                pairs.get("subject_token").map(String::as_str),
                Some(self.expected_subject_token.as_str())
            );
            assert_eq!(
                pairs.get("subject_token_type").map(String::as_str),
                Some(self.expected_subject_token_type.as_str())
            );

            let body = serde_json::json!({
                "access_token": &self.access_token,
                "expires_in": self.expires_in
            });
            Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .body(serde_json::to_vec(&body).expect("json must encode").into())
                .expect("response must build"))
        }
    }

    #[derive(Debug)]
    struct PanicHttpSend;

    impl HttpSend for PanicHttpSend {
        async fn http_send(&self, _req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            panic!("expired subject token must be rejected before HTTP")
        }
    }

    #[derive(Debug)]
    struct EchoErrorHttpSend {
        response_body: String,
    }

    impl HttpSend for EchoErrorHttpSend {
        async fn http_send(&self, _req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            Ok(http::Response::builder()
                .status(http::StatusCode::BAD_REQUEST)
                .body(Bytes::from(self.response_body.clone()))
                .expect("response must build"))
        }
    }

    /// Captures STS and IAM Credentials scopes used during WIF + impersonation.
    #[derive(Clone, Debug, Default)]
    struct CaptureStsAndImpersonateHttpSend {
        sts_scope: Arc<Mutex<Option<String>>>,
        impersonation_scopes: Arc<Mutex<Option<Vec<String>>>>,
    }

    impl HttpSend for CaptureStsAndImpersonateHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            assert_eq!(req.method(), http::Method::POST);
            let url = req.uri().to_string();

            if url == "https://sts.googleapis.com/v1/token" {
                let pairs: HashMap<String, String> = form_urlencoded::parse(req.body().as_ref())
                    .into_owned()
                    .collect();
                *self.sts_scope.lock().expect("lock") = pairs.get("scope").cloned();
                let body = serde_json::json!({
                    "access_token": "sts-token",
                    "expires_in": 3600
                });
                return Ok(http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(serde_json::to_vec(&body).expect("json must encode").into())
                    .expect("response must build"));
            }

            if url.contains("generateAccessToken") {
                assert_eq!(
                    req.headers()
                        .get(AUTHORIZATION)
                        .expect("authorization must exist")
                        .to_str()
                        .expect("authorization must be valid string"),
                    "Bearer sts-token"
                );
                let body: serde_json::Value =
                    serde_json::from_slice(req.body()).expect("impersonation body must be json");
                let scopes = body
                    .get("scope")
                    .and_then(|v| v.as_array())
                    .expect("scope array")
                    .iter()
                    .map(|v| v.as_str().expect("scope string").to_string())
                    .collect::<Vec<_>>();
                *self.impersonation_scopes.lock().expect("lock") = Some(scopes);

                let resp = serde_json::json!({
                    "accessToken": "impersonated-token",
                    "expireTime": "2099-01-01T00:00:00Z"
                });
                return Ok(http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(serde_json::to_vec(&resp).expect("json must encode").into())
                    .expect("response must build"));
            }

            panic!("unexpected URL: {url}");
        }
    }

    #[derive(Debug)]
    struct UrlThenStsHttpSend {
        expected_get_url: String,
        expected_get_auth: String,
        expected_post_url: String,
        expected_subject_token: String,
    }
    impl HttpSend for UrlThenStsHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            match *req.method() {
                http::Method::GET => {
                    assert_eq!(req.uri().to_string(), self.expected_get_url);
                    assert_eq!(
                        req.headers()
                            .get(AUTHORIZATION)
                            .expect("authorization must exist")
                            .to_str()
                            .expect("authorization must be valid string"),
                        self.expected_get_auth
                    );
                    Ok(http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(b"test-oidc-token".as_slice().into())
                        .expect("response must build"))
                }
                http::Method::POST => {
                    assert_eq!(req.uri().to_string(), self.expected_post_url);
                    let pairs: HashMap<String, String> =
                        form_urlencoded::parse(req.body().as_ref())
                            .into_owned()
                            .collect();
                    assert_eq!(
                        pairs.get("subject_token").map(String::as_str),
                        Some(self.expected_subject_token.as_str())
                    );
                    Ok(http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(
                            br#"{"access_token":"final-token","expires_in":3600}"#
                                .as_slice()
                                .into(),
                        )
                        .expect("response must build"))
                }
                _ => unreachable!("unexpected method"),
            }
        }
    }

    #[derive(Clone, Debug)]
    struct AwsMetadataHttpSend {
        imdsv2_session_token_url: String,
        region_url: String,
        credentials_url: String,
        session_token: String,
        region_response: String,
        role_name: String,
    }

    impl HttpSend for AwsMetadataHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            let uri = req.uri().to_string();
            match (req.method().clone(), uri.as_str()) {
                (Method::PUT, url) if url == self.imdsv2_session_token_url => {
                    Ok(http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(self.session_token.clone().into_bytes().into())
                        .expect("response must build"))
                }
                (Method::GET, url) if url == self.region_url => {
                    assert_eq!(
                        req.headers()
                            .get(AWS_IMDSV2_TOKEN_HEADER)
                            .expect("imdsv2 token header must exist")
                            .to_str()
                            .expect("imdsv2 token header must be valid"),
                        self.session_token
                    );
                    Ok(http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(self.region_response.clone().into_bytes().into())
                        .expect("response must build"))
                }
                (Method::GET, url) if url == self.credentials_url => {
                    assert_eq!(
                        req.headers()
                            .get(AWS_IMDSV2_TOKEN_HEADER)
                            .expect("imdsv2 token header must exist")
                            .to_str()
                            .expect("imdsv2 token header must be valid"),
                        self.session_token
                    );
                    Ok(http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(self.role_name.clone().into_bytes().into())
                        .expect("response must build"))
                }
                (Method::GET, url)
                    if url == format!("{}/{}", self.credentials_url, self.role_name) =>
                {
                    assert_eq!(
                        req.headers()
                            .get(AWS_IMDSV2_TOKEN_HEADER)
                            .expect("imdsv2 token header must exist")
                            .to_str()
                            .expect("imdsv2 token header must be valid"),
                        self.session_token
                    );
                    let body = serde_json::json!({
                        "AccessKeyId": "metadata-access-key",
                        "SecretAccessKey": "metadata-secret-key",
                        "Token": "metadata-session-token"
                    });
                    Ok(http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(serde_json::to_vec(&body).expect("json must encode").into())
                        .expect("response must build"))
                }
                _ => panic!("unexpected AWS metadata request: {} {}", req.method(), uri),
            }
        }
    }

    #[test]
    fn test_resolve_template() {
        let ctx = crate::test_context().with_env(MockEnv::default().with_var("FOO", "bar"));
        assert_eq!(resolve_template(&ctx, "a${FOO}c").unwrap(), "abarc");
    }

    #[tokio::test]
    async fn test_external_account_file_source_uses_form_encoded_sts() -> Result<()> {
        let external_account = ExternalAccount {
            audience: "aud".to_string(),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
            token_url: "https://sts.googleapis.com/v1/token".to_string(),
            credential_source: external_account::Source::File(external_account::FileSource {
                file: "/var/run/token".to_string(),
                format: external_account::Format::Text,
            }),
            service_account_impersonation_url: None,
            service_account_impersonation: None,
            delegates: None,
            workforce_pool_user_project: None,
            client_id: None,
            client_secret: None,
            metadata: CredentialMetadata::default(),
        };

        let http = CaptureStsHttpSend {
            expected_url: "https://sts.googleapis.com/v1/token".to_string(),
            expected_scope: "scope-a".to_string(),
            expected_subject_token: "test-oidc".to_string(),
            expected_audience: "aud".to_string(),
            expected_subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
            access_token: "access-token".to_string(),
            expires_in: 3600,
        };
        let fs = MockFileRead::default().with_file("/var/run/token", b"  test-oidc \n");
        let ctx = crate::test_context()
            .with_http_send(http)
            .with_file_read(fs);

        let provider =
            ExternalAccountCredentialProvider::new(external_account).with_scope("scope-a");
        let cred = provider
            .provide_credential(&ctx)
            .await?
            .expect("credential must exist");
        assert!(cred.has_token());
        assert!(cred.has_valid_token());
        Ok(())
    }

    #[tokio::test]
    async fn caller_provided_subject_token_uses_public_exchange_config() -> Result<()> {
        let config = ExternalAccountConfig::new(
            "aud",
            "urn:ietf:params:oauth:token-type:jwt",
            "https://sts.googleapis.com/v1/token",
        );
        let http = CaptureStsHttpSend {
            expected_url: "https://sts.googleapis.com/v1/token".to_string(),
            expected_scope: "scope-a".to_string(),
            expected_subject_token: "caller.subject.token".to_string(),
            expected_audience: "aud".to_string(),
            expected_subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
            access_token: "access-token".to_string(),
            expires_in: 3600,
        };
        let ctx = crate::test_context().with_http_send(http);
        let provider =
            ExternalAccountCredentialProvider::from_subject_token(config, "caller.subject.token")
                .with_scope("scope-a");

        let credential = provider
            .provide_credential(&ctx)
            .await?
            .expect("credential must exist");
        assert!(credential.has_valid_token());
        assert!(!format!("{provider:?}").contains("caller.subject.token"));
        Ok(())
    }

    #[test]
    fn sts_expiration_preserves_subsecond_precision() {
        let started_at: Timestamp = "2026-12-12T03:48:53.123456789Z"
            .parse()
            .expect("timestamp must parse");
        let expires_at = sts_expiration(Some(3600), started_at)
            .expect("expiration must be valid")
            .expect("expiration must be present");

        assert_eq!(
            expires_at,
            "2026-12-12T04:48:53.123456789Z"
                .parse()
                .expect("timestamp must parse")
        );
        assert_eq!(sts_expiration(None, started_at).unwrap(), None);
    }

    #[tokio::test]
    async fn sts_expiration_overflow_returns_an_error() {
        let config = ExternalAccountConfig::new(
            "aud",
            "urn:ietf:params:oauth:token-type:jwt",
            "https://sts.googleapis.com/v1/token",
        );
        let http = CaptureStsHttpSend {
            expected_url: "https://sts.googleapis.com/v1/token".to_string(),
            expected_scope: "scope-a".to_string(),
            expected_subject_token: "caller.subject.token".to_string(),
            expected_audience: "aud".to_string(),
            expected_subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
            access_token: "access-token".to_string(),
            expires_in: u64::MAX,
        };
        let ctx = crate::test_context().with_http_send(http);
        let provider =
            ExternalAccountCredentialProvider::from_subject_token(config, "caller.subject.token")
                .with_scope("scope-a");

        let err = provider
            .provide_credential(&ctx)
            .await
            .expect_err("an unrepresentable expiration must fail");
        assert_eq!(err.kind(), reqsign_core::ErrorKind::Unexpected);
    }

    #[tokio::test]
    async fn expired_caller_subject_token_is_rejected_before_http() {
        let config = ExternalAccountConfig::new(
            "aud",
            "urn:ietf:params:oauth:token-type:jwt",
            "https://sts.googleapis.com/v1/token",
        );
        let provider = ExternalAccountCredentialProvider::from_subject_token_and_expiration(
            config,
            "expired.subject.token",
            Timestamp::now() - Duration::from_secs(1),
        );
        let ctx = crate::test_context().with_http_send(PanicHttpSend);

        let err = provider
            .provide_credential(&ctx)
            .await
            .expect_err("expired token must fail");
        assert_eq!(err.kind(), reqsign_core::ErrorKind::CredentialInvalid);
    }

    #[tokio::test]
    async fn sts_error_cannot_echo_caller_subject_token() {
        let secret = "echoed.google.subject.token";
        let config = ExternalAccountConfig::new(
            "aud",
            "urn:ietf:params:oauth:token-type:jwt",
            "https://sts.googleapis.com/v1/token",
        );
        let provider = ExternalAccountCredentialProvider::from_subject_token(config, secret);
        let ctx = crate::test_context().with_http_send(EchoErrorHttpSend {
            response_body: format!(r#"{{"error_description":"{secret}"}}"#),
        });

        let err = provider
            .provide_credential(&ctx)
            .await
            .expect_err("STS error must be returned");
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));
    }

    #[tokio::test]
    async fn test_external_account_impersonation_uses_iam_scope_for_sts() -> Result<()> {
        let impersonation_url = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@example.com:generateAccessToken";
        let business_scope = "https://www.googleapis.com/auth/devstorage.read_write";

        let external_account = ExternalAccount {
            audience: "aud".to_string(),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
            token_url: "https://sts.googleapis.com/v1/token".to_string(),
            credential_source: external_account::Source::File(external_account::FileSource {
                file: "/var/run/token".to_string(),
                format: external_account::Format::Text,
            }),
            service_account_impersonation_url: Some(impersonation_url.to_string()),
            service_account_impersonation: None,
            delegates: None,
            workforce_pool_user_project: None,
            client_id: None,
            client_secret: None,
            metadata: CredentialMetadata::default(),
        };

        let http = CaptureStsAndImpersonateHttpSend::default();
        let sts_scope = Arc::clone(&http.sts_scope);
        let impersonation_scopes = Arc::clone(&http.impersonation_scopes);
        let fs = MockFileRead::default().with_file("/var/run/token", b"test-oidc");
        let ctx = crate::test_context()
            .with_http_send(http)
            .with_file_read(fs);

        let provider =
            ExternalAccountCredentialProvider::new(external_account).with_scope(business_scope);
        let cred = provider
            .provide_credential(&ctx)
            .await?
            .expect("credential must exist");
        assert!(cred.has_valid_token());
        assert_eq!(cred.signer_email(), Some("sa@example.com"));

        assert_eq!(
            sts_scope.lock().expect("lock").as_deref(),
            Some(IAM_SCOPE),
            "STS intermediate token must use IAM scope when impersonating"
        );
        assert_eq!(
            impersonation_scopes.lock().expect("lock").as_deref(),
            Some([business_scope.to_string()].as_slice()),
            "generateAccessToken must request the caller's business scope"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_external_account_impersonation_splits_multiple_scopes() -> Result<()> {
        let impersonation_url = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@example.com:generateAccessToken";
        let cases = [
            (Some("scope-b scope-a"), None, ["scope-b", "scope-a"]),
            (
                None,
                Some("env-scope-a env-scope-b"),
                ["env-scope-a", "env-scope-b"],
            ),
            (Some("  scope-a   scope-b  "), None, ["scope-a", "scope-b"]),
            (
                None,
                Some("  env-scope-a   env-scope-b  "),
                ["env-scope-a", "env-scope-b"],
            ),
            (
                Some("scope-a scope-b"),
                Some("env-scope-a env-scope-b"),
                ["scope-a", "scope-b"],
            ),
        ];
        for (explicit_scope, env_scope, expected_scopes) in cases {
            let config = ExternalAccountConfig::new(
                "aud",
                "urn:ietf:params:oauth:token-type:jwt",
                "https://sts.googleapis.com/v1/token",
            )
            .with_service_account_impersonation_url(impersonation_url);
            let mut provider =
                ExternalAccountCredentialProvider::from_subject_token(config, "test-oidc");
            if let Some(scope) = explicit_scope {
                provider = provider.with_scope(scope);
            }
            let mut env = MockEnv::default();
            if let Some(scope) = env_scope {
                env = env.with_var(crate::constants::GOOGLE_SCOPE, scope);
            }
            let http = CaptureStsAndImpersonateHttpSend::default();
            let ctx = crate::test_context()
                .with_env(env)
                .with_http_send(http.clone());
            let credential = provider
                .provide_credential(&ctx)
                .await?
                .expect("credential must exist");
            assert_eq!(credential.signer_email(), Some("sa@example.com"));
            assert_eq!(
                credential.token().expect("target token").access_token(),
                "impersonated-token"
            );
            assert_eq!(
                http.sts_scope.lock().expect("lock").as_deref(),
                Some(IAM_SCOPE),
                "STS must request only the IAM scope before impersonation"
            );
            let expected_scopes = expected_scopes.map(String::from);
            assert_eq!(
                http.impersonation_scopes.lock().expect("lock").as_deref(),
                Some(expected_scopes.as_slice()),
                "IAM must receive separate scopes for explicit={explicit_scope:?}, env={env_scope:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_external_account_without_impersonation_preserves_scope_string() -> Result<()> {
        for scope in ["scope-b scope-a", "  scope-a   scope-b  "] {
            for from_environment in [false, true] {
                let config = ExternalAccountConfig::new(
                    "aud",
                    "urn:ietf:params:oauth:token-type:jwt",
                    "https://sts.googleapis.com/v1/token",
                );
                let mut provider =
                    ExternalAccountCredentialProvider::from_subject_token(config, "test-oidc");
                let mut env = MockEnv::default();
                if from_environment {
                    env = env.with_var(crate::constants::GOOGLE_SCOPE, scope);
                } else {
                    provider = provider.with_scope(scope);
                }
                let http = CaptureStsAndImpersonateHttpSend::default();
                let ctx = crate::test_context()
                    .with_env(env)
                    .with_http_send(http.clone());
                let credential = provider
                    .provide_credential(&ctx)
                    .await?
                    .expect("credential must exist");
                assert_eq!(credential.signer_email(), None);
                assert_eq!(
                    credential.token().expect("STS token").access_token(),
                    "sts-token"
                );
                assert_eq!(
                    http.sts_scope.lock().expect("lock").as_deref(),
                    Some(scope),
                    "STS must preserve the configured scope string without impersonation"
                );
                assert!(http.impersonation_scopes.lock().expect("lock").is_none());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_external_account_url_source_supports_env_templates() -> Result<()> {
        let external_account = ExternalAccount {
            audience: "aud".to_string(),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
            token_url: "https://sts.googleapis.com/v1/token".to_string(),
            credential_source: external_account::Source::Url(external_account::UrlSource {
                url: "https://example.com/${PATH}".to_string(),
                format: external_account::Format::Text,
                headers: Some(HashMap::from([(
                    "Authorization".to_string(),
                    "Bearer ${TOKEN}".to_string(),
                )])),
            }),
            service_account_impersonation_url: None,
            service_account_impersonation: None,
            delegates: None,
            workforce_pool_user_project: None,
            client_id: None,
            client_secret: None,
            metadata: CredentialMetadata::default(),
        };

        let http = UrlThenStsHttpSend {
            expected_get_url: "https://example.com/oidc".to_string(),
            expected_get_auth: "Bearer secret".to_string(),
            expected_post_url: "https://sts.googleapis.com/v1/token".to_string(),
            expected_subject_token: "test-oidc-token".to_string(),
        };

        let env = MockEnv::default()
            .with_var("PATH", "oidc")
            .with_var("TOKEN", "secret");

        let ctx = crate::test_context().with_http_send(http).with_env(env);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let cred = provider
            .provide_credential(&ctx)
            .await?
            .expect("credential must exist");
        assert!(cred.has_token());
        assert!(cred.has_valid_token());
        Ok(())
    }

    fn aws_source() -> external_account::AwsSource {
        external_account::AwsSource {
            environment_id: "aws1".to_string(),
            region_url: Some(
                "http://169.254.169.254/latest/meta-data/placement/availability-zone".to_string(),
            ),
            url: Some(
                "http://169.254.169.254/latest/meta-data/iam/security-credentials".to_string(),
            ),
            regional_cred_verification_url:
                "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
                    .to_string(),
            imdsv2_session_token_url: Some("http://169.254.169.254/latest/api/token".to_string()),
        }
    }

    fn aws_account(source: external_account::AwsSource) -> ExternalAccount {
        ExternalAccount {
            audience:
                "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider"
                    .to_string(),
            subject_token_type: TOKEN_TYPE_AWS4_REQUEST.to_string(),
            token_url: "https://sts.googleapis.com/v1/token".to_string(),
            credential_source: external_account::Source::Aws(source),
            service_account_impersonation_url: None,
            service_account_impersonation: None,
            delegates: None,
            workforce_pool_user_project: None,
            client_id: None,
            client_secret: None,
            metadata: CredentialMetadata::default(),
        }
    }

    fn parse_aws_subject_token(token: &str) -> serde_json::Value {
        serde_json::from_str(token).expect("aws subject token must be valid json")
    }

    fn header_value<'a>(headers: &'a [serde_json::Value], key: &str) -> Option<&'a str> {
        headers.iter().find_map(|entry| {
            let current = entry.get("key")?.as_str()?;
            if current.eq_ignore_ascii_case(key) {
                entry.get("value")?.as_str()
            } else {
                None
            }
        })
    }

    #[tokio::test]
    async fn test_aws_source_uses_env_region_and_credentials() -> Result<()> {
        let env = MockEnv::default()
            .with_var(AWS_REGION, "us-east-1")
            .with_var(AWS_ACCESS_KEY_ID, "test-access-key")
            .with_var(AWS_SECRET_ACCESS_KEY, "test-secret-key")
            .with_var(AWS_SESSION_TOKEN, "test-session-token");
        let ctx = crate::test_context().with_env(env);
        let provider = ExternalAccountCredentialProvider::new(aws_account(aws_source()));

        let token = provider.load_oidc_token(&ctx).await?;
        let json = parse_aws_subject_token(&token);
        assert_eq!(json.get("method").and_then(|v| v.as_str()), Some("POST"));
        assert_eq!(json.get("body").and_then(|v| v.as_str()), Some(""));
        assert_eq!(
            json.get("url").and_then(|v| v.as_str()),
            Some(
                "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
            )
        );
        let headers = json
            .get("headers")
            .and_then(|v| v.as_array())
            .expect("headers must be an array");
        assert_eq!(
            header_value(headers, "x-goog-cloud-target-resource"),
            Some(
                "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider"
            )
        );
        assert_eq!(
            header_value(headers, "x-amz-security-token"),
            Some("test-session-token")
        );
        assert!(
            header_value(headers, "Authorization")
                .expect("authorization header must exist")
                .starts_with("AWS4-HMAC-SHA256 Credential=test-access-key/")
        );
        assert!(header_value(headers, "x-amz-date").is_some());
        Ok(())
    }

    #[tokio::test]
    async fn test_aws_source_falls_back_to_metadata_with_imdsv2() -> Result<()> {
        let http = AwsMetadataHttpSend {
            imdsv2_session_token_url: "http://169.254.169.254/latest/api/token".to_string(),
            region_url: "http://169.254.169.254/latest/meta-data/placement/availability-zone"
                .to_string(),
            credentials_url: "http://169.254.169.254/latest/meta-data/iam/security-credentials"
                .to_string(),
            session_token: "imdsv2-token".to_string(),
            region_response: "us-west-2b".to_string(),
            role_name: "test-role".to_string(),
        };
        let ctx = crate::test_context().with_http_send(http);
        let provider = ExternalAccountCredentialProvider::new(aws_account(aws_source()));

        let token = provider.load_oidc_token(&ctx).await?;
        let json = parse_aws_subject_token(&token);
        assert_eq!(
            json.get("url").and_then(|v| v.as_str()),
            Some(
                "https://sts.us-west-2.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
            )
        );
        assert_eq!(json.get("body").and_then(|v| v.as_str()), Some(""));
        let headers = json
            .get("headers")
            .and_then(|v| v.as_array())
            .expect("headers must be an array");
        assert_eq!(
            header_value(headers, "x-amz-security-token"),
            Some("metadata-session-token")
        );
        assert!(
            header_value(headers, "Authorization")
                .expect("authorization header must exist")
                .starts_with("AWS4-HMAC-SHA256 Credential=metadata-access-key/")
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_aws_source_rejects_unsupported_environment_id() {
        let mut source = aws_source();
        source.environment_id = "aws2".to_string();

        let provider = ExternalAccountCredentialProvider::new(aws_account(source));
        let err = provider
            .load_oidc_token(&crate::test_context())
            .await
            .expect_err("unsupported AWS environment_id must fail");
        assert!(err.to_string().contains("aws2"));
    }

    #[tokio::test]
    async fn test_aws_source_rejects_invalid_metadata_host() {
        let mut source = aws_source();
        source.region_url =
            Some("http://example.com/latest/meta-data/placement/availability-zone".to_string());

        let provider = ExternalAccountCredentialProvider::new(aws_account(source));
        let err = provider
            .load_oidc_token(&crate::test_context())
            .await
            .expect_err("invalid metadata host must fail");
        assert!(err.to_string().contains("169.254.169.254"));
    }

    fn executable_source(
        command: &str,
        output_file: Option<&str>,
    ) -> external_account::ExecutableSource {
        external_account::ExecutableSource {
            executable: external_account::ExecutableConfig {
                command: command.to_string(),
                timeout_millis: Some(5000),
                output_file: output_file.map(|v| v.to_string()),
            },
        }
    }

    fn executable_account(
        source: external_account::ExecutableSource,
        subject_token_type: &str,
    ) -> ExternalAccount {
        ExternalAccount {
            audience: "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider".to_string(),
            subject_token_type: subject_token_type.to_string(),
            token_url: "https://sts.googleapis.com/v1/token".to_string(),
            credential_source: external_account::Source::Executable(source),
            service_account_impersonation_url: Some(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test%40example.com:generateAccessToken"
                    .to_string(),
            ),
            service_account_impersonation: None,
            delegates: None,
            workforce_pool_user_project: None,
            client_id: None,
            client_secret: None,
            metadata: CredentialMetadata::default(),
        }
    }

    #[tokio::test]
    async fn test_executable_source_uses_cached_output_file() -> Result<()> {
        let external_account = executable_account(
            executable_source("/bin/example --flag", Some("/tmp/exec-cache.json")),
            TOKEN_TYPE_ID_TOKEN,
        );
        let cache = serde_json::json!({
            "version": 1,
            "success": true,
            "token_type": TOKEN_TYPE_ID_TOKEN,
            "id_token": "cached-token",
            "expiration_time": Timestamp::now().as_second() + 3600,
        });
        let fs = MockFileRead::default().with_file(
            "/tmp/exec-cache.json",
            serde_json::to_vec(&cache).expect("json"),
        );
        let ctx = crate::test_context()
            .with_file_read(fs)
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(MockCommandExecute::success(br#"{"unexpected":true}"#));

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let token = provider.load_oidc_token(&ctx).await?;
        assert_eq!(token, "cached-token");
        Ok(())
    }

    #[tokio::test]
    async fn test_executable_source_runs_command_with_required_env() -> Result<()> {
        let external_account = executable_account(
            executable_source(
                "/bin/example --arg=value",
                Some("/tmp/cache-${SUFFIX}.json"),
            ),
            TOKEN_TYPE_ID_TOKEN,
        );
        let command = MockCommandExecute::success(
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "success": true,
                "token_type": TOKEN_TYPE_ID_TOKEN,
                "id_token": "exec-token",
                "expiration_time": Timestamp::now().as_second() + 3600,
            }))
            .expect("json"),
        );
        let recorded = command.recorded.clone();
        let env = MockEnv::default()
            .with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1")
            .with_var("SUFFIX", "value");
        let ctx = crate::test_context()
            .with_env(env)
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let token = provider.load_oidc_token(&ctx).await?;
        assert_eq!(token, "exec-token");

        let recorded = recorded.lock().expect("lock must succeed");
        #[cfg(windows)]
        {
            assert_eq!(recorded.program.as_deref(), Some("cmd"));
            let script = recorded.args.get(1).expect("cmd script must exist");
            assert!(script.contains("GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE="));
            assert!(script.contains("GOOGLE_EXTERNAL_ACCOUNT_TOKEN_TYPE="));
            assert!(script.contains("GOOGLE_EXTERNAL_ACCOUNT_IMPERSONATED_EMAIL=test@example.com"));
            assert!(script.contains("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE=/tmp/cache-value.json"));
            assert!(script.contains("/bin/example --arg=value"));
        }
        #[cfg(not(windows))]
        {
            assert_eq!(recorded.program.as_deref(), Some("sh"));
            let script = recorded.args.get(1).expect("sh script must exist");
            assert!(script.contains("GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE='//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider'"));
            assert!(script.contains(
                "GOOGLE_EXTERNAL_ACCOUNT_TOKEN_TYPE='urn:ietf:params:oauth:token-type:id_token'"
            ));
            assert!(
                script.contains("GOOGLE_EXTERNAL_ACCOUNT_IMPERSONATED_EMAIL='test@example.com'")
            );
            assert!(script.contains("GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE='/tmp/cache-value.json'"));
            assert!(script.ends_with("exec /bin/example --arg=value"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_executable_source_requires_opt_in() {
        let external_account =
            executable_account(executable_source("/bin/example", None), TOKEN_TYPE_ID_TOKEN);
        let ctx =
            crate::test_context().with_command_execute(MockCommandExecute::success(Vec::new()));

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("missing opt-in must fail");
        assert!(
            err.to_string()
                .contains("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES")
        );
    }

    #[tokio::test]
    async fn test_executable_source_rejects_error_response() {
        let external_account =
            executable_account(executable_source("/bin/example", None), TOKEN_TYPE_ID_TOKEN);
        let command = MockCommandExecute::with_status(
            1,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "success": false,
                "code": "401",
                "message": "Caller not authorized.",
            }))
            .expect("json"),
            b"permission denied".as_slice(),
        );
        let ctx = crate::test_context()
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("error response must fail");
        assert_eq!(err.kind(), reqsign_core::ErrorKind::CredentialInvalid);
        assert!(err.to_string().contains("reported failure"));
        assert!(!format!("{err:?}").contains("Caller not authorized"));
    }

    #[derive(Clone, Debug)]
    struct SlowCommandExecute;

    impl CommandExecute for SlowCommandExecute {
        async fn command_execute(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput> {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(CommandOutput {
                status: 0,
                stdout: br#"{"version":1,"success":true,"token_type":"urn:ietf:params:oauth:token-type:id_token","id_token":"slow-token"}"#.to_vec(),
                stderr: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn test_executable_source_honors_timeout() {
        let source = external_account::ExecutableSource {
            executable: external_account::ExecutableConfig {
                command: "/bin/example".to_string(),
                timeout_millis: Some(1),
                output_file: None,
            },
        };
        let external_account = executable_account(source, TOKEN_TYPE_ID_TOKEN);
        let ctx = crate::test_context()
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(SlowCommandExecute)
            .with_sleep(reqsign_sleep_tokio::TokioSleep);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("slow executable must time out");
        assert!(err.to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn test_executable_source_pending_without_sleep_returns_timer_error() {
        let source = external_account::ExecutableSource {
            executable: external_account::ExecutableConfig {
                command: "/bin/example".to_string(),
                timeout_millis: Some(100),
                output_file: None,
            },
        };
        let external_account = executable_account(source, TOKEN_TYPE_ID_TOKEN);
        let ctx = crate::test_context()
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(SlowCommandExecute);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("pending executable without configured sleep must fail");
        assert_eq!(err.kind(), reqsign_core::ErrorKind::Unexpected);
        assert!(err.to_string().contains("no sleeper configured"), "{err}");
    }

    #[tokio::test]
    async fn test_executable_source_rejects_non_zero_exit() {
        let external_account =
            executable_account(executable_source("/bin/example", None), TOKEN_TYPE_ID_TOKEN);
        let command = MockCommandExecute::failure("permission denied");
        let ctx = crate::test_context()
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("non-zero exit must fail");
        assert!(err.to_string().contains("exit status"));
        assert!(!format!("{err:?}").contains("permission denied"));
    }

    #[tokio::test]
    async fn test_executable_source_rejects_token_type_mismatch() {
        let external_account =
            executable_account(executable_source("/bin/example", None), TOKEN_TYPE_ID_TOKEN);
        let command = MockCommandExecute::success(
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "success": true,
                "token_type": TOKEN_TYPE_SAML2,
                "saml_response": "response",
            }))
            .expect("json"),
        );
        let ctx = crate::test_context()
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("mismatched token type must fail");
        assert!(err.to_string().contains("does not match"));
    }

    #[tokio::test]
    async fn test_executable_source_requires_expiration_for_output_file() {
        let external_account = executable_account(
            executable_source("/bin/example", Some("/tmp/cache.json")),
            TOKEN_TYPE_ID_TOKEN,
        );
        let command = MockCommandExecute::success(
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "success": true,
                "token_type": TOKEN_TYPE_ID_TOKEN,
                "id_token": "token",
            }))
            .expect("json"),
        );
        let ctx = crate::test_context()
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("missing expiration must fail");
        assert!(err.to_string().contains("expiration_time"));
    }

    #[tokio::test]
    async fn test_executable_source_rejects_expired_cached_output() -> Result<()> {
        let external_account = executable_account(
            executable_source("/bin/example", Some("/tmp/cache.json")),
            TOKEN_TYPE_ID_TOKEN,
        );
        let cache = serde_json::json!({
            "version": 1,
            "success": true,
            "token_type": TOKEN_TYPE_ID_TOKEN,
            "id_token": "cached-token",
            "expiration_time": Timestamp::now().as_second() - 1,
        });
        let fs = MockFileRead::default()
            .with_file("/tmp/cache.json", serde_json::to_vec(&cache).expect("json"));
        let command = MockCommandExecute::success(
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "success": true,
                "token_type": TOKEN_TYPE_ID_TOKEN,
                "id_token": "fresh-token",
                "expiration_time": Timestamp::now().as_second() + 3600,
            }))
            .expect("json"),
        );
        let ctx = crate::test_context()
            .with_file_read(fs)
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let token = provider.load_oidc_token(&ctx).await?;
        assert_eq!(token, "fresh-token");
        Ok(())
    }

    #[tokio::test]
    async fn test_executable_source_rejects_invalid_cached_output() {
        let external_account = executable_account(
            executable_source("/bin/example", Some("/tmp/cache.json")),
            TOKEN_TYPE_ID_TOKEN,
        );
        let fs = MockFileRead::default().with_file("/tmp/cache.json", b"{invalid json");
        let command = MockCommandExecute::success(
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "success": true,
                "token_type": TOKEN_TYPE_ID_TOKEN,
                "id_token": "fresh-token",
                "expiration_time": Timestamp::now().as_second() + 3600,
            }))
            .expect("json"),
        );
        let ctx = crate::test_context()
            .with_file_read(fs)
            .with_env(MockEnv::default().with_var(GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES, "1"))
            .with_command_execute(command);

        let provider = ExternalAccountCredentialProvider::new(external_account);
        let err = provider
            .load_oidc_token(&ctx)
            .await
            .expect_err("invalid cache must fail");
        assert!(
            err.to_string()
                .contains("failed to parse executable response")
        );
    }
}
