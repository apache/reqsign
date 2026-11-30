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

use asyncband::mutex::Mutex;
use bytes::Bytes;
use http::{Response, StatusCode, Uri, uri::Authority};
use log::debug;
use percent_encoding::utf8_percent_encode;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::constants::{ACCOUNT_PATH_ENCODE_SET, GOOG_URI_ENCODE_SET};
use crate::credential::{Credential, Token};
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, Error, ProvideCredential, Result};

use super::oauth::{checked_expiration, resolve_scope};

const METADATA_ROOT: &str = "/computeMetadata/v1";
const SCOPE_ENCODE_SET: &percent_encoding::AsciiSet =
    &GOOG_URI_ENCODE_SET.remove(b':').remove(b'/').remove(b',');

#[derive(Clone, PartialEq, Eq, Hash)]
struct SourceKey {
    host: Authority,
    account: String,
}

/// The resolved VM metadata identity source of an OAuth credential.
pub(crate) struct MetadataSource {
    key: SourceKey,
    signer_emails: Arc<Mutex<HashMap<SourceKey, String>>>,
}

impl MetadataSource {
    pub(super) async fn account_request(
        &self,
        ctx: &Context,
        suffix: &str,
    ) -> Result<Response<Bytes>> {
        let account = utf8_percent_encode(&self.key.account, ACCOUNT_PATH_ENCODE_SET);
        self.request(
            ctx,
            format!("{METADATA_ROOT}/instance/service-accounts/{account}/{suffix}"),
        )
        .await
    }

    async fn request(&self, ctx: &Context, path_and_query: String) -> Result<Response<Bytes>> {
        let uri = Uri::builder()
            .scheme("http")
            .authority(self.key.host.clone())
            .path_and_query(path_and_query)
            .build()
            .map_err(|_| Error::config_invalid("invalid Google VM metadata request URI"))?;
        let request = http::Request::builder()
            .uri(uri)
            .header("Metadata-Flavor", "Google")
            .body(Bytes::new())
            .map_err(|_| Error::unexpected("failed to build Google VM metadata request"))?;
        ctx.http_send(request).await.map_err(|err| {
            Error::new(err.kind(), "Google VM metadata request failed")
                .set_retryable(err.is_retryable())
        })
    }

    /// Look up the signer email only when remote GCS signing needs it.
    pub(crate) async fn signer_email(&self, ctx: &Context) -> Result<String> {
        let mut emails = self.signer_emails.lock().await;
        if let Some(email) = emails.get(&self.key) {
            return Ok(email.clone());
        }
        let response = self.account_request(ctx, "email").await.map_err(|err| {
            Error::new(
                err.kind(),
                "failed to resolve Google VM metadata signer email",
            )
            .set_retryable(err.is_retryable())
        })?;
        let resolved = metadata_text(&response, "Google VM metadata signer email")?;
        let Some((local, domain)) = resolved.split_once('@') else {
            return Err(Error::unexpected(
                "Google VM metadata returned an invalid signer email",
            ));
        };
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || !resolved.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(Error::unexpected(
                "Google VM metadata returned an invalid signer email",
            ));
        }
        emails.insert(self.key.clone(), resolved.to_owned());
        Ok(resolved.to_owned())
    }
}

fn resolve_source_key(
    ctx: &Context,
    endpoint: Option<&str>,
    account: Option<&str>,
) -> Result<SourceKey> {
    let host = endpoint
        .map(str::to_owned)
        .or_else(|| ctx.env_var("GCE_METADATA_HOST"))
        .unwrap_or_else(|| "metadata.google.internal".to_string());
    let invalid_host = || Error::config_invalid("invalid Google VM metadata host");
    let host = host.parse::<Authority>().map_err(|_| invalid_host())?;
    if host.host().is_empty()
        || host.as_str().contains('@')
        || (host.as_str().len() != host.host().len() && host.port_u16().is_none())
    {
        return Err(invalid_host());
    }
    let account = account.unwrap_or("default");
    if matches!(account, "" | "." | "..") {
        return Err(Error::config_invalid("invalid Google VM metadata account"));
    }

    Ok(SourceKey {
        host,
        account: account.to_owned(),
    })
}

fn metadata_text<'a>(response: &'a Response<Bytes>, resource: &str) -> Result<&'a str> {
    if response.status() != StatusCode::OK {
        return Err(Error::unexpected(format!("failed to resolve {resource}"))
            .set_retryable(response.status().is_server_error())
            .with_context(format!("http_status: {}", response.status().as_u16())));
    }
    let value = std::str::from_utf8(response.body())
        .map_err(|_| Error::unexpected(format!("{resource} response is not UTF-8")))?
        .trim();
    if value.is_empty() {
        return Err(Error::unexpected(format!("{resource} response is empty")));
    }
    Ok(value)
}

/// VM metadata token response.
#[derive(Deserialize)]
struct VmMetadataTokenResponse {
    access_token: String,
    expires_in: u64,
}

/// Loads Google OAuth access tokens from the Compute Engine metadata service.
#[derive(Clone, Default)]
pub struct VmMetadataCredentialProvider {
    scope: Option<String>,
    endpoint: Option<String>,
    service_account: Option<String>,
    discover_universe_domain: bool,
    signer_emails: Arc<Mutex<HashMap<SourceKey, String>>>,
}

impl fmt::Debug for VmMetadataCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmMetadataCredentialProvider")
            .field("scope", &self.scope)
            .field("service_account", &self.service_account)
            .field("discover_universe_domain", &self.discover_universe_domain)
            .finish_non_exhaustive()
    }
}

impl VmMetadataCredentialProvider {
    /// Create a new VM metadata credential provider.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the OAuth2 scope.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Set the trusted metadata host and optional port.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Set the service-account email or alias used in the metadata path.
    ///
    /// The default is `default`. A configured email is also used for remote
    /// GCS signing. An alias is resolved to an email on first remote signing.
    pub fn with_service_account(mut self, service_account: impl Into<String>) -> Self {
        self.service_account = Some(service_account.into());
        self
    }

    /// Load the universe domain from VM metadata when acquiring credentials.
    ///
    /// A metadata server that does not expose this endpoint uses the default
    /// universe. The discovered domain is carried as credential metadata.
    pub fn with_universe_domain_discovery(mut self) -> Self {
        self.discover_universe_domain = true;
        self
    }

    pub(super) fn metadata_source(&self, ctx: &Context) -> Result<MetadataSource> {
        Ok(MetadataSource {
            key: resolve_source_key(
                ctx,
                self.endpoint.as_deref(),
                self.service_account.as_deref(),
            )?,
            signer_emails: self.signer_emails.clone(),
        })
    }

    pub(super) async fn with_universe_metadata(
        &self,
        ctx: &Context,
        source: &MetadataSource,
        credential: Credential,
    ) -> Result<Credential> {
        if !self.discover_universe_domain {
            return Ok(credential);
        }
        let response = source
            .request(ctx, format!("{METADATA_ROOT}/universe/universe-domain"))
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(credential);
        }
        let domain = metadata_text(&response, "Google VM metadata universe domain")?;
        Ok(credential.with_universe_domain(domain))
    }
}

impl ProvideCredential for VmMetadataCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let scope = resolve_scope(ctx, self.scope.as_deref());
        let scope = utf8_percent_encode(&scope, SCOPE_ENCODE_SET);
        let source = self.metadata_source(ctx)?;

        let response = source
            .account_request(ctx, &format!("token?scopes={scope}"))
            .await?;
        if response.status() != StatusCode::OK {
            debug!("VM metadata service not available or returned error");
            return Ok(None);
        }
        let token: VmMetadataTokenResponse = serde_json::from_slice(response.body())
            .map_err(|_| Error::unexpected("failed to parse VM metadata token response"))?;
        let expires_at =
            checked_expiration(Timestamp::now(), Duration::from_secs(token.expires_in))?;
        let mut credential =
            Credential::with_token(Token::new(token.access_token, Some(expires_at)));
        if let Some(email) = self
            .service_account
            .as_deref()
            .filter(|value| value.contains('@'))
        {
            credential = credential.with_signer_email(email);
        }
        let credential = self
            .with_universe_metadata(ctx, &source, credential)
            .await?;
        Ok(Some(credential.with_metadata_source(Arc::new(source))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use reqsign_core::HttpSend;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug, Default)]
    struct MockHttpSend {
        uris: Arc<Mutex<Vec<String>>>,
    }

    impl HttpSend for MockHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            self.uris.lock().unwrap().push(req.uri().to_string());

            Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .body(
                    include_bytes!("../../tests/fixtures/vm_metadata_token_response.json")
                        .as_slice()
                        .into(),
                )
                .expect("response must build"))
        }
    }

    #[tokio::test]
    async fn test_vm_metadata_uses_default_service_account() -> Result<()> {
        let http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(http.clone());

        let provider = VmMetadataCredentialProvider::new().with_endpoint("127.0.0.1:8080");
        let cred = provider
            .provide_credential(&ctx)
            .await?
            .expect("credential must exist");

        assert!(cred.has_token());
        assert_eq!(
            cred.token().map(|token| token.access_token()),
            Some("REDACTED")
        );
        assert!(cred.signer_email().is_none());
        assert_eq!(
            http.uris.lock().unwrap().as_slice(),
            &["http://127.0.0.1:8080/computeMetadata/v1/instance/service-accounts/default/token?scopes=https://www.googleapis.com/auth/cloud-platform".to_string()]
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_vm_metadata_uses_configured_service_account() -> Result<()> {
        let http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(http.clone());

        let provider = VmMetadataCredentialProvider::new()
            .with_endpoint("127.0.0.1:8080")
            .with_service_account("custom@test-project.iam.gserviceaccount.com");
        let cred = provider
            .provide_credential(&ctx)
            .await?
            .expect("credential must exist");

        assert!(cred.has_token());
        assert_eq!(
            cred.token().map(|token| token.access_token()),
            Some("REDACTED")
        );
        assert_eq!(
            cred.signer_email(),
            Some("custom@test-project.iam.gserviceaccount.com")
        );
        assert_eq!(
            http.uris.lock().unwrap().as_slice(),
            &["http://127.0.0.1:8080/computeMetadata/v1/instance/service-accounts/custom@test-project.iam.gserviceaccount.com/token?scopes=https://www.googleapis.com/auth/cloud-platform".to_string()]
        );

        Ok(())
    }
}
