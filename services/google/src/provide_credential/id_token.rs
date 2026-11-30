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

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use form_urlencoded::Serializer;
use http::{Request, StatusCode, header};
use percent_encoding::utf8_percent_encode;
use reqsign_core::time::Timestamp;
use reqsign_core::{
    Context, Error, ProvideCredential, ProvideCredentialDyn, Result, SigningCredential,
};
use serde::{Deserialize, Serialize};

use crate::constants::{GOOG_URI_ENCODE_SET, TOKEN_OPERATION_HEADROOM};
use crate::jwt::{Purpose, sign_service_account_jwt};
use crate::service_account_impersonation::{
    IAM_CREDENTIALS_ENDPOINT, iam_credentials_error, is_service_account_email,
    is_valid_access_token,
};
use crate::{Credential, ServiceAccount};

use super::VmMetadataCredentialProvider;
use super::oauth::{OAUTH_TOKEN_ENDPOINT, bearer_header, exchange_jwt_bearer};

#[derive(Clone)]
enum Source {
    Vm(VmMetadataCredentialProvider),
    ServiceAccount(ServiceAccount),
    Impersonation {
        source: Arc<dyn ProvideCredentialDyn<Credential = Credential>>,
        target_email: String,
    },
}

/// Selects the claims requested from the Compute Engine identity endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum VmIdTokenFormat {
    /// Omit project and instance details. This is the metadata server default.
    #[default]
    Standard,
    /// Include project and instance details in the token.
    Full,
}

impl VmIdTokenFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Full => "full",
        }
    }
}

/// Acquires Google OIDC ID tokens bound to one target audience.
///
/// Configure the same audience on `RequestSigner::with_id_token_audience`.
/// A consuming `Signer` owns credential caching. This provider reads the token's
/// audience and expiration from the trusted issuance response.
#[derive(Clone)]
pub struct IdTokenCredentialProvider {
    source: Source,
    audience: String,
    include_email: Option<bool>,
    vm_format: Option<VmIdTokenFormat>,
}

impl fmt::Debug for IdTokenCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdTokenCredentialProvider")
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

impl IdTokenCredentialProvider {
    /// Obtain an ID token for the configured metadata account via its identity endpoint.
    pub fn from_vm(source: VmMetadataCredentialProvider, audience: impl Into<String>) -> Self {
        Self::new(Source::Vm(source), audience.into())
    }

    /// Exchange a service-account assertion for an ID token at Google's OAuth endpoint.
    ///
    /// The assertion specifies the target audience and the service account as issuer
    /// and subject. Google issues the email claim for this source without an option.
    pub fn from_service_account(sa: ServiceAccount, audience: impl Into<String>) -> Self {
        Self::new(Source::ServiceAccount(sa), audience.into())
    }

    /// Call IAM Credentials `generateIdToken` with an OAuth-only source.
    ///
    /// IAM omits the email claims by default. Use [`Self::with_include_email`]
    /// when the target requires an email claim, such as Identity-Aware Proxy.
    pub fn from_impersonation(
        source: impl ProvideCredential<Credential = Credential>,
        target_email: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self::new(
            Source::Impersonation {
                source: Arc::new(source),
                target_email: target_email.into(),
            },
            audience.into(),
        )
    }

    fn new(source: Source, audience: String) -> Self {
        Self {
            source,
            audience,
            include_email: None,
            vm_format: None,
        }
    }

    /// Request the impersonated service account's `email` and `email_verified` claims.
    ///
    /// The default is `false`, which omits `includeEmail` from the IAM request.
    /// Set `true` for Identity-Aware Proxy. This option applies only to providers
    /// created with [`Self::from_impersonation`]. Other sources return
    /// `ConfigInvalid` when this option is set.
    ///
    /// # IAP example
    ///
    /// This example uses a mock IAM transport. In an application, use an OAuth
    /// source authorized to issue ID tokens for the target service account and
    /// the OAuth client ID of the IAP-protected resource as the audience.
    ///
    /// ```
    /// # use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    /// # use bytes::Bytes;
    /// # use reqsign_core::{HttpSend, Result, time::Timestamp};
    /// # use std::time::Duration;
    /// use reqsign_core::{Context, Signer};
    /// use reqsign_google::{IdTokenCredentialProvider, RequestSigner, TokenCredentialProvider};
    ///
    /// # #[derive(Debug)]
    /// # struct MockIam;
    /// # impl HttpSend for MockIam {
    /// #     async fn http_send(&self, request: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
    /// #         assert!(request.uri().path().ends_with(":generateIdToken"));
    /// #         let options: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
    /// #         assert_eq!(options["includeEmail"], true);
    /// #         assert_eq!(options["audience"], "example.apps.googleusercontent.com");
    /// #         let expires = Timestamp::now() + Duration::from_secs(3600);
    /// #         let claims = serde_json::json!({
    /// #             "aud": options["audience"],
    /// #             "exp": expires.as_second(),
    /// #             "email": "iap-caller@example.iam.gserviceaccount.com",
    /// #             "email_verified": true,
    /// #         });
    /// #         let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    /// #         let token = serde_json::json!({"token": format!("e30.{payload}.c2ln")});
    /// #         Ok(http::Response::new(Bytes::from(token.to_string())))
    /// #     }
    /// # }
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<()> {
    /// let audience = "example.apps.googleusercontent.com";
    /// let source = TokenCredentialProvider::new("example-oauth-access-token");
    /// let provider = IdTokenCredentialProvider::from_impersonation(
    ///     source,
    ///     "iap-caller@example.iam.gserviceaccount.com",
    ///     audience,
    /// )
    /// .with_include_email(true);
    /// let ctx = Context::new().with_http_send(MockIam);
    /// let signer = Signer::new(
    ///     ctx,
    ///     provider,
    ///     RequestSigner::new("iap").with_id_token_audience(audience),
    /// );
    /// let (mut parts, _) = http::Request::get("https://iap.example.test/")
    ///     .body(())?
    ///     .into_parts();
    /// signer.sign(&mut parts, None).await?;
    /// # let authorization = &parts.headers[http::header::AUTHORIZATION];
    /// # assert!(authorization.is_sensitive());
    /// # let payload = authorization.to_str()?.split('.').nth(1).unwrap();
    /// # let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    /// # assert_eq!(claims["email"], "iap-caller@example.iam.gserviceaccount.com");
    /// # assert_eq!(claims["email_verified"], true);
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_include_email(mut self, include_email: bool) -> Self {
        self.include_email = Some(include_email);
        self
    }

    /// Request an explicit format from the VM identity endpoint.
    ///
    /// By default the request omits `format` and the metadata server uses
    /// [`VmIdTokenFormat::Standard`]. This option applies only to providers
    /// created with [`Self::from_vm`]. Other sources return `ConfigInvalid`
    /// when this option is set.
    pub fn with_vm_format(mut self, format: VmIdTokenFormat) -> Self {
        self.vm_format = Some(format);
        self
    }

    fn credential(&self, token: String) -> Result<Credential> {
        #[derive(Deserialize)]
        struct Claims {
            aud: String,
            exp: i64,
        }

        let invalid_token = || Error::credential_invalid("Google ID-token response is malformed");
        let mut segments = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(invalid_token());
        };
        for segment in [header, payload, signature] {
            if segment.is_empty()
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err(invalid_token());
            }
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| invalid_token())?;
        let claims: Claims = serde_json::from_slice(&decoded).map_err(|_| invalid_token())?;
        if claims.aud != self.audience {
            return Err(Error::credential_invalid(
                "issued Google ID token has a different audience",
            ));
        }
        let expires_at = Timestamp::from_second(claims.exp).map_err(|_| invalid_token())?;
        let credential = Credential::with_id_token(token, claims.aud, expires_at);
        if !credential.is_valid_at(Timestamp::now()) {
            return Err(Error::credential_invalid(
                "issued Google ID token has expired",
            ));
        }
        Ok(credential)
    }
}

impl ProvideCredential for IdTokenCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        if self.audience.is_empty() {
            return Err(Error::config_invalid(
                "a Google ID-token audience is required",
            ));
        }
        if self.include_email.is_some() && !matches!(self.source, Source::Impersonation { .. }) {
            return Err(Error::config_invalid(
                "including email in a Google ID token requires an impersonation source",
            ));
        }
        if self.vm_format.is_some() && !matches!(self.source, Source::Vm(_)) {
            return Err(Error::config_invalid(
                "Google ID-token format requires a VM metadata source",
            ));
        }
        let credential = match &self.source {
            Source::Vm(provider) => {
                let source = provider.metadata_source(ctx)?;
                let query = {
                    let mut query = Serializer::new(String::new());
                    query.append_pair("audience", &self.audience);
                    if let Some(format) = self.vm_format {
                        query.append_pair("format", format.as_str());
                    }
                    query.finish()
                };
                let response = source.account_request(&format!("identity?{query}")).await?;
                if response.status() != StatusCode::OK {
                    return Err(
                        Error::unexpected("Google VM metadata identity request failed")
                            .set_retryable(response.status().is_server_error())
                            .with_context(format!("http_status: {}", response.status().as_u16())),
                    );
                }
                let token = std::str::from_utf8(response.body()).map_err(|_| {
                    Error::credential_invalid("Google VM metadata ID-token response is not UTF-8")
                })?;
                let credential = self.credential(token.trim().to_owned())?;
                provider.with_universe_metadata(&source, credential).await?
            }
            Source::ServiceAccount(sa) => {
                #[derive(Deserialize)]
                struct IdTokenResponse {
                    id_token: String,
                }

                let assertion = sign_service_account_jwt(
                    ctx,
                    sa,
                    Purpose::IdToken {
                        aud: OAUTH_TOKEN_ENDPOINT,
                        target_audience: &self.audience,
                        sub: sa.client_email(),
                    },
                    Timestamp::now(),
                )?;
                let response = exchange_jwt_bearer(ctx, OAUTH_TOKEN_ENDPOINT, &assertion).await?;
                let response: IdTokenResponse =
                    serde_json::from_slice(&response).map_err(|_| {
                        Error::unexpected("failed to parse Google OAuth ID-token response")
                    })?;
                self.credential(response.id_token)?
                    .with_metadata(sa.metadata().clone())
            }
            Source::Impersonation {
                source,
                target_email,
            } => {
                let Some(source) = source.provide_credential_dyn(ctx).await? else {
                    return Ok(None);
                };
                let token = source.require_oauth_token("IAM Credentials generateIdToken")?;
                if !is_valid_access_token(token.access_token())
                    || !token.is_valid_at(Timestamp::now() + TOKEN_OPERATION_HEADROOM)
                {
                    return Err(Error::credential_invalid(
                        "IAM Credentials generateIdToken requires an OAuth token valid for the RPC",
                    ));
                }
                let id_token = generate_id_token(
                    ctx,
                    token.access_token(),
                    target_email,
                    &self.audience,
                    self.include_email.unwrap_or_default(),
                )
                .await?;
                if !token.is_valid_at(Timestamp::now()) {
                    return Err(Error::credential_invalid(
                        "source OAuth access token expired during IAM Credentials generateIdToken",
                    ));
                }
                self.credential(id_token)?
            }
        };
        Ok(Some(credential))
    }
}

async fn generate_id_token(
    ctx: &Context,
    access_token: &str,
    target_email: &str,
    audience: &str,
    include_email: bool,
) -> Result<String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct GenerateIdTokenRequest<'a> {
        audience: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        include_email: Option<bool>,
    }

    #[derive(Deserialize)]
    struct GenerateIdTokenResponse {
        token: String,
    }

    if !is_service_account_email(target_email) {
        return Err(Error::request_invalid(
            "IAM Credentials generateIdToken target must be a valid service-account email",
        ));
    }
    let target = utf8_percent_encode(target_email, &GOOG_URI_ENCODE_SET);
    let endpoint = format!(
        "{IAM_CREDENTIALS_ENDPOINT}/v1/projects/-/serviceAccounts/{target}:generateIdToken"
    );
    let body = serde_json::to_vec(&GenerateIdTokenRequest {
        audience,
        include_email: include_email.then_some(true),
    })
    .map_err(|_| {
        Error::unexpected("failed to serialize IAM Credentials generateIdToken request")
    })?;
    let request = Request::post(endpoint)
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, bearer_header(access_token)?)
        .body(body.into())
        .map_err(|_| {
            Error::unexpected("failed to build IAM Credentials generateIdToken request")
        })?;
    let response = ctx.http_send(request).await.map_err(|err| {
        Error::new(err.kind(), "IAM Credentials generateIdToken request failed")
            .set_retryable(err.is_retryable())
    })?;
    if response.status() != StatusCode::OK {
        return Err(
            iam_credentials_error(response.status()).with_context("operation: generateIdToken")
        );
    }
    let response: GenerateIdTokenResponse =
        serde_json::from_slice(response.body()).map_err(|_| {
            Error::unexpected("failed to parse IAM Credentials generateIdToken response")
        })?;
    Ok(response.token)
}
