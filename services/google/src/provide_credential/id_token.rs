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

/// Acquires Google OIDC ID tokens bound to one target audience.
///
/// Configure the same audience on `RequestSigner::with_id_token_audience`.
/// A consuming `Signer` owns credential caching. This provider reads the token's
/// audience and expiration from the trusted issuance response.
#[derive(Clone)]
pub struct IdTokenCredentialProvider {
    source: Source,
    audience: String,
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
        Self {
            source: Source::Vm(source),
            audience: audience.into(),
        }
    }

    /// Exchange a service-account assertion for an ID token at Google's OAuth endpoint.
    pub fn from_service_account(sa: ServiceAccount, audience: impl Into<String>) -> Self {
        Self {
            source: Source::ServiceAccount(sa),
            audience: audience.into(),
        }
    }

    /// Call IAM Credentials `generateIdToken` with an OAuth-only source.
    pub fn from_impersonation(
        source: impl ProvideCredential<Credential = Credential>,
        target_email: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            source: Source::Impersonation {
                source: Arc::new(source),
                target_email: target_email.into(),
            },
            audience: audience.into(),
        }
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
        let credential = match &self.source {
            Source::Vm(provider) => {
                let source = provider.metadata_source(ctx)?;
                let query = Serializer::new(String::new())
                    .append_pair("audience", &self.audience)
                    .finish();
                let response = source
                    .account_request(ctx, &format!("identity?{query}"))
                    .await?;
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
                provider
                    .with_universe_metadata(ctx, &source, credential)
                    .await?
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
                let id_token =
                    generate_id_token(ctx, token.access_token(), target_email, &self.audience)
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
) -> Result<String> {
    #[derive(Serialize)]
    struct GenerateIdTokenRequest<'a> {
        audience: &'a str,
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
    let body = serde_json::to_vec(&GenerateIdTokenRequest { audience }).map_err(|_| {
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
