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
use std::time::Duration;

use asyncband::mutex::Mutex;
use http::StatusCode;
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, Error, ErrorKind, ProvideCredential, Result};
use serde_json::Value;

use crate::Credential;

const TOKEN_ENDPOINT: &str = "https://openapi.baidu.com/oauth/2.0/token";

/// Exchanges a single-use Baidu Netdisk refresh token for an expiring access token.
///
/// Clones share the latest refresh token in memory and serialize exchanges.
/// Once a request is dispatched its token cannot be reused, even if the
/// response is lost or the future is cancelled. Without a replacement, the
/// application must obtain a new grant. Use one provider per grant.
#[derive(Clone)]
pub struct RefreshCredentialProvider {
    client_id: String,
    client_secret: String,
    refresh_token: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for RefreshCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshCredentialProvider")
            .finish_non_exhaustive()
    }
}

impl RefreshCredentialProvider {
    /// Create a provider from the application's AppKey, SecretKey, and refresh token.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        refresh_token: impl Into<String>,
    ) -> Result<Self> {
        let client_id = client_id.into();
        let client_secret = client_secret.into();
        let refresh_token = refresh_token.into();
        if client_id.is_empty() || client_secret.is_empty() || refresh_token.is_empty() {
            return Err(Error::config_invalid(
                "Baidu Netdisk requires a client ID, client secret and refresh token",
            ));
        }
        Ok(Self {
            client_id,
            client_secret,
            refresh_token: Arc::new(Mutex::new(Some(refresh_token))),
        })
    }
}

impl ProvideCredential for RefreshCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Credential>> {
        let mut current = self.refresh_token.lock().await;
        let token = current.as_ref().ok_or_else(|| {
            Error::credential_invalid(
                "Baidu Netdisk refresh token has already been used; reauthorization required",
            )
        })?;
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &self.client_id)
            .append_pair("client_secret", &self.client_secret)
            .append_pair("refresh_token", token)
            .finish();
        let request = http::Request::get(format!("{TOKEN_ENDPOINT}?{query}"))
            .body(Default::default())
            .map_err(|_| Error::unexpected("failed to build Baidu Netdisk token request"))?;

        let started = Timestamp::now();
        // A lost response or cancelled future may have consumed the token.
        let spent = current.take();
        let response = ctx.http_send(request).await.map_err(|error| {
            Error::new(
                error.kind(),
                "Baidu Netdisk token request failed; reauthorization required",
            )
            .set_retryable(false)
        })?;
        if !response.status().is_success() {
            let kind = match response.status() {
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => ErrorKind::CredentialInvalid,
                StatusCode::FORBIDDEN => ErrorKind::PermissionDenied,
                StatusCode::TOO_MANY_REQUESTS => ErrorKind::RateLimited,
                _ => ErrorKind::Unexpected,
            };
            return Err(Error::new(
                kind,
                "Baidu Netdisk token exchange failed; reauthorization required",
            )
            .set_retryable(false)
            .with_context(format!("HTTP status {}", response.status().as_u16())));
        }
        let body: Value = serde_json::from_slice(response.body()).map_err(|_| {
            Error::unexpected("invalid Baidu Netdisk token response; reauthorization required")
        })?;
        if body.get("error").is_some() {
            return Err(Error::credential_invalid(
                "Baidu Netdisk rejected the token exchange; reauthorization required",
            ));
        }
        let replacement = body["refresh_token"]
            .as_str()
            .filter(|value| !value.is_empty() && Some(*value) != spent.as_deref())
            .ok_or_else(|| {
                Error::credential_invalid(
                    "Baidu Netdisk returned no new refresh token; reauthorization required",
                )
            })?;
        // Commit rotation before validating independent fields. A malformed
        // access token or expiry does not undo the server-side exchange.
        *current = Some(replacement.to_owned());
        let access_token = body["access_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                Error::credential_invalid("Baidu Netdisk returned no usable access token")
            })?;
        let expires_at = body["expires_in"]
            .as_u64()
            .filter(|secs| *secs > 0)
            .and_then(|secs| started.checked_add(Duration::from_secs(secs)))
            .filter(|expiry| *expiry > Timestamp::now())
            .ok_or_else(|| {
                Error::credential_invalid("Baidu Netdisk returned an invalid access token lifetime")
            })?;
        Ok(Some(
            Credential::new(access_token).with_expires_at(expires_at),
        ))
    }
}
