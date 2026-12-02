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
use std::time::Duration;

use http::StatusCode;
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, Error, ErrorKind, Result};
use serde::Deserialize;

use crate::Credential;

const TOKEN_ENDPOINT: &str = "https://openapi.baidu.com/oauth/2.0/token";

/// The outcome of an exchange in which Baidu issued a replacement refresh token.
/// Persist the replacement before inspecting the access credential.
#[must_use = "save the replacement refresh token before using the credential"]
pub struct RefreshTokenResponse {
    /// The single-use token for the next exchange.
    pub refresh_token: String,
    /// The access token and its absolute expiry, or the access credential validation error.
    pub credential: Result<Credential>,
}

impl fmt::Debug for RefreshTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenResponse")
            .finish_non_exhaustive()
    }
}

/// Exchange a Baidu Netdisk refresh token using the application's AppKey and SecretKey.
///
/// Serialize exchanges and persistence per authorization, including across processes.
/// Save the returned refresh token even if the access credential is unusable.
/// After dispatch, a lost response or a crash before saving may require reauthorization.
pub async fn exchange_refresh_token(
    ctx: &Context,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<RefreshTokenResponse> {
    validate_grant(client_id, client_secret, refresh_token)?;
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("refresh_token", refresh_token)
        .finish();
    let request = http::Request::get(format!("{TOKEN_ENDPOINT}?{query}"))
        .body(Default::default())
        .map_err(|_| Error::unexpected("failed to build Baidu Netdisk token request"))?;

    let started = Timestamp::now();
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

    // Parse the rotation independently: invalid types or out-of-range numbers in
    // the access credential must not hide a replacement issued by the server.
    #[derive(Deserialize)]
    struct Rotation {
        refresh_token: String,
    }
    let rotation: Rotation = serde_json::from_slice(response.body()).map_err(|_| {
        Error::credential_invalid(
            "Baidu Netdisk returned no usable refresh token; reauthorization required",
        )
    })?;
    if rotation.refresh_token.is_empty() || rotation.refresh_token == refresh_token {
        return Err(Error::credential_invalid(
            "Baidu Netdisk returned no new refresh token; reauthorization required",
        ));
    }
    Ok(RefreshTokenResponse {
        refresh_token: rotation.refresh_token,
        credential: parse_credential(response.body(), started),
    })
}

fn parse_credential(body: &[u8], started: Timestamp) -> Result<Credential> {
    #[derive(Deserialize)]
    struct Access {
        access_token: String,
        expires_in: u64,
        error: Option<serde::de::IgnoredAny>,
    }
    let access: Access = serde_json::from_slice(body)
        .map_err(|_| Error::credential_invalid("invalid Baidu Netdisk access token or lifetime"))?;
    if access.error.is_some() || access.access_token.is_empty() {
        return Err(Error::credential_invalid(
            "Baidu Netdisk returned no usable access token",
        ));
    }
    let expires_at = started
        .checked_add(Duration::from_secs(access.expires_in))
        .filter(|expiry| access.expires_in > 0 && *expiry > Timestamp::now())
        .ok_or_else(|| {
            Error::credential_invalid("Baidu Netdisk returned an invalid access token lifetime")
        })?;
    Ok(Credential::new(access.access_token).with_expires_at(expires_at))
}

pub(crate) fn validate_grant(
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<()> {
    if client_id.is_empty() || client_secret.is_empty() || refresh_token.is_empty() {
        return Err(Error::config_invalid(
            "Baidu Netdisk requires a client ID, client secret and refresh token",
        ));
    }
    Ok(())
}
