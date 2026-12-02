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
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, Error, ProvideCredential, Result, SigningCredential};
use std::fmt;
use std::mem;
use std::sync::Arc;

use crate::refresh::validate_grant;
use crate::{Credential, RefreshTokenResponse, exchange_refresh_token};

type SaveRefreshToken = dyn Fn(&str) -> Result<()> + Send + Sync;

enum State {
    Ready(String),
    PendingSave(RefreshTokenResponse),
    Spent,
}

/// Renews a Baidu Netdisk access token and hands each rotation to its owner.
/// Provider clones serialize both the exchange and the save callback.
#[derive(Clone)]
pub struct RefreshCredentialProvider {
    client_id: String,
    client_secret: String,
    state: Arc<Mutex<State>>,
    save_refresh_token: Arc<SaveRefreshToken>,
}

impl fmt::Debug for RefreshCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshCredentialProvider")
            .finish_non_exhaustive()
    }
}

impl RefreshCredentialProvider {
    /// Create a provider from the AppKey, SecretKey, current refresh token and a save callback.
    ///
    /// The callback must durably replace the saved refresh token before returning success.
    /// If saving fails, the next call retries saving the same replacement before any new
    /// exchange. Use one provider per authorization. Callers with asynchronous storage
    /// can use [`exchange_refresh_token`] directly.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        refresh_token: impl Into<String>,
        save_refresh_token: impl Fn(&str) -> Result<()> + Send + Sync + 'static,
    ) -> Result<Self> {
        let client_id = client_id.into();
        let client_secret = client_secret.into();
        let refresh_token = refresh_token.into();
        validate_grant(&client_id, &client_secret, &refresh_token)?;
        Ok(Self {
            client_id,
            client_secret,
            state: Arc::new(Mutex::new(State::Ready(refresh_token))),
            save_refresh_token: Arc::new(save_refresh_token),
        })
    }
}

impl ProvideCredential for RefreshCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Credential>> {
        let mut state = self.state.lock().await;
        // Leave the token spent if the exchange is cancelled after dispatch.
        let rotation = match mem::replace(&mut *state, State::Spent) {
            State::Ready(token) => {
                exchange_refresh_token(ctx, &self.client_id, &self.client_secret, &token).await?
            }
            State::PendingSave(rotation) => rotation,
            State::Spent => {
                return Err(Error::credential_invalid(
                    "Baidu Netdisk refresh token has already been used; reauthorization required",
                ));
            }
        };
        if let Err(err) = (self.save_refresh_token)(&rotation.refresh_token) {
            *state = State::PendingSave(rotation);
            return Err(Error::new(
                err.kind(),
                "failed to save rotated Baidu Netdisk refresh token",
            )
            .set_retryable(err.is_retryable()));
        }
        *state = State::Ready(rotation.refresh_token);
        let credential = rotation.credential?;
        // A retry of the save may finish long after the exchange.
        if !credential.is_valid_at(Timestamp::now()) {
            return Err(Error::credential_invalid(
                "Baidu Netdisk access token expired before persistence completed",
            ));
        }
        Ok(Some(credential))
    }
}
