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

use reqsign_core::time::Timestamp;
use reqsign_core::{Context, Error, ProvideCredential, Result};

use crate::jwt::{JWT_LIFETIME, Purpose, sign_service_account_jwt};
use crate::{Credential, ServiceAccount};

use super::oauth::checked_expiration;

#[derive(Clone)]
enum Target {
    Audience(String),
    Scope(String),
}

/// Issues a locally signed RS256 JWT for a Google API that supports direct JWT authentication.
///
/// Select the API's required audience or OAuth scope when constructing the
/// provider. The JWT can be used for header authentication with `RequestSigner`.
#[derive(Clone)]
pub struct SelfSignedJwtCredentialProvider {
    account: ServiceAccount,
    target: Target,
}

impl fmt::Debug for SelfSignedJwtCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfSignedJwtCredentialProvider")
            .finish_non_exhaustive()
    }
}

impl SelfSignedJwtCredentialProvider {
    /// Sign a JWT with an audience claim.
    pub fn for_audience(sa: ServiceAccount, audience: impl Into<String>) -> Self {
        Self {
            account: sa,
            target: Target::Audience(audience.into()),
        }
    }

    /// Sign a JWT with a scope claim.
    pub fn for_scope(sa: ServiceAccount, scope: impl Into<String>) -> Self {
        Self {
            account: sa,
            target: Target::Scope(scope.into()),
        }
    }
}

impl ProvideCredential for SelfSignedJwtCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let sub = self.account.client_email();
        let purpose = match &self.target {
            Target::Audience(aud) if !aud.is_empty() => Purpose::Audience { aud, sub },
            Target::Scope(scope) if !scope.is_empty() => Purpose::Scope { scope, sub },
            _ => {
                return Err(Error::config_invalid(
                    "self-signed Google JWT requires a non-empty audience or scope",
                ));
            }
        };
        // Match the whole-second iat and exp claims encoded in the JWT.
        let issued_at = Timestamp::from_second(Timestamp::now().as_second())?;
        let jwt = sign_service_account_jwt(ctx, &self.account, purpose, issued_at)?;
        let expires_at = checked_expiration(issued_at, JWT_LIFETIME)?;
        Ok(Some(
            Credential::with_self_signed_jwt(jwt, expires_at)
                .with_metadata(self.account.metadata().clone()),
        ))
    }
}
