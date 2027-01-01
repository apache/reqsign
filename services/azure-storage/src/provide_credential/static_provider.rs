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

use reqsign_core::time::Timestamp;
use reqsign_core::{Context, ProvideCredential};

use crate::credential::Credential;

#[derive(Clone, Debug)]
pub struct StaticCredentialProvider {
    credential: Credential,
}

impl StaticCredentialProvider {
    /// Create a provider for a static Azure Storage shared key.
    pub fn new_shared_key(account_name: &str, account_key: &str) -> Self {
        Self {
            credential: Credential::with_shared_key(account_name, account_key),
        }
    }

    /// Create a provider for a static SAS token with unknown expiration.
    ///
    /// A single leading `?`, as commonly present when copying a SAS URL, is
    /// accepted and removed.
    pub fn new_sas_token(sas_token: &str) -> Self {
        Self {
            credential: Credential::with_sas_token(sas_token),
        }
    }

    /// Create a provider for a static SAS token with an absolute expiration.
    ///
    /// Like [`StaticCredentialProvider::new_sas_token`], the token may start
    /// with a single `?`.
    pub fn new_sas_token_expires_at(sas_token: &str, expires_at: Timestamp) -> Self {
        Self {
            credential: Credential::with_sas_token_expires_at(sas_token, expires_at),
        }
    }

    /// Create a provider for a static bearer token with unknown expiration.
    pub fn new_bearer_token(bearer_token: &str) -> Self {
        Self {
            credential: Credential::with_bearer_token(bearer_token, None),
        }
    }

    /// Create a provider for a static bearer token with an absolute expiration.
    ///
    /// Use this instead of [`Self::new_bearer_token`] when the issuer supplies
    /// an expiry. Reloading this provider does not renew the token.
    pub fn new_bearer_token_expires_at(bearer_token: &str, expires_at: Timestamp) -> Self {
        Self {
            credential: Credential::with_bearer_token(bearer_token, Some(expires_at)),
        }
    }
}
impl ProvideCredential for StaticCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(
        &self,
        _ctx: &Context,
    ) -> Result<Option<Self::Credential>, reqsign_core::Error> {
        Ok(Some(self.credential.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::OsEnv;
    use reqsign_file_read_tokio::TokioFileRead;
    use reqsign_http_send_reqwest::ReqwestHttpSend;

    #[tokio::test]
    async fn test_static_credential_provider_shared_key() {
        let provider = StaticCredentialProvider::new_shared_key("myaccount", "mykey");
        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv);
        let cred = provider.provide_credential(&ctx).await.unwrap();

        match cred {
            Some(Credential::SharedKey {
                account_name,
                account_key,
            }) => {
                assert_eq!(account_name, "myaccount");
                assert_eq!(account_key, "mykey");
            }
            _ => panic!("Expected SharedKey credential"),
        }
    }

    #[tokio::test]
    async fn test_static_credential_provider_sas_token() {
        let provider = StaticCredentialProvider::new_sas_token("mysastoken");
        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv);
        let cred = provider.provide_credential(&ctx).await.unwrap();

        match cred {
            Some(Credential::SasToken { token, .. }) => {
                assert_eq!(token, "mysastoken");
            }
            _ => panic!("Expected SasToken credential"),
        }
    }

    #[tokio::test]
    async fn test_static_credential_provider_expiring_sas_token() {
        let expires_at = Timestamp::now() + std::time::Duration::from_secs(60);
        let provider = StaticCredentialProvider::new_sas_token_expires_at("mysastoken", expires_at);
        let credential = provider
            .provide_credential(&crate::test_context())
            .await
            .expect("provider must succeed");

        match credential {
            Some(Credential::SasToken {
                token,
                expires_at: Some(actual),
            }) => {
                assert_eq!(token, "mysastoken");
                assert_eq!(actual, expires_at);
            }
            other => panic!("expected expiring SAS token, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_static_credential_provider_bearer_token() {
        let provider = StaticCredentialProvider::new_bearer_token("mybearertoken");
        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv);
        let cred = provider.provide_credential(&ctx).await.unwrap();

        match cred {
            Some(Credential::BearerToken { token, expires_in }) => {
                assert_eq!(token, "mybearertoken");
                assert!(expires_in.is_none());
            }
            _ => panic!("Expected BearerToken credential"),
        }
    }

    #[tokio::test]
    async fn static_bearer_expiry_is_fixed_across_signing_attempts() -> reqsign_core::Result<()> {
        use crate::RequestSigner;
        use http::header::AUTHORIZATION;
        use reqsign_core::{ErrorKind, Signer};
        use std::time::Duration;

        let now: Timestamp = "2026-01-01T00:00:00Z".parse()?;
        let expires_at = now + Duration::from_secs(21);
        let provider =
            StaticCredentialProvider::new_bearer_token_expires_at("test-token", expires_at);
        let signer = Signer::new(
            Context::new(),
            provider.clone(),
            RequestSigner::bearer().with_time(now),
        );
        let (mut req, _) = http::Request::get("https://management.azure.com/subscriptions")
            .body(())
            .unwrap()
            .into_parts();
        signer.sign(&mut req, None).await?;
        assert_eq!(req.headers[AUTHORIZATION], "Bearer test-token");
        assert!(req.headers[AUTHORIZATION].is_sensitive());

        // Reloading cannot extend the token past Azure's 20-second operation deadline.
        let signer = Signer::new(
            Context::new(),
            provider,
            RequestSigner::bearer().with_time(now + Duration::from_secs(1)),
        );
        req.headers.remove(AUTHORIZATION);
        let err = signer.sign(&mut req, None).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert!(!req.headers.contains_key(AUTHORIZATION));
        Ok(())
    }
}
