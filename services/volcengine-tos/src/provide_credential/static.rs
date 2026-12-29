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

use reqsign_core::Context;
use reqsign_core::ProvideCredential;
use reqsign_core::Result;
use reqsign_core::time::Timestamp;

use super::super::credential::Credential;

/// StaticCredentialProvider provides static Volcengine credentials.
///
/// This provider is used when you have the access key ID and secret access key
/// directly and want to use them without any dynamic loading.
#[derive(Debug, Clone)]
pub struct StaticCredentialProvider {
    credential: Credential,
}

impl StaticCredentialProvider {
    /// Create a new StaticCredentialProvider with access key ID and secret access key.
    pub fn new(access_key_id: &str, access_key_secret: &str) -> Self {
        Self {
            credential: Credential::new(access_key_id, access_key_secret),
        }
    }

    /// Set the security token.
    pub fn with_security_token(mut self, token: &str) -> Self {
        self.credential = self.credential.with_session_token(token);
        self
    }

    /// Set the absolute expiration returned with these temporary credentials.
    ///
    /// The expiration is unknown by default. Reloading this provider does not
    /// renew the credentials or extend their lifetime.
    pub fn with_expires_at(mut self, expires_at: Timestamp) -> Self {
        self.credential = self.credential.with_expires_at(expires_at);
        self
    }
}

impl ProvideCredential for StaticCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, _ctx: &Context) -> Result<Option<Self::Credential>> {
        Ok(Some(self.credential.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_static_credential_provider() -> anyhow::Result<()> {
        let ctx = crate::test_context();

        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key");
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_some());
        let cred = cred.unwrap();
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert!(cred.session_token.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_static_credential_provider_with_security_token() -> anyhow::Result<()> {
        let ctx = crate::test_context();

        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key")
            .with_security_token("test_security_token");
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_some());
        let cred = cred.unwrap();
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert_eq!(cred.session_token, Some("test_security_token".to_string()));
        assert!(cred.expires_at.is_none());

        let expires_at = "2030-01-02T03:04:05Z".parse()?;
        let provider = provider.with_expires_at(expires_at);
        let expiring = provider.provide_credential(&ctx).await?.unwrap();
        assert_eq!(expiring.expires_at, Some(expires_at));
        assert_eq!(expiring.session_token, cred.session_token);

        Ok(())
    }

    #[test]
    fn debug_redacts_static_credentials() {
        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key")
            .with_security_token("test_security_token");
        for rendered in [format!("{provider:?}"), format!("{provider:#?}")] {
            for secret in ["test_access_key", "test_secret_key", "test_security_token"] {
                assert!(!rendered.contains(secret), "{rendered}");
            }
        }
    }
}
