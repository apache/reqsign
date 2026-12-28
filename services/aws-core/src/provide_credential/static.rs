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

use crate::Credential;
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, ProvideCredential, Result};

/// StaticCredentialProvider provides static AWS credentials.
///
/// For temporary credentials, use [`Self::with_session_token`] and
/// [`Self::with_expires_at`] with values from the same session. This provider
/// does not refresh the session or extend its lifetime when reloaded.
#[derive(Debug, Clone)]
pub struct StaticCredentialProvider {
    credential: Credential,
}

impl StaticCredentialProvider {
    /// Create a new StaticCredentialProvider with access key ID and secret access key.
    pub fn new(access_key_id: &str, secret_access_key: &str) -> Self {
        Self {
            credential: Credential {
                access_key_id: access_key_id.to_string(),
                secret_access_key: secret_access_key.to_string(),
                ..Default::default()
            },
        }
    }

    /// Set the session token.
    pub fn with_session_token(mut self, token: &str) -> Self {
        self.credential.session_token = Some(token.to_string());
        self
    }

    /// Set the absolute expiration of the supplied credentials.
    ///
    /// Without this setting, the expiration is unknown. When set, the credentials
    /// must outlast the requested signing operation, including any presigned URL.
    pub fn with_expires_at(mut self, expires_at: Timestamp) -> Self {
        self.credential.expires_in = Some(expires_at);
        self
    }
}

impl ProvideCredential for StaticCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, _: &Context) -> Result<Option<Self::Credential>> {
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
    async fn test_static_credential_provider() -> anyhow::Result<()> {
        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv);

        // Test with basic credentials
        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key");
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_some());
        let cred = cred.unwrap();
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert!(cred.session_token.is_none());
        assert!(cred.expires_in.is_none());

        // Test with session token
        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key")
            .with_session_token("test_session_token");
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_some());
        let cred = cred.unwrap();
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert_eq!(cred.session_token, Some("test_session_token".to_string()));
        assert!(cred.expires_in.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn static_expiration_is_absolute_across_loads() -> Result<()> {
        let expires_at = "2030-01-02T03:04:05Z".parse()?;
        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key")
            .with_expires_at(expires_at)
            .with_session_token("test_session_token");
        let ctx = Context::new();
        for _ in 0..2 {
            let cred = provider.provide_credential(&ctx).await?.unwrap();
            assert_eq!(cred.expires_in, Some(expires_at));
            assert_eq!(cred.session_token.as_deref(), Some("test_session_token"));
        }
        Ok(())
    }

    #[test]
    fn debug_redacts_static_credentials() {
        let provider = StaticCredentialProvider::new("test_access_key", "test_secret_key")
            .with_session_token("test_session_token");
        for rendered in [format!("{provider:?}"), format!("{provider:#?}")] {
            for secret in ["test_access_key", "test_secret_key", "test_session_token"] {
                assert!(!rendered.contains(secret), "{rendered}");
            }
        }
    }
}
