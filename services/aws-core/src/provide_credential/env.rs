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

use crate::{Credential, constants::*};
use reqsign_core::{Context, Error, ProvideCredential, Result};

/// EnvCredentialProvider loads AWS credentials from environment variables.
///
/// This provider looks for the following environment variables:
/// - `AWS_ACCESS_KEY_ID`: The AWS access key ID
/// - `AWS_SECRET_ACCESS_KEY`: The AWS secret access key
/// - `AWS_SESSION_TOKEN`: The AWS session token (optional). If absent, a non-empty
///   legacy `AWS_SECURITY_TOKEN` is used instead.
/// - `AWS_CREDENTIAL_EXPIRATION`: The absolute expiration exported by the AWS CLI (optional)
///
/// With both keys present, a non-empty expiration must be an ISO 8601 timestamp
/// with a UTC offset or `Z`. Missing or empty values leave the expiration unknown.
#[derive(Debug, Default, Clone)]
pub struct EnvCredentialProvider;

impl EnvCredentialProvider {
    /// Create a new EnvCredentialProvider.
    pub fn new() -> Self {
        Self
    }
}
impl ProvideCredential for EnvCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let mut envs = ctx.env_vars();
        let (Some(access_key_id), Some(secret_access_key)) = (
            envs.remove(AWS_ACCESS_KEY_ID),
            envs.remove(AWS_SECRET_ACCESS_KEY),
        ) else {
            return Ok(None);
        };

        let expires_in = envs
            .get(AWS_CREDENTIAL_EXPIRATION)
            .filter(|value| !value.is_empty())
            .map(|value| value.parse())
            .transpose()
            .map_err(|_| {
                Error::config_invalid("AWS_CREDENTIAL_EXPIRATION must be an ISO 8601 timestamp")
            })?;

        Ok(Some(Credential {
            access_key_id,
            secret_access_key,
            session_token: envs.remove(AWS_SESSION_TOKEN).or_else(|| {
                envs.remove(AWS_SECURITY_TOKEN)
                    .filter(|token| !token.is_empty())
            }),
            expires_in,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::{ErrorKind, OsEnv, StaticEnv};
    use reqsign_file_read_tokio::TokioFileRead;
    use reqsign_http_send_reqwest::ReqwestHttpSend;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_env_credential_provider() -> anyhow::Result<()> {
        // Test with valid credentials
        let envs = HashMap::from([
            (AWS_ACCESS_KEY_ID.to_string(), "test_access_key".to_string()),
            (
                AWS_SECRET_ACCESS_KEY.to_string(),
                "test_secret_key".to_string(),
            ),
        ]);

        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv)
            .with_env(StaticEnv {
                home_dir: None,
                envs,
            });

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_some());
        let cred = cred.unwrap();
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert!(cred.session_token.is_none());

        Ok(())
    }

    async fn load_session(expiration: Option<&str>) -> Result<Credential> {
        let mut envs = HashMap::from([
            (AWS_ACCESS_KEY_ID.into(), "test_access_key".into()),
            (AWS_SECRET_ACCESS_KEY.into(), "test_secret_key".into()),
            (AWS_SESSION_TOKEN.into(), "test_session_token".into()),
        ]);
        if let Some(value) = expiration {
            envs.insert("AWS_CREDENTIAL_EXPIRATION".into(), value.into());
        }
        let ctx = Context::new().with_env(StaticEnv {
            home_dir: None,
            envs,
        });
        Ok(EnvCredentialProvider::new()
            .provide_credential(&ctx)
            .await?
            .expect("environment credentials must be loaded"))
    }

    #[tokio::test]
    async fn test_env_credential_provider_with_session_token() -> Result<()> {
        let cred = load_session(None).await?;
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert_eq!(cred.session_token.as_deref(), Some("test_session_token"));
        assert_eq!(cred.expires_in, None);
        assert_eq!(load_session(Some("")).await?.expires_in, None);
        Ok(())
    }

    #[tokio::test]
    async fn legacy_security_token_is_a_fallback_for_session_token() -> Result<()> {
        let provider = EnvCredentialProvider::new();
        for (session_token, legacy_token, expected) in [
            (None, "legacy", Some("legacy")),
            (Some("current"), "legacy", Some("current")),
            (None, "", None),
        ] {
            let mut envs = HashMap::from([
                (AWS_ACCESS_KEY_ID.into(), "test_access_key".into()),
                (AWS_SECRET_ACCESS_KEY.into(), "test_secret_key".into()),
                ("AWS_SECURITY_TOKEN".into(), legacy_token.into()),
            ]);
            if let Some(token) = session_token {
                envs.insert("AWS_SESSION_TOKEN".into(), token.into());
            }
            let ctx = Context::new().with_env(StaticEnv {
                home_dir: None,
                envs,
            });
            let cred = provider.provide_credential(&ctx).await?.unwrap();
            assert_eq!(cred.session_token.as_deref(), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn honors_aws_cli_credential_expiration() -> Result<()> {
        let deadline = "2030-01-02T03:04:05Z".parse()?;
        for value in ["2030-01-02T03:04:05Z", "2030-01-02T05:04:05+02:00"] {
            let cred = load_session(Some(value)).await?;
            assert_eq!(cred.expires_in, Some(deadline));
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_expiration_without_echoing_the_value() {
        let value = "invalid-private-value";
        let err = load_session(Some(value)).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
        assert!(err.to_string().contains("AWS_CREDENTIAL_EXPIRATION"));
        assert!(!format!("{err:?}").contains(value));
    }

    #[tokio::test]
    async fn test_env_credential_provider_missing_credentials() -> anyhow::Result<()> {
        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv)
            .with_env(StaticEnv::default());

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_env_credential_provider_partial_credentials() -> anyhow::Result<()> {
        // An incomplete key pair must not trigger expiration parsing.
        let envs = HashMap::from([
            (AWS_ACCESS_KEY_ID.into(), "test_access_key".into()),
            ("AWS_CREDENTIAL_EXPIRATION".into(), "invalid".into()),
        ]);

        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
            .with_env(OsEnv)
            .with_env(StaticEnv {
                home_dir: None,
                envs,
            });

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_none());

        Ok(())
    }
}
