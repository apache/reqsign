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

use super::super::constants::*;
use super::super::credential::Credential;

/// EnvCredentialProvider loads Volcengine credentials from environment variables.
///
/// This provider looks for the following environment variables:
/// - `VOLCENGINE_ACCESS_KEY_ID`: The Volcengine access key ID
/// - `VOLCENGINE_SECRET_ACCESS_KEY`: The Volcengine secret access key
/// - `VOLCENGINE_SESSION_TOKEN`: The Volcengine session token (optional)
///
/// If either key is missing, the provider tries `TOS_ACCESS_KEY` and
/// `TOS_SECRET_KEY` with an optional `TOS_SECURITY_TOKEN`. The TOS SDK values
/// are trimmed and blank values are ignored. The two sets are never mixed.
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
        let env = ctx.env_vars();
        let get = |key: &str| env.get(key).map(String::as_str);
        // Select a complete pair and its own optional token, never individual aliases.
        let (ak, sk, token) = match (get(ENV_ACCESS_KEY_ID), get(ENV_SECRET_ACCESS_KEY)) {
            (Some(ak), Some(sk)) => (ak, sk, get(ENV_SESSION_TOKEN)),
            _ => {
                let tos = |key: &str| get(key).map(str::trim).filter(|s| !s.is_empty());
                let (Some(ak), Some(sk)) = (tos(ENV_TOS_ACCESS_KEY), tos(ENV_TOS_SECRET_KEY))
                else {
                    return Ok(None);
                };
                (ak, sk, tos(ENV_TOS_SECURITY_TOKEN))
            }
        };
        let mut cred = Credential::new(ak, sk);
        if let Some(token) = token {
            cred = cred.with_session_token(token);
        }
        Ok(Some(cred))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::StaticEnv;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_env_credential_provider() -> anyhow::Result<()> {
        let envs = HashMap::from([
            (ENV_ACCESS_KEY_ID.to_string(), "test_access_key".to_string()),
            (
                ENV_SECRET_ACCESS_KEY.to_string(),
                "test_secret_key".to_string(),
            ),
        ]);

        let ctx = crate::test_context().with_env(StaticEnv {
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

    #[tokio::test]
    async fn test_env_credential_provider_with_session_token() -> anyhow::Result<()> {
        let envs = HashMap::from([
            (ENV_ACCESS_KEY_ID.to_string(), "test_access_key".to_string()),
            (
                ENV_SECRET_ACCESS_KEY.to_string(),
                "test_secret_key".to_string(),
            ),
            (
                ENV_SESSION_TOKEN.to_string(),
                "test_session_token".to_string(),
            ),
        ]);

        let ctx = crate::test_context().with_env(StaticEnv {
            home_dir: None,
            envs,
        });

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_some());
        let cred = cred.unwrap();
        assert_eq!(cred.access_key_id, "test_access_key");
        assert_eq!(cred.secret_access_key, "test_secret_key");
        assert_eq!(cred.session_token, Some("test_session_token".to_string()));

        Ok(())
    }

    #[tokio::test]
    async fn tos_sdk_variables_work_through_the_environment_slot() -> Result<()> {
        let ctx = Context::new().with_env(StaticEnv {
            home_dir: None,
            envs: HashMap::from([
                ("TOS_ACCESS_KEY".into(), " tos-id ".into()),
                ("TOS_SECRET_KEY".into(), "tos-secret".into()),
                ("TOS_SECURITY_TOKEN".into(), "tos-token".into()),
            ]),
        });
        let cred = crate::DefaultCredentialProvider::new()
            .provide_credential(&ctx)
            .await?
            .expect("the TOS SDK key pair should be recognized");
        assert_eq!(cred.access_key_id, "tos-id");
        assert_eq!(cred.secret_access_key, "tos-secret");
        assert_eq!(cred.session_token.as_deref(), Some("tos-token"));

        let disabled = crate::DefaultCredentialProvider::builder().no_env().build();
        assert!(disabled.provide_credential(&ctx).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn environment_credentials_never_mix_variable_sets() -> Result<()> {
        async fn load(vars: &[(&str, &str)]) -> Result<Option<Credential>> {
            let ctx = Context::new().with_env(StaticEnv {
                home_dir: None,
                envs: vars.iter().map(|&(k, v)| (k.into(), v.into())).collect(),
            });
            EnvCredentialProvider::new().provide_credential(&ctx).await
        }

        let mixed = [
            (ENV_ACCESS_KEY_ID, "primary-id"),
            ("TOS_SECRET_KEY", "tos-secret"),
        ];
        assert!(load(&mixed).await?.is_none());
        let blank = [("TOS_ACCESS_KEY", "  "), ("TOS_SECRET_KEY", "tos-secret")];
        assert!(load(&blank).await?.is_none());

        let fallback = load(&[
            (ENV_ACCESS_KEY_ID, "primary-id"),
            (ENV_SESSION_TOKEN, "primary-token"),
            ("TOS_ACCESS_KEY", "tos-id"),
            ("TOS_SECRET_KEY", "tos-secret"),
        ])
        .await?
        .unwrap();
        assert_eq!(fallback.access_key_id, "tos-id");
        assert_eq!(fallback.secret_access_key, "tos-secret");
        assert!(fallback.session_token.is_none());

        let primary = load(&[
            (ENV_ACCESS_KEY_ID, "primary-id"),
            (ENV_SECRET_ACCESS_KEY, "primary-secret"),
            ("TOS_ACCESS_KEY", "tos-id"),
            ("TOS_SECRET_KEY", "tos-secret"),
            ("TOS_SECURITY_TOKEN", "tos-token"),
        ])
        .await?
        .unwrap();
        assert_eq!(primary.access_key_id, "primary-id");
        assert_eq!(primary.secret_access_key, "primary-secret");
        assert!(primary.session_token.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_env_credential_provider_missing_credentials() -> anyhow::Result<()> {
        let ctx = crate::test_context().with_env(StaticEnv::default());

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_env_credential_provider_partial_credentials() -> anyhow::Result<()> {
        let envs = HashMap::from([(ENV_ACCESS_KEY_ID.to_string(), "test_access_key".to_string())]);

        let ctx = crate::test_context().with_env(StaticEnv {
            home_dir: None,
            envs,
        });

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_none());

        Ok(())
    }
}
