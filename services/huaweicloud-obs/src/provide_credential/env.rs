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
use reqsign_core::{Context, ProvideCredential, Result};

/// EnvCredentialProvider loads Huawei Cloud credentials from environment variables.
///
/// This provider looks for the following environment variables:
/// - `HUAWEI_CLOUD_ACCESS_KEY_ID`: The Huawei Cloud access key ID
/// - `HUAWEI_CLOUD_SECRET_ACCESS_KEY`: The Huawei Cloud secret access key
/// - `HUAWEI_CLOUD_SECURITY_TOKEN`: The Huawei Cloud security token (optional)
///
/// If either key is missing, the provider tries `OBS_ACCESS_KEY_ID` and
/// `OBS_SECRET_ACCESS_KEY` with an optional `OBS_SECURITY_TOKEN`. These SDK
/// values are trimmed and blank values ignored. The two sets are never mixed.
#[derive(Debug, Default, Clone)]
pub struct EnvCredentialProvider {}

impl EnvCredentialProvider {
    /// Create a new EnvCredentialProvider.
    pub fn new() -> Self {
        Self {}
    }
}
impl ProvideCredential for EnvCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let mut envs = ctx.env_vars();
        if let (Some(ak), Some(sk)) = (
            envs.remove(HUAWEI_CLOUD_ACCESS_KEY_ID),
            envs.remove(HUAWEI_CLOUD_SECRET_ACCESS_KEY),
        ) {
            return Ok(Some(Credential::new(
                ak,
                sk,
                envs.remove(HUAWEI_CLOUD_SECURITY_TOKEN),
            )));
        }

        // The OBS SDK trims its own values and treats blank ones as absent.
        let obs = |key: &str| {
            envs.get(key)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let (Some(ak), Some(sk)) = (obs(OBS_ACCESS_KEY_ID), obs(OBS_SECRET_ACCESS_KEY)) else {
            return Ok(None);
        };
        Ok(Some(Credential::new(ak, sk, obs(OBS_SECURITY_TOKEN))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::StaticEnv;
    use reqsign_file_read_tokio::TokioFileRead;
    use reqsign_http_send_reqwest::ReqwestHttpSend;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_env_credential_provider() -> anyhow::Result<()> {
        let envs = HashMap::from([
            (
                HUAWEI_CLOUD_ACCESS_KEY_ID.to_string(),
                "test_access_key".to_string(),
            ),
            (
                HUAWEI_CLOUD_SECRET_ACCESS_KEY.to_string(),
                "test_secret_key".to_string(),
            ),
        ]);

        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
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
        assert!(cred.security_token.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_env_credential_provider_with_security_token() -> anyhow::Result<()> {
        let envs = HashMap::from([
            (
                HUAWEI_CLOUD_ACCESS_KEY_ID.to_string(),
                "test_access_key".to_string(),
            ),
            (
                HUAWEI_CLOUD_SECRET_ACCESS_KEY.to_string(),
                "test_secret_key".to_string(),
            ),
            (
                HUAWEI_CLOUD_SECURITY_TOKEN.to_string(),
                "test_security_token".to_string(),
            ),
        ]);

        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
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
        assert_eq!(cred.security_token, Some("test_security_token".to_string()));

        Ok(())
    }

    #[tokio::test]
    async fn obs_sdk_credentials_use_the_environment_slot() -> Result<()> {
        let ctx = Context::new().with_env(StaticEnv {
            home_dir: None,
            envs: HashMap::from([
                ("OBS_ACCESS_KEY_ID".into(), " obs-id ".into()),
                ("OBS_SECRET_ACCESS_KEY".into(), "obs-secret\n".into()),
                ("OBS_SECURITY_TOKEN".into(), " obs-token ".into()),
            ]),
        });
        let cred = crate::DefaultCredentialProvider::new()
            .provide_credential(&ctx)
            .await?
            .expect("expected OBS SDK credentials");
        assert_eq!(cred.access_key_id, "obs-id");
        assert_eq!(cred.secret_access_key, "obs-secret");
        assert_eq!(cred.security_token.as_deref(), Some("obs-token"));

        let disabled = crate::DefaultCredentialProvider::builder().no_env().build();
        assert!(disabled.provide_credential(&ctx).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn obs_sdk_fallback_keeps_keys_and_tokens_together() -> Result<()> {
        async fn load(vars: &[(&str, &str)]) -> Result<Option<Credential>> {
            let ctx = Context::new().with_env(StaticEnv {
                home_dir: None,
                envs: vars.iter().map(|&(k, v)| (k.into(), v.into())).collect(),
            });
            EnvCredentialProvider::new().provide_credential(&ctx).await
        }

        let primary = load(&[
            (HUAWEI_CLOUD_ACCESS_KEY_ID, "primary-id"),
            (HUAWEI_CLOUD_SECRET_ACCESS_KEY, "primary-secret"),
            ("OBS_ACCESS_KEY_ID", "obs-id"),
            ("OBS_SECRET_ACCESS_KEY", "obs-secret"),
            ("OBS_SECURITY_TOKEN", "obs-token"),
        ])
        .await?
        .unwrap();
        assert_eq!(primary.access_key_id, "primary-id");
        assert_eq!(primary.secret_access_key, "primary-secret");
        assert!(primary.security_token.is_none());

        let fallback = load(&[
            (HUAWEI_CLOUD_ACCESS_KEY_ID, "primary-id"),
            (HUAWEI_CLOUD_SECURITY_TOKEN, "primary-token"),
            ("OBS_ACCESS_KEY_ID", "obs-id"),
            ("OBS_SECRET_ACCESS_KEY", "obs-secret"),
            ("OBS_SECURITY_TOKEN", "  "),
        ])
        .await?
        .unwrap();
        assert_eq!(fallback.access_key_id, "obs-id");
        assert_eq!(fallback.secret_access_key, "obs-secret");
        assert!(fallback.security_token.is_none());

        let mixed = [
            (HUAWEI_CLOUD_ACCESS_KEY_ID, "id"),
            ("OBS_SECRET_ACCESS_KEY", "secret"),
        ];
        assert!(load(&mixed).await?.is_none());
        let blank = [("OBS_ACCESS_KEY_ID", "id"), ("OBS_SECRET_ACCESS_KEY", "  ")];
        assert!(load(&blank).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_env_credential_provider_missing_credentials() -> anyhow::Result<()> {
        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default());

        let provider = EnvCredentialProvider::new();
        let cred = provider.provide_credential(&ctx).await?;
        assert!(cred.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_env_credential_provider_partial_credentials() -> anyhow::Result<()> {
        // Only access key ID
        let envs = HashMap::from([(
            HUAWEI_CLOUD_ACCESS_KEY_ID.to_string(),
            "test_access_key".to_string(),
        )]);

        let ctx = crate::test_context()
            .with_file_read(TokioFileRead)
            .with_http_send(ReqwestHttpSend::default())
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
