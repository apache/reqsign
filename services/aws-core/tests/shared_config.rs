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

mod common;

use bytes::Bytes;
use reqsign_aws_core::{IMDSv2RegionProvider, ProfileCredentialProvider, SharedConfig};
use reqsign_core::{
    Context, Error, ErrorKind, FileRead, HttpSend, ProvideCredential, Result, Sleep, SleepDyn,
    StaticEnv,
};
use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

#[derive(Debug, Clone, Default)]
struct Files(HashMap<String, Vec<u8>>);
impl FileRead for Files {
    async fn file_read(&self, path: &str) -> Result<Vec<u8>> {
        self.0
            .get(path)
            .cloned()
            .ok_or_else(|| Error::unexpected("file absent"))
    }
}

#[derive(Debug)]
struct NoIo;
impl HttpSend for NoIo {
    async fn http_send(&self, _: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
        panic!("unexpected network discovery")
    }
}
impl FileRead for NoIo {
    async fn file_read(&self, _: &str) -> Result<Vec<u8>> {
        panic!("unexpected file read")
    }
}
impl reqsign_core::CommandExecute for NoIo {
    async fn command_execute(&self, _: &str, _: &[&str]) -> Result<reqsign_core::CommandOutput> {
        panic!("unexpected credential process")
    }
}

fn context(files: &[(&str, &str)], env: &[(&str, &str)]) -> Context {
    crate::common::test_context()
        .with_file_read(Files(
            files
                .iter()
                .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                .collect(),
        ))
        .with_env(StaticEnv {
            home_dir: Some("/test-home".into()),
            envs: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        })
        .with_http_send(NoIo)
        .with_command_execute(NoIo)
}

#[tokio::test]
async fn selection_merge_and_no_side_effects() -> Result<()> {
    let ctx = context(
        &[
            (
                "/test-home/.aws/config",
                r#"[default]
region = default-region
sigv4a_signing_region_set = *
[profile example]
region = config-region
sigv4a_signing_region_set = eu-west-1
endpoint_url = https://s3.example.invalid
credential_process = forbidden
sso_session = forbidden
role_arn = forbidden
aws_secret_access_key = secret-value
"#,
            ),
            (
                "/test-home/.aws/credentials",
                "[example]\nregion = credentials-region\naws_access_key_id = key\nsigv4a_signing_region_set = us-west-2, us-west-*\n",
            ),
        ],
        &[("AWS_PROFILE", "example")],
    );
    let config = SharedConfig::new().with_imds(IMDSv2RegionProvider::new());
    let profile = config.load(&ctx).await?;
    assert_eq!(profile.name(), "example");
    assert_eq!(
        profile.sigv4a_signing_region_set(),
        Some("us-west-2,us-west-*")
    );
    assert_eq!(profile.region(), Some("credentials-region"));
    assert_eq!(profile.endpoint_url(), Some("https://s3.example.invalid"));
    assert_eq!(profile.get("aws_access_key_id"), Some("key"));
    assert_eq!(profile.get("aws_secret_access_key"), Some("secret-value"));
    assert!(!format!("{profile:?}").contains("secret-value"));
    assert_eq!(
        config.resolve_region(&ctx).await?.as_deref(),
        Some("credentials-region")
    );
    let explicit = SharedConfig::new()
        .with_profile("default")
        .load(&ctx)
        .await?;
    assert_eq!(explicit.region(), Some("default-region"));
    assert_eq!(explicit.sigv4a_signing_region_set(), Some("*"));
    let missing = config.with_profile("missing").load(&ctx).await?;
    assert_eq!(missing.region(), None);
    assert_eq!(missing.endpoint_url(), None);
    assert_eq!(missing.sigv4a_signing_region_set(), None);
    Ok(())
}

#[tokio::test]
async fn default_profile_and_alternate_paths() -> Result<()> {
    let ctx = context(
        &[
            (
                "/config",
                "[default]\nregion = config-region\nendpoint_url = https://config.invalid\n",
            ),
            ("/credentials", "[default]\nregion = credentials-region\n"),
            ("/explicit-config", "[default]\nregion = explicit-region\n"),
            (
                "/explicit-credentials",
                "[default]\nendpoint_url = https://explicit.invalid\n",
            ),
        ],
        &[
            ("AWS_CONFIG_FILE", "/config"),
            ("AWS_SHARED_CREDENTIALS_FILE", "/credentials"),
        ],
    );
    let p = SharedConfig::new().load(&ctx).await?;
    assert_eq!(p.name(), "default");
    assert_eq!(p.region(), Some("credentials-region"));
    assert_eq!(p.endpoint_url(), Some("https://config.invalid"));
    let p = SharedConfig::new()
        .with_config_file("/explicit-config")
        .with_credentials_file("/explicit-credentials")
        .load(&ctx)
        .await?;
    assert_eq!(p.region(), Some("explicit-region"));
    assert_eq!(p.endpoint_url(), Some("https://explicit.invalid"));
    Ok(())
}

#[tokio::test]
async fn profile_default_replaces_default() -> Result<()> {
    let default = "[default]\nregion = default-region\nendpoint_url = https://default.invalid\naws_access_key_id = default-key\naws_secret_access_key = default-secret\n";
    let prefixed = "[profile default]\nregion = prefixed-region\naws_access_key_id = prefixed-key\n\
                    [profile  default]\naws_secret_access_key = prefixed-secret\n";
    for content in [
        prefixed.to_string(),
        format!("{default}{prefixed}"),
        format!("{prefixed}{default}"),
    ] {
        let ctx = context(&[("/test-home/.aws/config", &content)], &[]);
        let profile = SharedConfig::new().load(&ctx).await?;
        assert_eq!(profile.region(), Some("prefixed-region"));
        assert_eq!(profile.endpoint_url(), None);
        let credential = ProfileCredentialProvider::new()
            .provide_credential(&ctx)
            .await?
            .expect("credential must be loaded");
        assert_eq!(credential.access_key_id, "prefixed-key");
        assert_eq!(credential.secret_access_key, "prefixed-secret");
    }

    // The credentials file has no `profile` prefix.
    let ctx = context(&[("/test-home/.aws/credentials", prefixed)], &[]);
    assert_eq!(SharedConfig::new().load(&ctx).await?.region(), None);
    Ok(())
}

#[tokio::test]
async fn other_case_of_profile_default_does_not_replace_default() -> Result<()> {
    let ctx = context(
        &[(
            "/test-home/.aws/config",
            "[default]\nregion = west\naws_access_key_id = ordinary\naws_secret_access_key = one\n[profile Default]\nregion = east\naws_access_key_id = named\naws_secret_access_key = two\n",
        )],
        &[],
    );
    let profile = SharedConfig::new().load(&ctx).await?;
    assert_eq!(profile.region(), Some("west"));
    let named = SharedConfig::new()
        .with_profile("Default")
        .load(&ctx)
        .await?;
    assert_eq!(named.region(), Some("east"));
    let credential = ProfileCredentialProvider::new()
        .provide_credential(&ctx)
        .await?
        .expect("credential must be loaded");
    assert_eq!(credential.access_key_id, "ordinary");
    Ok(())
}

#[tokio::test]
async fn property_names_are_case_insensitive() -> Result<()> {
    let ctx = context(
        &[
            (
                "/test-home/.aws/config",
                "[default]\nRegion = config-region\n",
            ),
            (
                "/test-home/.aws/credentials",
                "[default]\nAWS_ACCESS_KEY_ID = Key\nAWS_SECRET_ACCESS_KEY = Secret\n",
            ),
        ],
        &[],
    );
    let profile = SharedConfig::new().load(&ctx).await?;
    assert_eq!(profile.region(), Some("config-region"));
    let credential = ProfileCredentialProvider::new()
        .provide_credential(&ctx)
        .await?
        .expect("credential must be loaded");
    assert_eq!(credential.access_key_id, "Key");
    assert_eq!(credential.secret_access_key, "Secret");
    Ok(())
}

#[tokio::test]
async fn lower_case_property_name_wins_over_other_cases() -> Result<()> {
    let upper = "AWS_ACCESS_KEY_ID = upper\n";
    let lower = "aws_access_key_id = lower\n";
    for keys in [format!("{upper}{lower}"), format!("{lower}{upper}")] {
        let content = format!("[default]\n{keys}aws_secret_access_key = secret\n");
        let ctx = context(&[("/test-home/.aws/config", &content)], &[]);
        let credential = ProfileCredentialProvider::new()
            .provide_credential(&ctx)
            .await?
            .expect("credential must be loaded");
        assert_eq!(credential.access_key_id, "lower");
        let profile = SharedConfig::new().load(&ctx).await?;
        assert_eq!(profile.get("aws_access_key_id"), Some("lower"));
    }
    Ok(())
}

#[tokio::test]
async fn profile_get_ignores_case() -> Result<()> {
    let ctx = context(
        &[("/test-home/.aws/config", "[default]\nRole_Arn = role\n")],
        &[],
    );
    let profile = SharedConfig::new().load(&ctx).await?;
    for key in ["Role_Arn", "role_arn", "ROLE_ARN"] {
        assert_eq!(profile.get(key), Some("role"));
    }
    assert_eq!(profile.get("missing"), None);
    Ok(())
}

#[tokio::test]
async fn override_and_environment_precedence() -> Result<()> {
    let ctx = context(
        &[(
            "/test-home/.aws/config",
            "[default]\nregion = profile-region\nendpoint_url = https://profile.invalid\n",
        )],
        &[
            ("AWS_REGION", "env-region"),
            ("AWS_DEFAULT_REGION", "env-default-region"),
            ("AWS_ENDPOINT_URL", "https://env.invalid"),
        ],
    );
    let p = SharedConfig::new().load(&ctx).await?;
    assert_eq!(p.region(), Some("env-region"));
    assert_eq!(p.get("region"), Some("profile-region"));
    assert_eq!(p.endpoint_url(), Some("https://env.invalid"));
    let p = SharedConfig::new()
        .with_region("explicit-region")
        .with_endpoint_url("https://explicit.invalid")
        .load(&ctx)
        .await?;
    assert_eq!(p.region(), Some("explicit-region"));
    assert_eq!(p.endpoint_url(), Some("https://explicit.invalid"));
    let ctx = ctx.with_file_read(NoIo);
    assert_eq!(
        SharedConfig::new().resolve_region(&ctx).await?.as_deref(),
        Some("env-region")
    );
    assert_eq!(
        SharedConfig::new()
            .with_region("explicit")
            .resolve_region(&ctx)
            .await?
            .as_deref(),
        Some("explicit")
    );
    let ctx = context(&[], &[("AWS_DEFAULT_REGION", "fallback")]).with_file_read(NoIo);
    assert_eq!(
        SharedConfig::new().resolve_region(&ctx).await?.as_deref(),
        Some("fallback")
    );
    Ok(())
}

#[tokio::test]
async fn sigv4a_signing_region_set_precedence_and_csv() -> Result<()> {
    let files = [(
        "/test-home/.aws/config",
        "[default]\nsigv4a_signing_region_set = eu-west-1, , eu-central-1, eu-west-1, \ncredential_process = forbidden\n",
    )];
    for (explicit, env, expected) in [
        (
            Some(" us-west-2, us-west-1 "),
            Some("*"),
            Some("us-west-2,us-west-1"),
        ),
        (
            None,
            Some(" , ap-southeast-2 ,\t, eu-west-* , "),
            Some("ap-southeast-2,eu-west-*"),
        ),
        (None, None, Some("eu-west-1,eu-central-1,eu-west-1")),
        (Some(""), Some("*"), None),
        (Some("\t ,  , "), Some("*"), None),
        (None, Some(""), None),
        (None, Some("  \t  "), None),
        (None, Some(", ,"), None),
    ] {
        let env_var = env.map(|value| ("AWS_SIGV4A_SIGNING_REGION_SET", value));
        let ctx = context(&files, env_var.as_slice());
        let mut config = SharedConfig::new().with_imds(IMDSv2RegionProvider::new());
        if let Some(value) = explicit {
            config = config.with_sigv4a_signing_region_set(value);
        }
        let profile = config.load(&ctx).await?;
        assert_eq!(
            profile.sigv4a_signing_region_set(),
            expected,
            "explicit={explicit:?}, env={env:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn empty_sigv4a_signing_region_set_in_credentials_takes_precedence() -> Result<()> {
    let ctx = context(
        &[
            (
                "/test-home/.aws/config",
                "[default]\nsigv4a_signing_region_set = *\n",
            ),
            (
                "/test-home/.aws/credentials",
                "[default]\nsigv4a_signing_region_set = \t \n",
            ),
        ],
        &[],
    );
    let profile = SharedConfig::new().load(&ctx).await?;
    assert_eq!(profile.sigv4a_signing_region_set(), None);
    Ok(())
}

#[tokio::test]
async fn missing_malformed_and_literal_values() -> Result<()> {
    let ctx = context(&[], &[]);
    assert!(SharedConfig::new().load(&ctx).await?.region().is_none());
    assert!(SharedConfig::new().resolve_region(&ctx).await?.is_none());
    let ctx = ctx
        .with_env(StaticEnv {
            home_dir: None,
            envs: HashMap::new(),
        })
        .with_file_read(NoIo);
    assert!(SharedConfig::new().load(&ctx).await?.region().is_none());
    for path in ["/test-home/.aws/config", "/test-home/.aws/credentials"] {
        let ctx = context(&[(path, "[unterminated-secret-value")], &[]);
        let err = SharedConfig::new().load(&ctx).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
        assert!(!format!("{err:?}").contains("secret-value"));
    }
    let ctx = context(
        &[(
            "/test-home/.aws/config",
            r#"[default]
credential_process = "C:\Program Files\helper.exe" "argument with spaces" 'a#b;c' ; comment
s3 =
  # nested settings
  endpoint_url = https://nested.invalid ; comment

; more settings
  addressing_style = path
region = us-east-1
"#,
        )],
        &[],
    );
    let p = SharedConfig::new().load(&ctx).await?;
    assert_eq!(
        p.get("credential_process"),
        Some(r#""C:\Program Files\helper.exe" "argument with spaces" 'a#b;c'"#)
    );
    assert_eq!(
        p.get("s3"),
        Some("\nendpoint_url = https://nested.invalid\naddressing_style = path")
    );
    assert_eq!(p.region(), Some("us-east-1"));
    assert_eq!(p.endpoint_url(), None);
    Ok(())
}

#[tokio::test]
async fn repeated_sections_merge_and_credentials_override_config() -> Result<()> {
    let ctx = context(
        &[
            (
                "/test-home/.aws/config",
                "\u{feff}[ profile \t dev ]# settings\r\nregion=west\r\naws_session_token=old\r\n",
            ),
            (
                "/test-home/.aws/credentials",
                "\u{feff}[ dev ]\r\naws_access_key_id = key\r\n\
                 [other]\r\naws_access_key_id = other\r\n\
                 [dev]; continued\r\naws_secret_access_key = a=b#c;d \t# ignored\r\n\
                 AWS_SESSION_TOKEN = token;part#2\t; ignored\r\n",
            ),
        ],
        &[("AWS_PROFILE", "dev")],
    );
    let profile = SharedConfig::new().load(&ctx).await?;
    assert_eq!(profile.region(), Some("west"));
    assert_eq!(profile.get("aws_session_token"), Some("token;part#2"));
    let credential = ProfileCredentialProvider::new()
        .provide_credential(&ctx)
        .await?
        .expect("credentials from both blocks");
    assert_eq!(credential.access_key_id, "key");
    assert_eq!(credential.secret_access_key, "a=b#c;d");
    assert_eq!(credential.session_token.as_deref(), Some("token;part#2"));
    Ok(())
}

#[derive(Debug, Clone)]
struct Metadata {
    requests: Arc<Mutex<Vec<String>>>,
    fail_at: Option<&'static str>,
    pending_at: Option<&'static str>,
    region: &'static str,
}
impl Default for Metadata {
    fn default() -> Self {
        Self {
            requests: Default::default(),
            fail_at: None,
            pending_at: None,
            region: "us-east-2\n",
        }
    }
}
impl HttpSend for Metadata {
    async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
        let path = req.uri().path();
        self.requests.lock().unwrap().push(req.uri().to_string());
        if self.pending_at == Some(path) {
            return std::future::pending().await;
        }
        if self.fail_at == Some(path) {
            return Ok(http::Response::builder()
                .status(503)
                .body(Bytes::from_static(b"unavailable"))
                .unwrap());
        }
        let body = match path {
            "/latest/api/token" => {
                assert_eq!(req.method(), http::Method::PUT);
                assert_eq!(
                    req.headers()["x-aws-ec2-metadata-token-ttl-seconds"],
                    "21600"
                );
                "secret-imds-token"
            }
            "/latest/meta-data/placement/region" => {
                assert_eq!(req.method(), http::Method::GET);
                assert_eq!(
                    req.headers()["x-aws-ec2-metadata-token"],
                    "secret-imds-token"
                );
                self.region
            }
            "/latest/meta-data/iam/security-credentials/" => "test-role",
            "/latest/meta-data/iam/security-credentials/test-role" => {
                assert_eq!(
                    req.headers()["x-aws-ec2-metadata-token"],
                    "secret-imds-token"
                );
                r#"{"Code":"Success","AccessKeyId":"key","SecretAccessKey":"secret","Token":"session","Expiration":"2099-01-01T00:00:00Z"}"#
            }
            _ => panic!("unexpected metadata lookup: {path}"),
        };
        Ok(http::Response::new(Bytes::from(body)))
    }
}

#[tokio::test]
async fn metadata_discovery_and_endpoint_selection() -> Result<()> {
    for (explicit, env, host) in [
        (None, vec![], "http://169.254.169.254"),
        (
            None,
            vec![("AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE", "IPv6")],
            "http://[fd00:ec2::254]",
        ),
        (
            None,
            vec![("AWS_EC2_METADATA_SERVICE_ENDPOINT", "http://env.invalid")],
            "http://env.invalid",
        ),
        (
            Some("http://explicit.invalid/"),
            vec![("AWS_EC2_METADATA_SERVICE_ENDPOINT", "http://env.invalid")],
            "http://explicit.invalid",
        ),
    ] {
        let http = Metadata::default();
        let ctx = context(&[], &env).with_http_send(http.clone());
        let mut provider = IMDSv2RegionProvider::new();
        if let Some(endpoint) = explicit {
            provider = provider.with_endpoint(endpoint);
        }
        let config = SharedConfig::new().with_imds(provider.clone());
        assert!(config.load(&ctx).await?.region().is_none());
        assert!(http.requests.lock().unwrap().is_empty());
        assert_eq!(
            config.resolve_region(&ctx).await?.as_deref(),
            Some("us-east-2")
        );
        assert_eq!(
            *http.requests.lock().unwrap(),
            vec![
                format!("{host}/latest/api/token"),
                format!("{host}/latest/meta-data/placement/region")
            ]
        );
        assert!(!format!("{provider:?}").contains("secret-imds-token"));
    }
    Ok(())
}

#[tokio::test]
async fn disabled_metadata_and_missing_region() -> Result<()> {
    let ctx = context(&[], &[("AWS_EC2_METADATA_DISABLED", "TRUE")]);
    let config = SharedConfig::new().with_imds(IMDSv2RegionProvider::new());
    assert!(config.resolve_region(&ctx).await?.is_none());
    Ok(())
}

fn now_or_never<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = pin!(fut);
    let mut cx = TaskContext::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

#[test]
fn metadata_reports_a_missing_timer_immediately() {
    let ctx = Context::new().with_http_send(Metadata {
        pending_at: Some("/latest/api/token"),
        ..Default::default()
    });
    let err = now_or_never(IMDSv2RegionProvider::new().resolve_region(&ctx))
        .expect("a missing timer must not leave discovery pending")
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unexpected);
    assert!(err.to_string().contains("no sleeper configured"));
    assert!(!err.is_retryable());
}

#[test]
fn metadata_uses_the_configured_timer_and_timeout() {
    #[derive(Debug)]
    struct Elapsed;

    impl Sleep for Elapsed {
        async fn sleep(&self, duration: Duration) -> Result<()> {
            assert_eq!(duration, Duration::from_secs(17));
            Ok(())
        }
    }

    let timer: Arc<dyn SleepDyn> = Arc::new(Elapsed);
    let ctx = Context::new().with_sleep(timer).with_http_send(Metadata {
        pending_at: Some("/latest/meta-data/placement/region"),
        ..Default::default()
    });
    let err = now_or_never(
        IMDSv2RegionProvider::new()
            .with_timeout(Duration::from_secs(17))
            .resolve_region(&ctx),
    )
    .expect("the injected timer has already elapsed")
    .unwrap_err();
    assert!(err.to_string().contains("timed out"));
    assert!(err.is_retryable());
}

#[tokio::test]
async fn metadata_failures_and_deadline_cover_both_requests() {
    for path in ["/latest/api/token", "/latest/meta-data/placement/region"] {
        let http = Metadata {
            fail_at: Some(path),
            ..Default::default()
        };
        let ctx = context(&[], &[]).with_http_send(http.clone());
        assert!(
            IMDSv2RegionProvider::new()
                .resolve_region(&ctx)
                .await
                .is_err()
        );
        assert!(
            http.requests
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .ends_with(path)
        );
        let http = Metadata {
            pending_at: Some(path),
            ..Default::default()
        };
        let ctx = context(&[], &[]).with_http_send(http.clone());
        let err = IMDSv2RegionProvider::new()
            .with_timeout(Duration::from_millis(10))
            .resolve_region(&ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
        assert!(err.is_retryable());
        assert!(
            http.requests
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .ends_with(path)
        );
    }
    for region in ["", "\n", "invalid region"] {
        let ctx = context(&[], &[]).with_http_send(Metadata {
            region,
            ..Default::default()
        });
        let err = IMDSv2RegionProvider::new()
            .resolve_region(&ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid IMDS region"));
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn credential_provider_uses_the_same_profile_and_files() -> Result<()> {
    use reqsign_core::ProvideCredential;
    let ctx = context(
        &[
            (
                "/config",
                "[profile selected]\nregion = eu-west-1\naws_access_key_id = config-key\naws_secret_access_key = config-secret\n",
            ),
            (
                "/credentials",
                "[selected]\naws_access_key_id = credentials-key\naws_secret_access_key = credentials-secret\n",
            ),
        ],
        &[
            ("AWS_PROFILE", "selected"),
            ("AWS_CONFIG_FILE", "/config"),
            ("AWS_SHARED_CREDENTIALS_FILE", "/credentials"),
        ],
    );
    let profile = SharedConfig::new().load(&ctx).await?;
    let credential = reqsign_aws_core::ProfileCredentialProvider::new()
        .provide_credential(&ctx)
        .await?
        .unwrap();
    assert_eq!(profile.region(), Some("eu-west-1"));
    assert_eq!(
        profile.get("aws_access_key_id"),
        Some(credential.access_key_id.as_str())
    );
    assert_eq!(
        profile.get("aws_secret_access_key"),
        Some(credential.secret_access_key.as_str())
    );
    let ctx = ctx.with_file_read(Files(HashMap::from([
        ("/config".into(), b"[profile selected]\naws_access_key_id = config-key\naws_secret_access_key = config-secret\n".to_vec()),
        ("/credentials".into(), b"[selected]\naws_access_key_id = incomplete-key\naws_session_token = unrelated-token\n".to_vec()),
    ])));
    let credential = reqsign_aws_core::ProfileCredentialProvider::new()
        .provide_credential(&ctx)
        .await?
        .unwrap();
    assert_eq!(credential.access_key_id, "config-key");
    assert_eq!(credential.secret_access_key, "config-secret");
    assert_eq!(credential.session_token, None);
    Ok(())
}

#[tokio::test]
async fn metadata_transport_failure_is_an_error() {
    let ctx = context(&[], &[]).with_http_send(reqsign_core::NoopHttpSend);
    let err = IMDSv2RegionProvider::new()
        .resolve_region(&ctx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("failed to connect to IMDS"));
}

#[tokio::test]
async fn metadata_credentials_and_region_share_protocol_with_scoped_tokens() -> Result<()> {
    let http = Metadata::default();
    let ctx = context(&[], &[]).with_http_send(http.clone());
    let credentials = reqsign_aws_core::IMDSv2CredentialProvider::new();
    let credential = reqsign_core::ProvideCredential::provide_credential(&credentials, &ctx)
        .await?
        .unwrap();
    assert_eq!(credential.access_key_id, "key");
    assert_eq!(credential.session_token.as_deref(), Some("session"));
    assert_eq!(http.requests.lock().unwrap().len(), 3);
    assert!(!format!("{credentials:?}").contains("secret-imds-token"));
    http.requests.lock().unwrap().clear();

    let provider = IMDSv2RegionProvider::new();
    provider.resolve_region(&ctx).await?;
    provider.resolve_region(&ctx).await?;
    assert_eq!(http.requests.lock().unwrap().len(), 3);
    let ctx = context(
        &[],
        &[("AWS_EC2_METADATA_SERVICE_ENDPOINT", "http://other.invalid")],
    )
    .with_http_send(http.clone());
    provider.resolve_region(&ctx).await?;
    let requests = http.requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[3], "http://other.invalid/latest/api/token");
    Ok(())
}
