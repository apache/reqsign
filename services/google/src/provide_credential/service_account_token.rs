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

use std::fmt::{self, Debug, Formatter};
use std::time::Duration;

use log::debug;
use reqsign_core::time::Timestamp;
use reqsign_core::{
    Context, Error, ProvideCredential, ProvideCredentialDyn, Result, SigningCredential,
};
use serde::Deserialize;

use crate::constants::TOKEN_OPERATION_HEADROOM;
use crate::credential::{Credential, ServiceAccount, Token};
use crate::jwt::{Purpose, sign_service_account_jwt};

use super::oauth::{
    OAUTH_TOKEN_ENDPOINT, checked_expiration, exchange_jwt_bearer, resolve_scope,
    validate_token_uri,
};

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

enum Source {
    ServiceAccount(ServiceAccount),
    Provider(Box<dyn ProvideCredentialDyn<Credential = Credential>>),
}

/// Exchanges a service-account credential for an OAuth access token.
///
/// The provider returns a token-only [`Credential`] with a non-optional absolute
/// expiration and preserves the source service account email as signer identity.
/// This makes service-account JSON loaded by providers such as
/// [`super::FileCredentialProvider`] usable as the source of a Google credential
/// granter without requiring the host application to implement the JWT bearer
/// exchange.
///
/// The provider performs an OAuth exchange on every call. Cache and refresh
/// behavior remains owned by the outer [`reqsign_core::Signer`] or
/// [`reqsign_core::Granter`]. It is not inserted into the default credential
/// provider chain.
///
/// # Example
///
/// ```no_run
/// use reqsign_core::{Context, Granter};
/// use reqsign_google::{
///     CredentialAccessBoundaryGrant, CredentialAccessBoundaryPermissions,
///     FileCredentialProvider, ServerSideCredentialAccessBoundaryGranter,
///     ServiceAccountTokenCredentialProvider,
/// };
///
/// # async fn example(context: Context) -> reqsign_core::Result<()> {
/// let source = ServiceAccountTokenCredentialProvider::from_provider(
///     FileCredentialProvider::new("/path/to/service-account.json"),
/// );
/// let grant = CredentialAccessBoundaryGrant::for_object_prefix(
///     "example-bucket",
///     "customer-a/",
///     CredentialAccessBoundaryPermissions::OBJECT_VIEWER,
/// );
/// let credential = Granter::new(
///     context,
///     source,
///     ServerSideCredentialAccessBoundaryGranter::new(grant),
/// )
/// .grant(None)
/// .await?;
/// # let _ = credential;
/// # Ok(())
/// # }
/// ```
pub struct ServiceAccountTokenCredentialProvider {
    source: Source,
    scope: Option<String>,
    subject: Option<String>,
    token_uri: String,
}

impl Debug for ServiceAccountTokenCredentialProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceAccountTokenCredentialProvider")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl ServiceAccountTokenCredentialProvider {
    /// Create a provider bound to one service account.
    pub fn new(service_account: ServiceAccount) -> Self {
        Self {
            source: Source::ServiceAccount(service_account),
            scope: None,
            subject: None,
            token_uri: OAUTH_TOKEN_ENDPOINT.to_string(),
        }
    }

    /// Create a provider that loads its service account from another provider.
    ///
    /// `None` from the source provider is preserved. A returned credential must
    /// contain a valid service account; other credential variants are rejected
    /// before the OAuth request is sent.
    pub fn from_provider(
        provider: impl ProvideCredential<Credential = Credential> + 'static,
    ) -> Self {
        Self {
            source: Source::Provider(Box::new(provider)),
            scope: None,
            subject: None,
            token_uri: OAUTH_TOKEN_ENDPOINT.to_string(),
        }
    }

    /// Set the OAuth scope.
    ///
    /// This value takes precedence over `GOOGLE_SCOPE`. When neither is set,
    /// the Google Cloud platform scope is used.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Set the Workspace user delegated to by the service-account OAuth assertion.
    ///
    /// The service account must be authorized for domain-wide delegation.
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Set the trusted OAuth token URI used for both the request and JWT audience.
    ///
    /// Defaults to `https://oauth2.googleapis.com/token`. The URI must be absolute
    /// HTTP(S), with a host and without userinfo or a fragment. HTTP is intended
    /// for trusted local testing; use HTTPS for production credentials.
    /// Validation errors never include the supplied URI.
    ///
    /// The endpoint receives a signed assertion. The caller must trust it and
    /// configure its HTTP transport's TLS and redirect policy accordingly.
    /// No endpoint discovery or fallback is performed after an exchange fails.
    ///
    /// Credential-file `token_uri` is not selected automatically. Adapters can
    /// extract that field from trusted input and pass it here; their explicit
    /// configuration should take precedence. See the crate's OAuth endpoint example.
    pub fn with_token_uri(mut self, token_uri: impl Into<String>) -> Result<Self> {
        let token_uri = token_uri.into();
        validate_token_uri(&token_uri)?;
        self.token_uri = token_uri;
        Ok(self)
    }
}

impl ProvideCredential for ServiceAccountTokenCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let source_credential;
        let (service_account, metadata) = match &self.source {
            Source::ServiceAccount(account) => (account, account.metadata()),
            Source::Provider(provider) => {
                let Some(credential) = provider.provide_credential_dyn(ctx).await? else {
                    return Ok(None);
                };
                source_credential = credential;
                let account = source_credential.service_account().ok_or_else(|| {
                    Error::credential_invalid(
                        "service account OAuth token provider requires a service-account credential",
                    )
                })?;
                (account, source_credential.metadata())
            }
        };

        let scope = resolve_scope(ctx, self.scope.as_deref());
        debug!("exchanging a service-account assertion for an OAuth access token");
        let assertion = sign_service_account_jwt(
            ctx,
            service_account,
            Purpose::OAuth {
                aud: &self.token_uri,
                scope: &scope,
                sub: self.subject.as_deref(),
            },
            Timestamp::now(),
        )?;
        let request_started_at = Timestamp::now();
        let response = exchange_jwt_bearer(ctx, &self.token_uri, &assertion).await?;
        let token = parse_token_response(&response, request_started_at)?;
        let required_until = checked_expiration(Timestamp::now(), TOKEN_OPERATION_HEADROOM)?;
        if !token.is_valid_at(required_until) {
            return Err(Error::credential_invalid(
                "service account OAuth token is not valid long enough for Google signing",
            ));
        }
        Ok(Some(
            Credential::with_token(token)
                .with_signer_email(service_account.client_email())
                .with_metadata(metadata.clone()),
        ))
    }
}

fn parse_token_response(body: &[u8], request_started_at: Timestamp) -> Result<Token> {
    let response: TokenResponse = serde_json::from_slice(body)
        .map_err(|_| Error::unexpected("failed to parse service account OAuth token response"))?;
    if response.access_token.is_empty() || response.expires_in == 0 {
        return Err(Error::unexpected(
            "service account OAuth token response is malformed",
        ));
    }
    let expires_at =
        checked_expiration(request_started_at, Duration::from_secs(response.expires_in))?;
    Ok(Token::new(response.access_token, Some(expires_at)))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap, VecDeque};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http::{HeaderMap, Method, header::CONTENT_TYPE};
    use reqsign_core::hash::base64_decode;
    use reqsign_core::{ErrorKind, FileRead, Granter, HttpSend, StaticEnv, time::Timestamp};
    use serde_json::Value;

    use crate::constants::{DEFAULT_SCOPE, GOOGLE_SCOPE};
    use crate::{
        CredentialAccessBoundaryGrant, CredentialAccessBoundaryPermissions,
        DefaultCredentialProvider, FileCredentialProvider,
        ServerSideCredentialAccessBoundaryGranter, StaticCredentialProvider,
    };

    use super::*;

    #[derive(Debug)]
    struct CapturedRequest {
        method: Method,
        uri: String,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    #[derive(Clone, Debug, Default)]
    struct MockHttpSend {
        responses: Arc<Mutex<VecDeque<http::Response<Bytes>>>>,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
    }

    impl MockHttpSend {
        fn new(responses: impl IntoIterator<Item = http::Response<Bytes>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into_iter().collect())),
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn requests(&self) -> std::sync::MutexGuard<'_, Vec<CapturedRequest>> {
            self.requests.lock().expect("lock must not be poisoned")
        }
    }

    impl HttpSend for MockHttpSend {
        async fn http_send(&self, request: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            let (parts, body) = request.into_parts();
            self.requests
                .lock()
                .expect("lock must not be poisoned")
                .push(CapturedRequest {
                    method: parts.method,
                    uri: parts.uri.to_string(),
                    headers: parts.headers,
                    body: body.to_vec(),
                });
            self.responses
                .lock()
                .expect("lock must not be poisoned")
                .pop_front()
                .ok_or_else(|| Error::unexpected("mock HTTP response is missing"))
        }
    }

    #[derive(Clone, Debug)]
    struct FixedFileRead {
        content: Arc<Vec<u8>>,
    }

    impl FixedFileRead {
        fn new(content: impl Into<Vec<u8>>) -> Self {
            Self {
                content: Arc::new(content.into()),
            }
        }
    }

    impl FileRead for FixedFileRead {
        async fn file_read(&self, _path: &str) -> Result<Vec<u8>> {
            Ok(self.content.as_ref().clone())
        }
    }

    #[derive(Debug)]
    struct FixedProvider {
        credential: Option<Credential>,
    }

    impl ProvideCredential for FixedProvider {
        type Credential = Credential;

        async fn provide_credential(&self, _ctx: &Context) -> Result<Option<Self::Credential>> {
            Ok(self.credential.clone())
        }
    }

    fn service_account() -> ServiceAccount {
        ServiceAccount::new(
            "provider@example.iam.gserviceaccount.com",
            include_str!("../../tests/fixtures/rsa_pkcs8.pem"),
        )
    }

    fn service_account_json(service_account: &ServiceAccount) -> String {
        serde_json::json!({
            "type": "service_account",
            "private_key": service_account.private_key(),
            "client_email": service_account.client_email(),
        })
        .to_string()
    }

    fn response(status: http::StatusCode, body: impl Into<Bytes>) -> http::Response<Bytes> {
        http::Response::builder()
            .status(status)
            .body(body.into())
            .expect("response must build")
    }

    fn oauth_success(access_token: &str, expires_in: u64) -> http::Response<Bytes> {
        response(
            http::StatusCode::OK,
            serde_json::to_vec(&serde_json::json!({
                "access_token": access_token,
                "expires_in": expires_in,
                "token_type": "Bearer",
            }))
            .expect("response JSON must serialize"),
        )
    }

    fn cab_success(access_token: &str, expires_in: u64) -> http::Response<Bytes> {
        response(
            http::StatusCode::OK,
            serde_json::to_vec(&serde_json::json!({
                "access_token": access_token,
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": expires_in,
            }))
            .expect("response JSON must serialize"),
        )
    }

    fn form_fields(body: &[u8]) -> BTreeMap<String, String> {
        form_urlencoded::parse(body).into_owned().collect()
    }

    fn decode_jwt_json(segment: &str) -> Value {
        let mut standard = segment.replace('-', "+").replace('_', "/");
        while !standard.len().is_multiple_of(4) {
            standard.push('=');
        }
        serde_json::from_slice(&base64_decode(&standard).expect("JWT segment must decode"))
            .expect("JWT segment must contain JSON")
    }

    #[tokio::test]
    async fn exchanges_service_account_with_exact_request_shape() -> Result<()> {
        let http = MockHttpSend::new([oauth_success("source-token", 3600)]);
        let service_account = service_account().with_private_key_id("delegation-kid");
        let provider = ServiceAccountTokenCredentialProvider::new(service_account.clone())
            .with_scope("scope-a scope-b")
            .with_subject("workspace-user@example.test");
        let output = provider
            .provide_credential(&crate::test_context().with_http_send(http.clone()))
            .await?
            .expect("credential must be returned");

        assert!(output.service_account().is_none());
        assert_eq!(output.signer_email(), Some(service_account.client_email()));
        let token = output.token().expect("token must be present");
        assert_eq!(token.access_token(), "source-token");
        assert!(token.expires_at().is_some());

        let requests = http.requests();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.uri, OAUTH_TOKEN_ENDPOINT);
        assert_eq!(
            request.headers[CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );

        let fields = form_fields(&request.body);
        assert_eq!(
            fields["grant_type"],
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        );
        let segments = fields["assertion"].split('.').collect::<Vec<_>>();
        assert_eq!(segments.len(), 3);
        assert_eq!(
            decode_jwt_json(segments[0]),
            serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "delegation-kid"})
        );
        let claims = decode_jwt_json(segments[1]);
        assert_eq!(claims["iss"], service_account.client_email());
        assert_eq!(claims["scope"], "scope-a scope-b");
        assert_eq!(claims["sub"], "workspace-user@example.test");
        assert_eq!(claims["aud"], OAUTH_TOKEN_ENDPOINT);
        assert_eq!(
            claims["exp"].as_u64().expect("exp must be an integer")
                - claims["iat"].as_u64().expect("iat must be an integer"),
            3600
        );
        Ok(())
    }

    #[test]
    fn scope_precedence_is_explicit_then_environment_then_default() {
        let ctx = crate::test_context().with_env(StaticEnv {
            home_dir: None,
            envs: HashMap::from([(GOOGLE_SCOPE.to_string(), "environment-scope".to_string())]),
        });
        assert_eq!(
            resolve_scope(&ctx, Some("explicit-scope")),
            "explicit-scope"
        );
        assert_eq!(resolve_scope(&ctx, None), "environment-scope");
        assert_eq!(resolve_scope(&crate::test_context(), None), DEFAULT_SCOPE);
    }

    #[tokio::test]
    async fn rejects_invalid_source_before_oauth_io_and_preserves_none() -> Result<()> {
        let http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(http.clone());

        let missing = ServiceAccountTokenCredentialProvider::from_provider(FixedProvider {
            credential: None,
        });
        assert!(missing.provide_credential(&ctx).await?.is_none());

        let wrong_variant = ServiceAccountTokenCredentialProvider::from_provider(FixedProvider {
            credential: Some(Credential::with_token(Token::new("source-token", None))),
        });
        let err = wrong_variant
            .provide_credential(&ctx)
            .await
            .expect_err("token-only source must be rejected");
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);

        let invalid_key = ServiceAccountTokenCredentialProvider::new(ServiceAccount::new(
            "provider@example.iam.gserviceaccount.com",
            "private-key-secret",
        ));
        let err = invalid_key
            .provide_credential(&ctx)
            .await
            .expect_err("invalid private key must be rejected");
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_eq!(http.requests().len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn accepts_file_and_default_service_account_sources() -> Result<()> {
        let service_account = service_account();
        let content = service_account_json(&service_account).into_bytes();

        let file_http = MockHttpSend::new([oauth_success("file-token", 3600)]);
        let file_context = crate::test_context()
            .with_file_read(FixedFileRead::new(content.clone()))
            .with_http_send(file_http);
        let file_output = ServiceAccountTokenCredentialProvider::from_provider(
            FileCredentialProvider::new("/service-account.json"),
        )
        .provide_credential(&file_context)
        .await?
        .expect("file source must return a credential");
        assert_eq!(
            file_output
                .token()
                .expect("file source token must be present")
                .access_token(),
            "file-token"
        );

        let default_http = MockHttpSend::new([oauth_success("default-token", 3600)]);
        let default_context = crate::test_context()
            .with_file_read(FixedFileRead::new(content))
            .with_http_send(default_http)
            .with_env(StaticEnv {
                home_dir: None,
                envs: HashMap::from([(
                    crate::constants::GOOGLE_APPLICATION_CREDENTIALS.to_string(),
                    "/service-account.json".to_string(),
                )]),
            });
        let default_output =
            ServiceAccountTokenCredentialProvider::from_provider(DefaultCredentialProvider::new())
                .provide_credential(&default_context)
                .await?
                .expect("default source must return a credential");
        assert_eq!(
            default_output
                .token()
                .expect("default source token must be present")
                .access_token(),
            "default-token"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_token_that_is_too_short_after_oauth_io() {
        let http = MockHttpSend::new([oauth_success("short-token", 5)]);
        let err = ServiceAccountTokenCredentialProvider::new(service_account())
            .provide_credential(&crate::test_context().with_http_send(http.clone()))
            .await
            .expect_err("short OAuth token must be rejected");

        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_eq!(http.requests().len(), 1);
    }

    #[test]
    fn expiration_is_anchored_and_checked_without_panicking() {
        let started_at: Timestamp = "2030-01-01T00:00:00.987654321Z"
            .parse()
            .expect("timestamp must parse");
        let token = parse_token_response(
            br#"{"access_token":"source-token","expires_in":3600}"#,
            started_at,
        )
        .expect("response must parse");
        assert_eq!(
            token.expires_at(),
            Some(
                "2030-01-01T01:00:00.987654321Z"
                    .parse()
                    .expect("timestamp must parse")
            )
        );

        let near_limit: Timestamp = "9999-12-30T21:59:59Z"
            .parse()
            .expect("timestamp must parse");
        let err = parse_token_response(
            br#"{"access_token":"source-token","expires_in":2}"#,
            near_limit,
        )
        .expect_err("overflow must be rejected");
        assert_eq!(err.kind(), ErrorKind::Unexpected);

        for malformed in [
            br#"{"access_token":"source-token"}"#.as_slice(),
            br#"{"access_token":"","expires_in":3600}"#.as_slice(),
            br#"{"access_token":"source-token","expires_in":0}"#.as_slice(),
        ] {
            assert!(parse_token_response(malformed, started_at).is_err());
        }
    }

    #[tokio::test]
    async fn redacts_provider_debug_and_oauth_errors() {
        let service_account = service_account();
        let source_json = service_account_json(&service_account);
        let provider = ServiceAccountTokenCredentialProvider::from_provider(
            StaticCredentialProvider::new(source_json),
        );
        let debug = format!("{provider:?}");
        assert!(!debug.contains(service_account.private_key()));
        assert!(!debug.contains("BEGIN PRIVATE KEY"));

        let body = br#"{
            "error":"invalid_grant",
            "error_description":"private-key-secret assertion-secret access-token-secret"
        }"#;
        let http = MockHttpSend::new([response(http::StatusCode::BAD_REQUEST, body.as_slice())]);
        let err = provider
            .provide_credential(&crate::test_context().with_http_send(http))
            .await
            .expect_err("OAuth error must be returned");
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        let rendered = format!("{err:?}");
        assert!(rendered.contains("oauth_error: invalid_grant"));
        assert!(!rendered.contains("private-key-secret"));
        assert!(!rendered.contains("assertion-secret"));
        assert!(!rendered.contains("access-token-secret"));
    }

    #[tokio::test]
    async fn composes_static_service_account_with_server_side_cab() -> Result<()> {
        let http = MockHttpSend::new([
            oauth_success("source-token", 3600),
            cab_success("downscoped-token", 600),
        ]);
        let service_account = service_account();
        let source = ServiceAccountTokenCredentialProvider::from_provider(
            StaticCredentialProvider::new(service_account_json(&service_account)),
        );
        let grant = CredentialAccessBoundaryGrant::for_object_prefix(
            "example-bucket",
            "customer-a/",
            CredentialAccessBoundaryPermissions::OBJECT_VIEWER,
        );
        let output = Granter::new(
            crate::test_context().with_http_send(http.clone()),
            source,
            ServerSideCredentialAccessBoundaryGranter::new(grant),
        )
        .grant(None)
        .await?;

        assert!(output.service_account().is_none());
        let token = output.token().expect("downscoped token must be present");
        assert_eq!(token.access_token(), "downscoped-token");
        assert!(token.expires_at().is_some());

        let requests = http.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].uri, OAUTH_TOKEN_ENDPOINT);
        assert_eq!(requests[1].uri, "https://sts.googleapis.com/v1/token");
        assert_eq!(
            form_fields(&requests[1].body)["subject_token"],
            "source-token"
        );
        Ok(())
    }
}
