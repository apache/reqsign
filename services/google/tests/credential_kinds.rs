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

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header, request::Parts};
use reqsign_core::{
    Context, ErrorKind, FileRead, GrantCredential, HttpSend, ProvideCredential, Result, Signer,
    StaticEnv, time::Timestamp,
};
use reqsign_google::{
    ApiKeyCredentialProvider, Credential, CredentialAccessBoundaryGrant,
    CredentialAccessBoundaryPermissions, IdTokenCredentialProvider, RequestSigner,
    SelfSignedJwtCredentialProvider, ServerSideCredentialAccessBoundaryGranter, ServiceAccount,
    ServiceAccountImpersonationCredentialProvider, ServiceAccountImpersonationGrant,
    ServiceAccountImpersonationGranter, StaticCredentialProvider, Token, TokenCredentialProvider,
    VmIdTokenFormat, VmMetadataCredentialProvider,
};
use serde_json::{Value, json};

const SERVICE_ACCOUNT_EMAIL: &str = "signer@example.iam.gserviceaccount.com";
const OAUTH_URI: &str = "https://oauth2.googleapis.com/token";
const AUDIENCE: &str = "https://service.example.test/a?role=reader+writer&version=1";

#[derive(Clone, Debug, Default)]
struct MockHttp {
    requests: Arc<Mutex<Vec<Request<Bytes>>>>,
    responses: Arc<Mutex<VecDeque<Response<Bytes>>>>,
}

impl MockHttp {
    fn new(responses: impl IntoIterator<Item = Response<Bytes>>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses.into_iter().collect())),
            ..Self::default()
        }
    }
}

impl HttpSend for MockHttp {
    async fn http_send(&self, req: Request<Bytes>) -> Result<Response<Bytes>> {
        self.requests.lock().unwrap().push(req);
        Ok(self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected HTTP request"))
    }
}

#[derive(Debug)]
struct SubjectTokenFile;

impl FileRead for SubjectTokenFile {
    async fn file_read(&self, path: &str) -> Result<Vec<u8>> {
        assert_eq!(path, "/invented-subject-token");
        Ok(b"invented-subject-token".to_vec())
    }
}

fn json_response(value: Value) -> Response<Bytes> {
    Response::new(Bytes::from(value.to_string()))
}

fn test_account() -> ServiceAccount {
    ServiceAccount::new(
        SERVICE_ACCOUNT_EMAIL,
        include_str!("fixtures/rsa_pkcs8.pem"),
    )
    .with_private_key_id("fixture-kid")
}

fn request() -> Parts {
    Request::put("https://storage.googleapis.com/bucket/object%2Fname?a=first&a=%2B")
        .version(http::Version::HTTP_2)
        .header("x-caller", "first")
        .header("x-caller", "second")
        .extension(123_u16)
        .body(())
        .unwrap()
        .into_parts()
        .0
}

fn assert_unchanged(parts: &Parts, before: &Parts) {
    assert_eq!(parts.uri, before.uri);
    assert_eq!(parts.headers, before.headers);
    assert_eq!(parts.method, before.method);
    assert_eq!(parts.version, before.version);
    assert_eq!(
        parts.extensions.get::<u16>(),
        before.extensions.get::<u16>()
    );
}

fn jwt_claims(token: &str) -> (Value, Value) {
    let mut segments = token.split('.');
    let decode = |segment: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
    };
    let header = decode(segments.next().unwrap());
    let claims = decode(segments.next().unwrap());
    assert!(!segments.next().unwrap().is_empty());
    assert!(segments.next().is_none());
    (header, claims)
}

fn issued_id_token(audience: &str, expiration: Timestamp) -> String {
    let claims = json!({"aud": audience, "exp": expiration.as_second()});
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    format!("fake-header.{payload}.fake-signature")
}

#[tokio::test]
async fn api_key_provider_and_manual_credentials_use_sensitive_header_authentication() -> Result<()>
{
    let ctx = Context::new().with_env(StaticEnv {
        home_dir: None,
        envs: HashMap::from([(
            "TEST_GOOGLE_KEY".to_string(),
            "synthetic-env-key".to_string(),
        )]),
    });
    for (provider, expected_key) in [
        (
            ApiKeyCredentialProvider::new("synthetic-static-key"),
            "synthetic-static-key",
        ),
        (
            ApiKeyCredentialProvider::from_env("TEST_GOOGLE_KEY"),
            "synthetic-env-key",
        ),
    ] {
        assert!(!format!("{provider:?}").contains(expected_key));
        let signer = Signer::new(ctx.clone(), provider, RequestSigner::new("storage"));
        let mut parts = request();
        signer.sign(&mut parts, None).await?;
        assert_eq!(parts.headers["x-goog-api-key"], expected_key);
        assert!(parts.headers["x-goog-api-key"].is_sensitive());
        assert!(!parts.headers.contains_key(header::AUTHORIZATION));
        assert_eq!(parts.uri, request().uri);
        let credential = signer.credential_for(None).await?;
        assert!(credential.token().is_none());
        assert!(!format!("{credential:?}").contains(expected_key));
    }
    assert!(
        ApiKeyCredentialProvider::from_env("UNSET_KEY")
            .provide_credential(&ctx)
            .await?
            .is_none()
    );

    let signer = Signer::new(
        ctx,
        ApiKeyCredentialProvider::new("unused"),
        RequestSigner::new("storage"),
    );
    let credential = Credential::with_api_key(
        "invalid-secret
suffix",
    );
    let mut parts = request();
    let before = parts.clone();
    let err = signer
        .sign_with_credential(&mut parts, &credential, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
    assert!(!format!("{err:?}").contains("invalid-secret"));
    assert_unchanged(&parts, &before);
    Ok(())
}

#[tokio::test]
async fn id_token_signature_requires_exact_audience_and_live_token() -> Result<()> {
    let future = Timestamp::now() + Duration::from_secs(3600);
    let credential = Credential::with_id_token("synthetic-id-token", "iap-client-id", future);
    let expired =
        Credential::with_id_token("synthetic-expired-token", "iap-client-id", Timestamp::now());
    assert_eq!(credential.id_token_audience(), Some("iap-client-id"));
    assert!(!credential.has_token());
    assert!(!credential.has_valid_token());
    assert!(!format!("{credential:?}").contains("synthetic-id-token"));
    for (audience, credential) in [
        (None, &credential),
        (Some("iap-client-id/"), &credential),
        (Some("iap-client-id"), &expired),
        (
            Some("iap-client-id"),
            &Credential::with_token(Token::new("synthetic-oauth", None)),
        ),
    ] {
        let mut request_signer = RequestSigner::new("storage");
        if let Some(audience) = audience {
            request_signer = request_signer.with_id_token_audience(audience);
        }
        let signer = Signer::new(
            Context::new(),
            TokenCredentialProvider::new("unused"),
            request_signer,
        );
        let mut parts = request();
        let before = parts.clone();
        let err = signer
            .sign_with_credential(&mut parts, credential, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_unchanged(&parts, &before);
    }

    let signer = Signer::new(
        Context::new(),
        TokenCredentialProvider::new("unused"),
        RequestSigner::new("storage").with_id_token_audience("iap-client-id"),
    );
    let mut parts = request();
    signer
        .sign_with_credential(&mut parts, &credential, None)
        .await?;
    assert_eq!(
        parts.headers[header::AUTHORIZATION],
        "Bearer synthetic-id-token"
    );
    assert!(parts.headers[header::AUTHORIZATION].is_sensitive());
    Ok(())
}

#[tokio::test]
async fn id_token_sources_issue_and_sign_for_the_bound_audience() -> Result<()> {
    let expiration = Timestamp::now() + Duration::from_secs(3600);
    let id_token = issued_id_token(AUDIENCE, expiration);
    let vm = VmMetadataCredentialProvider::new().with_endpoint("metadata.example.test:8080");
    let access_token = TokenCredentialProvider::new("source-oauth").with_expires_at(expiration);
    let vm_http = MockHttp::new([Response::new(Bytes::from(id_token.clone()))]);
    let sa_http = MockHttp::new([json_response(json!({"id_token": id_token}))]);
    let iam_http = MockHttp::new([json_response(json!({"token": id_token}))]);
    for (provider, http) in [
        (
            IdTokenCredentialProvider::from_vm(vm, AUDIENCE),
            vm_http.clone(),
        ),
        (
            IdTokenCredentialProvider::from_service_account(test_account(), AUDIENCE),
            sa_http.clone(),
        ),
        (
            IdTokenCredentialProvider::from_impersonation(
                access_token,
                SERVICE_ACCOUNT_EMAIL,
                AUDIENCE,
            ),
            iam_http.clone(),
        ),
    ] {
        let signer = Signer::new(
            common::test_context().with_http_send(http),
            provider,
            RequestSigner::new("service").with_id_token_audience(AUDIENCE),
        );
        let mut parts = request();
        let credential = signer.credential_for(None).await?;
        assert_eq!(credential.id_token_audience(), Some(AUDIENCE));
        assert!(!credential.has_token());
        signer.sign(&mut parts, None).await?;
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            format!("Bearer {id_token}")
        );
        assert!(parts.headers[header::AUTHORIZATION].is_sensitive());
    }

    let vm_requests = vm_http.requests.lock().unwrap();
    let [vm] = vm_requests.as_slice() else {
        panic!("expected one identity lookup")
    };
    assert_eq!(vm.method(), Method::GET);
    assert_eq!(vm.uri().authority().unwrap(), "metadata.example.test:8080");
    assert_eq!(
        vm.uri().path(),
        "/computeMetadata/v1/instance/service-accounts/default/identity"
    );
    assert_eq!(vm.headers()["metadata-flavor"], "Google");
    assert_eq!(
        form_urlencoded::parse(vm.uri().query().unwrap().as_bytes()).collect::<Vec<_>>(),
        vec![("audience".into(), AUDIENCE.into())]
    );

    let sa_requests = sa_http.requests.lock().unwrap();
    let [sa] = sa_requests.as_slice() else {
        panic!("expected one ID-token exchange")
    };
    assert_eq!(sa.method(), Method::POST);
    assert_eq!(sa.uri(), OAUTH_URI);
    let form: HashMap<_, _> = form_urlencoded::parse(sa.body()).collect();
    assert_eq!(
        form["grant_type"],
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    let (header, claims) = jwt_claims(&form["assertion"]);
    assert_eq!(
        header,
        json!({"alg": "RS256", "typ": "JWT", "kid": "fixture-kid"})
    );
    assert_eq!(claims["iss"], SERVICE_ACCOUNT_EMAIL);
    assert_eq!(claims["aud"], OAUTH_URI);
    assert_eq!(claims["target_audience"], AUDIENCE);
    assert_eq!(claims["sub"], SERVICE_ACCOUNT_EMAIL);
    for unsupported in ["scope", "includeEmail", "format"] {
        assert!(claims.get(unsupported).is_none());
        assert!(!form.contains_key(unsupported));
    }

    let iam_requests = iam_http.requests.lock().unwrap();
    let [iam] = iam_requests.as_slice() else {
        panic!("expected one IAM RPC")
    };
    assert_eq!(iam.method(), Method::POST);
    assert_eq!(
        iam.uri(),
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/signer%40example.iam.gserviceaccount.com:generateIdToken"
    );
    assert_eq!(
        iam.headers()[http::header::AUTHORIZATION],
        "Bearer source-oauth"
    );
    assert!(iam.headers()[http::header::AUTHORIZATION].is_sensitive());
    assert_eq!(
        serde_json::from_slice::<Value>(iam.body()).unwrap(),
        json!({"audience": AUDIENCE})
    );
    Ok(())
}

#[tokio::test]
async fn iam_id_token_omits_email_flag_when_explicitly_disabled() -> Result<()> {
    let expiration = Timestamp::now() + Duration::from_secs(3600);
    let id_token = issued_id_token(AUDIENCE, expiration);
    let http = MockHttp::new([json_response(json!({"token": id_token}))]);
    let provider = IdTokenCredentialProvider::from_impersonation(
        TokenCredentialProvider::new("synthetic-oauth"),
        SERVICE_ACCOUNT_EMAIL,
        AUDIENCE,
    )
    .with_include_email(true)
    .with_include_email(false);
    let signer = Signer::new(
        Context::new().with_http_send(http.clone()),
        provider,
        RequestSigner::new("service").with_id_token_audience(AUDIENCE),
    );
    let mut parts = request();
    signer.sign(&mut parts, None).await?;
    assert_eq!(
        parts.headers[header::AUTHORIZATION],
        format!("Bearer {id_token}")
    );
    let requests = http.requests.lock().unwrap();
    let [request] = requests.as_slice() else {
        panic!("expected one IAM request")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(request.body()).unwrap(),
        json!({"audience": AUDIENCE})
    );
    Ok(())
}

#[tokio::test]
async fn vm_id_token_formats_are_sent_only_to_the_vm_identity_endpoint() -> Result<()> {
    let expiration = Timestamp::now() + Duration::from_secs(3600);
    let id_token = issued_id_token(AUDIENCE, expiration);
    for (format, wire) in [
        (VmIdTokenFormat::Standard, "standard"),
        (VmIdTokenFormat::Full, "full"),
    ] {
        let http = MockHttp::new([Response::new(Bytes::from(id_token.clone()))]);
        let provider =
            IdTokenCredentialProvider::from_vm(VmMetadataCredentialProvider::new(), AUDIENCE)
                .with_vm_format(format);
        let signer = Signer::new(
            Context::new().with_http_send(http.clone()),
            provider,
            RequestSigner::new("service").with_id_token_audience(AUDIENCE),
        );
        let mut parts = request();
        signer.sign(&mut parts, None).await?;
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            format!("Bearer {id_token}")
        );
        let requests = http.requests.lock().unwrap();
        let [request] = requests.as_slice() else {
            panic!("expected one VM identity request")
        };
        assert_eq!(request.method(), Method::GET);
        assert_eq!(request.headers()["metadata-flavor"], "Google");
        assert!(request.uri().path().ends_with("/identity"));
        let query: HashMap<_, _> =
            form_urlencoded::parse(request.uri().query().unwrap().as_bytes()).collect();
        assert_eq!(
            query,
            HashMap::from([
                ("audience".into(), AUDIENCE.into()),
                ("format".into(), wire.into())
            ])
        );
    }
    Ok(())
}

#[tokio::test]
async fn id_token_issuance_options_reject_incompatible_sources_before_io() {
    let ctx = common::test_context().with_http_send(MockHttp::default());
    let vm = IdTokenCredentialProvider::from_vm(VmMetadataCredentialProvider::new(), AUDIENCE);
    let local = IdTokenCredentialProvider::from_service_account(test_account(), AUDIENCE);
    let iam = IdTokenCredentialProvider::from_impersonation(
        TokenCredentialProvider::new("synthetic-oauth"),
        SERVICE_ACCOUNT_EMAIL,
        AUDIENCE,
    );
    for (provider, message) in [
        (vm.with_include_email(true), "impersonation source"),
        (
            local.clone().with_include_email(true),
            "impersonation source",
        ),
        (
            local.with_vm_format(VmIdTokenFormat::Full),
            "VM metadata source",
        ),
        (
            iam.with_vm_format(VmIdTokenFormat::Standard),
            "VM metadata source",
        ),
    ] {
        let signer = Signer::new(
            ctx.clone(),
            provider,
            RequestSigner::new("service").with_id_token_audience(AUDIENCE),
        );
        let err = signer.sign(&mut request(), None).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
        assert!(err.to_string().contains(message));
    }
}

#[tokio::test]
async fn id_token_acquisition_rejects_wrong_claims_and_incompatible_iam_sources() -> Result<()> {
    let future = Timestamp::now() + Duration::from_secs(3600);
    for (response, message) in [
        (
            issued_id_token("another-audience", future),
            "different audience",
        ),
        (issued_id_token(AUDIENCE, Timestamp::now()), "expired"),
        ("malformed-secret".to_string(), "malformed"),
    ] {
        let http = MockHttp::new([Response::new(Bytes::from(response.clone()))]);
        let provider =
            IdTokenCredentialProvider::from_vm(VmMetadataCredentialProvider::new(), AUDIENCE);
        let error = provider
            .provide_credential(&Context::new().with_http_send(http))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
        assert!(error.to_string().contains(message));
        assert!(!format!("{error:?}").contains(&response));
    }

    let context = Context::new().with_http_send(MockHttp::default());
    let api_key = IdTokenCredentialProvider::from_impersonation(
        ApiKeyCredentialProvider::new("synthetic-key"),
        SERVICE_ACCOUNT_EMAIL,
        AUDIENCE,
    );
    let expired_oauth = IdTokenCredentialProvider::from_impersonation(
        TokenCredentialProvider::new("synthetic-oauth").with_expires_at(Timestamp::now()),
        SERVICE_ACCOUNT_EMAIL,
        AUDIENCE,
    );
    for provider in [api_key, expired_oauth] {
        let error = provider.provide_credential(&context).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
        assert!(error.to_string().contains("generateIdToken"));
    }
    Ok(())
}

#[tokio::test]
async fn self_signed_jwt_uses_rsa_kid_and_exactly_one_target_claim() -> Result<()> {
    for (provider, claim, value) in [
        (
            SelfSignedJwtCredentialProvider::for_audience(test_account(), AUDIENCE),
            "aud",
            AUDIENCE,
        ),
        (
            SelfSignedJwtCredentialProvider::for_scope(test_account(), "scope-a scope-b"),
            "scope",
            "scope-a scope-b",
        ),
    ] {
        let ctx = common::test_context().with_http_send(MockHttp::default());
        let signer = Signer::new(ctx, provider, RequestSigner::new("service"));
        let mut parts = request();
        signer.sign(&mut parts, None).await?;
        let authorization = &parts.headers[header::AUTHORIZATION];
        assert!(authorization.is_sensitive());
        let jwt = authorization.to_str()?.strip_prefix("Bearer ").unwrap();
        let (header, claims) = jwt_claims(jwt);
        assert_eq!(
            header,
            json!({"alg": "RS256", "typ": "JWT", "kid": "fixture-kid"})
        );
        assert_eq!(claims["iss"], SERVICE_ACCOUNT_EMAIL);
        assert_eq!(claims["sub"], SERVICE_ACCOUNT_EMAIL);
        assert_eq!(claims[claim], value);
        let other = if claim == "aud" { "scope" } else { "aud" };
        assert!(claims.get(other).is_none());
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            3600
        );
        let credential = signer.credential_for(None).await?;
        assert!(credential.token().is_none());
        assert!(!format!("{credential:?}").contains(jwt));
    }
    Ok(())
}

#[tokio::test]
async fn incompatible_kinds_never_authorize_iam_cab_or_gcs_url_signing() -> Result<()> {
    let ctx = Context::new().with_http_send(MockHttp::default());
    let grant = ServiceAccountImpersonationGrant::new(SERVICE_ACCOUNT_EMAIL, ["scope"]);
    let iam = ServiceAccountImpersonationGranter::new(grant.clone());
    let cab = CredentialAccessBoundaryGrant::for_object_prefix(
        "test-bucket",
        "test-prefix/",
        CredentialAccessBoundaryPermissions::OBJECT_VIEWER,
    );
    let server = ServerSideCredentialAccessBoundaryGranter::new(cab.clone());
    #[cfg(feature = "credential-access-boundary-client-side")]
    let client = reqsign_google::ClientSideCredentialAccessBoundaryGranter::new(cab);
    let future = Timestamp::now() + Duration::from_secs(3600);
    let jwt = SelfSignedJwtCredentialProvider::for_audience(test_account(), AUDIENCE)
        .provide_credential(&common::test_context())
        .await?
        .unwrap();
    let header_only = [
        Credential::with_id_token("synthetic-id-token", AUDIENCE, future),
        Credential::with_api_key("synthetic-key"),
        jwt,
    ];
    for credential in header_only.iter().cloned().chain([
        Credential::default(),
        Credential::with_service_account(test_account()),
        Credential::with_service_account_and_token(
            test_account(),
            Token::new("synthetic-oauth", Some(future)),
        ),
    ]) {
        let err = iam
            .grant_credential(&ctx, &credential, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert!(err.to_string().contains("service-account impersonation"));
        let err = server
            .grant_credential(&ctx, &credential, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert!(
            err.to_string()
                .contains("server-side credential access boundary")
        );
        #[cfg(feature = "credential-access-boundary-client-side")]
        {
            let err = client
                .grant_credential(&ctx, &credential, None)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
            assert!(
                err.to_string()
                    .contains("client-side credential access boundary")
            );
        }
    }
    let provider = ServiceAccountImpersonationCredentialProvider::new(
        ApiKeyCredentialProvider::new("synthetic-key"),
        grant,
    );
    let err = provider.provide_credential(&ctx).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::CredentialInvalid);

    let signer = Signer::new(
        ctx,
        TokenCredentialProvider::new("unused"),
        RequestSigner::new("storage").with_signer_email(SERVICE_ACCOUNT_EMAIL),
    );
    for credential in header_only {
        let mut parts = request();
        let before = parts.clone();
        let err = signer
            .sign_with_credential(&mut parts, &credential, Some(Duration::from_secs(3600)))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert!(err.to_string().contains("GCS V4 URL signing"));
        assert_unchanged(&parts, &before);
    }
    Ok(())
}

#[tokio::test]
async fn quota_project_precedence_and_query_signing_cover_the_wire_headers() -> Result<()> {
    for (request_project, signer_project, env_project, expected) in [
        (Some("caller"), Some("explicit"), Some("env"), "caller"),
        (None, Some("explicit"), Some("env"), "explicit"),
        (None, None, Some("env"), "env"),
        (None, None, None, "credential"),
    ] {
        let envs = env_project
            .into_iter()
            .map(|project| ("GOOGLE_CLOUD_QUOTA_PROJECT".to_owned(), project.to_owned()))
            .collect();
        let ctx = Context::new().with_env(StaticEnv {
            home_dir: None,
            envs,
        });
        let mut request_signer = RequestSigner::new("storage");
        if let Some(project) = signer_project {
            request_signer = request_signer.with_quota_project_id(project);
        }
        let signer = Signer::new(ctx, TokenCredentialProvider::new("unused"), request_signer);
        let token = Credential::with_token(Token::new("fixture-bearer", None))
            .with_quota_project_id("credential");
        let mut parts = request();
        if let Some(project) = request_project {
            parts
                .headers
                .insert("x-goog-user-project", project.parse().unwrap());
        }
        signer
            .sign_with_credential(&mut parts, &token, None)
            .await?;
        assert_eq!(parts.headers["x-goog-user-project"], expected);
    }

    let signer = Signer::new(
        common::test_context(),
        TokenCredentialProvider::new("unused"),
        RequestSigner::new("storage").with_quota_project_id("explicit"),
    );
    let cred = Credential::with_service_account(test_account()).with_quota_project_id("credential");
    for quota in [None, Some("caller")] {
        let mut parts = request();
        if let Some(quota) = quota {
            parts
                .headers
                .insert("x-goog-user-project", quota.parse().unwrap());
        }
        signer
            .sign_with_credential(&mut parts, &cred, Some(Duration::from_secs(300)))
            .await?;
        let query: HashMap<_, _> =
            form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
        assert!(!query.contains_key("x-goog-user-project"));
        assert_eq!(
            query["X-Goog-SignedHeaders"],
            if quota.is_some() {
                "host;x-caller;x-goog-user-project"
            } else {
                "host;x-caller"
            }
        );
        assert_eq!(
            parts
                .headers
                .get("x-goog-user-project")
                .map(|header| header.to_str().unwrap()),
            quota
        );
    }
    Ok(())
}

#[tokio::test]
async fn adc_metadata_survives_discovery_and_oauth_exchange() -> Result<()> {
    for (mut input, responses) in [
        (
            json!({"type": "service_account", "client_email": SERVICE_ACCOUNT_EMAIL, "private_key": "invented-key", "private_key_id": "invented-kid", "token_uri": "https://unselected.example.test/token"}),
            vec![],
        ),
        (
            json!({"type": "authorized_user", "client_id": "invented-id", "client_secret": "invented-secret", "refresh_token": "invented-refresh"}),
            vec![json_response(
                json!({"access_token": "authorized-user-token", "expires_in": 3600}),
            )],
        ),
        (
            json!({"type": "external_account", "audience": "workload-audience", "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_url": "https://sts.googleapis.com/v1/token", "credential_source": {"file": "/invented-subject-token"}}),
            vec![json_response(
                json!({"access_token": "sts-token", "expires_in": 3600}),
            )],
        ),
    ] {
        input["quota_project_id"] = json!("quota-project");
        input["universe_domain"] = json!("universe.example.test");
        let provider = StaticCredentialProvider::new(input.to_string());
        let http = MockHttp::new(responses);
        let ctx = Context::new()
            .with_http_send(http.clone())
            .with_file_read(SubjectTokenFile);
        let credential = provider
            .provide_credential(&ctx)
            .await?
            .expect("ADC credential");
        assert_eq!(credential.quota_project_id(), Some("quota-project"));
        assert_eq!(credential.universe_domain(), "universe.example.test");
        assert!(!format!("{provider:?}").contains("invented-secret"));
        assert!(!format!("{provider:?}").contains("invented-key"));
        assert!(!format!("{credential:?}").contains("invented-key"));
        match input["type"].as_str().unwrap() {
            "service_account" => {
                let account = credential.service_account().unwrap();
                assert_eq!(account.private_key_id(), Some("invented-kid"));
                assert_eq!(
                    account.token_uri(),
                    Some("https://unselected.example.test/token")
                );
                assert!(http.requests.lock().unwrap().is_empty());
            }
            "authorized_user" => assert_eq!(http.requests.lock().unwrap()[0].uri(), OAUTH_URI),
            _ => assert_eq!(
                http.requests.lock().unwrap()[0].uri(),
                "https://sts.googleapis.com/v1/token"
            ),
        }
    }
    assert_eq!(Credential::default().universe_domain(), "googleapis.com");
    Ok(())
}

#[tokio::test]
async fn workforce_adc_sends_the_sts_project_or_client_authentication() -> Result<()> {
    const STS_URL: &str = "https://sts.example.test/v1/token";
    const WORKFORCE_AUDIENCE: &str =
        "//iam.googleapis.com/locations/global/workforcePools/pool/providers/oidc";
    const SUBJECT_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
    const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";

    for (client_id, client_secret, expected_authorization) in [
        (None, None, None),
        (
            Some("invented-client"),
            Some("invented-secret"),
            Some("Basic aW52ZW50ZWQtY2xpZW50OmludmVudGVkLXNlY3JldA=="),
        ),
        (
            Some("invented-client"),
            None,
            Some("Basic aW52ZW50ZWQtY2xpZW50Og=="),
        ),
    ] {
        let input = json!({
            "type": "external_account",
            "audience": "${WORKFORCE_AUDIENCE}",
            "subject_token_type": SUBJECT_TYPE,
            "token_url": STS_URL,
            "credential_source": {"file": "/invented-subject-token"},
            "workforce_pool_user_project": "workforce-billing",
            "client_id": client_id,
            "client_secret": client_secret,
            "quota_project_id": "adc-quota",
            "universe_domain": "universe.example.test",
        });
        let http = MockHttp::new([json_response(
            json!({"access_token": "workforce-token", "expires_in": 3600}),
        )]);
        let ctx = Context::new()
            .with_file_read(SubjectTokenFile)
            .with_http_send(http.clone())
            .with_env(StaticEnv {
                home_dir: None,
                envs: HashMap::from([
                    ("WORKFORCE_AUDIENCE".into(), WORKFORCE_AUDIENCE.into()),
                    ("GOOGLE_SCOPE".into(), SCOPE.into()),
                ]),
            });
        let credential = StaticCredentialProvider::new(input.to_string())
            .provide_credential(&ctx)
            .await?
            .expect("workforce credential");
        assert_eq!(
            credential.token().unwrap().access_token(),
            "workforce-token"
        );
        assert_eq!(credential.quota_project_id(), Some("adc-quota"));
        assert_eq!(credential.universe_domain(), "universe.example.test");

        let requests = http.requests.lock().unwrap();
        let [request] = requests.as_slice() else {
            panic!("expected a single STS request");
        };
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri(), STS_URL);
        assert_eq!(
            request.headers()[header::CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        assert!(!request.headers().contains_key("x-goog-user-project"));
        let authorization = request.headers().get(header::AUTHORIZATION);
        assert_eq!(
            authorization.map(|value| value.to_str().unwrap()),
            expected_authorization
        );
        if let Some(authorization) = authorization {
            assert!(authorization.is_sensitive());
        }

        let form: HashMap<_, _> = form_urlencoded::parse(request.body()).collect();
        let mut expected = HashMap::from([
            (
                "grant_type".into(),
                "urn:ietf:params:oauth:grant-type:token-exchange".into(),
            ),
            (
                "requested_token_type".into(),
                "urn:ietf:params:oauth:token-type:access_token".into(),
            ),
            ("audience".into(), WORKFORCE_AUDIENCE.into()),
            ("subject_token_type".into(), SUBJECT_TYPE.into()),
            ("subject_token".into(), "invented-subject-token".into()),
            ("scope".into(), SCOPE.into()),
        ]);
        if expected_authorization.is_none() {
            expected.insert(
                "options".into(),
                r#"{"userProject":"workforce-billing"}"#.into(),
            );
        }
        assert_eq!(form, expected);
    }
    Ok(())
}

#[tokio::test]
async fn workforce_adc_rejects_a_workload_pool_before_loading_the_subject_token() {
    let input = json!({
        "type": "external_account",
        "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/oidc",
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": "https://sts.example.test/v1/token",
        "credential_source": {"file": "/unexpected-workload-subject-token"},
        "workforce_pool_user_project": "workforce-billing",
    });
    let ctx = Context::new()
        .with_file_read(SubjectTokenFile)
        .with_http_send(MockHttp::default());
    let error = StaticCredentialProvider::new(input.to_string())
        .provide_credential(&ctx)
        .await
        .expect_err("workload pools cannot use a workforce user project");
    assert_eq!(error.kind(), ErrorKind::ConfigInvalid);
    assert!(error.to_string().contains("workforce_pool_user_project"));
}

const VM_TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
const VM_EMAIL_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/email";
const SIGNED_URL_LIFETIME: Option<Duration> = Some(Duration::from_secs(3600));

fn vm_token_response(access_token: &str, expires_in: u64) -> Response<Bytes> {
    json_response(json!({"access_token": access_token, "expires_in": expires_in}))
}

fn vm_email_response(email: &str) -> Response<Bytes> {
    Response::new(Bytes::copy_from_slice(email.as_bytes()))
}

fn sign_blob_response() -> Response<Bytes> {
    json_response(json!({"signedBlob": "aW52ZW50ZWQtc2lnbmF0dXJl"}))
}

fn sign_blob_path(email: &str) -> String {
    format!("/v1/projects/-/serviceAccounts/{email}:signBlob")
}

fn assert_v4_signer(parts: &Parts, email: &str) {
    let query = parts
        .uri
        .query()
        .expect("GCS V4 signing must produce a query");
    assert!(
        form_urlencoded::parse(query.as_bytes()).any(|(name, value)| {
            name == "X-Goog-Credential" && value.starts_with(&format!("{email}/"))
        })
    );
}

fn assert_vm_requests(http: &MockHttp, paths: &[&str]) {
    let requests = http.requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .map(|req| req.uri().path())
            .collect::<Vec<_>>(),
        paths
    );
    for request in requests
        .iter()
        .filter(|req| req.uri().path().starts_with("/computeMetadata/"))
    {
        assert_eq!(request.uri().host(), Some("metadata.google.internal"));
        assert_eq!(request.method(), Method::GET);
        assert_eq!(request.headers()["metadata-flavor"], "Google");
    }
}

#[tokio::test]
async fn vm_signer_email_follows_new_context_with_the_same_metadata_address() -> Result<()> {
    let first_email = "vm-one@example.test";
    let second_email = "vm-two@example.test";
    let first = MockHttp::new([
        vm_token_response("vm-one-token", 3600),
        vm_email_response(first_email),
        sign_blob_response(),
        sign_blob_response(),
    ]);
    let second = MockHttp::new([
        vm_token_response("vm-two-token", 3600),
        vm_email_response(second_email),
        sign_blob_response(),
        sign_blob_response(),
    ]);
    let signer = Signer::new(
        common::test_context().with_http_send(first.clone()),
        VmMetadataCredentialProvider::new(),
        RequestSigner::new("storage"),
    );

    let mut query = request();
    signer.sign(&mut query, SIGNED_URL_LIFETIME).await?;
    assert_v4_signer(&query, first_email);
    signer
        .clone()
        .sign(&mut request(), SIGNED_URL_LIFETIME)
        .await?;
    let first_blob = sign_blob_path(first_email);
    assert_vm_requests(
        &first,
        &[VM_TOKEN_PATH, VM_EMAIL_PATH, &first_blob, &first_blob],
    );

    let signer = signer.with_context(common::test_context().with_http_send(second.clone()));
    let mut bearer = request();
    signer.sign(&mut bearer, None).await?;
    assert_eq!(bearer.headers[header::AUTHORIZATION], "Bearer vm-two-token");
    assert_vm_requests(&second, &[VM_TOKEN_PATH]);

    let mut query = request();
    signer.sign(&mut query, SIGNED_URL_LIFETIME).await?;
    assert_v4_signer(&query, second_email);
    signer.sign(&mut request(), SIGNED_URL_LIFETIME).await?;
    let second_blob = sign_blob_path(second_email);
    assert_vm_requests(
        &second,
        &[VM_TOKEN_PATH, VM_EMAIL_PATH, &second_blob, &second_blob],
    );
    let requests = second.requests.lock().unwrap();
    assert_eq!(
        requests[2].headers()[header::AUTHORIZATION],
        "Bearer vm-two-token"
    );
    Ok(())
}

#[tokio::test]
async fn vm_oauth_refresh_defers_new_email_lookup_until_remote_signing() -> Result<()> {
    let old_email = "before-refresh@example.test";
    let new_email = "after-refresh@example.test";
    let http = MockHttp::new([
        vm_token_response("vm-near-expiration", 60),
        vm_email_response(old_email),
        sign_blob_response(),
        vm_token_response("vm-refreshed", 3600),
        vm_email_response(new_email),
        sign_blob_response(),
        sign_blob_response(),
    ]);
    let signer = Signer::new(
        common::test_context().with_http_send(http.clone()),
        VmMetadataCredentialProvider::new(),
        RequestSigner::new("storage"),
    );
    let mut query = request();
    signer.sign(&mut query, SIGNED_URL_LIFETIME).await?;
    assert_v4_signer(&query, old_email);

    let mut bearer = request();
    signer.sign(&mut bearer, None).await?;
    assert_eq!(bearer.headers[header::AUTHORIZATION], "Bearer vm-refreshed");
    let old_blob = sign_blob_path(old_email);
    assert_vm_requests(
        &http,
        &[VM_TOKEN_PATH, VM_EMAIL_PATH, &old_blob, VM_TOKEN_PATH],
    );

    let mut query = request();
    signer.sign(&mut query, SIGNED_URL_LIFETIME).await?;
    assert_v4_signer(&query, new_email);
    signer
        .clone()
        .sign(&mut request(), SIGNED_URL_LIFETIME)
        .await?;
    let new_blob = sign_blob_path(new_email);
    assert_vm_requests(
        &http,
        &[
            VM_TOKEN_PATH,
            VM_EMAIL_PATH,
            &old_blob,
            VM_TOKEN_PATH,
            VM_EMAIL_PATH,
            &new_blob,
            &new_blob,
        ],
    );
    Ok(())
}

#[tokio::test]
async fn supplied_vm_credential_looks_up_email_through_its_issuing_transport() -> Result<()> {
    let email = "issuing-account@example.test";
    let issued = MockHttp::new([
        vm_token_response("vm-issued", 3600),
        vm_email_response(email),
    ]);
    let signing = MockHttp::new([sign_blob_response(), sign_blob_response()]);
    let signer = Signer::new(
        common::test_context().with_http_send(issued.clone()),
        VmMetadataCredentialProvider::new(),
        RequestSigner::new("storage"),
    );
    let credential = signer.credential_for(SIGNED_URL_LIFETIME).await?;
    assert_vm_requests(&issued, &[VM_TOKEN_PATH]);

    let signer = signer.with_context(common::test_context().with_http_send(signing.clone()));
    let mut query = request();
    signer
        .sign_with_credential(&mut query, &credential, SIGNED_URL_LIFETIME)
        .await?;
    assert_v4_signer(&query, email);
    signer
        .sign_with_credential(&mut request(), &credential.clone(), SIGNED_URL_LIFETIME)
        .await?;
    assert_vm_requests(&issued, &[VM_TOKEN_PATH, VM_EMAIL_PATH]);
    let blob = sign_blob_path(email);
    assert_vm_requests(&signing, &[&blob, &blob]);
    let request = signing.requests.lock().unwrap();
    assert_eq!(
        request[0].headers()[header::AUTHORIZATION],
        "Bearer vm-issued"
    );
    Ok(())
}

#[tokio::test]
async fn vm_known_email_and_explicit_override_bypass_lazy_lookup() -> Result<()> {
    let email = "known-account@example.test";
    let override_email = "override-account@example.test";
    let http = MockHttp::new([
        vm_token_response("vm-known", 3600),
        sign_blob_response(),
        sign_blob_response(),
    ]);
    let signer = Signer::new(
        common::test_context().with_http_send(http.clone()),
        VmMetadataCredentialProvider::new().with_service_account(email),
        RequestSigner::new("storage"),
    );
    let mut query = request();
    signer.sign(&mut query, SIGNED_URL_LIFETIME).await?;
    assert_v4_signer(&query, email);
    let signer =
        signer.with_request_signer(RequestSigner::new("storage").with_signer_email(override_email));
    let mut query = request();
    signer.sign(&mut query, SIGNED_URL_LIFETIME).await?;
    assert_v4_signer(&query, override_email);
    let token_path = format!("/computeMetadata/v1/instance/service-accounts/{email}/token");
    assert_vm_requests(
        &http,
        &[
            &token_path,
            &sign_blob_path(email),
            &sign_blob_path(override_email),
        ],
    );
    Ok(())
}

#[tokio::test]
async fn vm_email_failure_keeps_request_intact_and_explicit_email_bypasses_lookup() -> Result<()> {
    let token = json_response(json!({"access_token": "vm-access", "expires_in": 3600}));
    let missing = Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Bytes::from_static(b"hidden-response-value"))
        .unwrap();
    let http = MockHttp::new([
        token,
        missing,
        json_response(json!({"signedBlob": "c2lnbmF0dXJl"})),
    ]);
    let ctx = common::test_context().with_http_send(http.clone());
    let provider = VmMetadataCredentialProvider::new();
    let credential = provider.provide_credential(&ctx).await?.unwrap();
    let signer = Signer::new(ctx.clone(), provider.clone(), RequestSigner::new("storage"));
    let mut parts = request();
    let before = parts.clone();
    let expires_in = Some(Duration::from_secs(3600));
    let err = signer
        .sign_with_credential(&mut parts, &credential, expires_in)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("signer email"));
    assert!(!format!("{err:?}").contains("hidden-response-value"));
    assert_unchanged(&parts, &before);

    let signer = Signer::new(
        ctx,
        provider,
        RequestSigner::new("storage").with_signer_email(SERVICE_ACCOUNT_EMAIL),
    );
    signer
        .sign_with_credential(&mut parts, &credential, expires_in)
        .await?;
    let requests = http.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2].uri().path(),
        format!("/v1/projects/-/serviceAccounts/{SERVICE_ACCOUNT_EMAIL}:signBlob")
    );
    Ok(())
}

#[tokio::test]
async fn vm_universe_discovery_is_explicit_and_falls_back_when_unavailable() -> Result<()> {
    let token = || json_response(json!({"access_token": "vm-access", "expires_in": 3600}));
    let missing = Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Bytes::new())
        .unwrap();
    let http = MockHttp::new([
        token(),
        token(),
        Response::new(Bytes::from_static(
            b"example.test
",
        )),
        token(),
        missing,
    ]);
    let ctx = Context::new().with_http_send(http.clone());
    let provider = VmMetadataCredentialProvider::new();
    assert_eq!(
        provider
            .provide_credential(&ctx)
            .await?
            .unwrap()
            .universe_domain(),
        "googleapis.com"
    );
    let explicit = provider.with_universe_domain_discovery();
    assert_eq!(
        explicit
            .provide_credential(&ctx)
            .await?
            .unwrap()
            .universe_domain(),
        "example.test"
    );
    assert_eq!(
        explicit
            .provide_credential(&ctx)
            .await?
            .unwrap()
            .universe_domain(),
        "googleapis.com"
    );
    let requests = http.requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    for index in [2, 4] {
        assert_eq!(
            requests[index].uri().path(),
            "/computeMetadata/v1/universe/universe-domain"
        );
        assert_eq!(requests[index].headers()["metadata-flavor"], "Google");
    }
    Ok(())
}
