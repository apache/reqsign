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

use asyncband::mutex::Mutex;
use http::{HeaderMap, HeaderValue, Uri, header};
use log::debug;
use percent_encoding::{percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt::{self, Debug, Formatter};
use std::sync::{Arc, Mutex as SyncMutex, Weak};
use std::time::Duration;

use reqsign_core::{
    Context, Error, Result, SignRequest, SigningCredential, SigningRequest, crypto,
    hash::hex_sha256, time::*,
};

use crate::constants::{
    ACCOUNT_PATH_ENCODE_SET, GOOG_QUERY_ENCODE_SET, GOOG_URI_ENCODE_SET, TOKEN_OPERATION_HEADROOM,
};
use crate::credential::{Credential, ServiceAccount, Token};
use crate::jwt::{Purpose, sign_service_account_jwt};
use crate::provide_credential::oauth::{
    OAUTH_TOKEN_ENDPOINT, bearer_header, checked_expiration, exchange_jwt_bearer,
    parse_http_endpoint, resolve_scope, validate_token_uri,
};
use crate::provide_credential::vm_metadata::MetadataSource;

mod post_policy;
pub use post_policy::SignedPostPolicy;

const GCS_V4_ALGORITHM: &str = "GOOG4-RSA-SHA256";
const GOOGLE_CLOUD_QUOTA_PROJECT: &str = "GOOGLE_CLOUD_QUOTA_PROJECT";
const USER_PROJECT_HEADER: &str = "x-goog-user-project";
const API_KEY_HEADER: &str = "x-goog-api-key";
const PAYLOAD_HASH_HEADER: &str = "x-goog-content-sha256";
const IAM_CREDENTIALS_ENDPOINT: &str = "https://iamcredentials.googleapis.com";

/// OAuth2 token response.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

const TOKEN_CACHE_CAPACITY: usize = 64;

#[derive(Clone, PartialEq, Eq)]
struct TokenCacheKey {
    client_email: String,
    private_key_hash: String,
    private_key_id: Option<String>,
    scope: String,
    token_uri: String,
}

#[derive(Default)]
struct TokenCache {
    entries: VecDeque<(TokenCacheKey, Token)>,
}

impl TokenCache {
    fn find(&mut self, key: &TokenCacheKey) -> Option<Token> {
        let now = Timestamp::now();
        self.entries
            .retain(|(_, token)| token.expires_at().is_some() && token.is_valid_at(now));
        let index = self
            .entries
            .iter()
            .position(|(candidate, token)| candidate == key && token.is_valid())?;
        let entry = self.entries.remove(index)?;
        let token = entry.1.clone();
        self.entries.push_back(entry);
        Some(token)
    }

    fn insert(&mut self, key: TokenCacheKey, token: Token) {
        let now = Timestamp::now();
        self.entries.retain(|(candidate, cached)| {
            candidate != &key && cached.expires_at().is_some() && cached.is_valid_at(now)
        });
        while self.entries.len() >= TOKEN_CACHE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back((key, token));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Default)]
struct TokenState {
    // Cache operations never await; a synchronous mutex preserves unwind safety.
    cache: SyncMutex<TokenCache>,
    refresh_locks: RefreshLockRegistry,
}

impl TokenState {
    fn refresh_lock(&self, key: &TokenCacheKey) -> RefreshLockLease {
        let mut refresh_locks = self
            .refresh_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lock) = refresh_locks
            .iter()
            .find_map(|(candidate, lock)| (candidate == key).then(|| lock.upgrade()).flatten())
        {
            return RefreshLockLease {
                key: key.clone(),
                lock,
                registry: self.refresh_locks.clone(),
            };
        }

        let lock = Arc::new(Mutex::new(()));
        refresh_locks.push((key.clone(), Arc::downgrade(&lock)));
        RefreshLockLease {
            key: key.clone(),
            lock,
            registry: self.refresh_locks.clone(),
        }
    }

    #[cfg(test)]
    fn refresh_lock_len(&self) -> usize {
        self.refresh_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

struct RefreshLockLease {
    key: TokenCacheKey,
    lock: Arc<Mutex<()>>,
    registry: RefreshLockRegistry,
}

type RefreshLockRegistry = Arc<SyncMutex<Vec<(TokenCacheKey, Weak<Mutex<()>>)>>>;

impl Drop for RefreshLockLease {
    fn drop(&mut self) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if Arc::strong_count(&self.lock) != 1 {
            return;
        }
        registry.retain(|(candidate, weak)| {
            candidate != &self.key
                || weak
                    .upgrade()
                    .is_none_or(|lock| !Arc::ptr_eq(&lock, &self.lock))
        });
    }
}

enum GcsV4SigningKey<'a> {
    Local(&'a ServiceAccount),
    Remote {
        token: &'a Token,
        signer_email: SignerEmail<'a>,
    },
}

enum SignerEmail<'a> {
    Known(&'a str),
    FromMetadata(&'a MetadataSource),
}

impl<'a> SignerEmail<'a> {
    async fn resolve(&self) -> Result<Cow<'a, str>> {
        match self {
            Self::Known(email) => Ok(Cow::Borrowed(email)),
            Self::FromMetadata(source) => Ok(Cow::Owned(source.signer_email().await?)),
        }
    }
}

/// RequestSigner for Google service requests.
///
/// When signing requests for header authentication with a [`ServiceAccount`] credential,
/// `RequestSigner` exchanges the service account for an OAuth2 access token and caches tokens
/// that carry an explicit expiration in a bounded internal cache partitioned by service account
/// identity, resolved scope, and token URI. Clones of a `RequestSigner` share this token cache
/// and coordinate refreshes per partition.
#[derive(Clone)]
pub struct RequestSigner {
    service: String,
    region: String,
    excluded_headers: Vec<String>,
    time: Option<Timestamp>,
    clock_skew_seconds: i64,
    token_uri: String,
    iam_credentials_endpoint: Uri,
    scope: Option<String>,
    signer_email: Option<String>,
    quota_project_id: Option<String>,
    id_token_audience: Option<String>,
    token_state: Arc<TokenState>,
}

impl Debug for RequestSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSigner")
            .field("service", &self.service)
            .field("region", &self.region)
            .field("scope", &self.scope)
            .field("signer_email", &self.signer_email)
            .finish_non_exhaustive()
    }
}

impl Default for RequestSigner {
    fn default() -> Self {
        Self {
            service: String::new(),
            region: "auto".to_string(),
            excluded_headers: Vec::new(),
            time: None,
            clock_skew_seconds: 0,
            token_uri: OAUTH_TOKEN_ENDPOINT.to_string(),
            iam_credentials_endpoint: Uri::from_static(IAM_CREDENTIALS_ENDPOINT),
            scope: None,
            signer_email: None,
            quota_project_id: None,
            id_token_audience: None,
            token_state: Arc::default(),
        }
    }
}

impl RequestSigner {
    /// Create a new builder with the specified service.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            ..Default::default()
        }
    }

    /// Set the OAuth2 scope.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Set the service-account email for signing GCS V4 URLs and POST policies via IAM `signBlob`.
    ///
    /// This explicitly configured email takes precedence over a signer email discovered by the
    /// credential provider. Set it when the token's provider cannot determine the signer identity.
    pub fn with_signer_email(mut self, signer_email: impl Into<String>) -> Self {
        self.signer_email = Some(signer_email.into());
        self
    }

    /// Set the quota project for header authentication.
    ///
    /// A caller-supplied `x-goog-user-project` header takes precedence. This
    /// setting overrides the Context environment and credential metadata.
    pub fn with_quota_project_id(mut self, project: impl Into<String>) -> Self {
        self.quota_project_id = Some(project.into());
        self
    }

    /// Require an unexpired ID token for this exact audience in header mode.
    ///
    /// The audience is a caller-selected string, such as an IAP client ID.
    pub fn with_id_token_audience(mut self, audience: impl Into<String>) -> Self {
        self.id_token_audience = Some(audience.into());
        self
    }

    /// Set the region for the builder.
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    /// Set the additional headers to omit from GCS V4 canonical headers and `X-Goog-SignedHeaders`.
    ///
    /// `Authorization` is always excluded. `Host` and all present `x-goog-*` and
    /// `x-amz-*` headers take precedence over exclusions, except for
    /// `x-goog-content-sha256` and `x-amz-content-sha256`, which may be omitted
    /// from the signed header list. A supplied `x-goog-content-sha256` still
    /// determines the canonical payload hash. Names match case-insensitively,
    /// and excluded headers remain on the outgoing request.
    ///
    /// [GCS required headers](https://cloud.google.com/storage/docs/authentication/canonical-requests#required-headers)
    pub fn with_excluded_headers(
        mut self,
        names: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        self.excluded_headers = names
            .into_iter()
            .map(|name| name.as_ref().to_ascii_lowercase())
            .collect();
        self
    }

    /// Use a fixed base timestamp for GCS V4 query signing.
    ///
    /// The signer otherwise reads the current time for each signing operation.
    /// [`Self::with_clock_skew`] adjusts either base in whole seconds. The
    /// resulting timestamp must have a four-digit UTC year. OAuth exchanges
    /// and credential lifetimes use the current time independently.
    pub fn with_time(mut self, time: Timestamp) -> Self {
        self.time = Some(time);
        self
    }

    /// Adjust the GCS V4 query signing timestamp by a signed number of seconds.
    ///
    /// Positive values advance the time and negative values move it back. The
    /// adjusted time sets `X-Goog-Date` and the date in the credential scope.
    /// Signing returns [`reqsign_core::ErrorKind::ConfigInvalid`] before
    /// signing-time HTTP requests if the adjustment overflows or the result
    /// cannot be represented as a GCS timestamp.
    pub fn with_clock_skew(mut self, seconds: i64) -> Self {
        self.clock_skew_seconds = seconds;
        self
    }

    /// Set the trusted OAuth token URI for the signer's service-account exchange.
    ///
    /// The signer's JWT audience and request use the same serialization of
    /// the validated URI, including a `/` path when the URI has no path.
    /// The default is `https://oauth2.googleapis.com/token`. A service-account
    /// file's [`ServiceAccount::token_uri`] is metadata. A caller can explicitly
    /// pass a trusted value from that field here. A usable supplied access token
    /// takes precedence over the exchange.
    ///
    /// The URI must be absolute HTTP(S), with a host and without userinfo or a
    /// fragment. Use HTTPS for production credentials. The caller must trust the
    /// destination and set the transport's TLS and redirect policy.
    pub fn with_token_uri(mut self, token_uri: impl Into<String>) -> Result<Self> {
        self.token_uri = validate_token_uri(&token_uri.into())?.to_string();
        Ok(self)
    }

    /// Set the trusted IAM Credentials base URI for signing GCS V4 URLs and POST policies.
    ///
    /// The default is `https://iamcredentials.googleapis.com`. The signer appends
    /// the `signBlob` resource path for the resolved account to the base path,
    /// trimming trailing slashes from that base path. It preserves the base query.
    ///
    /// The URI must be absolute HTTP(S), with a host and without userinfo or a
    /// fragment. Use HTTPS for production credentials. The destination receives
    /// the OAuth bearer token and must be trusted by the caller.
    pub fn with_iam_credentials_endpoint(mut self, endpoint: impl AsRef<str>) -> Result<Self> {
        self.iam_credentials_endpoint =
            parse_http_endpoint(endpoint.as_ref(), "IAM Credentials endpoint")?;
        Ok(self)
    }

    fn query_signing_time(&self) -> Result<Timestamp> {
        let mut time = self.time.unwrap_or_else(Timestamp::now);
        if self.clock_skew_seconds != 0 {
            // The wire timestamp uses whole UTC seconds, including before the Unix epoch.
            let seconds = time.as_second() - i64::from(time.subsec_nanosecond() < 0);
            let out_of_range = || {
                Error::config_invalid(
                    "Google query signing time is out of range after applying clock skew",
                )
            };
            let adjusted = seconds
                .checked_add(self.clock_skew_seconds)
                .ok_or_else(out_of_range)?;
            time = Timestamp::from_second(adjusted).map_err(|_| out_of_range())?;
        }

        let date = time.format_date();
        if date.len() != 8 || !date.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::config_invalid(
                "Google query signing time must have a four-digit UTC year",
            ));
        }
        Ok(time)
    }

    fn token_required_until(&self) -> Timestamp {
        Timestamp::now() + TOKEN_OPERATION_HEADROOM
    }

    #[cfg(test)]
    fn cache_len(&self) -> usize {
        self.token_state
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    fn refresh_lock_len(&self) -> usize {
        self.token_state.refresh_lock_len()
    }

    /// Exchange a service account for an access token, reusing a cached token
    /// when it remains fresh and covers the operation headroom.
    async fn cached_or_exchange_token(&self, ctx: &Context, sa: &ServiceAccount) -> Result<Token> {
        let scope = resolve_scope(ctx, self.scope.as_deref());
        let key = TokenCacheKey {
            client_email: sa.client_email().to_owned(),
            private_key_hash: hex_sha256(ctx.crypto_provider()?, sa.private_key().as_bytes())?,
            private_key_id: sa.private_key_id().map(str::to_owned),
            scope: scope.clone(),
            token_uri: self.token_uri.clone(),
        };

        if let Some(token) = self
            .token_state
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .find(&key)
        {
            return Ok(token);
        }

        let refresh_lock = self.token_state.refresh_lock(&key);
        let _refresh_guard = refresh_lock.lock.lock().await;
        if let Some(token) = self
            .token_state
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .find(&key)
        {
            return Ok(token);
        }

        let token = self.exchange_token(ctx, sa, &scope).await?;
        if !token.is_valid_at(self.token_required_until()) {
            return Err(reqsign_core::Error::credential_invalid(
                "exchanged token is not valid long enough for header authentication",
            ));
        }
        if token.expires_at().is_some() && token.is_valid() {
            self.token_state
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, token.clone());
        }
        Ok(token)
    }

    async fn exchange_token(
        &self,
        ctx: &Context,
        sa: &ServiceAccount,
        scope: &str,
    ) -> Result<Token> {
        debug!("exchanging a service-account assertion for an OAuth access token");
        let assertion = sign_service_account_jwt(
            ctx,
            sa,
            Purpose::OAuth {
                aud: &self.token_uri,
                scope,
                sub: None,
            },
            Timestamp::now(),
        )?;
        let response = exchange_jwt_bearer(ctx, &self.token_uri, &assertion).await?;
        let token: TokenResponse = serde_json::from_slice(&response)
            .map_err(|_| Error::unexpected("failed to parse OAuth access token response"))?;
        if token.expires_in == Some(0) {
            return Err(Error::credential_invalid(
                "exchanged token is not valid long enough for header authentication",
            ));
        }
        let expires_at = token
            .expires_in
            .map(|expires_in| checked_expiration(Timestamp::now(), Duration::from_secs(expires_in)))
            .transpose()?;
        Ok(Token::new(token.access_token, expires_at))
    }

    async fn sign_headers(
        &self,
        ctx: &Context,
        req: &mut http::request::Parts,
        credential: &Credential,
    ) -> Result<()> {
        let id_token = match (self.id_token_audience.as_deref(), credential.id_token()) {
            (Some(expected), Some((id_token, actual))) if expected == actual => Some(id_token),
            (Some(_), _) | (_, Some(_)) => {
                return Err(Error::credential_invalid(
                    "Google ID-token header authentication requires a token for the configured audience",
                ));
            }
            (None, None) => None,
        };
        let mut signing_req = SigningRequest::build(req)?;
        if !signing_req.headers.contains_key(USER_PROJECT_HEADER) {
            let project = self
                .quota_project_id
                .as_deref()
                .map(Cow::Borrowed)
                .or_else(|| ctx.env_var(GOOGLE_CLOUD_QUOTA_PROJECT).map(Cow::Owned))
                .or_else(|| credential.quota_project_id().map(Cow::Borrowed));
            if let Some(project) = project {
                let value = HeaderValue::from_str(&project).map_err(|_| {
                    Error::config_invalid("Google quota project is not a valid header value")
                })?;
                signing_req.headers.insert(USER_PROJECT_HEADER, value);
            }
        }
        let (name, value) = match id_token {
            Some(token) => (header::AUTHORIZATION, bearer_header(token)?),
            None => self.header_authentication(ctx, credential).await?,
        };
        signing_req.headers.insert(name, value);
        signing_req.apply(req)
    }

    async fn header_authentication(
        &self,
        ctx: &Context,
        credential: &Credential,
    ) -> Result<(header::HeaderName, HeaderValue)> {
        if let Some(key) = credential.api_key() {
            let mut value = HeaderValue::from_str(key).map_err(|_| {
                Error::credential_invalid("invalid Google API-key authentication header")
            })?;
            value.set_sensitive(true);
            return Ok((header::HeaderName::from_static(API_KEY_HEADER), value));
        }
        if let Some(jwt) = credential.self_signed_jwt() {
            return Ok((header::AUTHORIZATION, bearer_header(jwt)?));
        }
        if let Some(token) = credential
            .token()
            .filter(|token| token.is_valid_at(self.token_required_until()))
        {
            return Ok((header::AUTHORIZATION, bearer_header(token.access_token())?));
        }
        let key = credential.service_account().filter(|key| key.is_valid()).ok_or_else(|| {
            Error::credential_invalid("Google header authentication requires a valid OAuth token or local service-account key")
        })?;
        let token = self.cached_or_exchange_token(ctx, key).await?;
        Ok((header::AUTHORIZATION, bearer_header(token.access_token())?))
    }

    fn gcs_v4_signing_key<'a>(&'a self, credential: &'a Credential) -> Option<GcsV4SigningKey<'a>> {
        if let Some(key) = credential.service_account().filter(|key| key.is_valid()) {
            return Some(GcsV4SigningKey::Local(key));
        }

        let token = credential.token()?;
        let signer_email = match self.signer_email.as_deref().or(credential.signer_email()) {
            Some(email) => SignerEmail::Known(email),
            None => SignerEmail::FromMetadata(credential.metadata_source()?),
        };
        Some(GcsV4SigningKey::Remote {
            token,
            signer_email,
        })
    }

    fn gcs_v4_scope(&self, time: Timestamp) -> String {
        format!(
            "{}/{}/{}/goog4_request",
            time.format_date(),
            self.region,
            self.service
        )
    }

    fn build_string_to_sign(
        &self,
        provider: &dyn crypto::CryptoProvider,
        req: &mut SigningRequest,
        client_email: &str,
        now: Timestamp,
        expires_seconds: u64,
    ) -> Result<(String, Vec<(String, String)>)> {
        ensure_host_header(req)?;

        let mut signed_headers = req.header_name_to_vec_sorted();
        signed_headers.retain(|&name| {
            required_query_header(name)
                || (name != header::AUTHORIZATION.as_str()
                    && !self
                        .excluded_headers
                        .iter()
                        .any(|excluded| excluded == name))
        });
        let scope = self.gcs_v4_scope(now);
        let authentication_query =
            authentication_query(&signed_headers, client_email, now, expires_seconds, &scope);
        let canonical_query = canonicalize_query(req, &authentication_query);

        let creq = canonical_request_string(req, &canonical_query, &signed_headers)?;
        let encoded_req = hex_sha256(provider, creq.as_bytes())?;
        debug!("calculated scope: {scope}");

        let string_to_sign = {
            let mut f = String::new();
            f.push_str(GCS_V4_ALGORITHM);
            f.push('\n');
            f.push_str(&now.format_iso8601());
            f.push('\n');
            f.push_str(&scope);
            f.push('\n');
            f.push_str(&encoded_req);
            f
        };
        debug!("calculated string to sign: {string_to_sign}");

        Ok((string_to_sign, authentication_query))
    }

    fn sign_with_service_account(
        provider: &dyn crypto::CryptoProvider,
        private_key_pem: &str,
        payload: &[u8],
    ) -> Result<String> {
        let signature = provider.rsa_pkcs1v15_sha256_sign(private_key_pem.as_bytes(), payload)?;

        Ok(hex::encode(signature))
    }

    fn build_signed_query_with_service_account(
        &self,
        provider: &dyn crypto::CryptoProvider,
        parts: &mut http::request::Parts,
        service_account: &ServiceAccount,
        now: Timestamp,
        expires_seconds: u64,
    ) -> Result<(SigningRequest, Uri)> {
        let original_uri = parts.uri.clone();
        let mut req = SigningRequest::build(parts)?;

        let (string_to_sign, authentication_query) = self.build_string_to_sign(
            provider,
            &mut req,
            service_account.client_email(),
            now,
            expires_seconds,
        )?;
        let signature = Self::sign_with_service_account(
            provider,
            service_account.private_key(),
            string_to_sign.as_bytes(),
        )?;

        let unsigned_uri = append_query_pairs(&original_uri, &authentication_query)?;
        let final_uri =
            append_query_fragment(&unsigned_uri, &format!("X-Goog-Signature={signature}"))?;

        Ok((req, final_uri))
    }

    fn validate_sign_blob_token(&self, token: &Token) -> Result<()> {
        if !token.is_valid_at(self.token_required_until()) {
            return Err(Error::credential_invalid(
                "IAM Credentials signBlob requires an OAuth token valid for the RPC",
            ));
        }
        Ok(())
    }

    async fn sign_via_iamcredentials(
        &self,
        ctx: &Context,
        token: &Token,
        signer_email: &str,
        payload: &[u8],
    ) -> Result<String> {
        #[derive(Serialize)]
        struct SignBlobRequest<'a> {
            payload: &'a str,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct SignBlobResponse {
            signed_blob: String,
        }

        let payload_b64 = reqsign_core::hash::base64_encode(payload);
        let body = serde_json::to_vec(&SignBlobRequest {
            payload: &payload_b64,
        })
        .map_err(|e| {
            reqsign_core::Error::unexpected("failed to encode signBlob request").with_source(e)
        })?;

        let signer_email = utf8_percent_encode(signer_email, ACCOUNT_PATH_ENCODE_SET);
        let endpoint = &self.iam_credentials_endpoint;
        let base_path = endpoint.path().trim_end_matches('/');
        let mut path_and_query =
            format!("{base_path}/v1/projects/-/serviceAccounts/{signer_email}:signBlob");
        if let Some(query) = endpoint.query() {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }
        let invalid_uri =
            || Error::config_invalid("failed to construct IAM Credentials signBlob URI");
        let mut uri_parts = endpoint.clone().into_parts();
        uri_parts.path_and_query = Some(path_and_query.parse().map_err(|_| invalid_uri())?);
        let uri = Uri::from_parts(uri_parts).map_err(|_| invalid_uri())?;
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, bearer_header(token.access_token())?)
            .body(body.into())
            .map_err(|_| Error::unexpected("failed to build signBlob request"))?;

        self.validate_sign_blob_token(token)?;
        let resp = ctx.http_send(req).await.map_err(|err| {
            Error::new(err.kind(), "IAM Credentials signBlob request failed")
                .set_retryable(err.is_retryable())
        })?;

        if resp.status() != http::StatusCode::OK {
            return Err(Error::unexpected("IAM Credentials signBlob failed")
                .with_context(format!("http_status: {}", resp.status().as_u16())));
        }

        let sign_resp: SignBlobResponse = serde_json::from_slice(resp.body())
            .map_err(|_| Error::unexpected("failed to parse signBlob response"))?;

        let signed = reqsign_core::hash::base64_decode(&sign_resp.signed_blob)
            .map_err(|_| Error::unexpected("signBlob response contains an invalid signature"))?;

        Ok(hex::encode(signed))
    }

    async fn build_signed_query_via_iamcredentials(
        &self,
        ctx: &Context,
        parts: &mut http::request::Parts,
        token: &Token,
        signer_email: &str,
        now: Timestamp,
        expires_seconds: u64,
    ) -> Result<(SigningRequest, Uri)> {
        let original_uri = parts.uri.clone();
        let mut req = SigningRequest::build(parts)?;

        let (string_to_sign, authentication_query) = self.build_string_to_sign(
            ctx.crypto_provider()?,
            &mut req,
            signer_email,
            now,
            expires_seconds,
        )?;
        let signature = self
            .sign_via_iamcredentials(ctx, token, signer_email, string_to_sign.as_bytes())
            .await?;

        let unsigned_uri = append_query_pairs(&original_uri, &authentication_query)?;
        let final_uri =
            append_query_fragment(&unsigned_uri, &format!("X-Goog-Signature={signature}"))?;

        Ok((req, final_uri))
    }
}
impl SignRequest for RequestSigner {
    type Credential = Credential;

    fn required_valid_until(
        &self,
        credential: &Self::Credential,
        _expires_in: Option<Duration>,
    ) -> Timestamp {
        if credential
            .service_account()
            .is_some_and(ServiceAccount::is_valid)
            || credential.token().is_none()
        {
            Timestamp::now()
        } else {
            // For query signing, the OAuth token authorizes only the signBlob RPC.
            self.token_required_until()
        }
    }

    async fn sign_request(
        &self,
        ctx: &Context,
        req: &mut http::request::Parts,
        credential: Option<&Self::Credential>,
        expires_in: Option<Duration>,
    ) -> Result<()> {
        let Some(credential) = credential else {
            if expires_in.is_none() && self.id_token_audience.is_some() {
                return Err(Error::credential_invalid(
                    "Google ID-token header authentication requires an ID token",
                ));
            }
            return Ok(());
        };

        let required_until = self.required_valid_until(credential, expires_in);
        if !credential.is_valid_at(required_until) {
            return Err(Error::credential_invalid(
                "credential expires before the requested signing operation deadline",
            ));
        }

        let Some(expires) = expires_in else {
            return self.sign_headers(ctx, req, credential).await;
        };

        let key = self.gcs_v4_signing_key(credential).ok_or_else(|| {
            Error::credential_invalid(
                "GCS V4 URL signing requires a local service-account key or an OAuth token with signer identity",
            )
        })?;
        let expires_seconds = query_expiration_seconds(expires)?;
        let now = self.query_signing_time()?;
        let (signing_req, uri) = match key {
            GcsV4SigningKey::Local(key) => self.build_signed_query_with_service_account(
                ctx.crypto_provider()?,
                req,
                key,
                now,
                expires_seconds,
            )?,
            GcsV4SigningKey::Remote {
                token,
                signer_email,
            } => {
                let signer_email = signer_email.resolve().await?;
                self.build_signed_query_via_iamcredentials(
                    ctx,
                    req,
                    token,
                    &signer_email,
                    now,
                    expires_seconds,
                )
                .await?
            }
        };
        signing_req.apply(req)?;
        req.uri = uri;
        Ok(())
    }
}

fn required_query_header(name: &str) -> bool {
    match name {
        "host" => true,
        PAYLOAD_HASH_HEADER | "x-amz-content-sha256" => false,
        _ => name.starts_with("x-goog-") || name.starts_with("x-amz-"),
    }
}

fn canonical_request_string(
    req: &SigningRequest,
    canonical_query: &[(String, String)],
    signed_headers: &[&str],
) -> Result<String> {
    // 256 is specially chosen to avoid reallocation for most requests.
    let mut f = String::with_capacity(256);

    // Insert method
    f.push_str(req.method.as_str());
    f.push('\n');

    // Insert encoded path
    f.push_str(&canonical_uri(&req.path)?);
    f.push('\n');

    // Insert query
    f.push_str(
        &canonical_query
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&"),
    );
    f.push('\n');

    // Insert signed headers
    let mut payload_hash_range = None;
    for &name in signed_headers {
        f.push_str(name);
        f.push(':');
        let value_start = f.len();
        append_canonical_header_value(&mut f, &req.headers, name)?;
        if name == PAYLOAD_HASH_HEADER {
            payload_hash_range = Some(value_start..f.len());
        }
        f.push('\n');
    }
    f.push('\n');
    f.push_str(&signed_headers.join(";"));
    f.push('\n');

    match payload_hash_range {
        Some(range) => f.extend_from_within(range),
        None if req.headers.contains_key(PAYLOAD_HASH_HEADER) => {
            append_canonical_header_value(&mut f, &req.headers, PAYLOAD_HASH_HEADER)?;
        }
        None => f.push_str("UNSIGNED-PAYLOAD"),
    }
    Ok(f)
}

fn append_canonical_header_value(
    output: &mut String,
    headers: &HeaderMap,
    name: &str,
) -> Result<()> {
    for (value_index, value) in headers.get_all(name).iter().enumerate() {
        if value_index != 0 {
            output.push(',');
        }
        let value = value
            .to_str()
            .map_err(|e| Error::request_invalid("invalid signed header value").with_source(e))?;
        for (word_index, word) in value.split_ascii_whitespace().enumerate() {
            if word_index != 0 {
                output.push(' ');
            }
            output.push_str(word);
        }
    }
    Ok(())
}

fn ensure_host_header(req: &mut SigningRequest) -> Result<()> {
    if !req.headers.contains_key(header::HOST) {
        let host = match (req.scheme.as_str(), req.authority.port_u16()) {
            ("http", Some(80)) | ("https", Some(443)) => req.authority.host(),
            _ => req.authority.as_str(),
        };
        req.headers.insert(
            header::HOST,
            host.parse().map_err(|e| {
                reqsign_core::Error::unexpected("failed to parse host header").with_source(e)
            })?,
        );
    }

    Ok(())
}

fn query_expiration_seconds(expires_in: Duration) -> Result<u64> {
    let seconds = expires_in.as_secs();
    if !(1..=604_800).contains(&seconds) {
        return Err(reqsign_core::Error::request_invalid(
            "X-Goog-Expires must be between 1 and 604800 seconds",
        ));
    }
    Ok(seconds)
}

fn authentication_query(
    signed_headers: &[&str],
    client_email: &str,
    now: Timestamp,
    expires_seconds: u64,
    scope: &str,
) -> Vec<(String, String)> {
    vec![
        ("X-Goog-Algorithm".into(), GCS_V4_ALGORITHM.into()),
        (
            "X-Goog-Credential".into(),
            format!("{client_email}/{scope}"),
        ),
        ("X-Goog-Date".into(), now.format_iso8601()),
        ("X-Goog-Expires".into(), expires_seconds.to_string()),
        ("X-Goog-SignedHeaders".into(), signed_headers.join(";")),
    ]
}

fn canonicalize_query(
    req: &SigningRequest,
    authentication_query: &[(String, String)],
) -> Vec<(String, String)> {
    let mut query = req
        .query
        .iter()
        .chain(authentication_query)
        .map(|(k, v)| {
            (
                utf8_percent_encode(k, &GOOG_QUERY_ENCODE_SET).to_string(),
                utf8_percent_encode(v, &GOOG_QUERY_ENCODE_SET).to_string(),
            )
        })
        .collect::<Vec<_>>();
    query.sort();
    query
}

fn canonical_uri(path: &str) -> Result<String> {
    path.split('/')
        .map(|segment| {
            let decoded = percent_decode_str(segment).decode_utf8().map_err(|e| {
                reqsign_core::Error::request_invalid("failed to decode URI path segment")
                    .with_source(e)
            })?;
            Ok(utf8_percent_encode(&decoded, &GOOG_URI_ENCODE_SET).to_string())
        })
        .collect::<Result<Vec<_>>>()
        .map(|segments| segments.join("/"))
}

fn append_query_pairs(uri: &Uri, pairs: &[(String, String)]) -> Result<Uri> {
    let mut pairs = pairs
        .iter()
        .map(|(key, value)| {
            (
                utf8_percent_encode(key, &GOOG_QUERY_ENCODE_SET).to_string(),
                utf8_percent_encode(value, &GOOG_QUERY_ENCODE_SET).to_string(),
            )
        })
        .collect::<Vec<_>>();
    pairs.sort();
    let fragment = pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    append_query_fragment(uri, &fragment)
}

fn append_query_fragment(uri: &Uri, fragment: &str) -> Result<Uri> {
    if fragment.is_empty() {
        return Ok(uri.clone());
    }

    let mut value = uri.to_string();
    if uri.query().is_none() {
        value.push('?');
    } else if !value.ends_with('?') && !value.ends_with('&') {
        value.push('&');
    }
    value.push_str(fragment);

    value.parse().map_err(|e| {
        reqsign_core::Error::request_invalid("failed to append signing query").with_source(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{DEFAULT_SCOPE, GOOGLE_SCOPE};
    use bytes::Bytes;
    use http::header;
    use reqsign_core::{ErrorKind, HttpSend, ProvideCredential, Signer};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    // Preserve compatibility with callers that capture a signer across catch_unwind.
    const _: fn() = || {
        fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        assert_unwind_safe::<RequestSigner>();
    };

    const RAW_QUERY: &str = "slash=%2F&hash=%23&amp=%26&equals=%3D&space=%20&encoded-plus=%2B&literal-plus=+&double=%252F&dup=second&dup=first&=empty-key&empty=&flag&flag=&";

    #[derive(Clone, Debug)]
    struct MockHttpSend {
        string_to_sign: Arc<Mutex<Option<String>>>,
        expected_uri: String,
        status: http::StatusCode,
    }

    impl Default for MockHttpSend {
        fn default() -> Self {
            Self {
                string_to_sign: Arc::default(),
                expected_uri: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test-signer@example.com:signBlob".to_string(),
                status: http::StatusCode::OK,
            }
        }
    }

    impl MockHttpSend {
        fn with_expected_signer_email(mut self, signer_email: &str) -> Self {
            self.expected_uri = format!(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{signer_email}:signBlob"
            );
            self
        }

        fn take_string_to_sign(&self) -> Option<String> {
            self.string_to_sign.lock().unwrap().take()
        }
    }

    impl HttpSend for MockHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.uri(), self.expected_uri.as_str());
            assert_eq!(
                req.headers()
                    .get(header::CONTENT_TYPE)
                    .expect("content-type must exist")
                    .to_str()
                    .expect("content-type must be valid string"),
                "application/json"
            );
            assert_eq!(
                req.headers()
                    .get(header::AUTHORIZATION)
                    .expect("authorization must exist")
                    .to_str()
                    .expect("authorization must be valid string"),
                "Bearer test-access-token"
            );

            let value: serde_json::Value =
                serde_json::from_slice(req.body()).expect("body must be valid json");
            let payload_b64 = value["payload"].as_str().expect("payload must exist");
            let payload = reqsign_core::hash::base64_decode(payload_b64)?;
            *self.string_to_sign.lock().unwrap() = Some(String::from_utf8(payload).unwrap());

            // base64([0xab, 0xcd, 0xef]) -> hex signature "abcdef"
            let body = br#"{"signedBlob":"q83v"}"#;
            Ok(http::Response::builder()
                .status(self.status)
                .body(body.as_slice().into())
                .expect("response must build"))
        }
    }

    #[derive(Debug)]
    struct OAuthTokenHttpSend;

    impl HttpSend for OAuthTokenHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.uri(), "https://oauth2.googleapis.com/token");
            Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .body(Bytes::from_static(br#"{"access_token":"legacy-token"}"#))
                .expect("response must build"))
        }
    }

    #[derive(Debug)]
    struct RepeatingProvider {
        credential: Credential,
        calls: Arc<AtomicUsize>,
    }

    impl ProvideCredential for RepeatingProvider {
        type Credential = Credential;

        async fn provide_credential(&self, _ctx: &Context) -> Result<Option<Self::Credential>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(self.credential.clone()))
        }
    }

    fn query_get<'a>(query: &'a str, key: &str) -> Option<&'a str> {
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k == key { Some(v) } else { None }
        })
    }

    fn query_signing_credentials() -> [Credential; 2] {
        let service_account = Credential::with_service_account(ServiceAccount::new(
            "test-signer@example.com",
            include_str!("../tests/fixtures/rsa_pkcs8.pem"),
        ));
        let iam = Credential::with_token(Token::new(
            "test-access-token",
            Some(Timestamp::now() + Duration::from_secs(60)),
        ))
        .with_signer_email("test-signer@example.com");
        [service_account, iam]
    }

    fn query_signer(ctx: Context, credential: Credential) -> Signer<Credential> {
        let provider = RepeatingProvider {
            credential,
            calls: Arc::default(),
        };
        Signer::new(ctx, provider, RequestSigner::new("storage"))
    }

    fn expected_string_to_sign(
        ctx: &Context,
        uri: &Uri,
        canonical_request: &str,
    ) -> Result<String> {
        let query = uri.query().expect("signed URL must have a query");
        let timestamp = query_get(query, "X-Goog-Date").expect("signing timestamp must exist");
        let date = &timestamp[..8];
        let canonical_request = canonical_request
            .replace("{timestamp}", timestamp)
            .replace("{date}", date);
        let hash = hex_sha256(ctx.crypto_provider()?, canonical_request.as_bytes())?;
        Ok(format!(
            "GOOG4-RSA-SHA256\n{timestamp}\n{date}/auto/storage/goog4_request\n{hash}"
        ))
    }

    #[tokio::test]
    async fn signed_urls_sign_canonical_headers_and_payload_without_changing_wire_values()
    -> Result<()> {
        // Adapted from "Headers should be trimmed" and "Signed Payload Instead of
        // UNSIGNED-PAYLOAD" in Google's public storage conformance data:
        // https://github.com/googleapis/conformance-tests/blob/905d67f4ecd6d0a172d369bbe5b4762f79edca49/storage/v1/v4_signatures.json
        const PAYLOAD_HASH: &str =
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b982";
        const SIGNED_HEADERS: &str = "host%3Bx-goog-content-sha256%3Bx-goog-meta-reviewer";
        let original_uri =
            format!("https://storage.googleapis.com:443/test-bucket/test%2fobject?{RAW_QUERY}");
        let original = http::Request::put(&original_uri)
            .header("x-goog-meta-reviewer", " john    smith \t")
            .header("x-goog-meta-reviewer", "\tjane\t\t\tdoe\t")
            .header("x-goog-content-sha256", format!(" {PAYLOAD_HASH} "))
            .header(header::AUTHORIZATION, "Bearer stale")
            .body(())?
            .into_parts()
            .0;
        let mut expected_headers = original.headers.clone();
        expected_headers.insert(
            header::HOST,
            header::HeaderValue::from_static("storage.googleapis.com"),
        );
        let canonical_request = concat!(
            "PUT\n/test-bucket/test%2Fobject\n",
            "=empty-key&X-Goog-Algorithm=GOOG4-RSA-SHA256",
            "&X-Goog-Credential=test-signer%40example.com%2F{date}%2Fauto%2Fstorage%2Fgoog4_request",
            "&X-Goog-Date={timestamp}&X-Goog-Expires=10&X-Goog-SignedHeaders={signed_headers}",
            "&amp=%26&double=%252F&dup=first&dup=second&empty=&encoded-plus=%2B",
            "&equals=%3D&flag=&flag=&hash=%23&literal-plus=%2B&slash=%2F&space=%20\n",
            "host:storage.googleapis.com\n",
            "x-goog-content-sha256:{payload_hash}\n",
            "x-goog-meta-reviewer:john smith,jane doe\n\n",
            "host;x-goog-content-sha256;x-goog-meta-reviewer\n",
            "{payload_hash}",
        )
        .replace("{signed_headers}", SIGNED_HEADERS)
        .replace("{payload_hash}", PAYLOAD_HASH);

        let mock_http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(mock_http.clone());
        for credential in query_signing_credentials() {
            let mut parts = original.clone();
            query_signer(ctx.clone(), credential.clone())
                .sign(&mut parts, Some(Duration::from_secs(10)))
                .await?;
            assert_eq!(parts.headers, expected_headers);
            assert!(
                parts
                    .uri
                    .to_string()
                    .starts_with(&format!("{original_uri}X-Goog-Algorithm="))
            );
            let query = parts.uri.query().unwrap();
            assert_eq!(
                query_get(query, "X-Goog-SignedHeaders"),
                Some(SIGNED_HEADERS)
            );

            let expected = expected_string_to_sign(&ctx, &parts.uri, &canonical_request)?;
            let signature = query_get(query, "X-Goog-Signature").unwrap();
            if let Some(service_account) = credential.service_account() {
                let expected_signature = ctx.crypto_provider()?.rsa_pkcs1v15_sha256_sign(
                    service_account.private_key().as_bytes(),
                    expected.as_bytes(),
                )?;
                assert_eq!(signature, hex::encode(expected_signature));
                assert!(mock_http.take_string_to_sign().is_none());
            } else {
                assert_eq!(
                    mock_http.take_string_to_sign().as_deref(),
                    Some(expected.as_str())
                );
                assert_eq!(signature, "abcdef");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn query_options_apply_to_local_and_remote_signatures() -> Result<()> {
        const PAYLOAD_HASH: &str =
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b982";
        const URI: &str = "https://storage.example:443/bucket/object?upload=%2f&flag";
        const ENDPOINT: &str = "http://[::1]:8765/gateway/?tenant=a%2Fb";
        const OVERRIDE_EMAIL: &str = "alternate+signer@example.com";
        let mut proxy_value = HeaderValue::from_bytes(b"bytes-\xff")?;
        proxy_value.set_sensitive(true);
        let request = http::Request::put(URI)
            .header(header::HOST, "Storage.Example:443")
            .header(header::AUTHORIZATION, "Bearer stale")
            .header("x-proxy", "  alpha  ")
            .header("x-proxy", proxy_value)
            .header("x-amz-meta-name", " compat ")
            .header("x-goog-meta-name", " alpha   beta ")
            .header("x-goog-meta-name", " gamma ")
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .header(PAYLOAD_HASH_HEADER, format!(" {PAYLOAD_HASH} "))
            .body(())?
            .into_parts()
            .0;
        let http = MockHttpSend {
            expected_uri: "http://[::1]:8765/gateway/v1/projects/-/serviceAccounts/alternate%2Bsigner@example.com:signBlob?tenant=a%2Fb".to_string(),
            ..Default::default()
        };
        let ctx = crate::test_context().with_http_send(http.clone());
        // This future timestamp must not affect the OAuth token's RPC lifetime.
        let base = RequestSigner::new("storage")
            .with_excluded_headers([
                "X-PrOxY",
                "HoSt",
                "X-AmZ-MeTa-NaMe",
                "X-GoOg-MeTa-NaMe",
                "X-AmZ-Content-Sha256",
                "X-Goog-Content-Sha256",
            ])
            .with_signer_email(OVERRIDE_EMAIL)
            .with_iam_credentials_endpoint(ENDPOINT)?;

        for credential in query_signing_credentials() {
            let key = credential.service_account();
            let email = if key.is_some() {
                "test-signer%40example.com"
            } else {
                "alternate%2Bsigner%40example.com"
            };
            // The future timestamp must not affect the OAuth token's RPC lifetime.
            for (base_time, skew, timestamp) in [
                ("2099-01-02T00:00:00Z", -1, "20990101T235959Z"),
                ("2099-01-02T00:00:00Z", 0, "20990102T000000Z"),
                ("2099-01-02T00:00:00Z", 2, "20990102T000002Z"),
                ("1969-12-31T23:59:59.500Z", 1, "19700101T000000Z"),
                ("-000001-12-31T23:59:59Z", 1, "00000101T000000Z"),
            ] {
                let date = &timestamp[..8];
                let provider = RepeatingProvider {
                    credential: credential.clone(),
                    calls: Arc::default(),
                };
                let signer = Signer::new(
                    ctx.clone(),
                    provider,
                    base.clone()
                        .with_time(base_time.parse()?)
                        .with_clock_skew(skew),
                );
                let mut parts = request.clone();
                signer
                    .sign(&mut parts, Some(Duration::from_secs(10)))
                    .await?;
                assert_eq!(parts.headers, request.headers);
                assert!(
                    parts
                        .headers
                        .get_all("x-proxy")
                        .iter()
                        .next_back()
                        .unwrap()
                        .is_sensitive()
                );

                let auth_query = format!(
                    "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential={email}%2F{date}%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date={timestamp}&X-Goog-Expires=10&X-Goog-SignedHeaders=host%3Bx-amz-meta-name%3Bx-goog-meta-name"
                );
                let canonical = format!(
                    "PUT\n/bucket/object\n{auth_query}&flag=&upload=%2F\nhost:Storage.Example:443\nx-amz-meta-name:compat\nx-goog-meta-name:alpha beta,gamma\n\nhost;x-amz-meta-name;x-goog-meta-name\n{PAYLOAD_HASH}"
                );
                let hash = hex_sha256(ctx.crypto_provider()?, canonical.as_bytes())?;
                let expected = format!(
                    "GOOG4-RSA-SHA256\n{timestamp}\n{date}/auto/storage/goog4_request\n{hash}"
                );
                let signature = if let Some(key) = key {
                    assert!(http.take_string_to_sign().is_none());
                    hex::encode(ctx.crypto_provider()?.rsa_pkcs1v15_sha256_sign(
                        key.private_key().as_bytes(),
                        expected.as_bytes(),
                    )?)
                } else {
                    assert_eq!(http.take_string_to_sign(), Some(expected));
                    "abcdef".to_string()
                };
                assert_eq!(
                    parts.uri.to_string(),
                    format!("{URI}&{auth_query}&X-Goog-Signature={signature}")
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn query_clock_skew_adjusts_current_time_without_a_fixed_time() -> Result<()> {
        let ctx = crate::test_context();
        let [credential, _] = query_signing_credentials();
        let configured_skew = Duration::from_secs(300);
        let signer = RequestSigner::new("storage").with_clock_skew(300);
        let mut parts = http::Request::get("https://storage.example/object")
            .body(())?
            .into_parts()
            .0;
        let before = (Timestamp::now() + configured_skew).format_iso8601();
        signer
            .sign_request(
                &ctx,
                &mut parts,
                Some(&credential),
                Some(Duration::from_secs(10)),
            )
            .await?;
        let after = (Timestamp::now() + configured_skew).format_iso8601();
        let signed_date = query_get(parts.uri.query().unwrap(), "X-Goog-Date").unwrap();
        assert!(before.as_str() <= signed_date && signed_date <= after.as_str());
        Ok(())
    }

    #[tokio::test]
    async fn query_signing_leaves_request_intact_after_time_or_sign_blob_failure() -> Result<()> {
        let http = MockHttpSend {
            expected_uri: "https://iam.example.test/v1/projects/-/serviceAccounts/test-signer@example.com:signBlob?key=uri-secret".to_string(),
            status: http::StatusCode::FORBIDDEN,
            ..Default::default()
        };
        let ctx = crate::test_context().with_http_send(http.clone());
        let [_, credential] = query_signing_credentials();
        let request = http::Request::put("https://storage.example/object?flag&")
            .version(http::Version::HTTP_2)
            .extension(42_u32)
            .header(header::AUTHORIZATION, "Bearer stale")
            .body(())?
            .into_parts()
            .0;
        let signer = RequestSigner::new("storage")
            .with_iam_credentials_endpoint("https://iam.example.test?key=uri-secret")?;
        assert!(!format!("{signer:?}").contains("uri-secret"));
        for (time, skew, kind, message, sent) in [
            (
                "-000001-12-31T00:00:00Z",
                0,
                ErrorKind::ConfigInvalid,
                "four-digit UTC year",
                false,
            ),
            (
                "0000-01-01T00:00:00Z",
                -1,
                ErrorKind::ConfigInvalid,
                "four-digit UTC year",
                false,
            ),
            (
                "2099-01-02T00:00:00Z",
                i64::MAX,
                ErrorKind::ConfigInvalid,
                "clock skew",
                false,
            ),
            (
                "2099-01-02T00:00:00Z",
                i64::MIN,
                ErrorKind::ConfigInvalid,
                "clock skew",
                false,
            ),
            (
                "2099-01-02T00:00:00Z",
                0,
                ErrorKind::Unexpected,
                "IAM Credentials signBlob failed",
                true,
            ),
        ] {
            let mut parts = request.clone();
            let err = signer
                .clone()
                .with_time(time.parse()?)
                .with_clock_skew(skew)
                .sign_request(
                    &ctx,
                    &mut parts,
                    Some(&credential),
                    Some(Duration::from_secs(10)),
                )
                .await
                .expect_err("query signing should fail");
            assert_eq!(err.kind(), kind);
            assert!(err.to_string().contains(message), "{err}");
            if sent {
                assert_eq!(err.context(), ["http_status: 403"]);
            }
            assert!(!format!("{err:?}").contains("uri-secret"));
            assert_eq!(parts.uri, request.uri);
            assert_eq!(parts.headers, request.headers);
            assert_eq!(parts.method, request.method);
            assert_eq!(parts.version, request.version);
            assert_eq!(parts.extensions.get::<u32>(), Some(&42));
            assert_eq!(http.take_string_to_sign().is_some(), sent);
        }
        Ok(())
    }

    #[tokio::test]
    async fn signed_urls_use_the_wire_host_and_default_payload() -> Result<()> {
        let mock_http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(mock_http.clone());
        let [_, iam] = query_signing_credentials();
        let signer = query_signer(ctx.clone(), iam);

        for (uri, explicit_host, expected_host) in [
            ("http://example.com:80/object", None, "example.com"),
            ("https://example.com:80/object", None, "example.com:80"),
            ("http://example.com:443/object", None, "example.com:443"),
            ("https://[2001:db8::1]:443/object", None, "[2001:db8::1]"),
            (
                "https://[2001:db8::1]:8443/object",
                None,
                "[2001:db8::1]:8443",
            ),
            (
                "https://example.com:443/object",
                Some("Example.org:443"),
                "Example.org:443",
            ),
        ] {
            let mut request = http::Request::get(uri);
            if let Some(host) = explicit_host {
                request = request.header(header::HOST, host);
            }
            let mut parts = request.body(())?.into_parts().0;
            signer
                .sign(&mut parts, Some(Duration::from_secs(10)))
                .await?;
            assert_eq!(parts.headers[header::HOST], expected_host, "{uri}");
            assert!(
                parts
                    .uri
                    .to_string()
                    .starts_with(&format!("{uri}?X-Goog-Algorithm="))
            );

            let canonical_request = concat!(
                "GET\n/object\nX-Goog-Algorithm=GOOG4-RSA-SHA256",
                "&X-Goog-Credential=test-signer%40example.com%2F{date}%2Fauto%2Fstorage%2Fgoog4_request",
                "&X-Goog-Date={timestamp}&X-Goog-Expires=10&X-Goog-SignedHeaders=host\n",
                "host:{host}\n\nhost\nUNSIGNED-PAYLOAD",
            )
            .replace("{host}", expected_host);
            let expected = expected_string_to_sign(&ctx, &parts.uri, &canonical_request)?;
            assert_eq!(mock_http.take_string_to_sign(), Some(expected), "{uri}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn signed_urls_validate_encoded_expiration_seconds() -> Result<()> {
        let mock_http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(mock_http.clone());
        let original = http::Request::get("https://example.com/object?flag")
            .header("x-custom", " value ")
            .body(())?
            .into_parts()
            .0;
        for credential in query_signing_credentials() {
            let uses_sign_blob = credential.has_token();
            let signer = query_signer(ctx.clone(), credential);
            for (duration, expected_seconds) in [
                (Duration::ZERO, None),
                (Duration::from_millis(999), None),
                (Duration::from_secs(1), Some("1")),
                (Duration::from_secs(604_800), Some("604800")),
                (Duration::from_millis(604_800_999), Some("604800")),
                (Duration::from_secs(604_801), None),
            ] {
                let mut parts = original.clone();
                let result = signer.sign(&mut parts, Some(duration)).await;
                if let Some(seconds) = expected_seconds {
                    result?;
                    let query = parts.uri.query().unwrap();
                    assert_eq!(query_get(query, "X-Goog-Expires"), Some(seconds));
                    assert_eq!(mock_http.take_string_to_sign().is_some(), uses_sign_blob);
                } else {
                    let err = result.expect_err("out-of-range X-Goog-Expires must fail");
                    assert_eq!(err.kind(), ErrorKind::RequestInvalid);
                    assert!(err.to_string().contains("X-Goog-Expires"));
                    assert_eq!(parts.uri, original.uri);
                    assert_eq!(parts.headers, original.headers);
                    assert!(mock_http.take_string_to_sign().is_none());
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_credentials_take_priority_and_invalid_repeated_headers_leave_request_intact()
    -> Result<()> {
        let mock_http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(mock_http.clone());
        let [_, iam] = query_signing_credentials();
        let original = http::Request::put("https://example.com/object?flag&")
            .version(http::Version::HTTP_2)
            .extension(42_u32)
            .header("x-meta", "first")
            .header("x-meta", header::HeaderValue::from_bytes(b"second-\xff")?)
            .body(())?
            .into_parts()
            .0;
        let oauth = iam
            .token()
            .expect("IAM query credential has an OAuth token");
        let expired =
            Credential::with_token(Token::new(oauth.access_token(), Some(Timestamp::now())))
                .with_signer_email(iam.signer_email().expect("IAM query signer identity"));
        let missing_signer = Credential::with_token(oauth.clone());

        for (credential, duration, kind, message) in [
            (
                expired,
                Duration::ZERO,
                ErrorKind::CredentialInvalid,
                "expires",
            ),
            (
                missing_signer,
                Duration::ZERO,
                ErrorKind::CredentialInvalid,
                "signer identity",
            ),
            (
                iam,
                Duration::from_secs(1),
                ErrorKind::RequestInvalid,
                "invalid signed header value",
            ),
        ] {
            let mut parts = original.clone();
            // A past signing time does not make the expired OAuth token usable.
            let err = RequestSigner::new("storage")
                .with_time("2000-01-01T00:00:00Z".parse()?)
                .sign_request(&ctx, &mut parts, Some(&credential), Some(duration))
                .await
                .expect_err("invalid request must fail");
            assert_eq!(err.kind(), kind);
            assert!(err.to_string().contains(message), "{err}");
            assert_eq!(parts.uri.to_string(), original.uri.to_string());
            assert_eq!(parts.headers, original.headers);
            assert_eq!(parts.method, original.method);
            assert_eq!(parts.version, original.version);
            assert_eq!(parts.extensions.get::<u32>(), Some(&42));
            assert!(mock_http.take_string_to_sign().is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn query_signing_uses_oauth_for_an_incomplete_key_with_signer_email() -> Result<()> {
        let signer_email = "inferred-signer@example.com";
        let ctx = crate::test_context()
            .with_http_send(MockHttpSend::default().with_expected_signer_email(signer_email));
        let credential = Credential::with_service_account_and_token(
            ServiceAccount::new("key-identity@example.test", ""),
            Token::new(
                "test-access-token",
                Some(Timestamp::now() + Duration::from_secs(60)),
            ),
        )
        .with_signer_email(signer_email);
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        RequestSigner::new("storage")
            .sign_request(
                &ctx,
                &mut parts,
                Some(&credential),
                Some(Duration::from_secs(300)),
            )
            .await?;

        assert!(
            query_get(
                parts.uri.query().expect("signed URL query must exist"),
                "X-Goog-Credential"
            )
            .expect("credential query must exist")
            .starts_with("inferred-signer%40example.com%2F")
        );
        Ok(())
    }

    #[tokio::test]
    async fn explicit_signer_email_overrides_credential_identity() -> Result<()> {
        let explicit_email = "explicit-signer@example.com";
        let ctx = crate::test_context()
            .with_http_send(MockHttpSend::default().with_expected_signer_email(explicit_email));
        let credential = Credential::with_token(Token::new(
            "test-access-token",
            Some(Timestamp::now() + Duration::from_secs(60)),
        ))
        .with_signer_email("inferred-signer@example.com");
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        RequestSigner::new("storage")
            .with_signer_email(explicit_email)
            .sign_request(
                &ctx,
                &mut parts,
                Some(&credential),
                Some(Duration::from_secs(300)),
            )
            .await?;

        assert!(
            query_get(
                parts.uri.query().expect("signed URL query must exist"),
                "X-Goog-Credential"
            )
            .expect("credential query must exist")
            .starts_with("explicit-signer%40example.com%2F")
        );
        Ok(())
    }

    #[tokio::test]
    async fn signer_refreshes_near_expiry_token_without_binding_it_to_signed_url_lifetime()
    -> Result<()> {
        let mock_http = MockHttpSend::default();
        let ctx = crate::test_context().with_http_send(mock_http);
        let credential = Credential::with_token(Token::new(
            "test-access-token",
            Some(Timestamp::now() + Duration::from_secs(60)),
        ));
        assert!(!credential.is_valid());

        let calls = Arc::new(AtomicUsize::new(0));
        let provider = RepeatingProvider {
            credential,
            calls: calls.clone(),
        };
        let signer = Signer::new(
            ctx,
            provider,
            RequestSigner::new("storage").with_signer_email("test-signer@example.com"),
        );

        for _ in 0..2 {
            let mut parts = http::Request::get("https://storage.googleapis.com/test-bucket/object")
                .body(())?
                .into_parts()
                .0;

            signer
                .sign(&mut parts, Some(Duration::from_secs(3600)))
                .await?;
            assert!(
                parts
                    .uri
                    .query()
                    .expect("signed URL query must exist")
                    .contains("X-Goog-Signature=abcdef")
            );
        }

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn bearer_authentication_preserves_uri_and_header_values() -> Result<()> {
        let signer = RequestSigner::new("storage");
        let credential = Credential::with_token(Token::new("test-access-token", None))
            .with_signer_email("signer@example.com");
        let original_uri = format!("https://storage.googleapis.com/bucket/object?{RAW_QUERY}");
        let mut parts = http::Request::get(&original_uri)
            .header("x-custom", " value ")
            .body(())?
            .into_parts()
            .0;

        signer
            .sign_request(&crate::test_context(), &mut parts, Some(&credential), None)
            .await?;

        assert_eq!(parts.uri.to_string(), original_uri);
        assert_eq!(parts.headers["x-custom"], " value ");
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            "Bearer test-access-token"
        );
        Ok(())
    }

    #[tokio::test]
    async fn bearer_authentication_uses_token_inside_refresh_window() -> Result<()> {
        let signer = RequestSigner::new("storage");
        let credential = Credential::with_token(Token::new(
            "test-access-token",
            Some(Timestamp::now() + Duration::from_secs(30)),
        ));
        assert!(!credential.is_valid());

        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        signer
            .sign_request(&crate::test_context(), &mut parts, Some(&credential), None)
            .await?;

        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            "Bearer test-access-token"
        );
        Ok(())
    }

    #[tokio::test]
    async fn service_account_exchange_preserves_optional_expiration_response() -> Result<()> {
        let credential = Credential::with_service_account(ServiceAccount::new(
            "signer@example.iam.gserviceaccount.com",
            include_str!("../tests/fixtures/rsa_pkcs8.pem"),
        ));
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        RequestSigner::new("storage")
            .sign_request(
                &crate::test_context().with_http_send(OAuthTokenHttpSend),
                &mut parts,
                Some(&credential),
                None,
            )
            .await?;

        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer legacy-token");
        Ok(())
    }

    #[tokio::test]
    async fn signer_reuses_refreshed_token_for_operation_but_refreshes_next_time() -> Result<()> {
        let credential = Credential::with_token(Token::new(
            "test-access-token",
            Some(Timestamp::now() + Duration::from_secs(30)),
        ));
        assert!(!credential.is_valid());

        let calls = Arc::new(AtomicUsize::new(0));
        let provider = RepeatingProvider {
            credential,
            calls: calls.clone(),
        };
        let signer = Signer::new(
            crate::test_context(),
            provider,
            RequestSigner::new("storage"),
        );

        for _ in 0..2 {
            let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                .body(())?
                .into_parts()
                .0;

            signer.sign(&mut parts, None).await?;
            assert_eq!(
                parts.headers[header::AUTHORIZATION],
                "Bearer test-access-token"
            );
        }

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn bearer_authentication_rejects_token_shorter_than_operation_headroom() -> Result<()> {
        let signer = RequestSigner::new("storage");
        let credential = Credential::with_token(Token::new(
            "test-access-token",
            Some(Timestamp::now() + Duration::from_secs(5)),
        ));
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        let original = parts.clone();

        let err = signer
            .sign_request(&crate::test_context(), &mut parts, Some(&credential), None)
            .await
            .expect_err("token must cover the operation headroom");

        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_eq!(parts.uri, original.uri);
        assert_eq!(parts.headers, original.headers);
        Ok(())
    }

    #[derive(Clone, Debug)]
    struct QueuedOAuthHttpSend {
        responses: Arc<Mutex<VecDeque<http::Response<Bytes>>>>,
        calls: Arc<AtomicUsize>,
    }

    impl QueuedOAuthHttpSend {
        fn new(responses: impl IntoIterator<Item = http::Response<Bytes>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into_iter().collect())),
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn json_response(body: &str) -> http::Response<Bytes> {
            Self::status_response(http::StatusCode::OK, body)
        }

        fn status_response(status: http::StatusCode, body: &str) -> http::Response<Bytes> {
            http::Response::builder()
                .status(status)
                .body(Bytes::copy_from_slice(body.as_bytes()))
                .expect("response must build")
        }
    }

    impl HttpSend for QueuedOAuthHttpSend {
        async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.uri(), "https://oauth2.googleapis.com/token");
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .responses
                .lock()
                .expect("lock must not be poisoned")
                .pop_front()
                .expect("queued OAuth response must exist"))
        }
    }

    fn test_service_account(client_email: &str) -> ServiceAccount {
        ServiceAccount::new(
            client_email,
            include_str!("../tests/fixtures/rsa_pkcs8.pem"),
        )
    }

    fn test_service_account_with_alternate_key(client_email: &str) -> ServiceAccount {
        ServiceAccount::new(
            client_email,
            include_str!("../tests/fixtures/rsa_pkcs8_alt.pem"),
        )
    }

    #[tokio::test]
    async fn service_account_token_is_cached_and_reused_across_requests() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([QueuedOAuthHttpSend::json_response(
            r#"{"access_token":"cached-sa-token","expires_in":3600}"#,
        )]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let provider_calls = Arc::new(AtomicUsize::new(0));
        let provider = RepeatingProvider {
            credential,
            calls: provider_calls.clone(),
        };
        let request_signer = RequestSigner::new("storage");
        let signer = Signer::new(ctx, provider, request_signer.clone());

        for _ in 0..5 {
            let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                .body(())?
                .into_parts()
                .0;
            signer.sign(&mut parts, None).await?;
            assert_eq!(
                parts.headers[header::AUTHORIZATION],
                "Bearer cached-sa-token"
            );
        }

        assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        assert!(!format!("{request_signer:?}").contains("cached-sa-token"));
        Ok(())
    }

    #[tokio::test]
    async fn service_account_token_refreshes_when_entering_refresh_window() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"short-lived-token","expires_in":30}"#,
            ),
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"fresh-token","expires_in":3600}"#,
            ),
        ]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let provider = RepeatingProvider {
            credential,
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let signer = Signer::new(ctx, provider, RequestSigner::new("storage"));

        let mut first = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        signer.sign(&mut first, None).await?;
        assert_eq!(
            first.headers[header::AUTHORIZATION],
            "Bearer short-lived-token"
        );
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);

        let mut second = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        signer.sign(&mut second, None).await?;
        assert_eq!(second.headers[header::AUTHORIZATION], "Bearer fresh-token");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);

        let mut third = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        signer.sign(&mut third, None).await?;
        assert_eq!(third.headers[header::AUTHORIZATION], "Bearer fresh-token");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_service_account_requests_share_single_token_exchange() -> Result<()> {
        #[derive(Clone, Debug)]
        struct GatedOAuthHttpSend {
            started: Arc<asyncband::semaphore::Semaphore>,
            release: Arc<asyncband::semaphore::Semaphore>,
            calls: Arc<AtomicUsize>,
        }

        impl HttpSend for GatedOAuthHttpSend {
            async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
                assert_eq!(req.method(), http::Method::POST);
                assert_eq!(req.uri(), "https://oauth2.googleapis.com/token");
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.started.release(1);
                self.release.acquire(1).await.forget();
                Ok(QueuedOAuthHttpSend::json_response(
                    r#"{"access_token":"shared-concurrent-token","expires_in":3600}"#,
                ))
            }
        }

        let http = GatedOAuthHttpSend {
            started: Arc::new(asyncband::semaphore::Semaphore::new(0)),
            release: Arc::new(asyncband::semaphore::Semaphore::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let provider = RepeatingProvider {
            credential,
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let signer = Signer::new(ctx, provider, RequestSigner::new("storage"));

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let signer = signer.clone();
            tasks.push(tokio::spawn(async move {
                let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                    .body(())
                    .expect("request must build")
                    .into_parts()
                    .0;
                signer.sign(&mut parts, None).await?;
                Ok::<_, reqsign_core::Error>(parts.headers[header::AUTHORIZATION].clone())
            }));
        }

        http.started.acquire(1).await.forget();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        http.release.release(1);

        for task in tasks {
            let header_val = task.await.expect("task must not panic")?;
            assert_eq!(header_val, "Bearer shared-concurrent-token");
        }
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn service_account_token_cache_partitions_by_scope_and_service_account() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"token-sa1-s1","expires_in":3600}"#,
            ),
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"token-sa1-s2","expires_in":3600}"#,
            ),
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"token-sa2-s1","expires_in":3600}"#,
            ),
        ]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let sa1 = Credential::with_service_account(test_service_account(
            "sa1@example.iam.gserviceaccount.com",
        ));
        let sa2 = Credential::with_service_account(test_service_account(
            "sa2@example.iam.gserviceaccount.com",
        ));

        let signer_s1 = RequestSigner::new("storage").with_scope("scope-1");
        let signer_s2 = signer_s1.clone().with_scope("scope-2");

        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        signer_s1
            .sign_request(&ctx, &mut parts, Some(&sa1), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer token-sa1-s1");

        signer_s2
            .sign_request(&ctx, &mut parts, Some(&sa1), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer token-sa1-s2");

        signer_s1
            .sign_request(&ctx, &mut parts, Some(&sa2), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer token-sa2-s1");

        // Reusing (sa1, scope-1) and (sa1, scope-2) must hit the shared cache without extra HTTP calls.
        signer_s1
            .sign_request(&ctx, &mut parts, Some(&sa1), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer token-sa1-s1");
        signer_s2
            .sign_request(&ctx, &mut parts, Some(&sa1), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer token-sa1-s2");

        assert_eq!(http.calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn service_account_exchange_without_expires_in_is_not_cached() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([
            QueuedOAuthHttpSend::json_response(r#"{"access_token":"ephemeral-1"}"#),
            QueuedOAuthHttpSend::json_response(r#"{"access_token":"ephemeral-2"}"#),
        ]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let signer = RequestSigner::new("storage");

        for expected in ["Bearer ephemeral-1", "Bearer ephemeral-2"] {
            let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                .body(())?
                .into_parts()
                .0;
            signer
                .sign_request(&ctx, &mut parts, Some(&credential), None)
                .await?;
            assert_eq!(parts.headers[header::AUTHORIZATION], expected);
            assert_eq!(signer.cache_len(), 0);
        }

        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn short_lived_service_account_token_inside_refresh_window_is_not_cached() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([QueuedOAuthHttpSend::json_response(
            r#"{"access_token":"short-lived","expires_in":30}"#,
        )]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let signer = RequestSigner::new("storage");
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        signer
            .sign_request(&ctx, &mut parts, Some(&credential), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer short-lived");
        assert_eq!(signer.cache_len(), 0);
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn service_account_exchange_rejects_token_shorter_than_operation_headroom() -> Result<()>
    {
        let http = QueuedOAuthHttpSend::new([QueuedOAuthHttpSend::json_response(
            r#"{"access_token":"too-short","expires_in":5}"#,
        )]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let signer = RequestSigner::new("storage");
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        let err = signer
            .sign_request(&ctx, &mut parts, Some(&credential), None)
            .await
            .expect_err("token shorter than operation headroom must be rejected");
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_eq!(signer.cache_len(), 0);
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn unrelated_service_account_partitions_do_not_block_each_other() -> Result<()> {
        #[derive(Clone, Debug)]
        struct PartitionGatedHttpSend {
            started: Arc<asyncband::semaphore::Semaphore>,
            release: Arc<asyncband::semaphore::Semaphore>,
            calls: Arc<AtomicUsize>,
        }

        impl HttpSend for PartitionGatedHttpSend {
            async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
                assert_eq!(req.method(), http::Method::POST);
                assert_eq!(req.uri(), "https://oauth2.googleapis.com/token");
                let call_index = self.calls.fetch_add(1, Ordering::SeqCst);
                self.started.release(1);
                self.release.acquire(1).await.forget();
                Ok(QueuedOAuthHttpSend::json_response(&format!(
                    r#"{{"access_token":"partition-token-{call_index}","expires_in":3600}}"#
                )))
            }
        }

        let http = PartitionGatedHttpSend {
            started: Arc::new(asyncband::semaphore::Semaphore::new(0)),
            release: Arc::new(asyncband::semaphore::Semaphore::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let ctx = crate::test_context().with_http_send(http.clone());
        let signer = RequestSigner::new("storage");
        let sa_a = Credential::with_service_account(test_service_account(
            "sa-a@example.iam.gserviceaccount.com",
        ));
        let sa_b = Credential::with_service_account(test_service_account(
            "sa-b@example.iam.gserviceaccount.com",
        ));

        let first = tokio::spawn({
            let signer = signer.clone();
            let ctx = ctx.clone();
            let sa_a = sa_a.clone();
            async move {
                let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                    .body(())
                    .expect("request must build")
                    .into_parts()
                    .0;
                signer
                    .sign_request(&ctx, &mut parts, Some(&sa_a), None)
                    .await
            }
        });
        http.started.acquire(1).await.forget();

        let second = tokio::spawn({
            let signer = signer.clone();
            let ctx = ctx.clone();
            let sa_b = sa_b.clone();
            async move {
                let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                    .body(())
                    .expect("request must build")
                    .into_parts()
                    .0;
                signer
                    .sign_request(&ctx, &mut parts, Some(&sa_b), None)
                    .await
            }
        });
        let second_started =
            tokio::time::timeout(Duration::from_secs(1), http.started.acquire(1)).await;
        http.release.release(2);
        second_started
            .expect("unrelated service account partition must not wait for the first OAuth call")
            .forget();

        first.await.expect("first task must not panic")?;
        second.await.expect("second task must not panic")?;
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
        assert_eq!(signer.cache_len(), 2);
        assert_eq!(signer.refresh_lock_len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn failed_service_account_exchange_is_not_cached_and_waiter_retries() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([
            QueuedOAuthHttpSend::status_response(
                http::StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"temporarily_unavailable","error_description":"sensitive-body"}"#,
            ),
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"recovered-token","expires_in":3600}"#,
            ),
        ]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let signer = RequestSigner::new("storage");

        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        let err = signer
            .sign_request(&ctx, &mut parts, Some(&credential), None)
            .await
            .expect_err("503 OAuth response must fail");
        assert_eq!(err.kind(), ErrorKind::Unexpected);
        assert!(err.is_retryable());
        assert!(!format!("{err:?}").contains("sensitive-body"));
        assert_eq!(signer.cache_len(), 0);
        assert_eq!(signer.refresh_lock_len(), 0);

        signer
            .sign_request(&ctx, &mut parts, Some(&credential), None)
            .await?;
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            "Bearer recovered-token"
        );
        assert_eq!(signer.cache_len(), 1);
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_service_account_exchange_releases_partition_lock_without_caching()
    -> Result<()> {
        #[derive(Clone, Debug)]
        struct GatedCancelHttpSend {
            started: Arc<asyncband::semaphore::Semaphore>,
            release: Arc<asyncband::semaphore::Semaphore>,
            calls: Arc<AtomicUsize>,
        }

        impl HttpSend for GatedCancelHttpSend {
            async fn http_send(&self, _req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.started.release(1);
                self.release.acquire(1).await.forget();
                Ok(QueuedOAuthHttpSend::json_response(
                    r#"{"access_token":"after-cancel-token","expires_in":3600}"#,
                ))
            }
        }

        let http = GatedCancelHttpSend {
            started: Arc::new(asyncband::semaphore::Semaphore::new(0)),
            release: Arc::new(asyncband::semaphore::Semaphore::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account(test_service_account(
            "signer@example.iam.gserviceaccount.com",
        ));
        let signer = RequestSigner::new("storage");

        let cancelled = tokio::spawn({
            let signer = signer.clone();
            let ctx = ctx.clone();
            let credential = credential.clone();
            async move {
                let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                    .body(())
                    .expect("request must build")
                    .into_parts()
                    .0;
                signer
                    .sign_request(&ctx, &mut parts, Some(&credential), None)
                    .await
            }
        });
        http.started.acquire(1).await.forget();
        cancelled.abort();
        assert!(
            cancelled
                .await
                .expect_err("task must be cancelled")
                .is_cancelled()
        );
        assert_eq!(signer.cache_len(), 0);
        assert_eq!(signer.refresh_lock_len(), 0);

        http.release.release(1);
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        tokio::time::timeout(
            Duration::from_secs(2),
            signer.sign_request(&ctx, &mut parts, Some(&credential), None),
        )
        .await
        .expect("retry after cancellation must not deadlock")?;
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            "Bearer after-cancel-token"
        );
        assert_eq!(signer.cache_len(), 1);
        assert_eq!(signer.refresh_lock_len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn service_account_token_cache_partitions_by_private_key_and_env_scope() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"key-1-token","expires_in":3600}"#,
            ),
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"key-2-token","expires_in":3600}"#,
            ),
            QueuedOAuthHttpSend::json_response(
                r#"{"access_token":"env-scope-token","expires_in":3600}"#,
            ),
        ]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let email = "same-email@example.iam.gserviceaccount.com";
        let key_1 = Credential::with_service_account(test_service_account(email));
        let key_2 =
            Credential::with_service_account(test_service_account_with_alternate_key(email));
        let signer = RequestSigner::new("storage");

        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        signer
            .sign_request(&ctx, &mut parts, Some(&key_1), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer key-1-token");

        signer
            .sign_request(&ctx, &mut parts, Some(&key_2), None)
            .await?;
        assert_eq!(parts.headers[header::AUTHORIZATION], "Bearer key-2-token");

        let env_ctx =
            crate::test_context()
                .with_http_send(http.clone())
                .with_env(reqsign_core::StaticEnv {
                    home_dir: None,
                    envs: std::collections::HashMap::from([(
                        GOOGLE_SCOPE.to_string(),
                        "https://www.googleapis.com/auth/devstorage.read_only".to_string(),
                    )]),
                });
        signer
            .sign_request(&env_ctx, &mut parts, Some(&key_1), None)
            .await?;
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            "Bearer env-scope-token"
        );
        assert_eq!(http.calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn supplied_access_token_precedes_cached_or_exchanged_token() -> Result<()> {
        let http = QueuedOAuthHttpSend::new([QueuedOAuthHttpSend::json_response(
            r#"{"access_token":"exchanged-from-expired","expires_in":3600}"#,
        )]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account_and_token(
            test_service_account("cache@example.iam.gserviceaccount.com"),
            Token::new(
                "expired-token",
                Some(Timestamp::now() - Duration::from_secs(60)),
            ),
        );
        let signer = RequestSigner::new("storage");

        for _ in 0..3 {
            let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
                .body(())?
                .into_parts()
                .0;
            signer
                .sign_request(&ctx, &mut parts, Some(&credential), None)
                .await?;
            assert_eq!(
                parts.headers[header::AUTHORIZATION],
                "Bearer exchanged-from-expired"
            );
        }

        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        assert_eq!(signer.cache_len(), 1);

        let key = credential.service_account().unwrap().clone();
        let supplied =
            Credential::with_service_account_and_token(key, Token::new("supplied-token", None));
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;
        signer
            .sign_request(&ctx, &mut parts, Some(&supplied), None)
            .await?;
        assert_eq!(
            parts.headers[header::AUTHORIZATION],
            "Bearer supplied-token"
        );
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn query_signing_with_service_account_stays_offline_and_bypasses_token_cache()
    -> Result<()> {
        let http = QueuedOAuthHttpSend::new([]);
        let ctx = crate::test_context().with_http_send(http.clone());
        let credential = Credential::with_service_account_and_token(
            test_service_account("signer@example.iam.gserviceaccount.com"),
            Token::new(
                "expired-token",
                Some(Timestamp::now() - Duration::from_secs(60)),
            ),
        );
        let signer = RequestSigner::new("storage");
        let mut parts = http::Request::get("https://storage.googleapis.com/bucket/object")
            .body(())?
            .into_parts()
            .0;

        signer
            .sign_request(
                &ctx,
                &mut parts,
                Some(&credential),
                Some(Duration::from_secs(3600)),
            )
            .await?;

        assert!(
            parts
                .uri
                .query()
                .expect("signed URL query must exist")
                .contains("X-Goog-Signature=")
        );
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
        assert_eq!(signer.cache_len(), 0);
        Ok(())
    }

    #[test]
    fn token_cache_enforces_lru_capacity_and_promotes_hits() {
        let mut cache = TokenCache::default();
        let expires_at = Some(Timestamp::now() + Duration::from_secs(3600));
        let key_for = |index: usize| TokenCacheKey {
            client_email: format!("sa-{index}@example.iam.gserviceaccount.com"),
            private_key_hash: "hash".to_string(),
            private_key_id: None,
            scope: DEFAULT_SCOPE.to_string(),
            token_uri: OAUTH_TOKEN_ENDPOINT.to_string(),
        };

        for index in 0..TOKEN_CACHE_CAPACITY {
            cache.insert(
                key_for(index),
                Token::new(format!("token-{index}"), expires_at),
            );
        }
        assert_eq!(cache.len(), TOKEN_CACHE_CAPACITY);

        // Promote entry 0 to most-recently-used so entry 1 becomes oldest.
        assert_eq!(
            cache
                .find(&key_for(0))
                .expect("entry 0 must exist")
                .access_token(),
            "token-0"
        );

        cache.insert(
            key_for(TOKEN_CACHE_CAPACITY),
            Token::new(format!("token-{TOKEN_CACHE_CAPACITY}"), expires_at),
        );
        assert_eq!(cache.len(), TOKEN_CACHE_CAPACITY);
        assert!(cache.find(&key_for(0)).is_some());
        assert!(cache.find(&key_for(1)).is_none());
        assert!(cache.find(&key_for(TOKEN_CACHE_CAPACITY)).is_some());
    }
}
