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

use std::{borrow::Cow, fmt};

use reqsign_core::{Context, Error, Result, hash::base64_encode, time::Timestamp};

use super::{GCS_V4_ALGORITHM, GcsV4SigningKey, RequestSigner};
use crate::Credential;

/// The required authentication fields for a signed Cloud Storage V4 POST policy.
///
/// Supply these fields alongside the application's fields and file in the
/// multipart form. Treat them as sensitive until the policy expires.
#[derive(Clone)]
pub struct SignedPostPolicy {
    policy: String,
    signature: String,
    authentication: [(&'static str, String); 3],
}

impl fmt::Debug for SignedPostPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPostPolicy").finish_non_exhaustive()
    }
}

impl SignedPostPolicy {
    /// Return the policy encoded as standard padded Base64.
    pub fn policy(&self) -> &str {
        &self.policy
    }

    /// Return the signature encoded as lowercase hexadecimal.
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Consume the result and return the five authentication fields for the multipart form.
    pub fn into_fields(self) -> [(&'static str, String); 5] {
        let [algorithm, credential, date] = self.authentication;
        [
            ("policy", self.policy),
            algorithm,
            credential,
            date,
            ("x-goog-signature", self.signature),
        ]
    }
}

impl RequestSigner {
    /// Resolve `x-goog-algorithm`, `x-goog-credential`, and `x-goog-date` for a
    /// Cloud Storage V4 POST policy.
    ///
    /// Include matching conditions in the policy JSON. Use this signer, the same
    /// credential, and the same signing time when calling [`Self::sign_post_policy`].
    /// This can look up a VM's signer email through the metadata source that
    /// issued the credential.
    pub async fn post_policy_signing_fields(
        &self,
        credential: &Credential,
        signing_time: Timestamp,
    ) -> Result<[(&'static str, String); 3]> {
        let scope = self.post_policy_scope(signing_time)?;
        let (_, email) = self.post_policy_signing_key(credential).await?;
        Ok(authentication_fields(&email, &scope, signing_time))
    }

    /// Sign the supplied UTF-8 JSON bytes as a Cloud Storage V4 POST policy.
    ///
    /// Use `RequestSigner::new("storage")` for the Cloud Storage service scope.
    /// The region defaults to `auto` and can be set with [`Self::with_region`].
    /// The supplied signing time sets the UTC form date and credential scope date.
    /// The caller supplies the policy expiration and conditions, including the
    /// values from [`Self::post_policy_signing_fields`]. The policy bytes are
    /// encoded as supplied, including whitespace, then signed. The caller
    /// chooses the upload URL and serializes the multipart form.
    ///
    /// A local service-account key uses the context's RSA PKCS#1 v1.5 SHA-256
    /// operation. Otherwise an OAuth token and signer email use the context's
    /// HTTP transport for IAM `signBlob`. The token must cover the signing RPC.
    ///
    /// ```
    /// use reqsign_core::{Context, Result, time::Timestamp};
    /// use reqsign_google::{Credential, RequestSigner, SignedPostPolicy};
    /// use serde_json::json;
    /// use std::time::Duration;
    ///
    /// # async fn sign(ctx: &Context, credential: &Credential) -> Result<SignedPostPolicy> {
    /// let signer = RequestSigner::new("storage");
    /// let time = Timestamp::now();
    /// let mut conditions = vec![
    ///     json!({"bucket": "example-bucket"}),
    ///     json!({"key": "uploads/example.txt"}),
    /// ];
    /// for (name, value) in signer.post_policy_signing_fields(credential, time).await? {
    ///     conditions.push(json!({(name): value}));
    /// }
    /// let policy = json!({
    ///     "expiration": (time + Duration::from_secs(300)).format_rfc3339_zulu(),
    ///     "conditions": conditions,
    /// }).to_string();
    /// signer.sign_post_policy(ctx, credential, time, policy.as_bytes()).await
    /// # }
    /// ```
    pub async fn sign_post_policy(
        &self,
        ctx: &Context,
        credential: &Credential,
        signing_time: Timestamp,
        policy_json: &[u8],
    ) -> Result<SignedPostPolicy> {
        let scope = self.post_policy_scope(signing_time)?;
        let (key, email) = self.post_policy_signing_key(credential).await?;
        let policy = base64_encode(policy_json);
        let signature = match key {
            GcsV4SigningKey::Local(key) => Self::sign_with_service_account(
                ctx.crypto_provider()?,
                key.private_key(),
                policy.as_bytes(),
            )?,
            GcsV4SigningKey::Remote { token, .. } => {
                self.sign_via_iamcredentials(ctx, token, &email, policy.as_bytes())
                    .await?
            }
        };
        Ok(SignedPostPolicy {
            policy,
            signature,
            authentication: authentication_fields(&email, &scope, signing_time),
        })
    }

    fn post_policy_scope(&self, signing_time: Timestamp) -> Result<String> {
        if [&self.region, &self.service]
            .into_iter()
            .any(|part| part.is_empty() || part.contains('/'))
        {
            return Err(Error::config_invalid(
                "GCS V4 POST policy scope requires non-empty region and service without slashes",
            ));
        }
        Ok(self.gcs_v4_scope(signing_time))
    }

    async fn post_policy_signing_key<'a>(
        &'a self,
        credential: &'a Credential,
    ) -> Result<(GcsV4SigningKey<'a>, Cow<'a, str>)> {
        let missing_credential = || {
            Error::credential_invalid(
                "GCS V4 POST policy signing requires a local service-account key or an OAuth token with signer identity",
            )
        };
        let key = self
            .gcs_v4_signing_key(credential)
            .ok_or_else(missing_credential)?;
        let email = match &key {
            GcsV4SigningKey::Local(key) => Cow::Borrowed(key.client_email()),
            GcsV4SigningKey::Remote {
                token,
                signer_email,
            } => {
                self.validate_sign_blob_token(token)?;
                signer_email.resolve().await?
            }
        };
        if email.is_empty() {
            return Err(missing_credential());
        }
        Ok((key, email))
    }
}

fn authentication_fields(
    email: &str,
    scope: &str,
    signing_time: Timestamp,
) -> [(&'static str, String); 3] {
    [
        ("x-goog-algorithm", GCS_V4_ALGORITHM.to_owned()),
        ("x-goog-credential", format!("{email}/{scope}")),
        ("x-goog-date", signing_time.format_iso8601()),
    ]
}
