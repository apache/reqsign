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
use crate::constants::TENCENT_URI_ENCODE_SET;
use http::header::{AUTHORIZATION, DATE};
use http::request::Parts;
use log::debug;
use percent_encoding::{percent_decode_str, utf8_percent_encode};
use reqsign_core::crypto::CryptoProvider;
use reqsign_core::hash::{hex_hmac_sha1, hex_sha1};
use reqsign_core::time::Timestamp;
use reqsign_core::utils::append_query_fragment;
use reqsign_core::{Context, Result, SignRequest, SigningCredential, SigningRequest};
use std::time::Duration;

const COS_AUTH_PREFIX: &str = "q-sign-algorithm=sha1&q-ak=";

/// RequestSigner that implements Tencent COS signing.
///
/// - [Tencent COS Signature](https://cloud.tencent.com/document/product/436/7778)
///
/// Both header and query signatures embed the validity interval in `q-sign-time`
/// and `q-key-time`. An unrepresentable expiration returns `RequestInvalid`
/// before changing the request.
#[derive(Debug)]
pub struct RequestSigner {
    header_signature_lifetime: Duration,
    time: Option<Timestamp>,
}

impl Default for RequestSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestSigner {
    /// Create a COS signer with a one-hour header signature lifetime.
    pub fn new() -> Self {
        Self {
            header_signature_lifetime: Duration::from_secs(3600),
            time: None,
        }
    }

    /// Set the signature lifetime for header authentication (`expires_in = None`).
    ///
    /// The credential must remain valid beyond the entire interval. Header signing
    /// rejects lifetimes that are not a positive whole number of seconds. Passing
    /// `Some(expires_in)` still selects query signing and uses that duration instead.
    ///
    /// ```
    /// use reqsign_tencent_cos::RequestSigner;
    /// use std::time::Duration;
    ///
    /// let signer = RequestSigner::new()
    ///     .with_header_signature_lifetime(Duration::from_secs(300));
    /// ```
    pub fn with_header_signature_lifetime(mut self, lifetime: Duration) -> Self {
        self.header_signature_lifetime = lifetime;
        self
    }

    /// Specify the signing time.
    ///
    /// # Note
    ///
    /// We should always take current time to sign requests.
    /// Only use this function for testing.
    #[cfg(test)]
    pub fn with_time(mut self, time: Timestamp) -> Self {
        self.time = Some(time);
        self
    }

    fn get_time(&self) -> Timestamp {
        self.time.unwrap_or_else(Timestamp::now)
    }

    fn required_valid_until_at(
        &self,
        signing_time: Timestamp,
        expires_in: Option<Duration>,
    ) -> Timestamp {
        signing_time.saturating_add(expires_in.unwrap_or(self.header_signature_lifetime))
    }
}

impl SignRequest for RequestSigner {
    type Credential = Credential;

    fn required_valid_until(
        &self,
        _credential: &Self::Credential,
        expires_in: Option<Duration>,
    ) -> Timestamp {
        self.required_valid_until_at(self.get_time(), expires_in)
    }

    async fn sign_request(
        &self,
        ctx: &Context,
        req: &mut Parts,
        credential: Option<&Self::Credential>,
        expires_in: Option<Duration>,
    ) -> Result<()> {
        let Some(cred) = credential else {
            return Ok(());
        };
        let provider = ctx.crypto_provider()?;

        let now = self.get_time();
        let required_until = self.required_valid_until_at(now, expires_in);
        if !cred.is_valid_at(required_until) {
            return Err(reqsign_core::Error::credential_invalid(
                "credential expires before the requested signing operation deadline",
            ));
        }

        let original_uri = req.uri.clone();
        let mut signing_req = SigningRequest::build(req)?;

        // These headers are added after signing. Do not canonicalize values that
        // will be replaced, or carry a previous COS session into a retry.
        let previous_cos_auth = signing_req
            .headers
            .get(AUTHORIZATION)
            .is_some_and(|value| value.as_bytes().starts_with(COS_AUTH_PREFIX.as_bytes()));
        signing_req.headers.remove(DATE);
        if previous_cos_auth || expires_in.is_none() {
            signing_req.headers.remove(AUTHORIZATION);
            if previous_cos_auth || cred.security_token.is_some() {
                signing_req.headers.remove("x-cos-security-token");
            }
        }

        let final_uri = if let Some(expires) = expires_in {
            // Query signing
            let signature = build_signature(provider, &signing_req, cred, now, expires)?;
            let mut authentication = signature;

            if let Some(token) = &cred.security_token {
                authentication.push_str("&x-cos-security-token=");
                authentication.push_str(
                    &utf8_percent_encode(token, percent_encoding::NON_ALPHANUMERIC).to_string(),
                );
            }
            Some(append_query_fragment(&original_uri, &authentication)?)
        } else {
            // COS encodes the signing interval in whole Unix seconds.
            let lifetime = self.header_signature_lifetime;
            if lifetime.is_zero() || lifetime.subsec_nanos() != 0 {
                return Err(reqsign_core::Error::request_invalid(
                    "COS header signature lifetime must be a positive whole number of seconds",
                ));
            }
            let signature = build_signature(provider, &signing_req, cred, now, lifetime)?;

            signing_req.headers.insert(AUTHORIZATION, {
                let mut value: http::HeaderValue = signature.parse()?;
                value.set_sensitive(true);
                value
            });

            if let Some(token) = &cred.security_token {
                signing_req.headers.insert("x-cos-security-token", {
                    let mut value: http::HeaderValue = token.parse()?;
                    value.set_sensitive(true);
                    value
                });
            }
            None
        };

        signing_req
            .headers
            .insert(DATE, now.format_http_date().parse()?);
        signing_req.apply(req)?;
        if let Some(uri) = final_uri {
            req.uri = uri;
        }
        Ok(())
    }
}

fn build_signature(
    provider: &dyn CryptoProvider,
    ctx: &SigningRequest,
    cred: &Credential,
    now: Timestamp,
    expires: Duration,
) -> Result<String> {
    let expiration = now.checked_add(expires).ok_or_else(|| {
        reqsign_core::Error::request_invalid(
            "COS signature expiration exceeds the representable time range",
        )
    })?;
    let key_time = format!("{};{}", now.as_second(), expiration.as_second());
    let sign_key = hex_hmac_sha1(provider, cred.secret_key.as_bytes(), key_time.as_bytes())?;

    let (param_list, param_string) = canonical_query(ctx);
    debug!("param list: {param_list}");
    debug!("param string: {param_string}");

    let mut headers = ctx
        .header_to_vec_with_prefix("")
        .iter()
        .map(|(k, v)| {
            (
                k.to_lowercase(),
                utf8_percent_encode(v, &TENCENT_URI_ENCODE_SET).to_string(),
            )
        })
        .collect::<Vec<_>>();
    headers.sort();

    let header_list = headers
        .iter()
        .map(|(k, _)| k.to_string())
        .collect::<Vec<_>>()
        .join(";");
    debug!("header list: {header_list}");
    let header_string = headers
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    debug!("header string: {header_string}");

    let mut http_string = String::new();

    http_string.push_str(&ctx.method.as_str().to_ascii_lowercase());
    http_string.push('\n');
    http_string.push_str(&percent_decode_str(&ctx.path).decode_utf8_lossy());
    http_string.push('\n');
    http_string.push_str(&param_string);
    http_string.push('\n');
    http_string.push_str(&header_string);
    http_string.push('\n');
    debug!("http string: {http_string}");

    let mut string_to_sign = String::new();
    string_to_sign.push_str("sha1");
    string_to_sign.push('\n');
    string_to_sign.push_str(&key_time);
    string_to_sign.push('\n');
    string_to_sign.push_str(&hex_sha1(provider, http_string.as_bytes())?);
    string_to_sign.push('\n');
    debug!("string_to_sign: {string_to_sign}");

    let signature = hex_hmac_sha1(provider, sign_key.as_bytes(), string_to_sign.as_bytes())?;

    Ok(format!(
        "{COS_AUTH_PREFIX}{}&q-sign-time={}&q-key-time={}&q-header-list={}&q-url-param-list={}&q-signature={}",
        cred.secret_id, key_time, key_time, header_list, param_list, signature
    ))
}

fn canonical_query(ctx: &SigningRequest) -> (String, String) {
    let mut params = ctx
        .query
        .iter()
        .map(|(k, v)| {
            (
                utf8_percent_encode(&k.to_lowercase(), &TENCENT_URI_ENCODE_SET).to_string(),
                utf8_percent_encode(v, &TENCENT_URI_ENCODE_SET).to_string(),
            )
        })
        .collect::<Vec<_>>();
    params.sort();

    let param_list = params
        .iter()
        .map(|(k, _)| k.to_string())
        .collect::<Vec<_>>()
        .join(";");
    let param_string = params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    (param_list, param_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::ErrorKind;

    const RAW_QUERY: &str = "versionId=a%2Bb%3Dc%2525%26e&slash=%2F&hash=%23&amp=%26&equals=%3D&space=%20&encoded-plus=%2B&literal-plus=+&double=%252F&dup=first&dup=second&=empty-key&empty=&flag&flag=&";

    #[test]
    fn deadline_matches_actual_signature_lifetime() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let signer = RequestSigner::new().with_time(now);
        let credential = Credential::default();

        assert_eq!(
            signer.required_valid_until(&credential, None),
            now + Duration::from_secs(3600)
        );
        assert_eq!(
            signer.required_valid_until(&credential, Some(Duration::from_secs(60))),
            now + Duration::from_secs(60)
        );
        Ok(())
    }

    fn test_credential() -> Credential {
        Credential {
            secret_id: "secret_id".to_string(),
            secret_key: "secret_key".to_string(),
            ..Default::default()
        }
    }

    fn assert_parts_unchanged(actual: &http::request::Parts, expected: &http::request::Parts) {
        assert_eq!(actual.method, expected.method);
        assert_eq!(actual.uri, expected.uri);
        assert_eq!(actual.version, expected.version);
        assert_eq!(actual.headers, expected.headers);
    }

    #[tokio::test]
    async fn retrying_header_authentication_matches_fresh_signing() -> Result<()> {
        let ctx = crate::test_context();
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let original = http::Request::get("https://example.com/a%2Fb?tag=a%2Bb&tag=two")
            .header("x-cos-meta-name", "report")
            .body(())?
            .into_parts()
            .0;
        let mut signed = original.clone();
        let previous = Credential {
            secret_id: "previous-id".into(),
            security_token: Some("previous-token".into()),
            ..test_credential()
        };
        RequestSigner::new()
            .with_time(now - Duration::from_secs(60))
            .sign_request(&ctx, &mut signed, Some(&previous), None)
            .await?;

        let signer = RequestSigner::new().with_time(now);
        let mut failed = signed.clone();
        let invalid = Credential {
            security_token: Some("invalid\ntoken".into()),
            ..test_credential()
        };
        signer
            .sign_request(&ctx, &mut failed, Some(&invalid), None)
            .await
            .expect_err("invalid token must fail before replacing the original headers");
        assert_parts_unchanged(&failed, &signed);

        for security_token in [Some("current-token".to_string()), None] {
            let current = Credential {
                security_token,
                ..test_credential()
            };
            for lifetime in [None, Some(Duration::from_secs(60))] {
                let mut retry = signed.clone();
                let mut fresh = original.clone();
                signer
                    .sign_request(&ctx, &mut retry, Some(&current), lifetime)
                    .await?;
                signer
                    .sign_request(&ctx, &mut fresh, Some(&current), lifetime)
                    .await?;
                assert_eq!(retry.uri, fresh.uri);
                assert_eq!(retry.headers, fresh.headers);
                assert_eq!(retry.headers[DATE], now.format_http_date());
                assert_eq!(retry.headers["x-cos-meta-name"], "report");
                if lifetime.is_none() {
                    let auth = &retry.headers[AUTHORIZATION];
                    assert!(auth.is_sensitive());
                    assert!(
                        auth.to_str()
                            .unwrap()
                            .contains("q-header-list=x-cos-meta-name&")
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn replaced_date_does_not_affect_the_signature() -> Result<()> {
        let ctx = crate::test_context();
        let signer = RequestSigner::new().with_time("2026-07-22T00:00:00Z".parse()?);
        let credential = test_credential();
        for lifetime in [None, Some(Duration::from_secs(60))] {
            let mut fresh = http::Request::get("https://example.com/object")
                .body(())?
                .into_parts()
                .0;
            let mut dated = fresh.clone();
            dated
                .headers
                .insert(DATE, "Tue, 21 Jul 2026 23:59:00 GMT".parse()?);
            signer
                .sign_request(&ctx, &mut fresh, Some(&credential), lifetime)
                .await?;
            signer
                .sign_request(&ctx, &mut dated, Some(&credential), lifetime)
                .await?;
            assert_eq!(dated.uri, fresh.uri);
            assert_eq!(dated.headers, fresh.headers);
        }
        Ok(())
    }

    #[tokio::test]
    async fn presigning_preserves_unrelated_authorization() -> Result<()> {
        let mut parts = http::Request::get("https://example.com/object")
            .header(AUTHORIZATION, "Custom example")
            .body(())?
            .into_parts()
            .0;
        RequestSigner::new()
            .with_time("2026-07-22T00:00:00Z".parse()?)
            .sign_request(
                &crate::test_context(),
                &mut parts,
                Some(&test_credential()),
                Some(Duration::from_secs(60)),
            )
            .await?;
        assert_eq!(parts.headers[AUTHORIZATION], "Custom example");
        Ok(())
    }

    #[tokio::test]
    async fn presign_rejects_unrepresentable_expiration_without_changing_the_request() -> Result<()>
    {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let signer = RequestSigner::new().with_time(now);
        let mut parts = http::Request::get("https://example.com/object")
            .body(())?
            .into_parts()
            .0;
        let original = parts.clone();

        let err = signer
            .sign_request(
                &crate::test_context(),
                &mut parts,
                Some(&test_credential()),
                Some(Duration::MAX),
            )
            .await
            .expect_err("unrepresentable expiration must be rejected");

        assert_eq!(err.kind(), ErrorKind::RequestInvalid);
        assert_parts_unchanged(&parts, &original);
        Ok(())
    }

    #[tokio::test]
    async fn presign_rejects_unbounded_lifetime_for_a_finite_credential() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let signer = RequestSigner::new().with_time(now);
        let credential = Credential {
            secret_id: "secret_id".to_string(),
            secret_key: "secret_key".to_string(),
            security_token: None,
            expires_in: Some(now + Duration::from_secs(3600)),
        };
        let mut parts = http::Request::get("https://example.com/object")
            .body(())?
            .into_parts()
            .0;
        let original = parts.clone();

        let err = signer
            .sign_request(
                &crate::test_context(),
                &mut parts,
                Some(&credential),
                Some(Duration::MAX),
            )
            .await
            .expect_err("a finite credential cannot cover an unbounded lifetime");

        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_parts_unchanged(&parts, &original);
        Ok(())
    }

    #[tokio::test]
    async fn header_lifetime_controls_both_deadline_and_signature_interval() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let credential = test_credential();
        for (signer, seconds) in [
            (RequestSigner::default(), 3600),
            (
                RequestSigner::new().with_header_signature_lifetime(Duration::from_secs(300)),
                300,
            ),
        ] {
            let signer = signer.with_time(now);
            let end = now + Duration::from_secs(seconds);
            assert_eq!(signer.required_valid_until(&credential, None), end);

            let mut parts = http::Request::get("https://example.com/object?versionId=1")
                .body(())?
                .into_parts()
                .0;
            let original_uri = parts.uri.clone();
            signer
                .sign_request(&crate::test_context(), &mut parts, Some(&credential), None)
                .await?;
            assert_eq!(parts.uri, original_uri);
            let auth = parts.headers[AUTHORIZATION].to_str().unwrap();
            let interval = format!("{};{}", now.as_second(), end.as_second());
            assert!(auth.contains(&format!("q-sign-time={interval}&q-key-time={interval}&")));
        }
        Ok(())
    }

    #[tokio::test]
    async fn header_lifetime_must_fit_the_credential() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let lifetime = Duration::from_secs(300);
        let signer = RequestSigner::new()
            .with_time(now)
            .with_header_signature_lifetime(lifetime);
        let credential = Credential {
            expires_in: Some(now + lifetime),
            ..test_credential()
        };
        let mut parts = http::Request::get("https://example.com/object")
            .body(())?
            .into_parts()
            .0;
        let original = parts.clone();
        let err = signer
            .sign_request(&crate::test_context(), &mut parts, Some(&credential), None)
            .await
            .expect_err("the credential must outlive the signature");
        assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
        assert_parts_unchanged(&parts, &original);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_header_lifetimes_leave_the_request_unchanged() -> Result<()> {
        let mut parts = http::Request::get("https://example.com/object")
            .body(())?
            .into_parts()
            .0;
        let original = parts.clone();
        for lifetime in [
            Duration::ZERO,
            Duration::from_millis(1500),
            Duration::from_secs(u64::MAX),
        ] {
            let err = RequestSigner::new()
                .with_header_signature_lifetime(lifetime)
                .sign_request(
                    &crate::test_context(),
                    &mut parts,
                    Some(&test_credential()),
                    None,
                )
                .await
                .expect_err("invalid header lifetime must not produce a signature");
            assert_eq!(err.kind(), ErrorKind::RequestInvalid);
            assert_parts_unchanged(&parts, &original);
        }
        Ok(())
    }

    #[tokio::test]
    async fn presign_uses_its_own_lifetime_instead_of_the_header_lifetime() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let signer = RequestSigner::new()
            .with_time(now)
            .with_header_signature_lifetime(Duration::from_secs(300));
        assert_eq!(
            signer.required_valid_until(&test_credential(), Some(Duration::from_secs(60))),
            now + Duration::from_secs(60)
        );
        let mut parts = http::Request::get("https://example.com/object")
            .body(())?
            .into_parts()
            .0;

        signer
            .sign_request(
                &crate::test_context(),
                &mut parts,
                Some(&test_credential()),
                Some(Duration::from_secs(60)),
            )
            .await?;

        let query = parts.uri.query().expect("presigned URL must have a query");
        assert!(query.contains("q-key-time=1784678400;1784678460"));
        assert!(query.contains("q-signature="));
        Ok(())
    }

    #[tokio::test]
    async fn presign_keeps_absolute_q_key_time_without_a_relative_cap() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let signer = RequestSigner::new().with_time(now);
        let credential = test_credential();

        for (expires_in, expected_end) in [
            (Duration::ZERO, 1_784_678_400),
            (Duration::from_secs(604_801), 1_785_283_201),
        ] {
            let mut parts = http::Request::get("https://example.com/object")
                .body(())?
                .into_parts()
                .0;

            signer
                .sign_request(
                    &crate::test_context(),
                    &mut parts,
                    Some(&credential),
                    Some(expires_in),
                )
                .await?;

            let query = parts.uri.query().expect("presigned URL must have a query");
            assert!(query.contains(&format!("q-key-time=1784678400;{expected_end}")));
            assert!(query.contains("q-signature="));
        }
        Ok(())
    }

    #[tokio::test]
    async fn canonicalization_and_signing_preserve_wire_uri() -> Result<()> {
        let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
        let signer = RequestSigner::new().with_time(now);
        let credential = Credential {
            secret_id: "secret_id".to_string(),
            secret_key: "secret_key".to_string(),
            ..Default::default()
        };
        let original_uri = format!("https://example.com/object%2Fname?{RAW_QUERY}");

        let mut canonical_parts = http::Request::get(&original_uri).body(())?.into_parts().0;
        let signing_req = SigningRequest::build(&mut canonical_parts)?;
        let (param_list, param_string) = canonical_query(&signing_req);
        assert!(param_list.contains("literal-plus"));
        assert!(param_string.contains("literal-plus=%2B"));
        assert!(param_string.contains("double=%252F"));
        assert!(param_string.contains("versionid=a%2Bb%3Dc%2525%26e"));
        assert!(param_string.contains("flag="));

        let mut header_parts = http::Request::get(&original_uri).body(())?.into_parts().0;
        signer
            .sign_request(
                &crate::test_context(),
                &mut header_parts,
                Some(&credential),
                None,
            )
            .await?;
        assert_eq!(header_parts.uri.to_string(), original_uri);

        let mut query_parts = http::Request::get(&original_uri).body(())?.into_parts().0;
        signer
            .sign_request(
                &crate::test_context(),
                &mut query_parts,
                Some(&credential),
                Some(Duration::from_secs(60)),
            )
            .await?;
        assert!(
            query_parts
                .uri
                .to_string()
                .starts_with(&format!("{original_uri}q-sign-algorithm="))
        );
        assert!(query_parts.uri.query().unwrap().contains("q-signature="));

        Ok(())
    }
}
