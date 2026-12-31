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

#![cfg(all(feature = "aws-v4", feature = "aws-v4a", feature = "default-crypto"))]

use std::time::Duration;

use anyhow::Result;
use http::{HeaderValue, Request, header, request::Parts};
use reqsign::aws::{v4, v4a};
use reqsign::time::Timestamp;
use reqsign::{Context, ErrorKind, SignRequest, Signer, rustcrypto};
use v4::{
    Credential, EMPTY_STRING_SHA256, PayloadChecksumMode, PayloadHash, SessionTokenMode,
    UriPathNormalizationMode, constants::X_AMZ_CONTENT_SHA_256,
};

const REGION: &str = "us-east-1";
const OBJECT_URI: &str = "https://example.com/object%2fkey";
const PRESIGN: Option<Duration> = Some(Duration::from_secs(60));
const BUSINESS_URI: &str = "https://example.com/object%2fkey?x-amz-date=business&X-Amz-Metadata=kept&uploadId=a%2fb%3d&literal=+&&dup=second&dup=first&empty=&flag&marker=?";

fn request(uri: &str) -> Parts {
    Request::get(uri)
        .version(http::Version::HTTP_2)
        .extension("fixture extension")
        .body(())
        .expect("fixture request must be valid")
        .into_parts()
        .0
}

fn business_request() -> Parts {
    let mut parts = request(BUSINESS_URI);
    parts.headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_static(v4::EMPTY_STRING_SHA256),
    );
    parts.headers.append(
        "x-amz-meta-label",
        HeaderValue::from_static("  first    value  "),
    );
    parts
        .headers
        .append("x-amz-meta-label", HeaderValue::from_static("second"));
    parts
}

fn credential(key: &str, token: Option<&str>) -> Credential {
    Credential {
        access_key_id: key.to_string(),
        secret_access_key: format!("fixture-secret-for-{key}"),
        session_token: token.map(str::to_owned),
        expires_in: None,
    }
}

fn v4_signer(time: Timestamp) -> v4::RequestSigner {
    v4::RequestSigner::new("s3", REGION).with_time(time)
}

fn v4a_signer(time: Timestamp) -> v4a::RequestSigner {
    v4a::RequestSigner::new("s3", v4a::SigningRegionSet::new(REGION).unwrap()).with_time(time)
}

fn static_signer(
    context: &Context,
    request_signer: impl SignRequest<Credential = Credential>,
    credential: &Credential,
) -> Signer<Credential> {
    let mut provider =
        v4::StaticCredentialProvider::new(&credential.access_key_id, &credential.secret_access_key);
    if let Some(token) = &credential.session_token {
        provider = provider.with_session_token(token);
    }
    Signer::new(context.clone(), provider, request_signer)
}

fn signers(time: &str) -> Result<[Signer<Credential>; 2]> {
    let time = time.parse()?;
    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let credential = credential("fixture-access-key", None);
    Ok([
        static_signer(&context, v4_signer(time), &credential),
        static_signer(&context, v4a_signer(time), &credential),
    ])
}

#[tokio::test]
async fn sigv4_replaces_prior_authentication() -> Result<()> {
    assert_resigning(|time, mode| v4_signer(time).with_session_token_mode(mode)).await
}

#[tokio::test]
async fn sigv4a_replaces_prior_authentication() -> Result<()> {
    assert_resigning(|time, mode| v4a_signer(time).with_session_token_mode(mode)).await
}

async fn assert_resigning<S: SignRequest<Credential = Credential>>(
    new_signer: impl Fn(Timestamp, SessionTokenMode) -> S,
) -> Result<()> {
    use SessionTokenMode::{Exclude, Include};

    for (first_mode, retry_mode) in [
        (Include, Include),
        (Include, Exclude),
        (Exclude, Include),
        (Exclude, Exclude),
    ] {
        assert_resigning_modes(
            |time| new_signer(time, first_mode),
            |time| new_signer(time, retry_mode),
        )
        .await?;
    }
    Ok(())
}

async fn assert_resigning_modes<S: SignRequest<Credential = Credential>>(
    first_signer: impl Fn(Timestamp) -> S,
    retry_signer: impl Fn(Timestamp) -> S,
) -> Result<()> {
    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let first_time = "2024-12-31T23:59:59Z".parse()?;
    let retry_time = "2025-01-01T00:00:01Z".parse()?;
    let first = first_signer(first_time);
    let retry = retry_signer(retry_time);
    let first_credential = Credential {
        expires_in: Some(first_time + Duration::from_secs(900)),
        ..credential("first-access-key", Some("first-token+/="))
    };

    for first_lifetime in [None, PRESIGN] {
        let mut signed = business_request();
        if first_lifetime.is_none() {
            // Sensitivity lets us check that a matching caller-supplied date is
            // kept on the first pass, even though the generated bytes would match.
            let mut date = HeaderValue::from_static("20241231T235959Z");
            date.set_sensitive(true);
            signed.headers.insert("x-amz-date", date);
        }
        first
            .sign_request(
                &context,
                &mut signed,
                Some(&first_credential),
                first_lifetime,
            )
            .await?;
        if first_lifetime.is_none() {
            assert!(signed.headers["x-amz-date"].is_sensitive());
        }

        let mut invalid = signed.clone();
        invalid
            .headers
            .insert("x-opaque", HeaderValue::from_bytes(b"\xff")?);
        let original = invalid.clone();
        let long_term = credential("long-term-access-key", None);
        let err = retry
            .sign_request(&context, &mut invalid, Some(&long_term), first_lifetime)
            .await
            .expect_err("an opaque signed header must fail after staging authentication");
        assert_eq!(err.kind(), ErrorKind::RequestInvalid);
        assert!(err.to_string().contains("invalid signed header value"));
        assert_request_unchanged(&invalid, &original);

        let signer = static_signer(&context, retry_signer(retry_time), &long_term);
        for lifetime in [None, PRESIGN] {
            let err = signer
                .sign_with_credential(&mut invalid, &long_term, lifetime)
                .await
                .expect_err("signing with an explicit credential must also be atomic");
            assert_eq!(err.kind(), ErrorKind::RequestInvalid);
            assert!(err.to_string().contains("invalid signed header value"));
            assert_request_unchanged(&invalid, &original);
        }

        let replacement = credential("replacement-access-key", Some("new-token+=/"));
        for current_credential in [&long_term, &replacement] {
            let signer = static_signer(&context, retry_signer(retry_time), current_credential);
            for retry_lifetime in [None, Some(Duration::from_secs(120))] {
                let mut fresh = business_request();
                signer.sign(&mut fresh, retry_lifetime).await?;
                let mut retried = signed.clone();
                signer.sign(&mut retried, retry_lifetime).await?;

                // Both algorithms use deterministic signatures with the RustCrypto provider.
                assert_eq!(
                    retried.uri, fresh.uri,
                    "{first_lifetime:?} -> {retry_lifetime:?}"
                );
                assert_eq!(
                    retried.headers, fresh.headers,
                    "{first_lifetime:?} -> {retry_lifetime:?}"
                );
                if retry_lifetime.is_some() {
                    assert!(
                        retried
                            .uri
                            .to_string()
                            .starts_with(&format!("{BUSINESS_URI}&"))
                    );
                    assert!(
                        retried
                            .uri
                            .query()
                            .unwrap()
                            .contains("X-Amz-Date=20250101T000001Z")
                    );
                } else {
                    assert_eq!(retried.uri, BUSINESS_URI);
                    assert_eq!(retried.headers["x-amz-date"], "20250101T000001Z");
                }
            }
        }
    }
    Ok(())
}

fn assert_request_unchanged(actual: &Parts, original: &Parts) {
    assert_eq!(actual.uri, original.uri);
    assert_eq!(actual.headers, original.headers);
    assert_eq!(actual.method, original.method);
    assert_eq!(actual.version, original.version);
    assert_eq!(
        actual.extensions.get::<&str>(),
        original.extensions.get::<&str>()
    );
}

#[tokio::test]
async fn exclude_mode_rejects_a_conflicting_query_token() -> Result<()> {
    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let time = "2025-01-01T00:00:01Z".parse()?;
    let credential = credential("fixture-access-key", Some("fixture-token"));
    let v4_express = v4::RequestSigner::new("s3express", REGION)
        .with_time(time)
        .with_session_token_mode(SessionTokenMode::Exclude);
    let v4a = v4a_signer(time).with_session_token_mode(SessionTokenMode::Exclude);
    for (signer, token_name) in [
        (
            static_signer(&context, v4_express, &credential),
            "X-Amz-%533session-Token",
        ),
        (
            static_signer(&context, v4a, &credential),
            "X-Amz-%53ecurity-Token",
        ),
    ] {
        let input = request(&format!("{OBJECT_URI}?{token_name}=caller-token&op=read"));
        let mut parts = input.clone();
        let error = signer.sign(&mut parts, PRESIGN).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::RequestInvalid);
        assert!(
            error
                .to_string()
                .contains("already contains the AWS session token parameter")
        );
        assert_request_unchanged(&parts, &input);
    }
    Ok(())
}

#[tokio::test]
async fn retry_preserves_auth_named_fields_of_the_other_algorithm() -> Result<()> {
    let [first_v4, first_v4a] = signers("2024-12-31T23:59:59Z")?;
    let [next_v4, next_v4a] = signers("2025-01-01T00:00:01Z")?;

    let v4_input = request(&format!(
        "{OBJECT_URI}?%58-Amz-Region-Set=route%2fone&dup=a&dup=b"
    ));
    let mut v4a_input = request(&format!("{OBJECT_URI}?X-Amz-S3session-Token=caller-query"));
    v4a_input.headers.insert(
        "x-amz-s3session-token",
        HeaderValue::from_static("caller-header"),
    );
    // Set the payload header explicitly so both signing modes use the same one.
    v4a_input.headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_static(v4::EMPTY_STRING_SHA256),
    );

    for (input, first, next, first_mode) in [
        (v4_input, &first_v4, &next_v4, PRESIGN),
        (v4a_input.clone(), &first_v4a, &next_v4a, None),
        (v4a_input, &first_v4a, &next_v4a, PRESIGN),
    ] {
        let mut signed = input.clone();
        first.sign(&mut signed, first_mode).await?;
        for mode in [None, PRESIGN] {
            let mut retried = signed.clone();
            next.sign(&mut retried, mode).await?;
            let mut fresh = input.clone();
            next.sign(&mut fresh, mode).await?;
            assert_eq!(retried.uri, fresh.uri);
            assert_eq!(retried.headers, fresh.headers);
        }
    }
    Ok(())
}

#[tokio::test]
async fn s3_express_standard_authentication_preserves_the_caller_express_token() -> Result<()> {
    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let first = static_signer(
        &context,
        v4::RequestSigner::new("s3express", REGION)
            .with_standard_session_token()
            .with_time("2024-12-31T23:59:59Z".parse()?),
        &credential("temporary-key", Some("fixture-token")),
    );
    let next = static_signer(
        &context,
        v4::RequestSigner::new("s3express", REGION)
            .with_standard_session_token()
            .with_time("2025-01-01T00:00:01Z".parse()?),
        &credential("long-term-key", None),
    );
    let mut input = request(&format!("{OBJECT_URI}?X-Amz-S3session-Token=caller-query"));
    input.headers.insert(
        "x-amz-s3session-token",
        HeaderValue::from_static("caller-header"),
    );
    for mode in [None, PRESIGN] {
        let mut retried = input.clone();
        first.sign(&mut retried, mode).await?;
        next.sign(&mut retried, mode).await?;
        let mut fresh = input.clone();
        next.sign(&mut fresh, mode).await?;
        assert_eq!(retried.uri, fresh.uri);
        assert_eq!(retried.headers, fresh.headers);
    }

    let mut ambiguous = input;
    first.sign(&mut ambiguous, PRESIGN).await?;
    // Change the order so neither token can be attributed to Reqsign's suffix.
    let query = ambiguous.uri.query().unwrap();
    let (query, signature) = query.rsplit_once('&').unwrap();
    ambiguous.uri = format!("{OBJECT_URI}?{signature}&{query}").parse()?;
    let original = ambiguous.clone();
    let error = next.sign(&mut ambiguous, None).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RequestInvalid);
    assert!(
        error
            .to_string()
            .contains("ambiguous fields in previous AWS query authentication")
    );
    assert_request_unchanged(&ambiguous, &original);
    Ok(())
}

#[tokio::test]
async fn incomplete_aws_authorization_keeps_caller_headers() -> Result<()> {
    let time: Timestamp = "2025-01-01T00:00:01Z".parse()?;
    let wire_date = time.format_iso8601();
    let signers = signers("2025-01-01T00:00:01Z")?;
    let mut lookalikes = Vec::new();
    for signer in &signers {
        let mut signed = request(OBJECT_URI);
        signer.sign(&mut signed, None).await?;
        let authorization = signed.headers[header::AUTHORIZATION].to_str()?;
        let (scope, attributes) = authorization.split_once(',').unwrap();
        let (signed_headers, signature) = attributes.rsplit_once(',').unwrap();
        lookalikes.extend([
            scope.to_owned(),
            format!("{scope},{signed_headers}"),
            format!("{scope},{signed_headers}, Signature=  "),
            format!("{scope},{signature}"),
            format!("{scope},{attributes}, SignedHeaders=host"),
            format!("{scope},{attributes},{}", scope.split_once(' ').unwrap().1),
            format!("{scope},{attributes}, Signature=duplicate"),
        ]);
    }

    for signer in &signers {
        let mut input = request(OBJECT_URI);
        let mut date = HeaderValue::from_str(&wire_date)?;
        date.set_sensitive(true);
        input.headers.insert("x-amz-date", date);
        input.headers.insert(
            "x-amz-security-token",
            HeaderValue::from_static("caller-token"),
        );
        input.headers.insert(
            "x-amz-s3session-token",
            HeaderValue::from_static("caller-express-token"),
        );
        input.headers.insert(
            "x-amz-region-set",
            HeaderValue::from_static("caller-region"),
        );
        for mode in [None, PRESIGN] {
            let mut expected = input.clone();
            signer.sign(&mut expected, mode).await?;
            for (index, lookalike) in lookalikes.iter().enumerate() {
                let mut actual = input.clone();
                let mut provided = HeaderValue::from_str(lookalike)?;
                provided.set_sensitive(true);
                actual
                    .headers
                    .insert(header::AUTHORIZATION, provided.clone());
                signer.sign(&mut actual, mode).await?;

                if mode.is_some() {
                    let preserved = actual.headers.remove(header::AUTHORIZATION).unwrap();
                    assert_eq!(preserved.as_bytes(), provided.as_bytes());
                    assert!(preserved.is_sensitive());
                }
                assert_eq!(
                    actual.headers, expected.headers,
                    "lookalike {index}, {mode:?}"
                );
                assert_eq!(actual.uri, expected.uri);
                assert!(actual.headers["x-amz-date"].is_sensitive());
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn mixed_authorization_values_preserve_only_the_caller_values_on_presign() -> Result<()> {
    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let time: Timestamp = "2024-12-31T23:59:59Z".parse()?;
    let credential = credential("fixture-access-key", Some("fixture-session-token"));
    let first_signers = [
        static_signer(
            &context,
            v4_signer(time).with_excluded_headers([
                "Host",
                "X-Amz-Date",
                "X-Amz-Security-Token",
                "X-Amz-Content-Sha256",
            ]),
            &credential,
        ),
        static_signer(
            &context,
            v4a_signer(time).with_excluded_headers([
                "Host",
                "X-Amz-Date",
                "X-Amz-Security-Token",
                "X-Amz-Content-Sha256",
                "X-Amz-Region-Set",
            ]),
            &credential,
        ),
    ];
    let prior_signers = first_signers
        .into_iter()
        .zip(signers("2025-01-01T00:00:01Z")?);
    let mut opaque = HeaderValue::from_bytes(b"  Fixture \xff  ")?;
    opaque.set_sensitive(true);
    let caller_values = [
        HeaderValue::from_static("Bearer  fixture-value  "),
        opaque,
        HeaderValue::from_static("Bearer  fixture-value  "),
    ];
    for (first, next) in prior_signers {
        let mut input = request(BUSINESS_URI);
        input.headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static(v4::EMPTY_STRING_SHA256),
        );
        let mut signed = input.clone();
        first.sign(&mut signed, None).await?;
        let prior_authorization = signed.headers.remove(header::AUTHORIZATION).unwrap();
        assert!(
            prior_authorization
                .to_str()?
                .contains("SignedHeaders=, Signature=")
        );

        for mode in [None, PRESIGN] {
            let mut expected = input.clone();
            next.sign(&mut expected, mode).await?;
            for position in [0, 1, caller_values.len()] {
                let mut retried = signed.clone();
                let mut mixed = caller_values.to_vec();
                mixed.insert(position, prior_authorization.clone());
                for value in mixed {
                    retried.headers.append(header::AUTHORIZATION, value);
                }
                next.sign(&mut retried, mode).await?;

                if mode.is_some() {
                    let remaining = retried.headers.get_all(header::AUTHORIZATION);
                    let value_and_sensitivity =
                        |value: &HeaderValue| (value.as_bytes().to_vec(), value.is_sensitive());
                    assert_eq!(
                        remaining
                            .iter()
                            .map(value_and_sensitivity)
                            .collect::<Vec<_>>(),
                        caller_values
                            .iter()
                            .map(value_and_sensitivity)
                            .collect::<Vec<_>>()
                    );
                    retried.headers.remove(header::AUTHORIZATION);
                }
                assert_request_unchanged(&retried, &expected);
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn multiple_complete_aws_authorization_values_fail_atomically() -> Result<()> {
    let [v4, v4a] = signers("2024-12-31T23:59:59Z")?;
    let mut signed_v4 = request(BUSINESS_URI);
    let mut signed_v4a = signed_v4.clone();
    v4.sign(&mut signed_v4, None).await?;
    v4a.sign(&mut signed_v4a, None).await?;
    let v4_auth = signed_v4.headers[header::AUTHORIZATION].clone();
    let v4a_auth = signed_v4a.headers[header::AUTHORIZATION].clone();

    for (mut request, extra) in [(signed_v4, v4a_auth), (signed_v4a, v4_auth)] {
        request.headers.append(header::AUTHORIZATION, extra);
        let original = request.clone();
        for signer in [&v4, &v4a] {
            for mode in [None, PRESIGN] {
                let error = signer.sign(&mut request, mode).await.unwrap_err();
                assert_eq!(error.kind(), ErrorKind::RequestInvalid);
                assert!(
                    error
                        .to_string()
                        .contains("multiple complete AWS Authorization values")
                );
                assert_request_unchanged(&request, &original);
                assert!(
                    request
                        .headers
                        .get_all(header::AUTHORIZATION)
                        .iter()
                        .all(HeaderValue::is_sensitive)
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn first_header_signing_keeps_incomplete_query_authentication_fields() -> Result<()> {
    let uri = format!(
        "{OBJECT_URI}?operation=Read&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=reference&X-Amz-Date=report&other=+"
    );
    for signer in signers("2024-12-31T23:59:59Z")? {
        let mut parts = request(&uri);
        signer.sign(&mut parts, None).await?;
        assert_eq!(parts.uri.to_string(), uri);
    }
    Ok(())
}

#[tokio::test]
async fn changing_presign_to_header_signing_keeps_recoverable_query_separators() -> Result<()> {
    for (first, next) in signers("2024-12-31T23:59:59Z")?
        .into_iter()
        .zip(signers("2025-01-01T00:00:01Z")?)
    {
        for (input_suffix, recovered_suffix) in [
            ("", ""),
            ("?", ""),
            ("?flag", "?flag"),
            ("?flag&", "?flag"),
            ("?flag&&", "?flag&&"),
            ("?&", "?&"),
            (
                "?dup=a%2fb&&dup=+&flag&empty=",
                "?dup=a%2fb&&dup=+&flag&empty=",
            ),
        ] {
            let mut parts = request(&format!("{OBJECT_URI}{input_suffix}"));
            first.sign(&mut parts, PRESIGN).await?;
            let mut represigned = parts.clone();
            first.sign(&mut represigned, PRESIGN).await?;
            assert_eq!(represigned.uri, parts.uri, "{input_suffix}");
            next.sign(&mut parts, None).await?;
            assert_eq!(
                parts.uri.to_string(),
                format!("{OBJECT_URI}{recovered_suffix}")
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn header_to_presign_keeps_an_indistinguishable_unsigned_payload_header() -> Result<()> {
    for signer in signers("2024-12-31T23:59:59Z")? {
        let mut fresh = request(OBJECT_URI);
        signer.sign(&mut fresh, PRESIGN).await?;
        assert!(
            fresh
                .uri
                .query()
                .unwrap()
                .split('&')
                .any(|pair| pair == "X-Amz-SignedHeaders=host")
        );
        assert!(!fresh.headers.contains_key("x-amz-content-sha256"));

        let mut generated = request(OBJECT_URI);
        let mut explicit = generated.clone();
        explicit.headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static("UNSIGNED-PAYLOAD"),
        );
        signer.sign(&mut generated, None).await?;
        signer.sign(&mut explicit, None).await?;
        // The same serialized head can come from either form of input.
        assert_eq!(generated.uri, explicit.uri);
        assert_eq!(generated.headers, explicit.headers);

        signer.sign(&mut generated, PRESIGN).await?;
        signer.sign(&mut explicit, PRESIGN).await?;
        assert_eq!(generated.uri, explicit.uri);
        assert_eq!(generated.headers, explicit.headers);
        assert_eq!(
            generated.headers["x-amz-content-sha256"],
            "UNSIGNED-PAYLOAD"
        );
        assert!(
            generated
                .uri
                .query()
                .unwrap()
                .split('&')
                .any(|pair| pair == "X-Amz-SignedHeaders=host%3Bx-amz-content-sha256")
        );
    }
    Ok(())
}

#[tokio::test]
async fn explicit_payload_hash_survives_resigning_without_a_generated_header() -> Result<()> {
    assert_payload_hash_on_retry(|time| {
        v4_signer(time).with_payload_checksum_mode(PayloadChecksumMode::NoHeader)
    })
    .await?;
    assert_payload_hash_on_retry(|time| {
        v4a_signer(time).with_payload_checksum_mode(PayloadChecksumMode::NoHeader)
    })
    .await
}

async fn assert_payload_hash_on_retry<S: SignRequest<Credential = Credential>>(
    new_signer: impl Fn(Timestamp) -> S,
) -> Result<()> {
    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let first_time = "2024-12-31T23:59:59Z".parse()?;
    let retry_time = "2025-01-01T00:00:01Z".parse()?;
    let initial_credential = credential("first-access-key", Some("first-token"));
    let retry_credential = credential("next-access-key", None);
    let first = static_signer(&context, new_signer(first_time), &initial_credential);
    let retry = static_signer(&context, new_signer(retry_time), &retry_credential);
    let retry_request_signer = new_signer(retry_time);

    let mut input = request(OBJECT_URI);
    let hash = PayloadHash::new(EMPTY_STRING_SHA256)?;
    input.extensions.insert(hash.clone());
    for first_lifetime in [None, PRESIGN] {
        let mut signed = input.clone();
        first.sign(&mut signed, first_lifetime).await?;
        for retry_lifetime in [None, PRESIGN] {
            let mut fresh = input.clone();
            retry.sign(&mut fresh, retry_lifetime).await?;
            let mut retried = signed.clone();
            retry.sign(&mut retried, retry_lifetime).await?;
            assert_eq!(retried.uri, fresh.uri);
            assert_eq!(retried.headers, fresh.headers);
            assert!(!retried.headers.contains_key(X_AMZ_CONTENT_SHA_256));
            assert_eq!(retried.extensions.get::<PayloadHash>(), Some(&hash));

            // The first header value agrees with the extension, but a second
            // conflicting value makes the request ambiguous.
            let mut conflicting = signed.clone();
            conflicting.headers.append(
                X_AMZ_CONTENT_SHA_256,
                HeaderValue::from_static(EMPTY_STRING_SHA256),
            );
            conflicting.headers.append(
                X_AMZ_CONTENT_SHA_256,
                HeaderValue::from_static("UNSIGNED-PAYLOAD"),
            );
            let before = conflicting.clone();
            let error = retry_request_signer
                .sign_request(
                    &context,
                    &mut conflicting,
                    Some(&retry_credential),
                    retry_lifetime,
                )
                .await
                .expect_err("conflicting explicit and wire hashes must fail");
            assert_eq!(error.kind(), ErrorKind::RequestInvalid);
            assert!(
                error
                    .to_string()
                    .contains("conflicts with x-amz-content-sha256")
            );
            assert_request_unchanged(&conflicting, &before);
            assert_eq!(conflicting.extensions.get::<PayloadHash>(), Some(&hash));
        }
    }
    Ok(())
}

#[tokio::test]
async fn retries_use_the_normalized_path_and_exclude_configured_headers() -> Result<()> {
    const WIRE_PATH: &str = "/a//b/.././%2e/object%2fkey";
    const NORMALIZED_PATH: &str = "/a/%2e/object%2fkey";
    const QUERY: &str = "dup=second&slash=%2f&dup=first&literal-plus=+&flag&empty=&&";
    let input_uri = format!("https://example.com{WIRE_PATH}?{QUERY}");
    let canonical_uri = format!("https://example.com{NORMALIZED_PATH}?{QUERY}");
    let mut input = request(&input_uri);
    input
        .headers
        .insert("x-proxy", HeaderValue::from_static("first value"));
    input.headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_static(v4::EMPTY_STRING_SHA256),
    );

    let context = Context::new().with_crypto(rustcrypto::default_provider());
    let credential = credential("fixture-access-key", None);
    let retry_time = "2025-01-01T00:00:01Z";
    let time = retry_time.parse()?;
    let retry_signers = [
        static_signer(
            &context,
            v4_signer(time)
                .with_uri_path_normalization_mode(UriPathNormalizationMode::Enabled)
                .with_excluded_headers(["X-PrOxY"]),
            &credential,
        ),
        static_signer(
            &context,
            v4a_signer(time)
                .with_uri_path_normalization_mode(UriPathNormalizationMode::Enabled)
                .with_excluded_headers(["X-PrOxY"]),
            &credential,
        ),
    ];
    for (first, (retry, reference)) in signers("2024-12-31T23:59:59Z")?
        .into_iter()
        .zip(retry_signers.into_iter().zip(signers(retry_time)?))
    {
        for first_mode in [None, PRESIGN] {
            let mut signed = input.clone();
            first.sign(&mut signed, first_mode).await?;
            for retry_mode in [None, PRESIGN] {
                let mut retried = signed.clone();
                retried
                    .headers
                    .insert("x-proxy", HeaderValue::from_static("retry value"));
                retry.sign(&mut retried, retry_mode).await?;

                // Sign the already normalized path without the proxy header.
                let mut expected = input.clone();
                expected.uri = canonical_uri.parse()?;
                expected.headers.remove("x-proxy");
                reference.sign(&mut expected, retry_mode).await?;

                assert_eq!(retried.uri.path(), WIRE_PATH);
                assert_eq!(retried.uri.query(), expected.uri.query());
                assert!(retried.uri.to_string().starts_with(&input_uri));
                assert_eq!(retried.headers.remove("x-proxy").unwrap(), "retry value");
                assert_eq!(retried.headers, expected.headers);
            }
        }
    }
    Ok(())
}
