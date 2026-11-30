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

use std::time::Duration;

use anyhow::Result;
use http::{HeaderValue, Request, header};
use reqsign_aws_core::constants::{
    X_AMZ_CONTENT_SHA_256, X_AMZ_S3_SESSION_TOKEN, X_AMZ_SECURITY_TOKEN,
};
use reqsign_aws_core::signing::{
    SigV4SigningOptions, canonical_request_string_with_encoding,
    canonicalize_headers_with_standard_session_token, canonicalize_signing_headers,
    sign_request_parts, sigv4_authentication_query,
};
use reqsign_aws_core::{Credential, EMPTY_STRING_SHA256, PercentEncodingMode};
use reqsign_core::SigningRequest;
use reqsign_core::time::Timestamp;
use reqsign_crypto_rustcrypto::RustCryptoProvider;

const TOKEN: &str = "tttttttttttt";

fn credential() -> Credential {
    Credential {
        access_key_id: "fixture-access-key".to_owned(),
        secret_access_key: "offline fixture".to_owned(),
        session_token: Some(TOKEN.to_owned()),
        expires_in: None,
    }
}

#[test]
fn released_header_helpers_keep_token_and_checksum_defaults() -> Result<()> {
    let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
    let credential = credential();
    let (mut parts, ()) = Request::get(
        "https://bucket--use2-az1--x-s3.s3express-use2-az1.us-east-2.amazonaws.com/key",
    )
    .body(())?
    .into_parts();
    let mut standard = SigningRequest::build(&mut parts)?;
    canonicalize_headers_with_standard_session_token(&mut standard, &credential, None, now)?;
    assert_eq!(standard.headers[X_AMZ_CONTENT_SHA_256], "UNSIGNED-PAYLOAD");
    assert_eq!(standard.headers[X_AMZ_SECURITY_TOKEN], TOKEN);
    assert!(standard.headers[X_AMZ_SECURITY_TOKEN].is_sensitive());
    assert!(!standard.headers.contains_key(X_AMZ_S3_SESSION_TOKEN));

    parts.headers.insert(
        X_AMZ_CONTENT_SHA_256,
        HeaderValue::from_static(EMPTY_STRING_SHA256),
    );
    let mut express = SigningRequest::build(&mut parts)?;
    canonicalize_signing_headers(&mut express, &credential, None, now, true)?;
    assert_eq!(express.headers[X_AMZ_CONTENT_SHA_256], EMPTY_STRING_SHA256);
    assert_eq!(express.headers[X_AMZ_S3_SESSION_TOKEN], TOKEN);
    assert!(express.headers[X_AMZ_S3_SESSION_TOKEN].is_sensitive());
    assert!(!express.headers.contains_key(X_AMZ_SECURITY_TOKEN));
    Ok(())
}

#[test]
fn released_sigv4a_canonical_helper_hashes_its_advertised_headers() -> Result<()> {
    let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
    let credential = credential();
    let (mut parts, ()) = Request::get("https://example.com/key")
        .header(header::AUTHORIZATION, "Bearer gateway-fixture")
        .body(())?
        .into_parts();

    for expires_in in [None, Some(Duration::from_secs(60))] {
        let mut request = SigningRequest::build(&mut parts)?;
        canonicalize_headers_with_standard_session_token(
            &mut request,
            &credential,
            expires_in,
            now,
        )?;
        if expires_in.is_none() {
            request
                .headers
                .insert("x-amz-region-set", HeaderValue::from_static("us-east-1"));
        }
        // SigV4a 4.0.0 advertises this list in both signing locations.
        let advertised = request.header_name_to_vec_sorted().join(";");
        let canonical =
            canonical_request_string_with_encoding(&request, &[], PercentEncodingMode::Single)?;
        assert_eq!(canonical.lines().rev().nth(1), Some(advertised.as_str()));
        assert!(
            canonical
                .lines()
                .any(|line| line == "authorization:Bearer gateway-fixture")
        );
    }
    Ok(())
}

#[test]
fn released_sigv4_entry_point_keeps_wire_signatures() -> Result<()> {
    const URI: &str = "https://example.com/a%2Fb//next/../key?list=1";
    let now: Timestamp = "2026-07-22T00:00:00Z".parse()?;
    let credential = credential();
    let provider = RustCryptoProvider::new();
    let options = SigV4SigningOptions {
        service: "s3",
        region: "us-east-1",
        percent_encoding_mode: PercentEncodingMode::Double,
        uses_s3_express_session_token: false,
    };
    let (mut parts, ()) = Request::get(URI)
        .header("x-fixture", "caller-value")
        .body(())?
        .into_parts();
    let mut presigned = parts.clone();
    sign_request_parts(&provider, &mut parts, &credential, None, now, options)?;
    assert_eq!(parts.uri, URI);
    assert_eq!(parts.headers[X_AMZ_CONTENT_SHA_256], "UNSIGNED-PAYLOAD");
    assert!(parts.headers[header::AUTHORIZATION].to_str()?.ends_with(
        "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-fixture, Signature=a52f191301efdec902284ef3007cf9d8edfab648a6a89917b5c5e43b7227f201"
    ));

    let expires = Some(Duration::from_secs(60));
    sign_request_parts(
        &provider,
        &mut presigned,
        &credential,
        expires,
        now,
        options,
    )?;
    assert!(!presigned.headers.contains_key(X_AMZ_CONTENT_SHA_256));
    assert!(presigned.uri.to_string().starts_with(&format!("{URI}&")));
    let query = presigned.uri.query().expect("presign must append a query");
    assert!(query.contains("X-Amz-SignedHeaders=host%3Bx-fixture"));
    assert!(query.contains("X-Amz-Security-Token=tttttttttttt"));
    assert!(query.ends_with(
        "X-Amz-Signature=ba50b3b5ac239daafaafecc7c0885d8fb928443756b77f50030b4b82a7fc85c6"
    ));

    let mut request = SigningRequest::build(&mut presigned)?;
    request.headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer gateway-fixture"),
    );
    let authentication =
        sigv4_authentication_query(&request, &credential, expires, now, "s3", "us-east-1", true);
    assert!(
        authentication
            .iter()
            .any(|(name, value)| name == "X-Amz-SignedHeaders"
                && value == "authorization;host;x-fixture")
    );
    assert!(
        authentication
            .iter()
            .any(|(name, value)| name == "X-Amz-S3session-Token" && value == TOKEN)
    );
    Ok(())
}
