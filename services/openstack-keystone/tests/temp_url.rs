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

use http::{Method, Uri};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqsign_core::hash::{base64_encode, hmac_sha256};
use reqsign_core::time::Timestamp;
use reqsign_core::{Context, ErrorKind};
use reqsign_crypto_rustcrypto::RustCryptoProvider;
use reqsign_openstack_keystone::{TempUrlHashAlgorithm, TempUrlSigner};

#[test]
fn public_presign_until_preserves_unsigned_expiration() {
    const OBJECT_URL: &str = "https://swift.invalid/v1/AUTH_test/c/a%20b";
    let ctx = Context::new().with_crypto(RustCryptoProvider::new());
    let uri: Uri = OBJECT_URL.parse().expect("test URI must parse");
    let signer = TempUrlSigner::new("fixture-key").with_algorithm(TempUrlHashAlgorithm::Sha512);

    // Independent Swift HMAC-SHA512 vectors for the decoded path and decimal expiry.
    for (expires, signature) in [
        (
            0,
            "sha512%3AuJ8FiNS4C0ynfYcqOEtq5RNjzvLuASlU%2BtsSzxI7g%2FML4sxSAoLBf5CsMBUQJ3yAJPzi4JGnd4wX85XpN4yQLQ%3D%3D",
        ),
        (
            i64::MAX as u64 + 1,
            "sha512%3AyGeCgMTN3efjUDb53%2Bvm7FmHn0U30MBUQZxkBAEEDQcPIn1MyXwO3BzjL%2BhqJXIHZoECmhKEVlFH75fosOnUbA%3D%3D",
        ),
        (
            u64::MAX,
            "sha512%3AQO38I2DoySbdIH3LdiuFLUN8NRx7wC39zWZBySwmjjSFBIHaKJ0%2By%2FuDN7Jzr%2BaZCNdv1A2WQsUH44bHAeZGxw%3D%3D",
        ),
    ] {
        let signed = signer
            .presign_until(&ctx, &Method::PUT, &uri, expires)
            .expect("absolute presign must succeed");
        assert_eq!(
            signed.to_string(),
            format!("{OBJECT_URL}?temp_url_sig={signature}&temp_url_expires={expires}")
        );
    }
}

#[test]
fn public_presign_truncates_duration_and_signs_the_expected_sha256_query() {
    let ctx = Context::new().with_crypto(RustCryptoProvider::new());
    let uri: Uri =
        "https://swift.example.com/v1/AUTH_account/container/a%20b?filename=My+Test+File.pdf&x=a%2Fb"
            .parse()
            .expect("test URI must parse");

    let before = Timestamp::now().as_second();
    let signed = TempUrlSigner::new("mykey")
        .presign(&ctx, &Method::GET, &uri, Duration::from_millis(3_600_999))
        .expect("public presign must succeed");
    let after = Timestamp::now().as_second();

    let expires = signed
        .query()
        .expect("presigned URL has a query")
        .split('&')
        .find_map(|pair| pair.strip_prefix("temp_url_expires="))
        .expect("presigned URL has an expiration")
        .parse::<i64>()
        .expect("expiration is an integer");
    assert!(
        expires >= before + 3600 && expires <= after + 3600,
        "expiration {expires} must cover the requested window"
    );

    assert_eq!(signed.path(), "/v1/AUTH_account/container/a%20b");

    let message = format!("GET\n{expires}\n/v1/AUTH_account/container/a b");
    let signature = format!(
        "sha256:{}",
        base64_encode(
            &hmac_sha256(
                ctx.crypto_provider().expect("provider is bound"),
                b"mykey",
                message.as_bytes(),
            )
            .expect("HMAC must succeed")
        )
    );
    let encoded_signature = utf8_percent_encode(&signature, NON_ALPHANUMERIC);
    let expected = format!(
        "filename=My+Test+File.pdf&x=a%2Fb&temp_url_sig={encoded_signature}&temp_url_expires={expires}"
    );
    assert_eq!(signed.query(), Some(expected.as_str()));
}

#[test]
fn public_presign_rejects_duration_overflow() {
    let ctx = Context::new().with_crypto(RustCryptoProvider::new());
    let uri: Uri = "https://swift.invalid/v1/AUTH_test/c/object"
        .parse()
        .expect("test URI must parse");
    let error = TempUrlSigner::new("fixture-key")
        .presign(&ctx, &Method::PUT, &uri, Duration::MAX)
        .expect_err("relative presign must reject a duration outside the signed range");
    assert_eq!(error.kind(), ErrorKind::RequestInvalid);
}
