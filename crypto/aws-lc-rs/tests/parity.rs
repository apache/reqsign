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

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey};
use reqsign_aws_core::Credential;
use reqsign_aws_v4::RequestSigner;
use reqsign_core::crypto::CryptoProvider;
use reqsign_core::{Context, ErrorKind, Result, SignRequest};
use reqsign_crypto_aws_lc_rs::AwsLcCryptoProvider;
use reqsign_crypto_rustcrypto::RustCryptoProvider;
use rsa::PrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::pss;
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;

const RSA_PKCS8: &[u8] = include_bytes!("fixtures/rsa_pkcs8.pem");
const RSA_PKCS1: &[u8] = include_bytes!("fixtures/rsa_pkcs1.pem");

#[cfg(feature = "fips")]
#[test]
fn fips_feature_selects_the_fips_module() {
    aws_lc_rs::try_fips_mode().unwrap();
}

#[test]
fn hashes_and_hmacs_match_rustcrypto() -> Result<()> {
    let aws = AwsLcCryptoProvider::new();
    let rust = RustCryptoProvider::new();
    for input in [&b""[..], b"abc", &[0; 65], &vec![b'x'; 100_000]] {
        assert_eq!(aws.sha1(input)?, rust.sha1(input)?);
        assert_eq!(aws.sha256(input)?, rust.sha256(input)?);
        for len in [0, 1, 64, 65, 128, 131] {
            let key = vec![0xaa; len];
            assert_eq!(aws.hmac_sha1(&key, input)?, rust.hmac_sha1(&key, input)?);
            assert_eq!(
                aws.hmac_sha256(&key, input)?,
                rust.hmac_sha256(&key, input)?
            );
            assert_eq!(
                aws.hmac_sha512(&key, input)?,
                rust.hmac_sha512(&key, input)?
            );
        }
    }
    Ok(())
}

#[test]
fn concurrent_rs256_signatures_match_rustcrypto_for_both_pem_formats() {
    let provider = &AwsLcCryptoProvider::new();
    let messages = [&b""[..], b"message", &[0x42; 1024]];
    let start = &std::sync::Barrier::new(messages.len());
    std::thread::scope(|scope| {
        for message in messages {
            scope.spawn(move || {
                start.wait();
                let rust = RustCryptoProvider::new();
                for pem in [RSA_PKCS8, RSA_PKCS1] {
                    assert_eq!(
                        provider.rsa_pkcs1v15_sha256_sign(pem, message).unwrap(),
                        rust.rsa_pkcs1v15_sha256_sign(pem, message).unwrap()
                    );
                }
            });
        }
    });
}

#[test]
fn ps256_signatures_use_fresh_32_byte_salts_for_both_pem_formats() -> Result<()> {
    let key = PrivateKey::from_pkcs8_pem(std::str::from_utf8(RSA_PKCS8).unwrap()).unwrap();
    let verifier = pss::VerifyingKey::<Sha256>::new_with_salt_len(key.to_public_key(), 32);
    let provider = AwsLcCryptoProvider::new();
    let message = b"PS256 interoperability";
    let pkcs8 = provider.rsa_pss_sha256_sign(RSA_PKCS8, message)?;
    let pkcs1 = provider.rsa_pss_sha256_sign(RSA_PKCS1, message)?;
    assert_ne!(pkcs8, pkcs1);
    for bytes in [pkcs8, pkcs1] {
        assert_eq!(bytes.len(), key.size());
        let signature = pss::Signature::try_from(bytes.as_slice()).unwrap();
        verifier.verify(message, &signature).unwrap();
    }
    Ok(())
}

#[test]
fn ps256_rejects_a_2047_bit_modulus() {
    let pem = include_str!("fixtures/rsa_undersized.pem");
    let key = PrivateKey::from_pkcs8_pem(pem).unwrap();
    assert_eq!(key.n().bit_width(), 2047);
    let error = AwsLcCryptoProvider::new()
        .rsa_pss_sha256_sign(pem.as_bytes(), b"message")
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
}

#[test]
fn rsa_rejects_malformed_and_non_rsa_keys() {
    let provider = AwsLcCryptoProvider::new();
    for pem in [
        &b"not a private key"[..],
        b"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n",
        b"-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----\n",
        include_bytes!("fixtures/ec_p256_pkcs8.pem"),
    ] {
        for result in [
            provider.rsa_pkcs1v15_sha256_sign(pem, b"message"),
            provider.rsa_pss_sha256_sign(pem, b"message"),
        ] {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::CredentialInvalid);
        }
    }
}

#[test]
fn p256_validates_scalar_bounds_and_signs_in_der() -> Result<()> {
    let provider = AwsLcCryptoProvider::new();
    let mut one = [0; 32];
    one[31] = 1;
    let order: [u8; 32] =
        hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
            .unwrap()
            .try_into()
            .unwrap();
    let mut largest = order;
    largest[31] -= 1;

    for scalar in [one, [7; 32], largest] {
        let key = SigningKey::from_slice(&scalar).unwrap();
        for message in [&b""[..], b"message"] {
            let bytes = provider.ecdsa_p256_sha256_sign(&scalar, message)?;
            let signature = Signature::from_der(&bytes).unwrap();
            key.verifying_key().verify(message, &signature).unwrap();
        }
    }
    for scalar in [[0; 32], order, [0xff; 32]] {
        let error = provider
            .ecdsa_p256_sha256_sign(&scalar, b"message")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
    }
    Ok(())
}

#[test]
fn aes_gcm_ciphertext_and_tag_match_rustcrypto() -> Result<()> {
    let aws = AwsLcCryptoProvider::new();
    let rust = RustCryptoProvider::new();
    for len in [16, 32] {
        let key = vec![0x42; len];
        for (index, (aad, plaintext)) in [
            (&b""[..], &b""[..]),
            (b"", b"message"),
            (b"header", b"message"),
            (b"header", &[1; 128]),
        ]
        .into_iter()
        .enumerate()
        {
            let nonce = [index as u8; 12];
            let actual = aws.aes_gcm_encrypt(&key, &nonce, aad, plaintext)?;
            assert_eq!(actual.len(), plaintext.len() + 16);
            assert_eq!(actual, rust.aes_gcm_encrypt(&key, &nonce, aad, plaintext)?);
        }
    }
    for len in [0, 15, 17, 24, 31, 33] {
        let error = aws
            .aes_gcm_encrypt(&vec![0; len], &[0; 12], b"", b"")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
    }
    Ok(())
}

#[test]
fn fill_random_accepts_empty_buffers_and_returns_fresh_bytes() -> Result<()> {
    let provider = AwsLcCryptoProvider::new();
    provider.fill_random(&mut [])?;
    let mut first = [0; 32];
    let mut second = [0; 32];
    provider.fill_random(&mut first)?;
    provider.fill_random(&mut second)?;
    assert_ne!(first, [0; 32]);
    assert_ne!(second, first);
    Ok(())
}

#[tokio::test]
async fn explicit_aws_sigv4_context_matches_rustcrypto() -> Result<()> {
    let credential = Credential {
        access_key_id: "AKIDEXAMPLE".to_owned(),
        secret_access_key: "test-secret-key".to_owned(),
        session_token: None,
        expires_in: None,
    };
    let signer = RequestSigner::new("s3", "us-east-1").with_time("2026-07-22T00:00:00Z".parse()?);
    let request = http::Request::get("https://example.amazonaws.com/object?versionId=42")
        .body(())
        .unwrap();
    let mut aws = request.clone().into_parts().0;
    let mut rust = request.into_parts().0;
    let aws_context = Context::new().with_crypto(AwsLcCryptoProvider::new());
    let rust_context = Context::new().with_crypto(RustCryptoProvider::new());
    signer
        .sign_request(&aws_context, &mut aws, Some(&credential), None)
        .await?;
    signer
        .sign_request(&rust_context, &mut rust, Some(&credential), None)
        .await?;
    assert!(aws.headers.contains_key(http::header::AUTHORIZATION));
    assert_eq!(aws.headers, rust.headers);
    assert_eq!(aws.uri, rust.uri);
    Ok(())
}
