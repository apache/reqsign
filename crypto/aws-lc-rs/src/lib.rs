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

//! AWS-LC [`CryptoProvider`] for Reqsign.
//!
//! Bind [`AwsLcCryptoProvider`] to a context with [`reqsign_core::Context::with_crypto`]
//! or install it once at application startup. Each operation uses independent
//! state. AWS-LC accepts 2048–8192-bit RSA signing keys. MD5 is unsupported.
//! The optional `fips` feature selects the AWS-LC FIPS module.

#![forbid(unsafe_code)]

use std::sync::Arc;

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{self, EcdsaKeyPair, RsaEncoding, RsaKeyPair};
use aws_lc_rs::{digest, hmac};
use reqsign_core::crypto::{self, CryptoProvider};
use reqsign_core::{Error, Result};
use zeroize::Zeroizing;

/// AWS-LC implementation of [`CryptoProvider`].
#[derive(Debug, Default)]
pub struct AwsLcCryptoProvider;

impl AwsLcCryptoProvider {
    /// Create an AWS-LC provider.
    pub fn new() -> Self {
        Self
    }

    /// Install AWS-LC as the process-wide default.
    ///
    /// See [`crypto::install_default`] for the installation contract.
    pub fn install_default() -> std::result::Result<(), Arc<dyn CryptoProvider>> {
        crypto::install_default(Self)
    }
}

fn digest<const N: usize>(algorithm: &'static digest::Algorithm, input: &[u8]) -> Result<[u8; N]> {
    digest::digest(algorithm, input)
        .as_ref()
        .try_into()
        .map_err(|_| Error::unexpected("AWS-LC produced an unexpected digest length"))
}

fn hmac<const N: usize>(algorithm: hmac::Algorithm, key: &[u8], input: &[u8]) -> Result<[u8; N]> {
    let key = hmac::Key::new(algorithm, key);
    let mut tag = [0; N];
    hmac::sign_to_buffer(&key, input, &mut tag)
        .map_err(|e| Error::unexpected("AWS-LC HMAC failed").with_source(e))?;
    Ok(tag)
}

fn rsa_sign(encoding: &dyn RsaEncoding, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let (label, der) = pem_rfc7468::decode_vec(private_key_pem).map_err(|e| {
        Error::credential_invalid("failed to decode RSA private key PEM").with_source(e)
    })?;
    let der = Zeroizing::new(der);
    // Both constructors check the modulus in bits, including PS256's 2048-bit minimum.
    let key = match label {
        "PRIVATE KEY" => RsaKeyPair::from_pkcs8(&der),
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(&der),
        _ => {
            return Err(Error::credential_invalid(
                "expected a PKCS#8 or PKCS#1 RSA private key",
            ));
        }
    }
    .map_err(|e| Error::credential_invalid("invalid RSA private key").with_source(e))?;

    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(encoding, &SystemRandom::new(), message, &mut signature)
        .map_err(|e| Error::unexpected("AWS-LC RSA signing failed").with_source(e))?;
    Ok(signature)
}

impl CryptoProvider for AwsLcCryptoProvider {
    fn sha1(&self, input: &[u8]) -> Result<[u8; 20]> {
        digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, input)
    }

    fn sha256(&self, input: &[u8]) -> Result<[u8; 32]> {
        digest(&digest::SHA256, input)
    }

    fn hmac_sha1(&self, key: &[u8], input: &[u8]) -> Result<[u8; 20]> {
        hmac(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key, input)
    }

    fn hmac_sha256(&self, key: &[u8], input: &[u8]) -> Result<[u8; 32]> {
        hmac(hmac::HMAC_SHA256, key, input)
    }

    fn hmac_sha512(&self, key: &[u8], input: &[u8]) -> Result<[u8; 64]> {
        hmac(hmac::HMAC_SHA512, key, input)
    }

    fn rsa_pkcs1v15_sha256_sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        rsa_sign(&signature::RSA_PKCS1_SHA256, private_key_pem, message)
    }

    fn rsa_pss_sha256_sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        rsa_sign(&signature::RSA_PSS_SHA256, private_key_pem, message)
    }

    fn ecdsa_p256_sha256_sign(
        &self,
        private_key_scalar: &[u8; 32],
        message: &[u8],
    ) -> Result<Vec<u8>> {
        // RFC 5915 ECPrivateKey with version 1 and a 32-byte OCTET STRING.
        // The signing algorithm supplies the curve and AWS-LC derives the public point.
        let mut der = Zeroizing::new([0u8; 39]);
        der[..7].copy_from_slice(&[0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20]);
        der[7..].copy_from_slice(private_key_scalar);
        let key = EcdsaKeyPair::from_private_key_der(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &der[..],
        )
        .map_err(|e| Error::credential_invalid("invalid P-256 private scalar").with_source(e))?;
        let signature = key
            .sign(&SystemRandom::new(), message)
            .map_err(|e| Error::unexpected("AWS-LC ECDSA P-256 signing failed").with_source(e))?;
        Ok(signature.as_ref().to_vec())
    }

    fn aes_gcm_encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let algorithm = match key.len() {
            16 => &aead::AES_128_GCM,
            32 => &aead::AES_256_GCM,
            _ => {
                return Err(Error::credential_invalid(
                    "AES-GCM key must be 16 or 32 bytes",
                ));
            }
        };
        let key = UnboundKey::new(algorithm, key)
            .map_err(|e| Error::unexpected("failed to initialize AWS-LC AES-GCM").with_source(e))?;
        let mut ciphertext = Vec::new();
        ciphertext
            .try_reserve_exact(plaintext.len() + algorithm.tag_len())
            .map_err(|e| Error::unexpected("failed to allocate AES-GCM output").with_source(e))?;
        ciphertext.extend_from_slice(plaintext);
        LessSafeKey::new(key)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut ciphertext,
            )
            .map_err(|e| Error::unexpected("AWS-LC AES-GCM encryption failed").with_source(e))?;
        Ok(ciphertext)
    }

    fn fill_random(&self, dest: &mut [u8]) -> Result<()> {
        SystemRandom::new()
            .fill(dest)
            .map_err(|e| Error::unexpected("AWS-LC random generation failed").with_source(e))
    }
}
