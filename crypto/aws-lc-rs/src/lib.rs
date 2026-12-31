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
//! Bind [`default_provider()`] to a context with [`reqsign_core::Context::with_crypto`]
//! or install it once at application startup. Each operation uses independent
//! state. AWS-LC accepts 2048–8192-bit RSA signing keys.
//! The optional `fips` feature selects the AWS-LC FIPS module.

#![forbid(unsafe_code)]

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{self, EcdsaKeyPair, RsaEncoding, RsaKeyPair};
use aws_lc_rs::{digest, hmac};
use reqsign_core::crypto::{self, CryptoProvider};
use reqsign_core::{Error, Result};
use zeroize::Zeroizing;

/// Build a provider with all ten operations enabled.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider::new()
        .with_sha1(Sha1)
        .with_sha256(Sha256)
        .with_hmac_sha1(HmacSha1)
        .with_hmac_sha256(HmacSha256)
        .with_hmac_sha512(HmacSha512)
        .with_rsa_pkcs1v15_sha256(RsaPkcs1v15Sha256)
        .with_rsa_pss_sha256(RsaPssSha256)
        .with_ecdsa_p256_sha256(EcdsaP256Sha256)
        .with_aes_gcm(AesGcm)
        .with_random(Random)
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

/// SHA-1 component.
#[derive(Debug, Clone, Copy)]
pub struct Sha1;

impl crypto::Hash<20> for Sha1 {
    fn hash(&self, input: &[u8]) -> Result<[u8; 20]> {
        digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, input)
    }
}

/// SHA-256 component.
#[derive(Debug, Clone, Copy)]
pub struct Sha256;

impl crypto::Hash<32> for Sha256 {
    fn hash(&self, input: &[u8]) -> Result<[u8; 32]> {
        digest(&digest::SHA256, input)
    }
}

/// HMAC-SHA1 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha1;

impl crypto::Hmac<20> for HmacSha1 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 20]> {
        hmac(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key, input)
    }
}

/// HMAC-SHA256 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha256;

impl crypto::Hmac<32> for HmacSha256 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 32]> {
        hmac(hmac::HMAC_SHA256, key, input)
    }
}

/// HMAC-SHA512 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha512;

impl crypto::Hmac<64> for HmacSha512 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 64]> {
        hmac(hmac::HMAC_SHA512, key, input)
    }
}

/// RSA PKCS#1 v1.5 SHA-256 signing component.
#[derive(Debug, Clone, Copy)]
pub struct RsaPkcs1v15Sha256;

impl crypto::RsaSign for RsaPkcs1v15Sha256 {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        rsa_sign(&signature::RSA_PKCS1_SHA256, private_key_pem, message)
    }
}

/// RSA-PSS SHA-256 signing component.
#[derive(Debug, Clone, Copy)]
pub struct RsaPssSha256;

impl crypto::RsaSign for RsaPssSha256 {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        rsa_sign(&signature::RSA_PSS_SHA256, private_key_pem, message)
    }
}

/// ECDSA P-256 SHA-256 signing component.
#[derive(Debug, Clone, Copy)]
pub struct EcdsaP256Sha256;

impl crypto::EcdsaP256Sign for EcdsaP256Sha256 {
    fn sign(&self, private_key_scalar: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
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
}

/// AES-GCM encryption component.
#[derive(Debug, Clone, Copy)]
pub struct AesGcm;

impl crypto::AesGcmEncrypt for AesGcm {
    fn encrypt(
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
}

/// Cryptographically secure random byte source.
#[derive(Debug, Clone, Copy)]
pub struct Random;

impl crypto::SecureRandom for Random {
    fn fill(&self, dest: &mut [u8]) -> Result<()> {
        SystemRandom::new()
            .fill(dest)
            .map_err(|e| Error::unexpected("AWS-LC random generation failed").with_source(e))
    }
}
