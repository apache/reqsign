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

//! BoringSSL [`CryptoProvider`] for reqsign.
//!
//! The provider implements every operation with BoringSSL's safe, one-shot
//! APIs. Each call creates and drops its own BoringSSL context, so concurrent
//! calls do not share mutable state and the crate contains no `unsafe` code.
//!
//! This crate is excluded from the reqsign workspace: building it requires a
//! C/C++ toolchain and CMake, and the main workspace must stay pure Rust. The
//! `fips` feature forwards to `boring/fips`.

use boring::aead::{AeadCtx, Algorithm};
use boring::bn::{BigNum, BigNumContext};
use boring::ec::{EcGroup, EcKey, EcPoint};
use boring::ecdsa::EcdsaSig;
use boring::hash::{MessageDigest, hash};
use boring::hmac::Hmac;
use boring::nid::Nid;
use boring::pkey::{Id, PKey, Private};
use boring::rsa::Padding;
use boring::sign::{RsaPssSaltlen, Signer};
use reqsign_core::crypto::{self, CryptoProvider};
use reqsign_core::{Error, Result};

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

fn unexpected(
    context: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> Error {
    Error::unexpected(context).with_source(source)
}

fn digest<const N: usize>(md: MessageDigest, input: &[u8]) -> Result<[u8; N]> {
    let bytes = hash(md, input).map_err(|e| unexpected("BoringSSL hashing failed", e))?;
    bytes
        .as_ref()
        .try_into()
        .map_err(|_| Error::unexpected("BoringSSL produced an unexpected digest length"))
}

fn hmac<const N: usize>(md: MessageDigest, key: &[u8], input: &[u8]) -> Result<[u8; N]> {
    let mut hmac =
        Hmac::init(key, &md).map_err(|e| unexpected("failed to initialize BoringSSL HMAC", e))?;
    hmac.update(input)
        .map_err(|e| unexpected("BoringSSL HMAC update failed", e))?;
    let bytes = hmac
        .finalize()
        .map_err(|e| unexpected("BoringSSL HMAC finalization failed", e))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::unexpected("BoringSSL produced an unexpected HMAC length"))
}

fn rsa_private_key(private_key_pem: &[u8]) -> Result<PKey<Private>> {
    let private_key = PKey::private_key_from_pem(private_key_pem).map_err(|e| {
        Error::credential_invalid("failed to parse RSA private key PEM").with_source(e)
    })?;
    if private_key.id() != Id::RSA {
        return Err(Error::credential_invalid(
            "private key PEM does not contain an RSA key",
        ));
    }
    Ok(private_key)
}

fn p256_private_key(private_key_scalar: &[u8; 32]) -> Result<EcKey<Private>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| unexpected("failed to load the P-256 group", e))?;
    let mut context = BigNumContext::new()
        .map_err(|e| unexpected("failed to create a P-256 big number context", e))?;
    let mut order =
        BigNum::new().map_err(|e| unexpected("failed to allocate the P-256 group order", e))?;
    group
        .order(&mut order, &mut context)
        .map_err(|e| unexpected("failed to read the P-256 group order", e))?;
    let one = BigNum::from_u32(1)
        .map_err(|e| unexpected("failed to allocate a P-256 scalar bound", e))?;
    let scalar = BigNum::from_slice(private_key_scalar)
        .map_err(|e| unexpected("failed to parse the P-256 private scalar", e))?;

    if scalar < one || scalar >= order {
        return Err(Error::credential_invalid(
            "ECDSA P-256 private key scalar is outside the valid range",
        ));
    }

    let mut public_key = EcPoint::new(&group)
        .map_err(|e| unexpected("failed to allocate a P-256 public point", e))?;
    public_key
        .mul_generator(&group, &scalar, &mut context)
        .map_err(|e| unexpected("failed to derive the P-256 public point", e))?;
    EcKey::from_private_components(&group, &scalar, &public_key)
        .map_err(|e| unexpected("failed to build the P-256 private key", e))
}

/// SHA-1 component.
#[derive(Debug, Clone, Copy)]
pub struct Sha1;

impl crypto::Hash<20> for Sha1 {
    fn hash(&self, input: &[u8]) -> Result<[u8; 20]> {
        digest(MessageDigest::sha1(), input)
    }
}

/// SHA-256 component.
#[derive(Debug, Clone, Copy)]
pub struct Sha256;

impl crypto::Hash<32> for Sha256 {
    fn hash(&self, input: &[u8]) -> Result<[u8; 32]> {
        digest(MessageDigest::sha256(), input)
    }
}

/// HMAC-SHA1 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha1;

impl crypto::Hmac<20> for HmacSha1 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 20]> {
        hmac(MessageDigest::sha1(), key, input)
    }
}

/// HMAC-SHA256 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha256;

impl crypto::Hmac<32> for HmacSha256 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 32]> {
        hmac(MessageDigest::sha256(), key, input)
    }
}

/// HMAC-SHA512 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha512;

impl crypto::Hmac<64> for HmacSha512 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 64]> {
        hmac(MessageDigest::sha512(), key, input)
    }
}

/// RSA PKCS#1 v1.5 SHA-256 signing component.
#[derive(Debug, Clone, Copy)]
pub struct RsaPkcs1v15Sha256;

impl crypto::RsaSign for RsaPkcs1v15Sha256 {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        let private_key = rsa_private_key(private_key_pem)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &private_key)
            .map_err(|e| unexpected("failed to initialize RSA signing", e))?;
        signer
            .set_rsa_padding(Padding::PKCS1)
            .map_err(|e| unexpected("failed to select RSA PKCS#1 v1.5 padding", e))?;
        signer
            .sign_oneshot_to_vec(message)
            .map_err(|e| unexpected("RSA PKCS#1 v1.5 SHA-256 signing failed", e))
    }
}

/// RSA-PSS SHA-256 signing component.
#[derive(Debug, Clone, Copy)]
pub struct RsaPssSha256;

impl crypto::RsaSign for RsaPssSha256 {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        let private_key = rsa_private_key(private_key_pem)?;
        if private_key.bits() < 2048 {
            return Err(Error::credential_invalid(
                "RSA-PSS requires an RSA key of at least 2048 bits",
            ));
        }
        let sha256 = MessageDigest::sha256();
        let mut signer = Signer::new(sha256, &private_key)
            .map_err(|e| unexpected("failed to initialize RSA-PSS signing", e))?;
        signer
            .set_rsa_padding(Padding::PKCS1_PSS)
            .map_err(|e| unexpected("failed to select RSA-PSS padding", e))?;
        signer
            .set_rsa_mgf1_md(sha256)
            .map_err(|e| unexpected("failed to select the RSA-PSS MGF1 digest", e))?;
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .map_err(|e| unexpected("failed to select the RSA-PSS salt length", e))?;
        signer
            .sign_oneshot_to_vec(message)
            .map_err(|e| unexpected("RSA-PSS SHA-256 signing failed", e))
    }
}

/// ECDSA P-256 SHA-256 signing component.
#[derive(Debug, Clone, Copy)]
pub struct EcdsaP256Sha256;

impl crypto::EcdsaP256Sign for EcdsaP256Sha256 {
    fn sign(&self, private_key_scalar: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
        let private_key = p256_private_key(private_key_scalar)?;
        let digest = digest::<32>(MessageDigest::sha256(), message)?;
        let signature = EcdsaSig::sign(&digest, &private_key)
            .map_err(|e| unexpected("ECDSA P-256 signing failed", e))?;
        signature
            .to_der()
            .map_err(|e| unexpected("failed to encode the ECDSA signature", e))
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
            16 => Algorithm::aes_128_gcm(),
            32 => Algorithm::aes_256_gcm(),
            _ => {
                return Err(Error::credential_invalid(
                    "AES-GCM key must be 16 or 32 bytes",
                ));
            }
        };
        let mut context = AeadCtx::new_default_tag(&algorithm, key)
            .map_err(|e| unexpected("failed to initialize AES-GCM", e))?;
        let mut ciphertext = plaintext.to_vec();
        let mut tag = [0u8; 16];
        let tag = context
            .seal_in_place_mut(nonce, &mut ciphertext, &mut tag, aad)
            .map_err(|e| unexpected("AES-GCM encryption failed", e))?;
        ciphertext.extend_from_slice(tag);
        Ok(ciphertext)
    }
}

/// Cryptographically secure random byte source.
#[derive(Debug, Clone, Copy)]
pub struct Random;

impl crypto::SecureRandom for Random {
    fn fill(&self, dest: &mut [u8]) -> Result<()> {
        boring::rand::rand_bytes(dest)
            .map_err(|e| unexpected("BoringSSL random generation failed", e))
    }
}
