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

//! RustCrypto components for Reqsign. [`default_provider`] leaves unavailable
//! operations empty. Use [`provider_with_random`] for host-supplied randomness.

#![forbid(unsafe_code)]

#[cfg(feature = "rsa")]
use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
#[cfg(feature = "p256")]
use p256::ecdsa::signature::Signer;
#[cfg(feature = "p256")]
use p256::ecdsa::{DerSignature, SigningKey};
use reqsign_core::crypto::{self, CryptoProvider};
use reqsign_core::{Error, Result};
use sha2::Digest;

/// Build a provider with every supported operation enabled by Cargo features.
/// Native and WASI targets always include system randomness.
/// On bare wasm32, RSA and random bytes require `wasm-js` or [`provider_with_random`].
pub fn default_provider() -> CryptoProvider {
    #[cfg(any(
        not(all(target_arch = "wasm32", target_os = "unknown")),
        feature = "wasm-js"
    ))]
    {
        provider_with_random(Random)
    }
    #[cfg(not(any(
        not(all(target_arch = "wasm32", target_os = "unknown")),
        feature = "wasm-js"
    )))]
    {
        algorithms()
    }
}

/// Bind a CSPRNG for random bytes and, with `rsa`, for both RSA signers.
/// Changing the returned provider's random slot does not reconfigure these signers.
pub fn provider_with_random(random: impl crypto::SecureRandom) -> CryptoProvider {
    #[cfg(feature = "rsa")]
    let random: Arc<dyn crypto::SecureRandom> = Arc::new(random);
    let provider = algorithms();
    #[cfg(feature = "rsa")]
    let provider = provider
        .with_rsa_pkcs1v15_sha256(RsaPkcs1v15Sha256(random.clone()))
        .with_rsa_pss_sha256(RsaPssSha256(random.clone()));
    provider.with_random(random)
}

fn algorithms() -> CryptoProvider {
    let provider = CryptoProvider::new()
        .with_sha1(Sha1)
        .with_sha256(Sha256)
        .with_hmac_sha1(HmacSha1)
        .with_hmac_sha256(HmacSha256);
    #[cfg(feature = "hmac-sha512")]
    let provider = provider.with_hmac_sha512(HmacSha512);
    #[cfg(feature = "p256")]
    let provider = provider.with_ecdsa_p256_sha256(EcdsaP256Sha256);
    #[cfg(feature = "aes-gcm")]
    let provider = provider.with_aes_gcm(AesGcm);
    provider
}

/// SHA-1 component.
#[derive(Debug, Clone, Copy)]
pub struct Sha1;

impl crypto::Hash<20> for Sha1 {
    fn hash(&self, input: &[u8]) -> Result<[u8; 20]> {
        Ok(sha1::Sha1::digest(input).into())
    }
}

/// SHA-256 component.
#[derive(Debug, Clone, Copy)]
pub struct Sha256;

impl crypto::Hash<32> for Sha256 {
    fn hash(&self, input: &[u8]) -> Result<[u8; 32]> {
        Ok(sha2::Sha256::digest(input).into())
    }
}

/// HMAC-SHA1 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha1;

impl crypto::Hmac<20> for HmacSha1 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 20]> {
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key)
            .map_err(|e| Error::unexpected("failed to initialize HMAC-SHA1").with_source(e))?;
        mac.update(input);
        Ok(mac.finalize().into_bytes().into())
    }
}

/// HMAC-SHA256 component.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha256;

impl crypto::Hmac<32> for HmacSha256 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 32]> {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key)
            .map_err(|e| Error::unexpected("failed to initialize HMAC-SHA256").with_source(e))?;
        mac.update(input);
        Ok(mac.finalize().into_bytes().into())
    }
}

/// HMAC-SHA512 component.
#[cfg(feature = "hmac-sha512")]
#[derive(Debug, Clone, Copy)]
pub struct HmacSha512;

#[cfg(feature = "hmac-sha512")]
impl crypto::Hmac<64> for HmacSha512 {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 64]> {
        let mut mac = Hmac::<sha2::Sha512>::new_from_slice(key)
            .map_err(|e| Error::unexpected("failed to initialize HMAC-SHA512").with_source(e))?;
        mac.update(input);
        Ok(mac.finalize().into_bytes().into())
    }
}

#[cfg(feature = "rsa")]
fn rsa_private_key(private_key_pem: &[u8]) -> Result<rsa::PrivateKey> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;

    let pem = std::str::from_utf8(private_key_pem).map_err(|e| {
        Error::credential_invalid("RSA private key PEM is not valid UTF-8").with_source(e)
    })?;
    rsa::PrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| rsa::PrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| {
            Error::credential_invalid("failed to parse RSA private key PEM").with_source(e)
        })
}

#[cfg(feature = "rsa")]
struct SigningRng<'a>(&'a dyn crypto::SecureRandom);

#[cfg(feature = "rsa")]
impl rsa::rand_core::TryCryptoRng for SigningRng<'_> {}

#[cfg(feature = "rsa")]
impl rsa::rand_core::TryRng for SigningRng<'_> {
    type Error = Error;

    fn try_next_u32(&mut self) -> Result<u32> {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64> {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.0.fill(dest)
    }
}

/// RSA PKCS#1 v1.5 SHA-256 signing component.
#[cfg(feature = "rsa")]
#[derive(Debug)]
pub struct RsaPkcs1v15Sha256(Arc<dyn crypto::SecureRandom>);

#[cfg(feature = "rsa")]
impl RsaPkcs1v15Sha256 {
    /// Bind the random source this signer will use for every signature.
    pub fn new(random: impl crypto::SecureRandom) -> Self {
        Self(Arc::new(random))
    }
}

#[cfg(feature = "rsa")]
impl crypto::RsaSign for RsaPkcs1v15Sha256 {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        use rsa::pkcs1v15::SigningKey as RsaSigningKey;
        use rsa::sha2::Sha256 as RsaSha256;
        use rsa::signature::{RandomizedSigner, SignatureEncoding};

        let private_key = rsa_private_key(private_key_pem)?;
        let signing_key = RsaSigningKey::<RsaSha256>::new(private_key);
        let signature = signing_key
            .try_sign_with_rng(&mut SigningRng(self.0.as_ref()), message)
            .map_err(|e| {
                Error::unexpected("RSA PKCS#1 v1.5 SHA-256 signing failed").with_source(e)
            })?;
        Ok(signature.to_bytes().to_vec())
    }
}

/// RSA-PSS SHA-256 signing component.
#[cfg(feature = "rsa")]
#[derive(Debug)]
pub struct RsaPssSha256(Arc<dyn crypto::SecureRandom>);

#[cfg(feature = "rsa")]
impl RsaPssSha256 {
    /// Bind the random source this signer will use for every signature.
    pub fn new(random: impl crypto::SecureRandom) -> Self {
        Self(Arc::new(random))
    }
}

#[cfg(feature = "rsa")]
impl crypto::RsaSign for RsaPssSha256 {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        use rsa::pss::SigningKey as PssSigningKey;
        use rsa::sha2::Sha256 as RsaSha256;
        use rsa::signature::{RandomizedSigner, SignatureEncoding};
        use rsa::traits::PublicKeyParts;

        let private_key = rsa_private_key(private_key_pem)?;
        if private_key.n().bit_width() < 2048 {
            return Err(Error::credential_invalid(
                "RSA-PSS requires an RSA key of at least 2048 bits",
            ));
        }
        let signing_key = PssSigningKey::<RsaSha256>::new_with_salt_len(private_key, 32);
        let signature = signing_key
            .try_sign_with_rng(&mut SigningRng(self.0.as_ref()), message)
            .map_err(|e| Error::unexpected("RSA-PSS SHA-256 signing failed").with_source(e))?;
        Ok(signature.to_bytes().to_vec())
    }
}

/// ECDSA P-256 SHA-256 signing component.
#[cfg(feature = "p256")]
#[derive(Debug, Clone, Copy)]
pub struct EcdsaP256Sha256;

#[cfg(feature = "p256")]
impl crypto::EcdsaP256Sign for EcdsaP256Sha256 {
    fn sign(&self, private_key_scalar: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
        let signing_key = SigningKey::from_slice(private_key_scalar).map_err(|e| {
            Error::credential_invalid("invalid ECDSA P-256 private key scalar").with_source(e)
        })?;
        let signature: DerSignature = signing_key.sign(message);
        Ok(signature.as_bytes().to_vec())
    }
}

/// AES-GCM encryption component.
#[cfg(feature = "aes-gcm")]
#[derive(Debug, Clone, Copy)]
pub struct AesGcm;

#[cfg(feature = "aes-gcm")]
impl crypto::AesGcmEncrypt for AesGcm {
    fn encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead, KeyInit, Payload, array::Array};
        use aes_gcm::{Aes128Gcm, Aes256Gcm};

        let ciphertext = match key.len() {
            16 => Aes128Gcm::new_from_slice(key)
                .map_err(|e| Error::credential_invalid("invalid AES-128-GCM key").with_source(e))?
                .encrypt(
                    &Array(*nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| Error::unexpected("AES-GCM encryption failed").with_source(e))?,
            32 => Aes256Gcm::new_from_slice(key)
                .map_err(|e| Error::credential_invalid("invalid AES-256-GCM key").with_source(e))?
                .encrypt(
                    &Array(*nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| Error::unexpected("AES-GCM encryption failed").with_source(e))?,
            _ => {
                return Err(Error::credential_invalid(
                    "AES-GCM key must be 16 or 32 bytes",
                ));
            }
        };

        Ok(ciphertext)
    }
}

/// Cryptographically secure random byte source.
#[cfg(any(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    feature = "wasm-js"
))]
#[derive(Debug, Clone, Copy)]
pub struct Random;

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl crypto::SecureRandom for Random {
    fn fill(&self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest)
            .map_err(|e| Error::unexpected(format!("secure random generation failed: {e}")))
    }
}

#[cfg(all(feature = "wasm-js", target_arch = "wasm32", target_os = "unknown"))]
impl crypto::SecureRandom for Random {
    fn fill(&self, dest: &mut [u8]) -> Result<()> {
        use js_sys::{Function, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};

        if dest.is_empty() {
            return Ok(());
        }

        let crypto = Reflect::get(&js_sys::global(), &JsValue::from_str("crypto"))
            .map_err(|_| Error::unexpected("failed to access globalThis.crypto"))?;
        if crypto.is_null() || crypto.is_undefined() {
            return Err(Error::unexpected("globalThis.crypto is unavailable"));
        }
        let get_random_values = Reflect::get(&crypto, &JsValue::from_str("getRandomValues"))
            .and_then(|value| value.dyn_into::<Function>())
            .map_err(|_| Error::unexpected("crypto.getRandomValues is unavailable"))?;

        // Web Crypto limits each getRandomValues call to 65,536 bytes.
        for chunk in dest.chunks_mut(65_536) {
            let len = chunk.len() as u32;
            let buf = Uint8Array::new_with_length(len);
            let result = get_random_values.call1(&crypto, &buf);
            if result.is_ok() {
                buf.copy_to(chunk);
            }
            // A throwing host may already have written bytes into the array.
            buf.fill(0, 0, len);
            result.map_err(|_| Error::unexpected("crypto.getRandomValues failed"))?;
        }
        Ok(())
    }
}
