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

//! Synchronous cryptographic operations. Compose a [`CryptoProvider`] before
//! binding it to a [`Context`](crate::Context) or installing it process-wide.
//! Components must support concurrent calls and keep secrets out of Debug and errors.

use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use crate::{Error, Result};

/// A digest with an N-byte output.
pub trait Hash<const N: usize>: Debug + Send + Sync + 'static {
    /// Hash the supplied bytes.
    fn hash(&self, input: &[u8]) -> Result<[u8; N]>;
}

impl<const N: usize, T: Hash<N> + ?Sized> Hash<N> for Arc<T> {
    fn hash(&self, input: &[u8]) -> Result<[u8; N]> {
        (**self).hash(input)
    }
}

/// A keyed MAC accepting arbitrary key lengths, including empty keys.
pub trait Hmac<const N: usize>: Debug + Send + Sync + 'static {
    /// Authenticate the supplied bytes.
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; N]>;
}

impl<const N: usize, T: Hmac<N> + ?Sized> Hmac<N> for Arc<T> {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; N]> {
        (**self).hmac(key, input)
    }
}

/// RSA signing with an unencrypted PKCS#8 or PKCS#1 PEM key.
/// Return a big-endian, modulus-width signature. The signer owns any randomness.
pub trait RsaSign: Debug + Send + Sync + 'static {
    /// Sign the message using the configured padding scheme.
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>>;
}

impl<T: RsaSign + ?Sized> RsaSign for Arc<T> {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(private_key_pem, message)
    }
}

/// ECDSA with SHA-256 on P-256. Accept a big-endian scalar and return ASN.1 DER.
pub trait EcdsaP256Sign: Debug + Send + Sync + 'static {
    /// Sign the message.
    fn sign(&self, private_key_scalar: &[u8; 32], message: &[u8]) -> Result<Vec<u8>>;
}

impl<T: EcdsaP256Sign + ?Sized> EcdsaP256Sign for Arc<T> {
    fn sign(&self, private_key_scalar: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
        (**self).sign(private_key_scalar, message)
    }
}

/// AES-128/256-GCM. Return ciphertext followed by the 16-byte authentication tag.
pub trait AesGcmEncrypt: Debug + Send + Sync + 'static {
    /// Encrypt with a unique nonce for this key and authenticate the associated data.
    fn encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;
}

impl<T: AesGcmEncrypt + ?Sized> AesGcmEncrypt for Arc<T> {
    fn encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        (**self).encrypt(key, nonce, aad, plaintext)
    }
}

/// A cryptographically secure source that fills the entire destination on success.
pub trait SecureRandom: Debug + Send + Sync + 'static {
    /// Fill the buffer with secure random bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<()>;
}

impl<T: SecureRandom + ?Sized> SecureRandom for Arc<T> {
    fn fill(&self, dest: &mut [u8]) -> Result<()> {
        (**self).fill(dest)
    }
}

/// A set of independently selectable signing primitives.
///
/// Clones share their components. An empty slot returns [`crate::ErrorKind::ConfigInvalid`]
/// when used. Composition never retries an operation on a different backend.
#[derive(Clone, Debug, Default)]
pub struct CryptoProvider {
    sha1: Option<Arc<dyn Hash<20>>>,
    sha256: Option<Arc<dyn Hash<32>>>,
    hmac_sha1: Option<Arc<dyn Hmac<20>>>,
    hmac_sha256: Option<Arc<dyn Hmac<32>>>,
    hmac_sha512: Option<Arc<dyn Hmac<64>>>,
    rsa_pkcs1v15_sha256: Option<Arc<dyn RsaSign>>,
    rsa_pss_sha256: Option<Arc<dyn RsaSign>>,
    ecdsa_p256_sha256: Option<Arc<dyn EcdsaP256Sign>>,
    aes_gcm: Option<Arc<dyn AesGcmEncrypt>>,
    random: Option<Arc<dyn SecureRandom>>,
}

macro_rules! slot {
    ($field:ident, $with:ident, $without:ident, $component:path) => {
        #[doc = concat!("Set or replace the `", stringify!($field), "` component.")]
        #[must_use]
        pub fn $with(mut self, component: impl $component) -> Self {
            self.$field = Some(Arc::new(component));
            self
        }

        #[doc = concat!("Clear the `", stringify!($field), "` component.")]
        #[must_use]
        pub fn $without(mut self) -> Self {
            self.$field = None;
            self
        }
    };
}

impl CryptoProvider {
    /// Create a provider with all slots empty.
    pub fn new() -> Self {
        Self::default()
    }

    slot!(sha1, with_sha1, without_sha1, Hash<20>);
    slot!(sha256, with_sha256, without_sha256, Hash<32>);
    slot!(hmac_sha1, with_hmac_sha1, without_hmac_sha1, Hmac<20>);
    slot!(hmac_sha256, with_hmac_sha256, without_hmac_sha256, Hmac<32>);
    slot!(hmac_sha512, with_hmac_sha512, without_hmac_sha512, Hmac<64>);
    slot!(
        rsa_pkcs1v15_sha256,
        with_rsa_pkcs1v15_sha256,
        without_rsa_pkcs1v15_sha256,
        RsaSign
    );
    slot!(
        rsa_pss_sha256,
        with_rsa_pss_sha256,
        without_rsa_pss_sha256,
        RsaSign
    );
    slot!(
        ecdsa_p256_sha256,
        with_ecdsa_p256_sha256,
        without_ecdsa_p256_sha256,
        EcdsaP256Sign
    );
    slot!(aes_gcm, with_aes_gcm, without_aes_gcm, AesGcmEncrypt);
    slot!(random, with_random, without_random, SecureRandom);

    /// Fill empty slots from `fallback`, including slots cleared before this call.
    #[must_use]
    pub fn or(self, fallback: Self) -> Self {
        Self {
            sha1: self.sha1.or(fallback.sha1),
            sha256: self.sha256.or(fallback.sha256),
            hmac_sha1: self.hmac_sha1.or(fallback.hmac_sha1),
            hmac_sha256: self.hmac_sha256.or(fallback.hmac_sha256),
            hmac_sha512: self.hmac_sha512.or(fallback.hmac_sha512),
            rsa_pkcs1v15_sha256: self.rsa_pkcs1v15_sha256.or(fallback.rsa_pkcs1v15_sha256),
            rsa_pss_sha256: self.rsa_pss_sha256.or(fallback.rsa_pss_sha256),
            ecdsa_p256_sha256: self.ecdsa_p256_sha256.or(fallback.ecdsa_p256_sha256),
            aes_gcm: self.aes_gcm.or(fallback.aes_gcm),
            random: self.random.or(fallback.random),
        }
    }

    /// Install the process-wide default once. Later callers recover their rejected provider.
    #[allow(clippy::result_large_err)] // Return ownership without allocating on duplicate installation.
    pub fn install_default(self) -> std::result::Result<(), Self> {
        DEFAULT_PROVIDER.set(self)
    }

    /// Read the process-wide registration. An early lookup leaves installation open.
    pub fn get_default() -> Option<&'static Self> {
        DEFAULT_PROVIDER.get()
    }

    /// Compute SHA-1.
    pub fn sha1(&self, input: &[u8]) -> Result<[u8; 20]> {
        require(&self.sha1, "SHA-1")?.hash(input)
    }

    /// Compute SHA-256.
    pub fn sha256(&self, input: &[u8]) -> Result<[u8; 32]> {
        require(&self.sha256, "SHA-256")?.hash(input)
    }

    /// Compute HMAC-SHA-1.
    pub fn hmac_sha1(&self, key: &[u8], input: &[u8]) -> Result<[u8; 20]> {
        require(&self.hmac_sha1, "HMAC-SHA1")?.hmac(key, input)
    }

    /// Compute HMAC-SHA-256.
    pub fn hmac_sha256(&self, key: &[u8], input: &[u8]) -> Result<[u8; 32]> {
        require(&self.hmac_sha256, "HMAC-SHA256")?.hmac(key, input)
    }

    /// Compute HMAC-SHA-512.
    pub fn hmac_sha512(&self, key: &[u8], input: &[u8]) -> Result<[u8; 64]> {
        require(&self.hmac_sha512, "HMAC-SHA512")?.hmac(key, input)
    }

    /// Sign using RSASSA-PKCS1-v1_5 with SHA-256 (RS256).
    pub fn rsa_pkcs1v15_sha256_sign(
        &self,
        private_key_pem: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>> {
        require(&self.rsa_pkcs1v15_sha256, "RSA PKCS#1 v1.5 SHA-256 signing")?
            .sign(private_key_pem, message)
    }

    /// Sign using PS256 with MGF1-SHA256, a fresh 32-byte salt and a key of at least 2048 bits.
    pub fn rsa_pss_sha256_sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        require(&self.rsa_pss_sha256, "RSA-PSS SHA-256 signing")?.sign(private_key_pem, message)
    }

    /// Sign using ECDSA P-256 with SHA-256 and return ASN.1 DER.
    pub fn ecdsa_p256_sha256_sign(
        &self,
        private_key_scalar: &[u8; 32],
        message: &[u8],
    ) -> Result<Vec<u8>> {
        require(&self.ecdsa_p256_sha256, "ECDSA P-256 SHA-256 signing")?
            .sign(private_key_scalar, message)
    }

    /// Encrypt with AES-128/256-GCM and append the 16-byte tag.
    pub fn aes_gcm_encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        require(&self.aes_gcm, "AES-GCM encryption")?.encrypt(key, nonce, aad, plaintext)
    }

    /// Fill the destination with cryptographically secure random bytes.
    pub fn fill_random(&self, dest: &mut [u8]) -> Result<()> {
        require(&self.random, "random byte generation")?.fill(dest)
    }
}

fn require<'a, T: ?Sized>(slot: &'a Option<Arc<T>>, operation: &str) -> Result<&'a T> {
    slot.as_deref().ok_or_else(|| {
        Error::config_invalid(format!(
            "configured CryptoProvider does not support {operation}"
        ))
    })
}

static DEFAULT_PROVIDER: OnceLock<CryptoProvider> = OnceLock::new();
