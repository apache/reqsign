<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
-->

# CryptoProvider design for Reqsign 5.0

This is the 5.0 contract under development. Package versions in this checkout
still reflect the previous release lines.

Services select the operations required by their wire protocols. Applications
choose the implementation of each operation. A `CryptoProvider` is a concrete,
cloneable set of ten optional components. An application can use RustCrypto
for its enabled operations, fill gaps with AWS-LC and then exclude PS256.

```rust
use reqsign_core::Context;

let provider = reqsign_crypto_rustcrypto::default_provider()
    .or(reqsign_crypto_aws_lc_rs::default_provider())
    .without_rsa_pss_sha256();
let ctx = Context::new().with_crypto(provider);
```

Azure certificate authentication with this provider fails when it needs PS256.
Only an explicit `with_legacy_rs256()` changes the protocol to RS256.

## Components

The six traits in [`reqsign_core::crypto`](../core/src/crypto.rs) are synchronous
and byte-oriented. They forward through `Arc<T>`, including trait objects.
Keep secrets out of debug output, errors and logs.

```rust
pub trait Hash<const N: usize>: Debug + Send + Sync + 'static {
    fn hash(&self, input: &[u8]) -> Result<[u8; N]>;
}

pub trait Hmac<const N: usize>: Debug + Send + Sync + 'static {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; N]>;
}

pub trait RsaSign: Debug + Send + Sync + 'static {
    fn sign(&self, private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>>;
}

pub trait EcdsaP256Sign: Debug + Send + Sync + 'static {
    fn sign(&self, private_key_scalar: &[u8; 32], message: &[u8]) -> Result<Vec<u8>>;
}

pub trait AesGcmEncrypt: Debug + Send + Sync + 'static {
    fn encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;
}

pub trait SecureRandom: Debug + Send + Sync + 'static {
    fn fill(&self, dest: &mut [u8]) -> Result<()>;
}
```

Each row defines a private `Option<Arc<dyn Trait>>` slot and two consuming
builders, `with_<slot>(self, component: impl Trait) -> Self` and
`without_<slot>(self) -> Self`. The inherent execution method takes `&self`
and the same arguments and return type as its component method.

| Slot | Trait | Execution method | Official component |
| --- | --- | --- | --- |
| `sha1` | `Hash<20>` | `sha1` | `Sha1` |
| `sha256` | `Hash<32>` | `sha256` | `Sha256` |
| `hmac_sha1` | `Hmac<20>` | `hmac_sha1` | `HmacSha1` |
| `hmac_sha256` | `Hmac<32>` | `hmac_sha256` | `HmacSha256` |
| `hmac_sha512` | `Hmac<64>` | `hmac_sha512` | `HmacSha512` |
| `rsa_pkcs1v15_sha256` | `RsaSign` | `rsa_pkcs1v15_sha256_sign` | `RsaPkcs1v15Sha256` |
| `rsa_pss_sha256` | `RsaSign` | `rsa_pss_sha256_sign` | `RsaPssSha256` |
| `ecdsa_p256_sha256` | `EcdsaP256Sign` | `ecdsa_p256_sha256_sign` | `EcdsaP256Sha256` |
| `aes_gcm` | `AesGcmEncrypt` | `aes_gcm_encrypt` | `AesGcm` |
| `random` | `SecureRandom` | `fill_random` | `Random` |

`CryptoProvider::new()` and `Default::default()` leave all slots empty.
Cloning shares components. Setting or clearing a slot on a clone leaves the
original intact. `or(self, fallback: Self) -> Self` selects
`self.slot.or(fallback.slot)` independently for each slot. A slot cleared
**before** composition can be filled again. Clear it **after** composition
to enforce an exclusion. Selection happens once, before execution.
Errors from a selected component propagate directly.

Output width alone cannot identify an algorithm. Bind each component to the
correct slot, particularly for the two RSA schemes.

### Operation Semantics

- `sha1` and `sha256` return the digest as a fixed-width byte array.
- `hmac_sha1`, `hmac_sha256`, and `hmac_sha512` return the MAC as a fixed-width
  byte array. HMAC accepts keys of any length, including empty and
  longer-than-block keys.
- `rsa_pkcs1v15_sha256_sign` implements RSASSA-PKCS1-v1_5 with SHA-256. The key
  is an unencrypted PKCS#8 (`PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`) PEM
  document. The result is the big-endian signature with the modulus width.
- `rsa_pss_sha256_sign` implements PS256 using RSASSA-PSS with SHA-256,
  MGF1 with SHA-256, and a fresh 32-byte salt. It accepts the same PEM
  encodings with a modulus of at least 2048 bits and returns a big-endian
  signature with the modulus width. [RFC 7518 §3.5](https://www.rfc-editor.org/rfc/rfc7518#section-3.5)
- `ecdsa_p256_sha256_sign` implements ECDSA over NIST P-256 with SHA-256. The
  scalar is the big-endian 32-byte private key in `1 <= d < n`. The result is an
  ASN.1 DER signature.
- `aes_gcm_encrypt` implements AES-128-GCM for a 16-byte key and AES-256-GCM for
  a 32-byte key. The caller supplies a unique 12-byte nonce for each encryption
  with the same key. AAD is authenticated and not encrypted. The result is `ciphertext || 16-byte authentication tag`.
- `fill_random` fills the complete destination with bytes from a
  cryptographically secure random source.

Implementations must allow concurrent calls and must not share mutable
per-call state between invocations. A provider may keep immutable configuration,
but it must not be required to serialize signing operations for correctness.

## Context resolution and registration

```rust
impl Context {
    pub fn with_crypto(self, provider: CryptoProvider) -> Self;
    pub fn crypto_provider(&self) -> Result<&CryptoProvider>;
}

impl CryptoProvider {
    pub fn install_default(self) -> std::result::Result<(), Self>;
    pub fn get_default() -> Option<&'static CryptoProvider>;
}
```

A context with an explicit binding always uses that complete provider.
Unbound contexts consult `CryptoProvider::get_default()` at the point
of use, including contexts created before registration. Missing operations
on an explicit binding never consult the global registration.

`provider.install_default()` is the sole registration API. The first successful
call sets a process-wide `OnceLock<CryptoProvider>`. Later attempts return the
rejected value in `Err` and preserve the installed provider. Reads never freeze
an empty registration. Libraries and middleware such as OpenDAL should bind
a provider locally and leave installation to the application.

With `default-crypto`, the facade re-exports the backend as `reqsign::rustcrypto`.
`reqsign::default_context()` checks the registration at construction. If
empty, it binds RustCrypto locally. That binding survives later installation.
If already populated, the context stays unbound and uses the global provider.
Without `default-crypto`, the facade leaves cryptography unbound. No helper
installs anything globally.

```rust
use reqsign::{default_context, rustcrypto};

rustcrypto::default_provider().install_default()
    .map_err(|_| "a CryptoProvider is already installed")?;
let ctx = default_context();
```

## Failure Semantics

| Condition | Error kind | Retryable |
| --- | --- | --- |
| No provider resolvable through the context | `ConfigInvalid` | no |
| Installed provider does not support the operation | `ConfigInvalid` | no |
| A backend feature for the operation is disabled | `ConfigInvalid` | no |
| Provider policy excludes the operation | `ConfigInvalid` | no |
| Unencrypted-key material is malformed, not RSA, out of range, or has an invalid AES key length | `CredentialInvalid` | no |
| Backend, FFI, allocator, or random-source failure | `Unexpected` | no |

Core identifies the missing operation. Only the caller knows which backend
or feature should supply it. `CredentialInvalid` identifies key material supplied by the
caller or loaded from a credential source.

Reqsign must not panic when no provider resolves, an operation is unsupported,
or key material is malformed. Backends must use their fallible APIs rather than
unwrap backend errors.

## Core Helpers

Pure encoding helpers in `reqsign_core::hash` need no provider.

```rust
pub fn base64_encode(content: &[u8]) -> String;
pub fn base64_decode(content: &str) -> Result<Vec<u8>>;
```

For raw bytes, call `provider.sha1(input)?`, `provider.sha256(input)?`,
`provider.hmac_sha1(key, input)?`, or `provider.hmac_sha256(key, input)?`.
The encoded digest and MAC helpers take the provider explicitly.

```rust
pub fn hex_sha1(provider: &CryptoProvider, content: &[u8]) -> Result<String>;
pub fn hex_sha256(provider: &CryptoProvider, content: &[u8]) -> Result<String>;
pub fn hex_hmac_sha1(provider: &CryptoProvider, key: &[u8], content: &[u8]) -> Result<String>;
pub fn hex_hmac_sha256(provider: &CryptoProvider, key: &[u8], content: &[u8]) -> Result<String>;
pub fn base64_hmac_sha1(provider: &CryptoProvider, key: &[u8], content: &[u8]) -> Result<String>;
pub fn base64_hmac_sha256(provider: &CryptoProvider, key: &[u8], content: &[u8]) -> Result<String>;
```

Callers with a `Context` pass `ctx.crypto_provider()?`. These helpers never
perform a context or global lookup themselves, so they cannot silently bypass
the caller's selected provider.

`reqsign-core` has no JWT module or `jwt` feature. Azure and Google own their
compact JWS headers and claims and use the resolved provider to sign. Azure
client-certificate authentication defaults to PS256 with `x5t#S256` and uses
`CryptoProvider::rsa_pss_sha256_sign`. A custom provider must implement this
operation to use the default assertion. `with_legacy_rs256()` selects the
RS256 assertion with `x5t` explicitly and uses
`CryptoProvider::rsa_pkcs1v15_sha256_sign`, which Google service-account
exchanges also use.

Standalone public crypto entry points follow the same rule. For example,
Azure Storage's `ServiceSharedAccessSignature::token` takes
`&CryptoProvider`. Callers resolve it from their context.

## Official backends

Each backend exports `default_provider() -> CryptoProvider` and individual
components. A minimal provider can select just the required slots.

```rust
use reqsign_core::crypto::CryptoProvider;
use reqsign_crypto_rustcrypto::{HmacSha1, Sha1};

let provider = CryptoProvider::new().with_sha1(Sha1).with_hmac_sha1(HmacSha1);
```

### RustCrypto and facade features

`reqsign-crypto-rustcrypto` always includes SHA-1, SHA-256, HMAC-SHA-1 and
HMAC-SHA-256. Its default feature set is empty. Unavailable components leave
empty slots for composition. Select algorithms directly on the backend.
The facade maps its service features to those algorithms.

| Backend feature | Facade features with `default-crypto` |
| --- | --- |
| `p256` | `aws-v4a` |
| `rsa` | `azure`, `google`, `http-message-signatures`, `oracle` |
| `hmac-sha512` | `openstack` |
| `aes-gcm` | — |
| `wasm-js` | — |

Facade mappings are weak. Enabling a service alone leaves the backend out of
the dependency graph. The facade exposes no algorithm features. Its `full`
feature includes all services. To enable every RustCrypto algorithm directly,
select `hmac-sha512`, `rsa`, `p256` and `aes-gcm`.

### Randomness and WASM

Native and WASI builds always provide `Random` through `getrandom`, even
with no features. On `wasm32-unknown-unknown`, `wasm-js` alone
enables `Random` and fills the provider's random slot using
`globalThis.crypto.getRandomValues` through `js-sys` and `wasm-bindgen`.
Empty destinations require no host access. Requests larger than 65,536 bytes
are split to respect the Web Crypto quota. Temporary arrays are cleared after
each call, including when the function throws. Missing Web Crypto or an
exception returns `Unexpected`. Discard the destination on error because
earlier chunks may have succeeded.

Without this opt-in on bare WASM, the default provider leaves the
random and both RSA slots empty even when `rsa` is compiled. The backend's
normal dependencies then exclude `getrandom`, `js-sys` and `wasm-bindgen`.
A host can supply its own CSPRNG without enabling JavaScript.

```rust
use reqsign_core::crypto::{CryptoProvider, SecureRandom};

// Enable the RustCrypto rsa feature for both RSA schemes.
fn from_host(source: impl SecureRandom) -> CryptoProvider {
    reqsign_crypto_rustcrypto::provider_with_random(source)
}
```

`provider_with_random(random: impl SecureRandom) -> CryptoProvider` shares a
single source internally between `fill_random` and the enabled
RSA signers. RustCrypto uses fallible randomized signing for blinding in both
schemes and for fresh PSS salt. To select just one signer, pass
`RsaPssSha256::new(source)` or `RsaPkcs1v15Sha256::new(source)` to its setter.
Both constructors accept `impl SecureRandom`, including a shared `Arc<T>`.
Changing the random slot later affects only `fill_random`. Each RSA signer
owns its randomness. Native backends use their internal CSPRNGs.

### Native backends

`reqsign-crypto-aws-lc-rs` and `reqsign-crypto-boring` fill all ten slots.
AWS-LC accepts 2048–8192-bit RSA keys. Both crates support an optional
`fips` build and require native toolchains. Their manifests are excluded from
the root workspace and listed explicitly in the release plan. When composing
backends, assess the policy of each chosen operation separately.

## Service boundaries

Upyun alone privately derives the HMAC key as lowercase hex MD5 of the
operator password per RFC 1321. It zeroizes working buffers, digest and hex
key. This legacy step runs outside the selected backend even in FIPS builds.
Deployments that prohibit MD5 must exclude Upyun. Only HMAC-SHA-1 is required
from the provider. The caller supplies any body `Content-MD5`.

Client-side Google Credential Access Boundary generation requires
`reqsign-google/credential-access-boundary-client-side`, AES-GCM and
`fill_random` for the nonce, and an HTTP adapter for STS. On native targets
enable RustCrypto's `aes-gcm` feature. The facade's `google`
feature covers local RSA signing and server-side CAB.

No crate outside `crypto/*` may declare a direct dependency on a raw
cryptographic implementation crate such as `sha1`, `sha2`, `hmac`, `rsa`,
`p256`, `aes-gcm`, `md-5`, `getrandom`, `boring`, `openssl`, `ring`, or
`aws-lc-rs`.
This applies to `[dependencies]`, `[dev-dependencies]`, and
`[build-dependencies]`, including target-specific tables, renamed packages, and
`[workspace.dependencies]` entries in any repo-local workspace. Provider crates
such as `reqsign-crypto-rustcrypto` remain permitted as dependencies and
dev-dependencies. Encoding (`base64`, `hex`), PEM parsing (`pem`), secret
zeroization (`zeroize`), and interoperability reference harnesses such as
`aws-sigv4` remain ordinary dependencies where needed. Each crate under
`crypto/*` depends only on `reqsign-core` within this repository, including
its test dependencies. Service tests own protocol-level signing examples.

A direct credential provider propagates its own error. A
`ProvideCredentialChain` continues discovery after a source fails and can
return `Ok(None)` when exhausted. In that case `Signer::sign` reports
`CredentialInvalid` because no signing credential was loaded.

## Migration from the 4.x contract

1. Replace backend provider constructors with the backend's `default_provider()`.
   The facade exposes `reqsign::rustcrypto::default_provider()`.
2. Replace monolithic trait implementations with the relevant component traits.
   Pass a concrete provider into `Context::with_crypto` and borrow
   `&CryptoProvider` in helpers. Share individual components through `Arc`.
3. Move application registration to `provider.install_default()`. Remove
   backend-specific registration calls. Read the registration with
   `CryptoProvider::get_default()`.
4. Call the provider directly for raw digests and MACs. Keep using
   `reqsign_core::hash` for encoded output.
5. Replace RustCrypto service features with the algorithms in the table above.
   Replace `all` with the features you need, including `hmac-sha512` for
   HMAC-SHA-512. Native and WASI targets provide secure randomness without
   a feature. On bare WASM, opt into `wasm-js` or supply a host CSPRNG.

### Upyun migration

Released `reqsign-upyun` [1.0.0](https://github.com/apache/reqsign/blob/v0.21.0/services/upyun/src/sign_request.rs#L163-L165)
and [1.0.1](https://github.com/apache/reqsign/blob/v0.22.0/services/upyun/src/sign_request.rs#L163-L165)
require both MD5 and HMAC-SHA-1 from the provider. RustCrypto 1.x includes
both unconditionally. With a direct dependency on `reqsign-crypto-rustcrypto`
2.x, enable `upyun` or `md5`. Without MD5, signing returns `ConfigInvalid`.
The `reqsign` 0.22.0 facade enables MD5 automatically with `default-crypto`
and either `upyun` or `full`.

Once the signer derives its key locally, it needs only HMAC-SHA-1 from the
provider. The core 4.x compatibility change retains the MD5 method and flags.
When moving to the 5.0 contract, remove custom provider MD5 implementations
and drop `md5` and `upyun` from the RustCrypto dependency. Keep `upyun` on the
facade to select the service. Callers still supply any body `Content-MD5`.

## Verification

Core tests exercise registration, explicit precedence, composition, removal
and component errors. Backend tests verify published vectors, PEM formats,
signature interoperability and random-source failures. AWS-LC and BoringSSL
each check SHA and HMAC vectors, OpenSSL RS256 signatures and NIST AES-GCM
vectors. The `rsa` and `p256` crates independently verify PS256 and ECDSA.
WASM tests run Upyun and RSA with both injected and JavaScript randomness.
The feature and dependency scripts check the manifest boundary and build a
downstream probe for each facade service in isolation.
