# reqsign-crypto-rustcrypto

Pure Rust [`CryptoProvider`][contract] for Reqsign, built on the RustCrypto
crates.

Use `default_provider()` to build the configured set of signing operations.
The base set includes SHA-1, SHA-256, HMAC-SHA-1 and HMAC-SHA-256.
Native and WASI targets always provide system randomness through `getrandom`.
Unavailable operations remain empty for composition with other providers.

| Feature | Adds |
| --- | --- |
| `p256` | ECDSA P-256 with SHA-256 |
| `rsa` | RS256 and PS256 |
| `hmac-sha512` | HMAC-SHA-512 |
| `aes-gcm` | AES-128/256-GCM |
| `wasm-js` | Web Crypto randomness on `wasm32-unknown-unknown` |

On `wasm32-unknown-unknown`, the default provider leaves RSA and random slots
empty unless you enable `wasm-js`. With
`rsa`, `provider_with_random(random: impl SecureRandom)` supplies both RSA
signers and the random slot with the host's CSPRNG. Later calls to
`with_random` only replace the random slot. To build a single signer, use
`RsaPkcs1v15Sha256::new(random)` or `RsaPssSha256::new(random)`.

On `wasm32-unknown-unknown`, `wasm-js` calls
`globalThis.crypto.getRandomValues` directly. It splits requests into chunks
of at most 65,536 bytes. A missing Web Crypto API or a JavaScript exception
returns `Unexpected`. Discard the entire destination on error.

## Quick Start

This example uses the core 5.0 development API. For core 4.x, use
`RustCryptoProvider::new()` from the released 2.x backend.

```rust
use reqsign_core::{Context, crypto::CryptoProvider};
use reqsign_crypto_rustcrypto::{HmacSha1, default_provider};

let ctx = Context::new().with_crypto(default_provider());
let upyun = CryptoProvider::new().with_hmac_sha1(HmacSha1);
```

Applications can call `default_provider().install_default()` at startup and
inspect the registration with `CryptoProvider::get_default()`.
Enable `aes-gcm` for native Google client-side Credential
Access Boundary generation. The facade enables only the algorithms required
by its service features.

See [CryptoProvider][contract] for the provider contract, resolution order, and
error semantics.

[contract]: https://github.com/apache/reqsign/blob/main/docs/crypto-provider.md

## License

Licensed under the Apache License, Version 2.0.
