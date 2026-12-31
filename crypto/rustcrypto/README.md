# reqsign-crypto-rustcrypto

Pure Rust [`CryptoProvider`][provider] for Reqsign, built on the RustCrypto
crates.

This backend always provides SHA-1, SHA-256, and HMAC-SHA-1/256/512. The default
build enables no optional features. Choose a service preset or an algorithm
feature to add operations. Presets do not pull in service crates.

| Service preset | Algorithm feature | Enables |
| --- | --- | --- |
| `aws-v4a` | `p256` | ECDSA P-256 signing |
| `azure`, `google`, `http-message-signatures`, `oracle` | `rsa` | RSA PKCS#1 v1.5 and RSA-PSS signing on native targets |
| — | `aes-gcm` | AES-128/256-GCM and secure random generation on native targets |

Enable `all` for every optional algorithm. Client-side Google Credential Access
Boundary generation requires `aes-gcm`.

An operation whose feature is disabled returns `ConfigInvalid` and names the
missing feature. On `wasm32-unknown-unknown`, RSA, AES-GCM, and secure random
generation remain unavailable even when their feature is enabled; they return
`ConfigInvalid` with a target-specific message.

## Quick Start

AWS SigV4 and the Upyun signer in this tree need no optional features.
This backend has no `upyun` or `md5` feature.

**Released core 4.x example**

The released `reqsign-upyun` 1.0.0 and 1.0.1 signers also need provider MD5.
With core 4.x and RustCrypto 2.x, enable `upyun` for those releases and
`aws-v4a` for AWS SigV4a.

```toml
[dependencies]
reqsign-core = "4"
reqsign-crypto-rustcrypto = { version = "2", features = ["aws-v4a", "upyun"] }
```

Bind the provider to a context.

```rust
use reqsign_core::Context;
use reqsign_crypto_rustcrypto::RustCryptoProvider;

let ctx = Context::new().with_crypto(RustCryptoProvider::new());
```

Applications can also install it process-wide before constructing contexts.

```rust
use reqsign_crypto_rustcrypto::RustCryptoProvider;

if RustCryptoProvider::install_default().is_err() {
    eprintln!("a process-wide crypto provider is already installed");
}
```

The facade's `default_context()` binds this provider when the `default-crypto`
feature is enabled and no process-wide provider is installed. In that build,
facade service features select the same algorithms as the presets above.
The facade's `full` feature includes every service and leaves `aes-gcm`
disabled. A service feature alone does not pull this backend.

See [CryptoProvider][contract] for the provider contract, resolution order, and
error semantics.

[provider]: https://docs.rs/reqsign-core/latest/reqsign_core/crypto/trait.CryptoProvider.html
[contract]: https://github.com/apache/reqsign/blob/main/docs/crypto-provider.md

## License

Licensed under the Apache License, Version 2.0.
