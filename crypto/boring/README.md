# reqsign-crypto-boring

BoringSSL [`CryptoProvider`][contract] for Reqsign.

The provider implements every Reqsign crypto operation with BoringSSL's safe,
one-shot APIs. The only Reqsign dependency is `reqsign-core`, including for
tests. Run `cargo test --manifest-path crypto/boring/Cargo.toml` from
the repository root to check vectors and signature interoperability.

This crate is native-only and excluded from the Reqsign workspace, so the main
workspace stays pure Rust. Building it requires a C/C++ compiler and CMake.

## Quick Start

This example uses the core 5.0 development API. For core 4.x, use
`BoringCryptoProvider::new()` from the released 1.x backend.

Bind the provider to one context:

```rust
use reqsign_core::Context;
use reqsign_crypto_boring::default_provider;

let ctx = Context::new().with_crypto(default_provider());
```

Or install it process-wide:

```rust
use reqsign_crypto_boring::default_provider;

if default_provider().install_default().is_err() {
    eprintln!("a process-wide crypto provider is already installed");
}
```

Enable the `fips` feature to forward to BoringSSL's FIPS build.

See [CryptoProvider][contract] for the provider contract, resolution order, and
error semantics.

[contract]: https://github.com/apache/reqsign/blob/main/docs/crypto-provider.md

## License

Licensed under the Apache License, Version 2.0.
