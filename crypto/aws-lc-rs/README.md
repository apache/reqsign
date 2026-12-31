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

# reqsign-crypto-aws-lc-rs

AWS-LC [`CryptoProvider`][provider] for Apache Reqsign.

This provider supports SHA-1, SHA-256, HMAC-SHA-1/256/512, RS256, PS256,
ECDSA P-256 with SHA-256, AES-128/256-GCM, and secure random generation.
AWS-LC accepts unencrypted PKCS#8 or PKCS#1 PEM keys with 2048–8192-bit
RSA moduli. The only Reqsign dependency is `reqsign-core`, including for
tests. Run `cargo test --manifest-path crypto/aws-lc-rs/Cargo.toml` from
the repository root to check vectors and signature interoperability.

## Quick start

```toml
[dependencies]
reqsign-core = "4"
reqsign-crypto-aws-lc-rs = "1"
```

Bind the provider to a context:

```rust
use reqsign_core::Context;
use reqsign_crypto_aws_lc_rs::default_provider;

let ctx = Context::new().with_crypto(default_provider());
```

Applications can also install a process-wide provider at startup:

```rust
use reqsign_crypto_aws_lc_rs::default_provider;

if default_provider().install_default().is_err() {
    eprintln!("a process-wide crypto provider is already installed");
}
```

See the [provider contract][contract] for resolution order and error semantics.

## Building

This native crate builds outside the main Reqsign workspace. AWS-LC requires
a C toolchain. Additional tools such as CMake, Go, or NASM depend on the
platform and build configuration. The optional `fips` feature forwards to
`aws-lc-rs/fips`. See the [AWS-LC Rust documentation][aws-lc] for build
requirements and FIPS guidance.

[provider]: https://docs.rs/reqsign-core/latest/reqsign_core/crypto/struct.CryptoProvider.html
[contract]: https://github.com/apache/reqsign/blob/main/docs/crypto-provider.md
[aws-lc]: https://docs.rs/aws-lc-rs/latest/aws_lc_rs/

## License

Licensed under the Apache License, Version 2.0.
