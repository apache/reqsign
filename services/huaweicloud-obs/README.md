# reqsign-huaweicloud-obs

Huawei Cloud Object Storage Service signing implementation for reqsign.

The default credential provider reads `HUAWEI_CLOUD_ACCESS_KEY_ID` and
`HUAWEI_CLOUD_SECRET_ACCESS_KEY`, with an optional
`HUAWEI_CLOUD_SECURITY_TOKEN`. If either key is missing, the provider tries the
OBS SDK variables `OBS_ACCESS_KEY_ID` and `OBS_SECRET_ACCESS_KEY`, with an
optional `OBS_SECURITY_TOKEN`. It trims these SDK values, ignores blank values,
and never combines keys or tokens from different sets.

## Changelog: credential expiry

`Credential` now has an absolute `expires_at: Option<Timestamp>` field.
`Credential::new` keeps its original three-argument, no-expiry behavior; use
`Credential::with_expires_at` when the expiration is known. The added public
field means existing struct-literal construction no longer compiles, so
struct-literal callers must switch to `Credential::new` (and
`with_expires_at` where needed).

`AgencyGrant` and `AgencyGranter` issue Huawei Cloud IAM agency temporary
credentials through `Granter<Credential>`. The result carries the exact IAM
`expires_at` and can be passed directly to `RequestSigner`. Known-expiry
credentials are rejected by header signing or presigning when they do not cover
the requested operation deadline.

> Signing needs a `CryptoProvider` resolved through the `Context`: bind one with
> `Context::with_crypto`, install a process-wide default, or use a facade
> `default_context()` (which binds RustCrypto when the global slot is empty). A
> bare `Context::new()` starts unbound. See
> [CryptoProvider](https://github.com/apache/reqsign/blob/main/docs/crypto-provider.md).

## Quick Start

The examples use `default_provider()` from this checkout. With core 4.x and
RustCrypto 2.x, import `RustCryptoProvider` and call `RustCryptoProvider::new()`.

```rust,no_run
use reqsign_crypto_rustcrypto::default_provider;
use reqsign_core::{Context, OsEnv, Signer};
use reqsign_huaweicloud_obs::{DefaultCredentialProvider, RequestSigner};

let context = Context::new().with_crypto(default_provider()).with_env(OsEnv);
let signer = Signer::new(
    context,
    DefaultCredentialProvider::new(),
    RequestSigner::new("bucket"),
);
```

Use `StaticCredentialProvider` for credentials supplied directly by an
application, or `DefaultCredentialProvider::builder()` to replace or remove
the environment credential slot.

## Examples

- [Credential-chain logging](examples/chain_logging.rs)
- [Custom credential chain](examples/custom_chain.rs)

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
