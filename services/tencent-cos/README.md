# reqsign-tencent-cos

Tencent Cloud Object Storage request signing implementation for reqsign.

The default credential provider checks Tencent Cloud environment variables and
then web identity configuration. It supports both header authentication and
presigned query authentication.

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
use reqsign_tencent_cos::{DefaultCredentialProvider, RequestSigner};

let context = Context::new().with_crypto(default_provider()).with_env(OsEnv);
let signer = Signer::new(
    context,
    DefaultCredentialProvider::new(),
    RequestSigner::new(),
);
```

`signer.sign(&mut request, None)` signs headers for 3600 seconds by default.
For short-lived credentials, set a shorter lifetime in whole seconds with
`RequestSigner::with_header_signature_lifetime`. The credential must outlive
that interval. Passing `Some(expires_in)` still signs the query using the
supplied duration.

To retry a header-authenticated request, sign it again with the current
credentials. The signer removes the previous COS authentication headers
before computing the new signature. For a previously presigned request,
start from the unsigned URI instead.

Environment credentials use `TENCENTCLOUD_SECRET_ID` and
`TENCENTCLOUD_SECRET_KEY`, with an optional token in
`TENCENTCLOUD_TOKEN` or `TENCENTCLOUD_SECURITY_TOKEN`. TKE aliases are also
supported.

Web identity credentials use `TENCENTCLOUD_ROLE_ARN`, `TENCENTCLOUD_PROVIDER_ID`,
`TENCENTCLOUD_REGION`, and a file holding an OIDC token referenced by
`TENCENTCLOUD_WEB_IDENTITY_TOKEN_FILE`. The provider exchanges that token at
`sts.tencentcloudapi.com` for temporary credentials and returns no credential
until all four values are configured.

On TKE, the corresponding variables are `TKE_ROLE_ARN`, `TKE_PROVIDER_ID`,
`TKE_REGION`, and `TKE_WEB_IDENTITY_TOKEN_FILE`. Set `TENCENTCLOUD_ROLE_SESSION_NAME`
or `TKE_ROLE_SESSION_NAME` to override the default session name (`reqsign`).
`TENCENTCLOUD_*` takes precedence over `TKE_*`. The older `TKE_IDENTITY_TOKEN_FILE`
and `*_ROLE_SESSSION_NAME` spellings remain supported as fallbacks.

See [tests/README.md](./tests/README.md) for the live web identity test setup and
its CI trust boundary.

## Examples

- [Credential-chain logging](examples/tencent_chain_logging.rs)

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
