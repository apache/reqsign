# reqsign-openstack-keystone

OpenStack Keystone authentication implementation for reqsign.

The crate authenticates against the Keystone v3 identity API with password
credentials or accepts a pre-issued token, signs OpenStack service requests with
the resulting token, and keeps the service catalog that Keystone returns for a
scoped token. The catalog lets callers resolve the endpoint of a service, such
as Swift, without another request.

## Credential Sources

The default chain uses the environment provider. A non-empty `OS_AUTH_TOKEN` is
used directly as a pre-issued `X-Auth-Token` and takes priority over password
authentication; it makes no Keystone request. When it is set, `OS_AUTH_URL`,
`OS_USERNAME`, and `OS_PASSWORD` are not required. An empty `OS_AUTH_TOKEN` is
ignored, so password authentication still works.

Without `OS_AUTH_TOKEN`, the default chain reads `OS_AUTH_URL`, `OS_USERNAME`,
and `OS_PASSWORD`, plus the optional `OS_USER_DOMAIN_NAME`, `OS_USER_DOMAIN_ID`,
`OS_PROJECT_NAME`, `OS_PROJECT_DOMAIN_NAME`, and `OS_PROJECT_DOMAIN_ID`.
A non-empty domain ID takes precedence over its corresponding name. Without an
explicit project domain, the project inherits the selected user domain; without
a user domain, the name defaults to `Default`. Empty domain IDs are ignored.
Explicit providers expose the same choices through `with_user_domain_id` and
`with_project_domain_id`, alongside the existing name setters.

A pre-issued token has no service catalog. When `OS_STORAGE_URL` is also set,
the provider exposes it as the public `object-store` endpoint; otherwise the
service endpoint remains caller configuration, as it does for the OpenDAL Swift
backend. Use `DefaultCredentialProvider::builder().no_env()` to remove both
environment sources together.

For explicit configuration, use `KeystoneCredentialProvider` with password
credentials, or `StaticCredentialProvider` with a pre-issued token and optional
catalog metadata. Install either with `Signer::new`, or prepend it to the default
chain with `DefaultCredentialProvider::push_front` so it takes priority over the
environment. `Credential::endpoint_in_region` resolves a service endpoint from
the returned catalog.

```rust,no_run
use reqsign_core::{Context, Result, Signer};
use reqsign_openstack_keystone::{RequestSigner, StaticCredentialProvider};

# async fn main() -> Result<()> {
let signer = Signer::new(
    Context::new(),
    StaticCredentialProvider::new("pre-issued-token"),
    RequestSigner,
);
# Ok(())
# }
```

## Quick Start

```rust,no_run
use reqsign_core::{Context, OsEnv, Result, Signer};
use reqsign_file_read_tokio::TokioFileRead;
use reqsign_http_send_reqwest::ReqwestHttpSend;
use reqsign_openstack_keystone::{DefaultCredentialProvider, RequestSigner};

# async fn main() -> Result<()> {
let context = Context::new()
    .with_file_read(TokioFileRead)
    .with_http_send(ReqwestHttpSend::default())
    .with_env(OsEnv);

let signer = Signer::new(
    context,
    DefaultCredentialProvider::new(),
    RequestSigner,
);

let mut req = http::Request::get("https://swift.example.com/v1/AUTH_test/container/object")
    .body(())
    .unwrap()
    .into_parts()
    .0;

signer.sign(&mut req, None).await?;
# Ok(())
# }
```

The default chain reads `OS_AUTH_TOKEN` first, or `OS_AUTH_URL`, `OS_USERNAME`,
and `OS_PASSWORD` for password authentication, plus the optional
domain and project settings described in [Credential Sources](#credential-sources). Use
`KeystoneCredentialProvider` or `StaticCredentialProvider` directly with
`Signer`, or prepend one with `DefaultCredentialProvider::push_front`, for
explicit credentials. `Credential::endpoint_in_region` looks up a service
endpoint from the returned catalog.

## Swift TempURL

The example uses `default_provider()` from this checkout. With core 4.x and
RustCrypto 2.x, import `RustCryptoProvider` and call `RustCryptoProvider::new()`.

Ordinary Swift requests are signed with the Keystone `X-Auth-Token`. TempURL
presigning is a separate path: it uses the account or container key configured
through `X-Account-Meta-Temp-URL-Key` or `X-Container-Meta-Temp-URL-Key`, never
the identity token.

```rust,no_run
use std::time::Duration;

use reqsign_core::{Context, Result};
use reqsign_crypto_rustcrypto::default_provider;
use reqsign_openstack_keystone::{TempUrlHashAlgorithm, TempUrlSigner};

# fn main() -> Result<()> {
let ctx = Context::new().with_crypto(default_provider());
let signer = TempUrlSigner::new("account-tempurl-key")
    .with_algorithm(TempUrlHashAlgorithm::Sha256);
let uri = "https://swift.example.com/v1/AUTH_test/container/object"
    .parse()
    .unwrap();
let presigned = signer.presign(
    &ctx,
    &http::Method::GET,
    &uri,
    Duration::from_secs(3600),
)?;
# let _ = presigned;
# Ok(())
# }
```

The signature covers the HTTP method, the absolute expiration time, and the
object path after decoding its percent escapes once, matching the path Swift
reconstructs from the decoded request. The outgoing URI keeps the caller's
encoded path and query bytes and order. Existing non-auth query parameters are
preserved, and a pre-existing TempURL authentication parameter is rejected even
when its name is percent-encoded. No prefix-based or IP-restricted options are
provided.

Use `presign_until` when the caller already has an absolute expiration in Unix
seconds. It uses the same decimal value in the HMAC input and
`temp_url_expires` across the full `u64` range, without reading the clock. The
relative `presign` adds the whole seconds of the duration to the current whole
Unix seconds and returns `RequestInvalid` if the duration or sum exceeds the
`i64` range.

### Compatibility

Acceptance of extreme expirations depends on the Swift deployment and HTTP
method. With native Swift 2.39.0.dev127 and SHA-512 at `u64::MAX`, a PUT
returned HTTP 201 and a subsequent read returned the full payload. GET and
HEAD signed for the same expiration returned HTTP 500. DELETE was untested.

The signer always emits algorithm-tagged Base64 (`sha1:`, `sha256:`, or
`sha512:` followed by a standard Base64 digest), which current Swift middleware
accepts. The selected algorithm must be present in the deployment's
`tempurl.allowed_digests`; otherwise Swift rejects the URL. Current middleware
defaults to all three, with SHA-1 deprecated, and deployments may restrict the
list. A capability that exposes `tempurl` without `allowed_digests` belongs to
the legacy raw-hex-only boundary, such as Swift 2.16, and is not supported even
when SHA-1 is selected. SHA-512 requires a `CryptoProvider` that implements
`hmac_sha512`. RustCrypto 2.x includes it unconditionally. In this checkout,
enable RustCrypto’s `hmac-sha512` feature or the
facade’s `openstack` feature with `default-crypto`.

Swift's TempURL middleware rebuilds the downstream query string from its
recognized TempURL fields and removes or filters incoming headers according to
the deployment configuration. This client preserves the caller's outgoing
query and headers, but arbitrary query components or headers are not guaranteed
to reach the storage service through a TempURL. See the
[OpenStack TempURL middleware documentation](https://docs.openstack.org/swift/latest/api/temporary_url_middleware.html).

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
