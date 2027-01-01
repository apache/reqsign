# reqsign-baidu-netdisk

Baidu Netdisk Open Platform access-token credentials and request signing for
Reqsign.

Baidu Netdisk's xpan APIs authenticate requests with an `access_token` query
parameter. Supply a static access token or let the provider obtain one by
exchanging a refresh token.

## Usage

```rust,no_run
use reqsign_core::{Context, Result, Signer};
use reqsign_baidu_netdisk::{RequestSigner, StaticCredentialProvider};

# async fn example() -> Result<()> {
let signer = Signer::new(
    Context::new(),
    StaticCredentialProvider::new("baidu-netdisk-access-token"),
    RequestSigner,
);

let mut req = http::Request::get(
    "https://pan.baidu.com/rest/2.0/xpan/file?method=list&dir=%2Fapps%2FMyApp",
)
.body(())
.unwrap()
.into_parts()
.0;

signer.sign(&mut req, None).await?;
# Ok(())
# }
```

The resulting request URI contains
`...&access_token=<form-encoded-token>`. The token is a secret; treat signed
URLs and any logs that include the URI as secret-bearing material.

## Credentials

Supply an access token with `StaticCredentialProvider::new(token)`. If you know
its absolute expiration, add `.with_expires_at(expires_at)`. Reloading a static
token does not renew it.

For application-managed renewal, call `exchange_refresh_token` and save the
replacement before using the access credential. For automatic renewal, give
`RefreshCredentialProvider` a callback that saves each replacement.
See the [Baidu Netdisk refresh example](https://reqsign.apache.org/docs/providers/baidu-netdisk/#credentials).

## Request ownership

The caller owns the API host, method, path, other query parameters, headers
(including `User-Agent`), and body. Signing removes any existing `access_token`
query parameter and appends one encoded parameter. Existing percent escapes,
parameter order, duplicate keys, empty values, empty segments, literal `+`
characters, and all headers are preserved. This makes re-signing safe without
leaving stale authentication parameters.

Query authentication has no separate presign lifetime here, so signing rejects
`expires_in`. Do not forward a signed request to an unrelated host.

`Debug` output for credentials and providers never contains the
token. On `wasm32-unknown-unknown`, signing with a static token without an expiry
needs no clock. Refreshing and signing with an expiring credential use the host
clock.

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
