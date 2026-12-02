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

Use `StaticCredentialProvider` for an access token obtained by the caller.
For automatic renewal, supply the application's AppKey, SecretKey and a
refresh token from Baidu's authorization flow.

```rust
use reqsign_baidu_netdisk::{RefreshCredentialProvider, RequestSigner};
use reqsign_core::Signer;

// ctx is a Context with an HttpSend transport.
let provider = RefreshCredentialProvider::new(client_id, client_secret, refresh_token)?;
let signer = Signer::new(ctx, provider, RequestSigner);
```

The first request exchanges the refresh token. Subsequent requests reuse the
cached access token until it is within two minutes of expiration. Provider
clones serialize exchanges and share the latest refresh token in memory.
Keep one provider per grant. After rotation, restarting with the original
token requires a new authorization. Applications that persist grants across
restarts can manage the exchange themselves and supply a static access token.

The [Baidu Netdisk refresh endpoint](https://github.com/baidu-netdisk/mcp/blob/main/src/baidu-netdisk/openapi_client/api/auth_api.py#L235-L289) carries secrets in its query string. Use an HTTP
transport that keeps request URIs private and does not replay the exchange.
If the exchange is cancelled or no replacement token can be recovered,
obtain a new grant.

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
token. On `wasm32-unknown-unknown`, signing with a static token needs no clock.
Refreshing and signing with an expiring credential use the host clock.

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
