# reqsign-aws-v4

AWS SigV4 signing implementation for `reqsign`.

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
use reqsign_aws_v4::{DefaultCredentialProvider, EMPTY_STRING_SHA256, RequestSigner};
use reqsign_core::{Context, OsEnv, Signer};
use reqsign_file_read_tokio::TokioFileRead;
use reqsign_http_send_reqwest::ReqwestHttpSend;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let ctx = Context::new().with_crypto(default_provider())
        .with_file_read(TokioFileRead)
        .with_http_send(ReqwestHttpSend::default())
        .with_env(OsEnv);

    let signer = Signer::new(
        ctx,
        DefaultCredentialProvider::new(),
        RequestSigner::new("s3", "us-east-1"),
    );

    let mut req = http::Request::get("https://s3.amazonaws.com/mybucket/mykey")
        .header("x-amz-content-sha256", EMPTY_STRING_SHA256)
        .body(())
        .unwrap()
        .into_parts()
        .0;

    signer.sign(&mut req, None).await?;
    Ok(())
}
```

## Canonical URI

The signer defaults to `PercentEncodingMode::Single` and
`UriPathNormalizationMode::Disabled` for every service, including S3. Configure
encoding and path normalization independently to match the signing service.
The example enables both settings for a service that requires them.

```rust
use reqsign_aws_v4::{PercentEncodingMode, RequestSigner, UriPathNormalizationMode};

let signer = RequestSigner::new("execute-api", "us-east-1")
    .with_percent_encoding_mode(PercentEncodingMode::Double)
    .with_uri_path_normalization_mode(UriPathNormalizationMode::Enabled);
```

Both header signing and presigning use these settings to compute the canonical
path. Supply the final wire-ready URI. With normalization enabled, literal `.`
and `..` segments are resolved and repeated slashes are collapsed before encoding.
The outgoing URI keeps its original path and existing query bytes.

Double encodes the path without decoding its escapes. In the canonical request,
`/a%20b` becomes `/a%2520b`, a literal `@` becomes `%40`, and an existing `%40`
becomes `%2540`. Literal `/` separators are preserved. Single retains Reqsign's
per-segment decode/re-encode behavior, including normalization of escape spelling
and rejection of percent-encoded invalid UTF-8.

## Payload Signing

`RequestSigner` receives `http::request::Parts`. The caller handles the body
and chooses the canonical payload hash. Put a `PayloadHash` in the request
extensions to set it for that request. If `x-amz-content-sha256` is also
present, its value must agree with the explicit hash. Without the extension,
the signer uses the header value when present and `UNSIGNED-PAYLOAD` otherwise.

For header authentication, the default `PayloadChecksumMode::XAmzSha256` adds
a missing `x-amz-content-sha256` header using the canonical hash. Choose
`with_payload_checksum_mode(PayloadChecksumMode::NoHeader)` to skip generation.
For presigning, supply any required checksum header on the request. An existing
header is preserved and signed in either mode unless explicitly excluded.

`UNSIGNED-PAYLOAD` is an Amazon S3 payload mode. The signer uses the same
default for every service name; other AWS services define their own SigV4
payload requirements, and some require the actual payload hash. Do not assume a
non-S3 endpoint accepts `UNSIGNED-PAYLOAD`. Check the endpoint's
[SigV4 requirements] and API reference when the service requires a signed
payload.

### Signing the exact bytes

For an operation that requires a signed payload, set `x-amz-content-sha256`
before signing to the lowercase hex SHA-256 of the exact bytes that will be
transmitted. For an empty body, use `EMPTY_STRING_SHA256`, whose value is the
SHA-256 of the empty string:

```text
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Use `reqsign_core::hash::hex_sha256` for non-empty bytes. Hash after any content
encoding or compression, and do not change the payload after signing.

```rust,no_run
use reqsign_aws_v4::EMPTY_STRING_SHA256;
use reqsign_core::hash::hex_sha256;

let provider = reqsign_crypto_rustcrypto::default_provider();
let body: &[u8] = b"Hello, World!";
let payload_hash = if body.is_empty() {
    EMPTY_STRING_SHA256.to_string()
} else {
    hex_sha256(&provider, body).expect("SHA-256 must succeed")
};

let request = http::Request::put("https://s3.amazonaws.com/mybucket/hello.txt")
    .header("x-amz-content-sha256", payload_hash)
    .body(body)
    .expect("request must be valid");

let empty_request = http::Request::put("https://s3.amazonaws.com/mybucket/empty.txt")
    .header("x-amz-content-sha256", EMPTY_STRING_SHA256)
    .body(())
    .expect("request must be valid");
```

For an empty-body presign that should only require `host` in
`X-Amz-SignedHeaders`, set the digest in the request extensions. The lifetime
selects query authentication.

```rust
use std::time::Duration;
use reqsign_aws_v4::{Credential, EMPTY_STRING_SHA256, PayloadChecksumMode, PayloadHash, RequestSigner};
use reqsign_core::{Context, SignRequest};

async fn presign_identity(
    ctx: &Context,
    credential: &Credential,
) -> Result<http::Uri, Box<dyn std::error::Error>> {
    let signer = RequestSigner::new("sts", "us-east-1")
        .with_payload_checksum_mode(PayloadChecksumMode::NoHeader);
    let (mut parts, ()) = http::Request::get(
        "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
    )
    .extension(PayloadHash::new(EMPTY_STRING_SHA256)?)
    .body(())?
    .into_parts();
    signer
        .sign_request(ctx, &mut parts, Some(credential), Some(Duration::from_secs(60)))
        .await?;
    Ok(parts.uri)
}
```

Re-signing preserves any existing checksum header, including one generated by
header authentication. Start from the unsigned request to presign with the
canonical hash and only the `host` header.

### Signing S3 streaming uploads

Prepare a fresh request head with `Content-Encoding: aws-chunked`, the
operation's length headers, and `x-amz-trailer` for uploads with trailing
headers. Set `x-amz-content-sha256` to the streaming mode the body will use.
Then call `RequestSigner::sign_streaming_request` with the context, request
parts, and credential. Its `StreamingSigner` is tied to the resulting head
and exposes its seed signature through `seed_signature()`.

| `x-amz-content-sha256` | Signatures produced by `StreamingSigner` |
| --- | --- |
| `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` | Each chunk, including the final empty chunk |
| `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` | Each chunk, then the trailing headers |
| `STREAMING-UNSIGNED-PAYLOAD-TRAILER` | `None` for chunks and trailers. The request head still uses SigV4 header authentication. |

Pass each chunk's data bytes to `sign_chunk`, including `&[]` for the final
chunk. In signed trailer mode, call `sign_trailer` with the declared trailing
headers after signing that final chunk. The caller computes checksum values,
frames the `aws-chunked` body, sends the request, and prepares each retry.

### Signature hash, TLS, and S3 checksums

The SigV4 signature covers the request method, URI, signed headers, and the
declared payload hash; it does not encrypt the body. When set to a payload
digest, the hash binds the signature to those exact bytes; `UNSIGNED-PAYLOAD`
explicitly does not cover the body. The signature does not replace TLS: the HTTP
client owns transport security, and Reqsign does not verify responses or S3
checksums.

S3's upload checksum headers are a separate integrity mechanism. `RequestSigner`
does not add them to general requests; callers supply them when required or
useful. Their values and support rules differ from the SigV4 payload hash:

| Header | Value | Role |
| --- | --- | --- |
| `x-amz-content-sha256` | Lowercase hex SHA-256, or `UNSIGNED-PAYLOAD` | SigV4 payload hash |
| `x-amz-checksum-*` (for example, `x-amz-checksum-sha256`) | Base64-encoded checksum | S3 additional checksum; support varies by algorithm, operation, bucket, and transfer mode |
| `Content-MD5` | Base64 MD5 | Legacy S3 integrity header; availability depends on operation, bucket, and transfer mode |

Checksum support is not universal. For example, [`PutObject`] does not support
`Content-MD5` for directory buckets, while [`DeleteObjects`] requires
`Content-MD5` for general purpose buckets and accepts `Content-MD5` or one of
the supported `x-amz-checksum-*` headers for directory buckets. Multipart
uploads and `aws-chunked` trailing checksums have their own per-operation rules.
Use the operation's API reference and the [S3 upload integrity guide]; do not
substitute a checksum header for `x-amz-content-sha256`.

For the REST API, use the algorithm-specific `x-amz-checksum-*` header rather
than the SDK-only `x-amz-sdk-checksum-algorithm` selector.

[SigV4 requirements]: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
[S3 upload integrity guide]: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
[`PutObject`]: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
[`DeleteObjects`]: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html

## Default Credential Chain

`DefaultCredentialProvider::new()` builds the documented AWS default chain:

1. `env`
2. `profile`
3. `sso`
4. `web_identity`
5. `process`
6. `ecs`
7. `imds`

The `profile` stage resolves `source_profile` chains backed by static
credentials, SSO, or `credential_process`. A role can instead name
`Environment`, `Ec2InstanceMetadata`, or `EcsContainer` in `credential_source`.
Each STS call uses the previous hop's credential. The graph uses the configured
slots, and removing a required slot returns an error for the selected role.

Providers added with `push_front` run first. Environment credentials take
precedence over profiles selected by `AWS_PROFILE` or the default name. For an
explicitly named role chain, the provider checks the graph before choosing
credentials. An invalid graph fails even when environment credentials are
available. A valid chain with `credential_source = Environment` uses the
`env` slot as its STS source and returns the final role credentials. Other valid
chains retain the environment-first order.

A profile can set `role_arn` and `web_identity_token_file` to use the
`web_identity` slot. Web identity profile settings and role-chain process
commands use the merged config and credentials files. The web identity slot can
discover its profile even with `.no_profile()`. The role chain and the `sso` and
`process` slots are available on targets other than `wasm32`.

## S3 Express Authentication

`RequestSigner::new("s3express", region)` uses the S3 Express CreateSession
token representation by default for every request authority. Use
`with_standard_session_token()` for operations that require IAM credentials,
including `CopyObject`, `HeadBucket`, and `UploadPartCopy`. The same selection
applies to header and query authentication.

```rust
use reqsign_aws_v4::RequestSigner;

let _session_signer = RequestSigner::new("s3express", "us-west-2");
let _iam_signer = RequestSigner::new("s3express", "us-west-2")
    .with_standard_session_token();
```

## Select a Profile

Use `with_profile(...)` to select one profile for the shared profile, SSO,
process, and web identity credential sources. The explicit selection takes
precedence over `AWS_PROFILE`.

```rust,no_run
use reqsign_aws_v4::DefaultCredentialProvider;

let provider = DefaultCredentialProvider::builder()
    .with_profile("production")
    .build();
```

## Customize Slots

Use `DefaultCredentialProvider::builder()` to replace or remove individual slots.
Each slot is represented by `Option<T>` internally: `slot(provider)` enables it,
`no_slot()` removes it, and `build()` only pushes `Some(...)` slots into the
chain.

```rust,no_run
use reqsign_aws_v4::{DefaultCredentialProvider, ProfileCredentialProvider};

let provider = DefaultCredentialProvider::builder()
    .no_env()
    .profile(ProfileCredentialProvider::new().with_profile("production"))
    .no_imds()
    .build();
```

For advanced composition, use `DefaultCredentialProvider::with_chain(...)` or
prepend a higher-priority source with `DefaultCredentialProvider::push_front(...)`.

## IMDSv1 Fallback

The default IMDS provider requires IMDSv2. Instances that cannot use IMDSv2 can
opt in to an IMDSv1 fallback on the IMDS slot:

```rust,no_run
use reqsign_aws_v4::{DefaultCredentialProvider, IMDSv2CredentialProvider};

let provider = DefaultCredentialProvider::builder()
    .imds(IMDSv2CredentialProvider::new().with_imdsv1_fallback())
    .build();
```

Fallback is attempted only when the IMDSv2 token request returns HTTP 403, 404,
or 405. Transport, server, metadata, role, and credential errors are returned
and never downgraded. IMDSv2 remains the default.

## S3 Access Grants

Use `S3AccessGrantsGranter` to authorize one typed `GetDataAccess` request with
an existing AWS credential and return the temporary credential issued by S3
Access Grants. The result can be passed directly to the existing AWS signer.

```rust,no_run
use reqsign_crypto_rustcrypto::default_provider;
use std::time::Duration;

use reqsign_aws_v4::{
    DefaultCredentialProvider, S3AccessGrantsConfig, S3AccessGrantsGrant,
    S3AccessGrantsGranter, S3AccessGrantsPermission, S3AccessGrantsPrivilege,
    S3AccessGrantsTarget,
};
use reqsign_core::{Context, Granter};
use reqsign_http_send_reqwest::ReqwestHttpSend;

# async fn example() -> reqsign_core::Result<()> {
let grant = S3AccessGrantsGrant::new(
    S3AccessGrantsTarget::for_prefix("example-bucket", "customer-a/"),
    S3AccessGrantsPermission::Read,
    S3AccessGrantsPrivilege::Minimal,
);
let granter = Granter::new(
    Context::new().with_crypto(default_provider()).with_http_send(ReqwestHttpSend::default()),
    DefaultCredentialProvider::new(),
    S3AccessGrantsGranter::new(
        S3AccessGrantsConfig::new("111122223333", "us-east-2"),
        grant,
    ),
);
let credential = granter.grant(Some(Duration::from_secs(900))).await?;
# let _ = credential;
# Ok(())
# }
```

## Examples

- [S3 signing example](examples/s3_sign.rs)
- [DynamoDB signing example](examples/dynamodb_sign.rs)
- [S3 Express signing example](examples/s3_express_sign.rs)
