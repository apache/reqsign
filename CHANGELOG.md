# Apache Reqsign Changelog

Release notes for Apache Reqsign. The facade `reqsign` version names the
release; every other crate keeps its own line. Migration steps for the current
major are in
[Upgrading to Reqsign 0.21](website/docs/guides/upgrading-to-0.21.md).

## Unreleased

- **Breaking change in `reqsign-crypto-rustcrypto 2.0.0`.** The default build
  provides SHA-1, SHA-256, and HMAC-SHA-1/256/512. Enable `all` to retain the
  1.x defaults, or select `md5`, `rsa`, `p256`, and `aes-gcm` individually.
  MD5 now requires `md5` even if you disabled defaults in 1.x. Disabled
  operations return `ConfigInvalid` and name the missing feature.
- Direct RustCrypto users can select `aws-v4a`, `azure`, `google`,
  `http-message-signatures`, `oracle`, or `upyun` as service presets.
  With `default-crypto`, the facade enables MD5 only for `upyun` and `full`.
  The provider continues to use `reqsign-core` 4.x.
- `reqsign::RustCryptoProvider` now re-exports the 2.x type. If you also
  depend on `reqsign-crypto-rustcrypto` directly, upgrade it to 2.x and select
  the features you need. The 1.x and 2.x types are distinct and Cargo does
  not unify their features.

## 0.21.0 - 2026-11-25

0.21 is a coordinated major for the core and the established service crates,
and the first crates.io release of the provider crates added since 0.20.8. It
moves cryptography out of the signing crates into a `CryptoProvider` selected
through the `Context`, passes the `Context` explicitly to facade
`default_signer` helpers, and raises the minimum supported Rust version to
1.87.

### Breaking changes

- **Cryptography is resolved through `Context`.** `reqsign-core` and every
  `services/*` crate no longer link SHA-1, SHA-256, HMAC, RSA, P-256, or
  AES-GCM. `Context::new()` starts unbound; a context without a provider, or a
  provider without the requested operation, fails with `ConfigInvalid`. Bind a
  provider with `Context::with_crypto`, install one process-wide with
  `reqsign_core::crypto::install_default`, or use the facade's
  `default_context()`, which binds `RustCryptoProvider` when no global provider
  is installed and the `default-crypto` feature is enabled.
- **`reqsign_core::jwt` is removed** together with the core `jwt` feature. Azure
  client-certificate and Google service-account flows format RS256 JWS in
  private service helpers through the selected provider. Hash and MAC helpers
  now take `&dyn CryptoProvider` and return `Result`; Azure
  `ServiceSharedAccessSignature::token` takes the resolved provider.
- **Facade `default_signer` takes the `Context` first.** For example
  `aws::default_signer(ctx, "s3", "us-east-1")`. The `default-context` feature
  no longer gates `DefaultSigner` or `default_signer`; both exist whenever the
  service feature is enabled.
- **`Signer::with_context` isolates the credential cache** instead of reusing
  the previous context's cached credential, because a different context can
  resolve a different identity. To replace only the signing or granting
  operation and keep the cache, use `Signer::with_request_signer` or
  `Granter::with_credential_granter`.
- **OBS and TOS `Credential` gained `expires_at`**, which breaks struct-literal
  construction. Use `Credential::new` plus `with_expires_at` (and
  `with_session_token` for TOS).
- **The facade `google-credential-access-boundary-client-side` feature is
  removed.** Enable `reqsign-google/credential-access-boundary-client-side`
  directly, bind a provider that supports AES-GCM and secure random generation,
  and supply an `HttpSend` transport for the STS exchange. If the graph also
  enables the facade `google` feature, Cargo unifies features on the single
  `reqsign-google` package and facade re-exports can still expose the type. That
  is feature unification, not a facade feature.
  The facade `google` feature keeps request signing and server-side CAB.

### Added

- Crypto backend crates `reqsign-crypto-rustcrypto` (workspace member,
  `wasm32-unknown-unknown` for its supported subset) and
  `reqsign-crypto-boring` (native-only, excluded from the main workspace,
  optional `fips` feature), both `1.0.0`.
  `reqsign-crypto-boring` is included in the source release and is published
  to crates.io from the explicit standalone release-plan entry after
  `reqsign-core`.
- `CryptoProvider` is implemented for `Arc<T>`, so callers that already hold an
  `Arc<dyn CryptoProvider>` can pass it directly to both `Context::with_crypto`
  and `crypto::install_default`. Existing forwarding newtypes can be removed.
- Provider crates and facade features, all first release at `1.0.0`:
  `reqsign-aliyun-drive`, `reqsign-b2` (facade feature `b2`),
  `reqsign-baidu-netdisk`, `reqsign-cloudflare`, `reqsign-dropbox`,
  `reqsign-github`, `reqsign-koofr`, `reqsign-oauth2`, `reqsign-onedrive`,
  `reqsign-seafile`, `reqsign-upyun`, `reqsign-vercel`, `reqsign-yandex-disk`.
- The first-release provider credentials use constructors/builders and
  read-only accessors instead of public fields. Aliyun Drive's
  `Credential::new(token)` rejects an invalid token immediately, and its
  consuming `with_expires_at(expires_at)` builder records the optional expiry.
  B2 exposes `authorization_token()`, `api_url()`, `download_url()`, and
  `expires_at()`; Upyun exposes `operator()` and `bucket()`. B2 and Upyun can
  construct incomplete credentials, which are rejected by the B2 static
  provider or the signer at use. These crates have no earlier release, so
  these are their initial API shapes.
- `reqsign-http-message-signatures` for RFC 9421 request signing, facade
  feature `http-message-signatures`.
- Shared OAuth 2.0 refresh grants and OpenStack static-token credentials and
  Swift TempURL presigning.
- `Signer::credential_for` and `Signer::sign_with_credential` for services whose
  credential carries routing metadata. The caller can load the credential
  before building the request URI and sign with that same credential, without a
  refresh in between changing it.
- Optional MD5 and HMAC-SHA512 provider operations.
- Additive `rsa`, `p256`, and `aes-gcm` features in
  `reqsign-crypto-rustcrypto`, all enabled by default. MD5, SHA-1, SHA-256, and
  HMAC operations stay unconditional. Disabled operations return
  `ConfigInvalid` naming the missing feature; `aes-gcm` also owns secure random
  generation through `getrandom`.
- Facade service features weakly select only the backend algorithms they need:
  `aws-v4a` selects `p256`; `azure`, `google`, `oracle`, and
  `http-message-signatures` select `rsa`. A service feature without
  `default-crypto` does not pull the backend, and the facade exposes no
  algorithm features.
- Opt-in IMDSv1 fallback for AWS credentials, and AssumeRole providers that
  honor STS endpoint settings.

### Changed

- Minimum supported Rust version is 1.87.0. The RustCrypto backend's
  `rsa 0.10.0` requirement is the reason.
- The facade `default` feature enables `default-context` and `default-crypto`.
  The backend dependency disables backend defaults, and `default-crypto` relies
  on the weak service mappings above; a service feature alone does not pull the
  backend.
- **Services without a documented ambient source no longer export an empty
  `DefaultCredentialProvider`.** Aliyun Drive, OneDrive, and Yandex Disk pass
  `StaticCredentialProvider` directly. Facade
  `aliyun_drive::default_signer(ctx, access_token)` and
  `onedrive::default_signer(ctx, access_token)` select it;
  `yandex_disk::default_signer(ctx, access_token)` keeps its signature and also
  wires it directly. Refresh and other explicit providers use
  `Signer::new(ctx, provider, service::RequestSigner)` without a dummy token.
  Baidu Netdisk and Koofr already accept the identity explicitly.
- Lockstep major `4.0.0` for `reqsign-core`, `reqsign-aws-core`, every
  established service crate, `reqsign-file-read-tokio`, and
  `reqsign-command-execute-tokio`. `reqsign-http-send-reqwest` moves to
  `5.0.0`, its own line offset from the core major.

### Fixed

- `reqsign-azure-storage` accepts SAS tokens with a leading `?`. SAS values
  copied from a full URL now sign the same query text as values without the
  delimiter.
- Presigning now rejects unrepresentable or out-of-contract lifetimes before
  changing the request. AWS SigV4/SigV4a and Aliyun OSS V4 use encoded seconds
  (OSS temporary credentials are limited to 12 hours), Volcengine TOS has no
  fixed upper bound, Huawei Cloud OBS applies a 20 UTC calendar year signing
  rule, and Azure Storage Shared Key Service SAS uses whole wire seconds.
  Tencent COS and OSS V1/V2 keep their absolute Unix-second expirations.

### Carried over from the v0.20.9 release

The 0.21 source also contains the changes released in v0.20.9. Callers
upgrading from 0.20.8 or earlier receive them from either release:

- AWS SSO-backed assume-role profile chains, S3 Express session-token selection
  by service, and configurable SigV4 canonical URI encoding.
- Google service-account OAuth2 token caching for the request signer.
- Oracle caller-supplied request body-header signing and profile field
  inheritance.
- Huawei Cloud OBS IAM agency granter, Volcengine TOS STS `AssumeRole` granter,
  and Tencent COS `GetFederationToken` granter.
- Absolute credential expiry for OBS and TOS (see breaking changes above).
- OpenStack catalog search across all matching entries.
- Credential and security-token redaction in OBS and TOS debug output.

### Crate versions

| Crate | 0.21.0 |
| --- | --- |
| `reqsign` | 0.21.0 |
| `reqsign-core` | 4.0.0 |
| `reqsign-command-execute-tokio` | 4.0.0 |
| `reqsign-file-read-tokio` | 4.0.0 |
| `reqsign-http-send-reqwest` | 5.0.0 |
| `reqsign-aws-core` | 4.0.0 |
| `reqsign-aws-v4` | 4.0.0 |
| `reqsign-aws-v4a` | 4.0.0 |
| `reqsign-aliyun-oss` | 4.0.0 |
| `reqsign-azure-storage` | 4.0.0 |
| `reqsign-google` | 4.0.0 |
| `reqsign-huaweicloud-obs` | 4.0.0 |
| `reqsign-http-message-signatures` | 4.0.0 |
| `reqsign-openstack-keystone` | 4.0.0 |
| `reqsign-oracle` | 4.0.0 |
| `reqsign-tencent-cos` | 4.0.0 |
| `reqsign-volcengine-tos` | 4.0.0 |
| `reqsign-crypto-rustcrypto` | 1.0.0 |
| `reqsign-crypto-boring` | 1.0.0 |
| `reqsign-aliyun-drive` | 1.0.0 |
| `reqsign-b2` | 1.0.0 |
| `reqsign-baidu-netdisk` | 1.0.0 |
| `reqsign-cloudflare` | 1.0.0 |
| `reqsign-dropbox` | 1.0.0 |
| `reqsign-github` | 1.0.0 |
| `reqsign-koofr` | 1.0.0 |
| `reqsign-oauth2` | 1.0.0 |
| `reqsign-onedrive` | 1.0.0 |
| `reqsign-seafile` | 1.0.0 |
| `reqsign-upyun` | 1.0.0 |
| `reqsign-vercel` | 1.0.0 |
| `reqsign-yandex-disk` | 1.0.0 |

## Earlier releases

Release notes before 0.21.0 were published with each
[GitHub release](https://github.com/apache/reqsign/releases).
