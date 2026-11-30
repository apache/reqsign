# reqsign-google

Google Cloud Platform signing implementation for reqsign.

The default Application Default Credentials chain checks
`GOOGLE_APPLICATION_CREDENTIALS`, the well-known gcloud credentials file, and
the Compute Engine metadata service. `RequestSigner` supports OAuth access
tokens, GCS V4 signed URLs and POST policies, and opt-in credentials for ID
token, direct JWT, and API key authentication.

> Service-account JWTs, GCS V4 signed URLs, and locally signed POST policies
> need a `CryptoProvider` from the `Context`. Bind one with
> `Context::with_crypto`, install a process-wide default,
> or use a facade
> `default_context()`, which binds RustCrypto when the global slot is empty. See
> [CryptoProvider](https://github.com/apache/reqsign/blob/main/docs/crypto-provider.md).

## Quick Start

```rust,no_run
use reqsign_crypto_rustcrypto::RustCryptoProvider;
use reqsign_core::{Context, OsEnv, Signer};
use reqsign_file_read_tokio::TokioFileRead;
use reqsign_google::{DefaultCredentialProvider, RequestSigner};
use reqsign_http_send_reqwest::ReqwestHttpSend;

let context = Context::new().with_crypto(RustCryptoProvider::new())
    .with_file_read(TokioFileRead)
    .with_http_send(ReqwestHttpSend::default())
    .with_env(OsEnv);

let signer = Signer::new(
    context,
    DefaultCredentialProvider::new(),
    RequestSigner::new("storage"),
);
```

### Client-side Credential Access Boundary

Server-side CAB is available through the crate's normal API. For local
client-side token generation, enable `credential-access-boundary-client-side`
on `reqsign-google` directly, bind a `CryptoProvider` with AES-GCM and secure
random support, and supply an `HttpSend` transport for the STS exchange. Only
the `aes-gcm` backend feature is required:

```toml
[dependencies]
reqsign-core = "4"
reqsign-google = { version = "4", features = ["credential-access-boundary-client-side"] }
reqsign-crypto-rustcrypto = { version = "1", default-features = false, features = ["aes-gcm"] }
bytes = "1"
http = "1"
tokio = { version = "1", features = ["macros", "rt"] }
```

The facade `google` feature still covers request signing and server-side CAB,
but it no longer declares a client-side CAB feature. Enabling the service
feature directly adds the API. If the same dependency graph also enables the
facade `google` feature, Cargo unifies features on the single `reqsign-google`
package, so `reqsign::google` re-exports can still expose the type. That is
feature unification, not a facade feature; depend on `reqsign-google` directly
for this API.

For a complete runnable example that mocks the STS exchange and calls
`Granter::grant(None)` with no real credentials, see the
[`ClientSideCredentialAccessBoundaryGranter`](https://docs.rs/reqsign-google/latest/reqsign_google/struct.ClientSideCredentialAccessBoundaryGranter.html)
rustdoc.

For remote GCS V4 signing via IAM Credentials `signBlob`, an email set
with `RequestSigner::with_signer_email` takes precedence over the credential's
known identity. When neither is available, remote signing uses the credential's
issuing metadata source to fetch the email and caches a successful lookup on
that credential. A refreshed credential resolves the email on its first remote
signing request. OAuth bearer authentication makes no email lookup.

## GCS V4 POST policies

For browser uploads, use `RequestSigner::new("storage")` and choose a
signing time. Use `post_policy_signing_fields` to obtain the values for the
policy's `x-goog-algorithm`, `x-goog-credential`, and `x-goog-date` conditions.
Pass the same credential and time to `sign_post_policy` with the serialized
UTF-8 policy JSON. Use `SignedPostPolicy::into_fields` to add the five
authentication fields to the form. The application chooses the upload URL,
policy expiration and conditions, and constructs the multipart body.
[Cloud Storage POST form fields](https://cloud.google.com/storage/docs/xml-api/post-object-forms#form_fields)

## Select a header credential

Use `IdTokenCredentialProvider` to acquire an ID token for a fixed audience and
set the same audience with `RequestSigner::with_id_token_audience`.

| ID-token source | Default | Issuance options |
| --- | --- | --- |
| IAM Credentials impersonation | Omit `includeEmail` | `with_include_email(true)` requests `email` and `email_verified`. [IAM contract](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateIdToken) |
| VM metadata | Omit `format`, which selects the metadata default `standard` | `with_vm_format(VmIdTokenFormat::Full)` requests project and instance details. Google's documented Compute Engine full payload includes the service-account email. [Compute Engine contract](https://docs.cloud.google.com/compute/docs/instances/verifying-instance-identity#token_format) |
| Local service-account key | Exchange a JWT with `target_audience` at Google's OAuth endpoint | Google issues the service-account email for this source. The assertion specifies the service account as issuer and subject. [Google OAuth example](https://docs.cloud.google.com/iap/docs/authentication-howto#obtain_an_oidc_token_from_a_local_service_account_key_file) |

For Identity-Aware Proxy, set the audience to the IAP OAuth client ID. The
ID token must carry an email claim. When issuing through IAM Credentials,
call `with_include_email(true)`. [IAP authentication](https://docs.cloud.google.com/iap/docs/authentication-howto#authenticate_with_a_service_account_oidc_token)

Use `SelfSignedJwtCredentialProvider` for APIs that accept a direct RS256 JWT
with an audience or scope. `ApiKeyCredentialProvider` takes an explicit key or
the name of an environment variable read through `Context`.

Header authentication preserves an existing `x-goog-user-project`. The signer
otherwise checks its explicit quota project, `GOOGLE_CLOUD_QUOTA_PROJECT` in
the context, then the credential's quota project metadata. Credential files can
also supply `universe_domain` metadata. VM universe discovery is opt-in through
`VmMetadataCredentialProvider::with_universe_domain_discovery`.

## ADC discovery and federation

`WellKnownCredentialProvider` looks for `application_default_credentials.json`
in the directory named by a nonempty `CLOUDSDK_CONFIG`. Otherwise it uses the
`gcloud` subdirectory of the first directory set by `APPDATA`,
`XDG_CONFIG_HOME`, or `HOME` (under `.config`). Direct calls return `Ok(None)`
when the path is unavailable or the file reader reports `NotFound`. Other
read, parsing, and exchange errors are returned to the caller. The default
chain logs provider errors and continues to the next source.

For a workforce pool `external_account` file, `workforce_pool_user_project`
sets `userProject` in the STS `options` field. The workforce principal needs
`serviceusage.services.use` on the project. When the file supplies an OAuth
`client_id`, Reqsign uses HTTP Basic with that ID and the optional
`client_secret`, and STS determines the project from the client ID. Use trusted
external-account files, which select the STS endpoint and subject token source.
[Google's workforce token exchange guide](https://cloud.google.com/iam/docs/workforce-obtaining-short-lived-credentials)

## ADC service-account impersonation

An `impersonated_service_account` credential file accepts `authorized_user`,
`service_account`, or `external_account` in `source_credentials`. Legacy
`authorized_user` sources may omit `type`. List intermediate service accounts
in order in `delegates`. An `external_account` file with its own
`service_account_impersonation_url` can also set top-level `delegates` for that
IAM request. A nested `impersonated_service_account` source is rejected.

Service-account and external-account source tokens use the IAM scope.
Authorized-user sources use their existing refresh grant. The configured OAuth
scope or `GOOGLE_SCOPE` applies to the target token, whose signer identity comes
from `service_account_impersonation_url`.

Executable external-account sources require
`GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` in the `Context` environment.

## Trusted OAuth token endpoints

`ServiceAccountTokenCredentialProvider::with_token_uri` and
`AuthorizedUserCredentialProvider::with_token_uri` select an explicit OAuth
endpoint. Both default to `https://oauth2.googleapis.com/token`. The
service-account provider uses the selected URI for both the HTTP request and
JWT `aud`, preserving scope, signer identity, expiration, and refresh behavior.
The authorized-user provider sends its existing refresh-token request to that URI.

The file, static, and default providers use Google's canonical OAuth endpoint.
`ServiceAccount::token_uri` exposes the optional JSON field as metadata. An
adapter that accepts trusted authorized-user JSON can retain the field with
Serde flattening. Select the endpoint explicitly with `with_token_uri`, giving
adapter configuration precedence over trusted JSON.

```rust
use reqsign_google::{AuthorizedUserCredentialProvider, OAuth2Credentials};
use serde::Deserialize;

#[derive(Deserialize)]
struct TrustedAuthorizedUser {
    #[serde(flatten)]
    credential: OAuth2Credentials,
    token_uri: Option<String>,
}

fn provider(
    input: TrustedAuthorizedUser,
    configured_uri: Option<&str>,
) -> reqsign_core::Result<AuthorizedUserCredentialProvider> {
    let provider = AuthorizedUserCredentialProvider::new(input.credential);
    match configured_uri.or(input.token_uri.as_deref()) {
        Some(uri) => provider.with_token_uri(uri),
        None => Ok(provider),
    }
}
```

Use `ServiceAccountTokenCredentialProvider::new` for a supplied service-account
key, or wrap an existing credential source with `from_provider`. Call
`with_subject` to set the OAuth assertion's Workspace delegation subject.
Both OAuth providers compose directly with the existing `Granter` APIs; adapters
do not need to construct JWTs or implement OAuth exchanges.

Only absolute HTTP(S) URIs with a host, valid port when present, and no userinfo
or fragment are accepted. Invalid configuration fails before the exchange, and
an exchange failure never falls back to another endpoint. URI query values and
secret-bearing response bodies are omitted from provider debug output and errors.

The caller must trust the endpoint: it receives a signed assertion or refresh
token and client secret. Validation checks URI syntax, not endpoint ownership or
network policy. Use HTTPS for production credentials; HTTP is supported for
trusted local testing. The caller also owns the HTTP transport's TLS, proxy,
redirect, and logging policy. Untrusted credential files must not select endpoints.

## Examples

- [Credential-chain logging](examples/chain_logging.rs)
- [Custom credential chain](examples/custom_chain.rs)

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
