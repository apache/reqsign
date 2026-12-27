---
title: Upgrading the Google credential model
sidebar_label: Google credential model migration
description: Migrate Google credentials and callers to reqsign-google 5.0.0 (included in reqsign 0.22.0).
---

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

# Upgrading the Google credential model

`reqsign-google` 5.0.0 (included in `reqsign` 0.22.0) makes `Credential`, `ServiceAccount`,
`Token`, and `OAuth2Credentials` non-exhaustive with private fields. Use their
constructors and accessors in Rust. Existing ADC JSON files continue to load
through the static, file, and default providers.

| Before | After |
| --- | --- |
| `ServiceAccount { client_email, private_key }` | `ServiceAccount::new(client_email, private_key)` |
| `Token { access_token, expires_at }` | `Token::new(access_token, expires_at)` |
| `OAuth2Credentials { client_id, client_secret, refresh_token }` | `OAuth2Credentials::new(client_id, client_secret, refresh_token)` |
| `Credential { service_account: Some(sa), ..Default::default() }` | `Credential::with_service_account(sa)` |
| `Credential { token: Some(token), ..Default::default() }` | `Credential::with_token(token)` |
| `Credential { service_account: Some(sa), token: Some(token), signer_email: None }` | `Credential::with_service_account_and_token(sa, token)` |
| `Credential { signer_email: Some(email), ..cred }` | `cred.with_signer_email(email)` |
| `Credential { ..Default::default() }` | `Credential::default()` |
| `issued.token.expect("CAB token").access_token` | `issued.token().expect("CAB token").access_token().to_owned()` |

`Credential::token()` borrows the OAuth access token. Keep the issued
credential alive while using its token, or copy the access token when the
application needs to store it independently.

```rust,ignore
let issued = granter.grant(None).await?;
let token = issued.token().expect("CAB token");
let expires_at = token.expires_at();
let access_token = token.access_token().to_owned();
```

`Credential::with_service_account`, `with_token`, and `with_signer_email`
keep their signatures. The facade continues to expose
`reqsign::google::default_signer(ctx, service)` as a `Signer<Credential>`.

## Choose credentials for the operation

| Credential | Header authentication | GCS V4 URL signing | IAM and CAB grant source |
| --- | --- | --- | --- |
| Local service-account key, with an optional OAuth access token | Supplied OAuth token, cached token, or scoped exchange | Local RSA signature. An incomplete key can use an OAuth token and signer email. | Exchange the key with `ServiceAccountTokenCredentialProvider` first. |
| OAuth access token | Bearer | IAM `signBlob` with a signer email | OAuth token with a known expiration and enough time for the RPC. |
| ID token | Bearer for the exact audience set on `RequestSigner` | Unsupported | Unsupported |
| Self-signed JWT | Bearer for an API that accepts direct JWT authentication | Unsupported | Unsupported |
| API key | `x-goog-api-key` | Unsupported | Unsupported |

Use `IdTokenCredentialProvider` for VM metadata, service-account assertion
exchange, or IAM `generateIdToken`. Set the same audience with
`RequestSigner::with_id_token_audience`. For IAM-issued IAP tokens, set the
IAP OAuth client ID as the audience and call `with_include_email(true)`.
VM identity tokens use the metadata server's standard format by default.
Use `with_vm_format(VmIdTokenFormat::Full)` to request Compute Engine project
and instance claims. Service-account assertion exchange uses Google's OAuth
token endpoint and the service-account identity.

Use `ApiKeyCredentialProvider::new` for an explicit key or `from_env` for an
application-selected variable. Use
`SelfSignedJwtCredentialProvider::for_audience` or `for_scope` for direct JWT
authentication. For an OAuth assertion with Workspace delegation, use
`ServiceAccountTokenCredentialProvider::with_subject`.

For header authentication, quota project precedence is the caller's
`x-goog-user-project` header, the signer's override,
`GOOGLE_CLOUD_QUOTA_PROJECT` from the context, then credential metadata. GCS V4
URLs include a quota project header in the signature only when the caller
supplies it. A credential's universe domain and a service-account file's
`token_uri` are metadata. Configure a trusted token endpoint on the provider
or signer that performs the exchange.

[Accepted Google credential model](https://github.com/apache/reqsign/issues/1125)
