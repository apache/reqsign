---
title: Custom runtimes and WASM
sidebar_label: Custom runtimes & WASM
description: Replace any Context capability with your own implementation, down to running in the browser on wasm32-unknown-unknown.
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

Everything I/O-shaped in Reqsign flows through
[`Context`](/docs/architecture/#context). Replace any slot to run on your own
runtime, add instrumentation, sandbox capabilities — or compile to
WebAssembly, which is just the strictest custom runtime of all.

## Runtime traits

| Trait | Method | Used for |
| --- | --- | --- |
| `FileRead` | `file_read(path) -> Result<Vec<u8>>` | Config files, key files, token files |
| `HttpSend` | `http_send(Request<Bytes>) -> Result<Response<Bytes>>` | Metadata endpoints, STS/OIDC exchanges |
| `Env` | `var(key)`, `vars()`, `home_dir()` | Environment-based sources, path expansion |
| `CommandExecute` | `command_execute(cmd, args) -> Result<Output>` | Azure CLI and Google external account commands |
| `Sleep` | `sleep(duration) -> Result<()>` | IMDSv2 region discovery and Google external account command deadlines |

(Signatures abbreviated — see
[docs.rs/reqsign-core](https://docs.rs/reqsign-core) for the precise forms;
all futures are `MaybeSend`.)

The ready-made components the facade uses are ordinary implementations of
these traits: `TokioFileRead`, `ReqwestHttpSend`, `TokioCommandExecute`,
`TokioSleep`, and `OsEnv` from `reqsign-core`. Mix them freely with your own.

### Migrating IMDSv2 region discovery

`IMDSv2RegionProvider` now uses the context timer for its deadline. If you
build a context with `Context::new()` or `Context::default()`, add
`.with_sleep(timer)` alongside `.with_http_send(http)`. On WASM, supply a
host timer even when starting from `reqsign::default_context()`. Without a
timer, a pending metadata request fails as soon as the wait is polled.

On native targets, `reqsign::default_context()` installs `TokioSleep`.
Polling it panics unless the Tokio runtime has time enabled. If you build
the runtime manually, call `Builder::enable_time()` or `Builder::enable_all()`.

A custom timer should return `Ok(())` when the duration elapses and
`Err` if it cannot wait. Dropping the future cancels the wait.

### Migrating Google executable external accounts

After `reqsign-google` 5.0.0, executable external accounts use the context
for both command execution (`CommandExecute`) and the timeout (`Sleep`).
Native `reqsign::default_context()` supplies both. If your custom Tokio context
already has a command executor, enable Tokio's time driver and add the timer:

```rust
let ctx = ctx.with_sleep(reqsign_sleep_tokio::TokioSleep);
```

On other runtimes, pair `.with_command_execute(executor)` with
`.with_sleep(timer)`. A valid, unexpired `output_file` cache hit skips both
adapters. On a cache miss, Reqsign polls the command first and only polls the
timer if the command is pending. Dropping the command future on timeout or
cancellation does not guarantee that the child process terminates.

Without a timer, a pending command causes a direct `FileCredentialProvider`
call to return `Unexpected` with `no sleeper configured`. Google's default ADC
chain continues to later providers and may authenticate as a different identity.

## Example: an instrumented HTTP sender

```rust
use bytes::Bytes;
use reqsign::{Context, HttpSend, Result};
use reqsign_http_send_reqwest::ReqwestHttpSend;

#[derive(Debug)]
struct TracedHttpSend(ReqwestHttpSend);

impl HttpSend for TracedHttpSend {
    async fn http_send(&self, req: http::Request<Bytes>)
        -> Result<http::Response<Bytes>>
    {
        let uri = req.uri().clone();
        let started = std::time::Instant::now();
        let resp = self.0.http_send(req).await;
        log::debug!("credential fetch {} took {:?}", uri, started.elapsed());
        resp
    }
}

let ctx = Context::new().with_http_send(TracedHttpSend(ReqwestHttpSend::default()));
```

Slots you do not provide stay as no-op stubs that error when used — a
credential source that needs a missing capability fails loudly instead of
silently returning nothing. The same pattern gives you test doubles: an
`Env` over a `HashMap`, an `HttpSend` over canned responses — see
[Testing](/docs/guides/testing/).

## WASM

Reqsign's core and a defined subset of providers compile for
`wasm32-unknown-unknown` — signing from browsers, edge runtimes, and plugin
sandboxes. CI verifies this exact set on every commit:

- `reqsign-core`, `reqsign-aws-core`, `reqsign-oauth2`
- Providers: **AWS SigV4, AWS SigV4a, AWS HTTP Bearer, Azure Storage, GitHub, Aliyun OSS,
  Aliyun Drive, Backblaze B2, Baidu Netdisk, Cloudflare, Vercel Blob,
  Vercel Artifacts, Tencent COS, Dropbox, HTTP Message Signatures, Koofr,
  OneDrive, Upyun, Yandex Disk, Seafile**
  (facade features `aws`, `aws-v4a`, `aws-bearer`, `azure`, `github`,
  `http-message-signatures`, `aliyun`, `aliyun-drive`, `b2`, `baidu-netdisk`,
  `cloudflare`, `vercel`, `tencent`, `dropbox`, `koofr`, `onedrive`, `oauth2`,
  `upyun`, `yandex-disk`, `seafile`)

GitHub environment, static, and anonymous signing need no JavaScript clock.
GitHub CLI discovery requires a `CommandExecute` adapter and is unavailable in
bare WASM runtimes.

AWS HTTP Bearer, Cloudflare, and Vercel environment, static, and header signing
need no JavaScript clock.

Yandex Disk static credentials without an expiry and header signing need no
JavaScript clock; expiring Yandex Disk credentials read it. Baidu Netdisk query
signing with a static token without an expiry needs no JavaScript clock.
Expiring Baidu Netdisk credentials read it. Seafile signing also needs no
JavaScript clock. Koofr signing needs no JavaScript clock and ignores
`expires_in`. HTTP Message Signatures signing needs a JavaScript clock and
therefore a wasm-bindgen host.

These clock notes cover the named paths only and are not an exhaustive
inventory: a compile-tested provider not named here may still read the clock on
some runtime paths.

The [provider matrix](/docs/providers/) marks WASM status per provider;
treat providers outside this set as unsupported there until the catalog says
otherwise.

The Backblaze B2, Upyun, Yandex Disk, HTTP Message Signatures, OAuth 2.0,
Dropbox, Aliyun Drive, and OneDrive crates enable Jiff's `js` feature for
`wasm32-unknown-unknown`. B2 authorization-token lifetime checks, the Upyun
default signer's `Date`, expiring Yandex Disk credentials, and HTTP Message
Signatures signing read the clock from a wasm-bindgen JavaScript host such as a
browser or Node. A bare WASM runtime without a JavaScript clock can compile the
crates but is not a supported runtime for those paths; calling `Timestamp::now`
traps there. CI exercises the public B2 signing, Upyun default-clock signing,
expiring Yandex Disk signing, HTTP Message Signatures HMAC signing, Dropbox
signing, OAuth2 mock-refresh, Aliyun Drive static and refresh, and OneDrive
signing and refresh paths under `wasm-bindgen-test` in Node.

```bash
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown \
  --no-default-features --features aws,azure
```

Two mechanics keep the crate WASM-clean: no direct filesystem, environment,
or process access anywhere outside `Context` implementations, and trait
futures that are `MaybeSend` — `Send` on native targets, relaxed on WASM.

### Providing a browser runtime

There is no filesystem and no OS environment in a browser, so provide what
your credential flows and signer actually need:

- AWS SigV4 with static or externally injected credentials needs a
  `CryptoProvider`. For current-time signing, `Timestamp::now()` uses the
  `jiff/js` feature to read `js_sys::Date` through wasm-bindgen on a host such as
  a browser or Node.
- Credential flows that call network endpoints — STS, metadata, token refresh —
  also need an `HttpSend` adapter. The `FetchHttpSend` below is a placeholder;
  implement it over `fetch()` (for example through wasm-bindgen) before use.

```toml
[dependencies]
reqsign = { version = "0.22", features = ["aws"] }
bytes = "1"
http = "1"

[target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies]
jiff = { version = "1.0.1", features = ["js"] }
```

```rust
use bytes::Bytes;
use reqsign::{HttpSend, Result, Signer, default_context};
use reqsign::aws::{RequestSigner, StaticCredentialProvider};

#[derive(Debug)]
struct FetchHttpSend; // wraps fetch() via wasm-bindgen

impl HttpSend for FetchHttpSend {
    async fn http_send(&self, req: http::Request<Bytes>)
        -> Result<http::Response<Bytes>>
    {
        todo!("drive the request through fetch()")
    }
}

let ctx = default_context().with_http_send(FetchHttpSend);
let signer = Signer::new(
    ctx,
    StaticCredentialProvider::new("AKIDEXAMPLE", "example-secret-key"),
    RequestSigner::new("s3", "us-east-1"),
);
```

The facade's `default_context()` already wires `ReqwestHttpSend` and `OsEnv`
on WASM; this assembly replaces the HTTP adapter with the `fetch()`-based
implementation.

Static or externally-injected credentials are the norm on WASM — chains that
read files or metadata endpoints have nothing to read in a browser.

:::warning Credentials in browsers
Anything delivered to a browser is readable by its user. Prefer
[granted, downscoped credentials](/docs/guides/granting/) or short-lived
tokens minted by your backend over long-lived keys.
:::
