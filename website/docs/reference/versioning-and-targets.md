---
title: Versioning and targets
sidebar_label: Versioning & targets
description: Version tracks across the Reqsign crates, and the supported Rust and WASM targets.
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

## Versioning

Reqsign publishes many crates on five tracks:

| Track | Crates | Scheme |
| --- | --- | --- |
| Core + established services | `reqsign-core`, `reqsign-aws-core`, established `reqsign-<provider>` service crates, `reqsign-http-message-signatures`, `reqsign-file-read-tokio`, `reqsign-command-execute-tokio`, `reqsign-sleep-tokio` | Core `4.x` line; breaking core changes bump the line together, while individual service crates may advance their own major independently (for example, `reqsign-google` `5.x`) |
| Provider and shared crates | `reqsign-b2`, `reqsign-aliyun-drive`, `reqsign-baidu-netdisk`, `reqsign-cloudflare`, `reqsign-dropbox`, `reqsign-github`, `reqsign-koofr`, `reqsign-oauth2`, `reqsign-onedrive`, `reqsign-seafile`, `reqsign-upyun`, `reqsign-vercel`, `reqsign-yandex-disk`, and later crates introduced after the lockstep line | Independent major, starting at `1.0.0` |
| Crypto backends | `reqsign-crypto-rustcrypto`, `reqsign-crypto-aws-lc-rs`, `reqsign-crypto-boring` | Independent majors (RustCrypto `2.x`, AWS-LC and BoringSSL `1.x`) |
| Reqwest adapter | `reqsign-http-send-reqwest` | Independent major (currently `5.x`), offset from the core major so reqwest major bumps do not force a core major |
| Facade | `reqsign` | Independent (currently `0.22.x`) |

Any established `4.x` crate, `reqsign-google 5.x`, and every `1.x` provider or
shared crate compose with `reqsign-core 4.x` (subject to the minimum minor
required for newly added core APIs such as `Sleep` or RSA-PSS). Crypto backends
version independently of both, and the reqwest adapter moves to a new major when
the core major changes, one major ahead. Mixing core majors fails to compile —
the trait definitions are the compatibility boundary, and Cargo enforces it.

Applications should depend on the facade and let it pin compatible
components; libraries should depend on `reqsign-core` plus their service
crates with major-only bounds, leaving context implementations to the
application:

```toml
# Application:
reqsign = { version = "0.22", features = ["aws"] }

# Library:
reqsign-core = "4"
reqsign-aws-v4 = "4"
```

Every release ships as an ASF source release plus crates.io packages — see
[Download](/download/). The crates.io publish plan includes the standalone
[`reqsign-crypto-aws-lc-rs`](https://github.com/apache/reqsign/tree/main/crypto/aws-lc-rs)
and [`reqsign-crypto-boring`](https://github.com/apache/reqsign/tree/main/crypto/boring)
crates. Both build outside the main workspace and publish after `reqsign-core`.
Each breaking major includes release notes and migration steps in the
[GitHub release](https://github.com/apache/reqsign/releases).

## Targets

**Rust version.** The workspace declares `rust-version = "1.88.0"` — the
minimum supported Rust. CI tracks stable; MSRV bumps are treated as
observable changes, not patch-level noise.

**Native.** Reqsign is pure Rust with no C dependencies of its own; CI
exercises Linux, macOS, and Windows. The default context components (Tokio
file reading, command execution, and timers, reqwest HTTP) run wherever those crates
do.

**WASM.** `wasm32-unknown-unknown` is a supported, CI-verified target for a
defined subset: `reqsign-core`, `reqsign-aws-core`, and the AWS SigV4, AWS
SigV4a, Azure Storage, GitHub, Aliyun OSS, Aliyun Drive, Backblaze B2,
Baidu Netdisk, Cloudflare, Vercel Blob, Vercel Artifacts, Tencent COS, Dropbox,
HTTP Message Signatures, Koofr, OneDrive, Upyun, Yandex Disk, and Seafile
providers. The shared
`reqsign-oauth2` crate and the `oauth2` facade feature are checked in the same
subset. Cloudflare and Vercel environment, static, and header signing work
without a JavaScript clock. Baidu Netdisk query signing with a static token
without an expiry needs no JavaScript clock. Expiring Baidu Netdisk credentials
read it. Seafile signing also needs no JavaScript clock. Koofr signing
needs no JavaScript clock. GitHub environment, static, and anonymous signing
work without a JavaScript clock; GitHub CLI discovery needs a
`CommandExecute` adapter and is unavailable in bare WASM runtimes. Yandex Disk
static credentials without an expiry and header signing work without a
JavaScript clock; expiring Yandex Disk credentials read it. B2 signing and the
Upyun default signer, HTTP Message Signatures signing, expiring Yandex Disk
credentials, and Dropbox, OAuth2, Aliyun Drive, and OneDrive runtime signing or
refresh require a wasm-bindgen JavaScript host for the clock; see the
[Custom runtimes & WASM guide](/docs/guides/custom-runtimes/). The clock-free
and clock-dependent examples in this page are not exhaustive: a compile-tested
provider not named here may still read the clock on some runtime paths. The
[provider matrix](/docs/providers/) is the authoritative per-provider
status.

**Async runtimes.** `reqsign-core` is runtime-agnostic — nothing in core
assumes Tokio. Runtime coupling lives only in the optional context crates;
swap them to run elsewhere.
