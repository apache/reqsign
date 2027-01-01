// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//! Baidu Netdisk Open Platform access-token credentials and request signing.
//!
//! Baidu Netdisk's xpan APIs authenticate requests with an `access_token`
//! query parameter. [`RequestSigner`] adds the form-encoded token to the URI.
//!
//! [`StaticCredentialProvider`] supplies an explicit access token. Use
//! [`StaticCredentialProvider::with_expires_at`] to preserve a known expiry.
//! [`RefreshCredentialProvider`] exchanges an AppKey,
//! SecretKey, and single-use refresh token at Baidu's token endpoint. The
//! [`reqsign_core::Signer`] caches the resulting access token and refreshes
//! it on demand within two minutes of expiry. The provider calls a required
//! save callback for each rotation. Hosts managing their own storage can call
//! [`exchange_refresh_token`] directly and persist the replacement before
//! using the returned access credential.
//!
//! ## Request ownership
//!
//! The caller owns the API host, method, path, other query parameters,
//! headers (including `User-Agent`), and request body. Signing removes any
//! existing `access_token` query parameter and appends one encoded
//! `access_token` parameter. It preserves the raw representation and order of
//! unrelated query parameters, including existing percent escapes, duplicate
//! keys, empty values, empty segments, and literal `+` characters. All
//! headers are preserved.
//!
//! Because the access token appears in the request URI, treat signed URLs,
//! logs that include the URI, and error output as secret-bearing material. Do
//! not forward a signed request to an unrelated host. Query authentication has
//! no separate presign lifetime in this crate, so signing rejects
//! `expires_in`.
//!
//! ## Example
//!
//! ```no_run
//! use reqsign_core::{Context, Result, Signer};
//! use reqsign_baidu_netdisk::{RequestSigner, StaticCredentialProvider};
//!
//! # async fn example() -> Result<()> {
//! let signer = Signer::new(
//!     Context::new(),
//!     StaticCredentialProvider::new("baidu-netdisk-access-token"),
//!     RequestSigner,
//! );
//!
//! let mut req = http::Request::get(
//!     "https://pan.baidu.com/rest/2.0/xpan/file?method=list&dir=%2Fapps%2FMyApp",
//! )
//! .body(())
//! .unwrap()
//! .into_parts()
//! .0;
//!
//! signer.sign(&mut req, None).await?;
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

mod credential;
pub use credential::Credential;

mod refresh;
pub use refresh::{RefreshTokenResponse, exchange_refresh_token};

mod provide_credential;
pub use provide_credential::{RefreshCredentialProvider, StaticCredentialProvider};

mod sign_request;
pub use sign_request::RequestSigner;
