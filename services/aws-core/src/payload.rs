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

use http::{HeaderMap, HeaderValue};
use reqsign_core::{Error, Result};

use crate::constants::X_AMZ_CONTENT_SHA_256;

const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Controls generation of the AWS `x-amz-content-sha256` header.
///
/// For presigning, supply any required checksum header on the request. Both
/// modes preserve and sign existing checksum headers unless excluded.
/// The canonical payload hash is selected separately using [`PayloadHash`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PayloadChecksumMode {
    /// Generate the header for header authentication when it is absent.
    #[default]
    XAmzSha256,
    /// Leave header generation to the caller.
    NoHeader,
}

impl PayloadChecksumMode {
    pub(crate) fn insert_header(self, headers: &mut HeaderMap, hash: Option<&PayloadHash>) {
        if self == Self::XAmzSha256 {
            headers.entry(X_AMZ_CONTENT_SHA_256).or_insert_with(|| {
                hash.map_or_else(
                    || HeaderValue::from_static(UNSIGNED_PAYLOAD),
                    |hash| hash.0.clone(),
                )
            });
        }
    }
}

/// An explicit canonical payload hash for a single AWS signing request.
///
/// Insert this value into the [`http::request::Parts`] extensions for header
/// signing or presigning. A present `x-amz-content-sha256` header must match
/// the explicit hash byte for byte. Signing returns `RequestInvalid` on a
/// conflict and leaves the request unchanged.
///
/// When neither this extension nor the header is present, the canonical
/// request uses `UNSIGNED-PAYLOAD`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadHash(HeaderValue);

impl PayloadHash {
    /// Specify the lowercase hex SHA-256 digest or a service-defined payload
    /// marker such as `UNSIGNED-PAYLOAD`.
    ///
    /// The value must be nonempty visible ASCII without whitespace. The caller
    /// computes any digest over the exact bytes that will be sent.
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let value = value.as_ref();
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Error::request_invalid(
                "AWS payload hash must be nonempty visible ASCII without whitespace",
            ));
        }
        HeaderValue::from_str(value)
            .map(Self)
            .map_err(|err| Error::request_invalid("invalid AWS payload hash").with_source(err))
    }

    /// Return the canonical payload hash.
    pub fn as_str(&self) -> &str {
        self.0.to_str().expect("payload hash must be visible ASCII")
    }

    pub(crate) fn resolve<'a>(
        headers: &'a HeaderMap,
        explicit: Option<&'a Self>,
    ) -> Result<&'a str> {
        if let Some(hash) = explicit {
            if headers
                .get_all(X_AMZ_CONTENT_SHA_256)
                .iter()
                .any(|value| value.as_bytes() != hash.0.as_bytes())
            {
                return Err(Error::request_invalid(
                    "explicit AWS payload hash conflicts with x-amz-content-sha256",
                ));
            }
            return Ok(hash.as_str());
        }

        match headers.get(X_AMZ_CONTENT_SHA_256) {
            Some(value) => value
                .to_str()
                .map_err(|err| Error::unexpected(format!("invalid header value: {err}"))),
            None => Ok(UNSIGNED_PAYLOAD),
        }
    }
}

#[cfg(test)]
mod tests {
    use reqsign_core::ErrorKind;

    use super::PayloadHash;

    #[test]
    fn payload_hash_rejects_empty_and_non_graphic_values() {
        for value in ["", "sha hash", "hash\n", "hash\t", "håsh"] {
            let error = PayloadHash::new(value).expect_err("payload hash must be visible ASCII");
            assert_eq!(error.kind(), ErrorKind::RequestInvalid);
        }
    }
}
