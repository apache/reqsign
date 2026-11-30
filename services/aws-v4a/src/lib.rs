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

#![doc = include_str!("../README.md")]

mod region_set;
mod sign_request;

pub use region_set::SigningRegionSet;
pub use reqsign_aws_core::constants;
pub use reqsign_aws_core::{
    AssumeRoleCredentialProvider, AssumeRoleWithWebIdentityCredentialProvider,
    CognitoIdentityCredentialProvider, Credential, DefaultCredentialProvider,
    DefaultCredentialProviderBuilder, ECSCredentialProvider, EMPTY_STRING_SHA256,
    EnvCredentialProvider, IMDSv2CredentialProvider, ProfileCredentialProvider,
    StaticCredentialProvider,
};
pub use reqsign_aws_core::{IMDSv2RegionProvider, Profile, SharedConfig};
pub use reqsign_aws_core::{
    PayloadChecksumMode, PayloadHash, PercentEncodingMode, SessionTokenMode,
    UriPathNormalizationMode,
};
#[cfg(not(target_arch = "wasm32"))]
pub use reqsign_aws_core::{ProcessCredentialProvider, SSOCredentialProvider};
pub use sign_request::RequestSigner;

#[cfg(test)]
pub(crate) fn test_context() -> reqsign_core::Context {
    reqsign_core::Context::new().with_crypto(reqsign_crypto_rustcrypto::RustCryptoProvider::new())
}
