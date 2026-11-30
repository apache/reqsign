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

mod default;
#[allow(unused_imports)]
pub use default::{
    DefaultCredentialProvider, DefaultCredentialProviderBuilder, EnvCredentialProvider,
    WellKnownCredentialProvider,
};

mod file;
pub use file::FileCredentialProvider;

mod parse;

pub(crate) mod vm_metadata;
pub use vm_metadata::VmMetadataCredentialProvider;

mod api_key;
pub use api_key::ApiKeyCredentialProvider;

mod id_token;
pub use id_token::{IdTokenCredentialProvider, VmIdTokenFormat};

mod self_signed_jwt;
pub use self_signed_jwt::SelfSignedJwtCredentialProvider;

mod static_provider;
pub use static_provider::StaticCredentialProvider;

mod token;
pub use token::TokenCredentialProvider;

mod service_account_token;
pub use service_account_token::ServiceAccountTokenCredentialProvider;

pub(crate) mod oauth;

mod authorized_user;
pub use authorized_user::AuthorizedUserCredentialProvider;
mod external_account;
pub use external_account::{ExternalAccountConfig, ExternalAccountCredentialProvider};

// Internal providers - not exported
mod impersonated_service_account;
