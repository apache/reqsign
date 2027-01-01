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

//! Azure Storage signing implementation for reqsign.
//!
//! This crate provides comprehensive signing support for Azure Storage services
//! including Blob Storage, File Storage, Queue Storage, and Table Storage.
//!
//! ## Overview
//!
//! Azure Storage supports multiple authentication methods, and this crate
//! implements all major ones:
//!
//! - **Shared Key**: Using storage account access keys
//! - **SAS Token**: Pre-generated Shared Access Signature tokens
//! - **Bearer Token**: OAuth2/Azure AD authentication
//!
//! The [`api_key`] module provides explicit header authentication for other
//! Azure APIs that accept a static API or subscription key.
//!
//! ## Quick Start
//!
//! ```no_run
//! use anyhow::Result;
//! use reqsign_azure_storage::{DefaultCredentialProvider, RequestSigner};
//! use reqsign_core::{Context, Signer};
//! use reqsign_file_read_tokio::TokioFileRead;
//! use reqsign_http_send_reqwest::ReqwestHttpSend;
//! use reqwest::Client;
//!
//! #[tokio::main]
//! async fn main() -> Result<()> {
//!     // Create context
//!     let ctx = Context::new()
//!         .with_file_read(TokioFileRead::default())
//!         .with_http_send(ReqwestHttpSend::default());
//!
//!     // Create credential loader (will try multiple methods)
//!     let loader = DefaultCredentialProvider::new();
//!
//!     // Create request builder
//!     let builder = RequestSigner::new();
//!
//!     // Create the signer
//!     let signer = Signer::new(ctx, loader, builder);
//!
//!     // Sign requests
//!     let mut req = http::Request::get("https://mystorageaccount.blob.core.windows.net/container/blob")
//!         .body(())
//!         .unwrap()
//!         .into_parts()
//!         .0;
//!
//!     signer.sign(&mut req, None).await?;
//!     Ok(())
//! }
//! ```
//!
//! ## Credential Sources
//!
//! ### Environment Variables
//!
//! For Shared Key, `AZURE_STORAGE_ACCOUNT` is an alias for the account name
//! when `AZBLOB_ACCOUNT_NAME` and `AZURE_STORAGE_ACCOUNT_NAME` are unset.
//! After Shared Key, SAS, bearer, and connection string credentials, the
//! environment provider tries `AZURE_STORAGE_ACCOUNT` and `AZURE_STORAGE_KEY`
//! together. Both must be nonblank and any other account names must match.
//!
//! ```bash
//! # For Shared Key authentication
//! export AZURE_STORAGE_ACCOUNT_NAME=mystorageaccount
//! export AZURE_STORAGE_ACCOUNT_KEY=base64key
//!
//! # For SAS Token authentication
//! export AZURE_STORAGE_SAS_TOKEN=sv=2021-06-08&ss=b&srt=sco...
//!
//! # For Azure AD authentication
//! export AZURE_CLIENT_ID=client-id
//! export AZURE_CLIENT_SECRET=client-secret
//! export AZURE_TENANT_ID=tenant-id
//! ```
//!
//! ### Managed Identity
//!
//! The default chain includes [`ImdsCredentialProvider`] for Azure VM IMDS,
//! App Service, Functions, and Container Apps. The provider requests a token
//! for `https://storage.azure.com/` by default. To use managed identity directly
//! with a different token resource, pass that resource URI to the provider.
//!
//! ```no_run
//! use reqsign_azure_storage::ImdsCredentialProvider;
//!
//! let provider = ImdsCredentialProvider::new().with_resource("https://management.azure.com/");
//! ```
//!
//! Customize the default chain with slot-based builder APIs:
//!
//! ```no_run
//! use reqsign_azure_storage::{
//!     ClientSecretCredentialProvider, DefaultCredentialProvider,
//! };
//!
//! let loader = DefaultCredentialProvider::builder()
//!     .no_env()
//!     .client_secret(ClientSecretCredentialProvider::new().with_tenant_id("tenant-id"))
//!     .no_imds()
//!     .build();
//! ```
//!
//! ## Storage Services
//!
//! ### Blob Storage
//!
//! ```no_run
//! # use http::Request;
//! // List containers
//! let req = Request::get("https://account.blob.core.windows.net/?comp=list")
//!     .body(())
//!     .unwrap();
//!
//! // Get blob
//! let req = Request::get("https://account.blob.core.windows.net/container/blob.txt")
//!     .body(())
//!     .unwrap();
//! ```
//!
//! ### File Storage
//!
//! ```no_run
//! # use http::Request;
//! // List shares
//! let req = Request::get("https://account.file.core.windows.net/?comp=list")
//!     .body(())
//!     .unwrap();
//! ```
//!
//! ## Advanced Features
//!
//! ### Account SAS Generation
//!
//! Use [`AccountSasGranter`] to issue a SAS for explicit services, resource
//! types, and permissions within one storage account.
//!
//! ### Using Specific Credential Providers
//!
//! ```no_run
//! use reqsign_azure_storage::{StaticCredentialProvider, EnvCredentialProvider};
//!
//! // Use static credentials
//! let static_loader = StaticCredentialProvider::new_shared_key(
//!     "mystorageaccount",
//!     "base64key"
//! );
//!
//! // Or use environment variables
//! let env_loader = EnvCredentialProvider::new();
//! ```
//!
//! ## Examples
//!
//! Check out the examples directory for more detailed usage:
//! - [Blob storage operations](examples/blob_storage.rs)

pub mod api_key;

mod account_sas;
mod constants;
mod sas_response_overrides;
mod service_sas;
mod user_delegation;
mod user_delegation_sas;

mod credential;
pub use account_sas::{
    AccountSasConfig, AccountSasGrant, AccountSasGranter, AccountSasPermissions,
    AccountSasResourceTypes, AccountSasServices, AccountSasVersion,
};
pub use credential::Credential;
pub use sas_response_overrides::SasResponseOverrides;
pub use service_sas::{
    SasIpRange, ServiceSasBlobPermissions, ServiceSasConfig, ServiceSasContainerPermissions,
    ServiceSasFilePermissions, ServiceSasGrant, ServiceSasGranter, ServiceSasMode,
    ServiceSasQueuePermissions, ServiceSasResource, ServiceSasTarget, ServiceSasVersion,
    ServiceSharedAccessSignature,
};
pub use user_delegation_sas::{
    SasProtocol, UserDelegationSasGrant, UserDelegationSasGranter, UserDelegationSasPermissions,
};

mod sign_request;
pub use sign_request::{AddressingStyle, RequestSigner, SasResourceKind, SharedKeyMode};

mod provide_credential;
pub use provide_credential::*;

#[cfg(test)]
pub(crate) fn test_context() -> reqsign_core::Context {
    reqsign_core::Context::new().with_crypto(reqsign_crypto_rustcrypto::RustCryptoProvider::new())
}
