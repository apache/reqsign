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

use log::debug;

use reqsign_core::{Context, ProvideCredential, Result};

use crate::credential::{CatalogEntry, Credential, Endpoint};

use super::keystone::KeystoneCredentialProvider;

/// Environment variable names for OpenStack credentials.
///
/// Reqsign reads the names the OpenStack command line tools and SDKs use, so an
/// environment that already authenticates against Keystone works as is.
pub(crate) const OS_AUTH_URL: &str = "OS_AUTH_URL";
pub(crate) const OS_AUTH_TOKEN: &str = "OS_AUTH_TOKEN";
pub(crate) const OS_STORAGE_URL: &str = "OS_STORAGE_URL";
pub(crate) const OS_USERNAME: &str = "OS_USERNAME";
pub(crate) const OS_PASSWORD: &str = "OS_PASSWORD";
pub(crate) const OS_USER_DOMAIN_NAME: &str = "OS_USER_DOMAIN_NAME";
pub(crate) const OS_USER_DOMAIN_ID: &str = "OS_USER_DOMAIN_ID";
pub(crate) const OS_PROJECT_NAME: &str = "OS_PROJECT_NAME";
pub(crate) const OS_PROJECT_DOMAIN_NAME: &str = "OS_PROJECT_DOMAIN_NAME";
pub(crate) const OS_PROJECT_DOMAIN_ID: &str = "OS_PROJECT_DOMAIN_ID";

/// Credential provider that reads OpenStack credentials from environment variables.
///
/// A non-empty `OS_AUTH_TOKEN` is a pre-issued token and takes priority over
/// password authentication. It is returned directly without contacting Keystone,
/// which is how `swift auth` and other OpenStack clients support preauthenticated
/// requests. When it is set, `OS_AUTH_URL`, `OS_USERNAME`, and `OS_PASSWORD` are
/// not required. An empty `OS_AUTH_TOKEN` is ignored and does not shadow password
/// authentication.
///
/// A pre-issued token carries no service catalog. When it is paired with a
/// non-empty `OS_STORAGE_URL`, the provider records that URL as the public
/// `object-store` endpoint so callers can use the usual catalog lookup. The
/// endpoint remains optional because callers such as the OpenDAL Swift backend
/// already configure it separately.
///
/// For password authentication, the following variables are read:
///
/// Required:
/// - `OS_AUTH_URL` — Keystone v3 identity URL (e.g. `https://keystone.example.com/v3`)
/// - `OS_USERNAME` — OpenStack username
/// - `OS_PASSWORD` — OpenStack password
///
/// Optional:
/// - `OS_USER_DOMAIN_NAME` — User domain name (defaults to "Default")
/// - `OS_USER_DOMAIN_ID` — User domain ID (takes precedence over the name)
/// - `OS_PROJECT_NAME` — Project name for scoped tokens
/// - `OS_PROJECT_DOMAIN_NAME` — Project domain name
/// - `OS_PROJECT_DOMAIN_ID` — Project domain ID (takes precedence over the name)
///
/// Empty domain IDs are ignored. If neither project domain variable is set,
/// the project inherits the selected user domain.
#[derive(Debug, Default)]
pub struct EnvCredentialProvider;

impl EnvCredentialProvider {
    /// Create a new EnvCredentialProvider.
    pub fn new() -> Self {
        Self
    }
}

impl ProvideCredential for EnvCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        if let Some(token) = ctx.env_var(OS_AUTH_TOKEN) {
            if !token.is_empty() {
                let service_catalog = ctx
                    .env_var(OS_STORAGE_URL)
                    .filter(|url| !url.is_empty())
                    .map(|url| {
                        vec![CatalogEntry {
                            service_type: "object-store".to_string(),
                            endpoints: vec![Endpoint {
                                interface: "public".to_string(),
                                url,
                                region_id: None,
                                region: None,
                            }],
                        }]
                    })
                    .unwrap_or_default();

                debug!("loaded OpenStack auth token from {OS_AUTH_TOKEN}");

                return Ok(Some(Credential {
                    token,
                    expires_at: None,
                    service_catalog,
                }));
            }
        }

        let auth_url = match ctx.env_var(OS_AUTH_URL) {
            Some(v) if !v.is_empty() => v,
            _ => {
                debug!("{OS_AUTH_URL} not set, skipping env credential provider");
                return Ok(None);
            }
        };

        let username = match ctx.env_var(OS_USERNAME) {
            Some(v) if !v.is_empty() => v,
            _ => {
                debug!("{OS_USERNAME} not set, skipping env credential provider");
                return Ok(None);
            }
        };

        let password = match ctx.env_var(OS_PASSWORD) {
            Some(v) if !v.is_empty() => v,
            _ => {
                debug!("{OS_PASSWORD} not set, skipping env credential provider");
                return Ok(None);
            }
        };

        let domain_name = ctx
            .env_var(OS_USER_DOMAIN_NAME)
            .unwrap_or_else(|| "Default".to_string());

        debug!("loaded OpenStack credentials from environment for user: {username}");

        let mut provider = KeystoneCredentialProvider::new(&auth_url)
            .with_username(&username)
            .with_password(&password)
            .with_user_domain_name(&domain_name);

        if let Some(domain_id) = ctx.env_var(OS_USER_DOMAIN_ID) {
            provider = provider.with_user_domain_id(domain_id);
        }
        if let Some(domain_name) = ctx.env_var(OS_PROJECT_DOMAIN_NAME) {
            provider = provider.with_project_domain_name(domain_name);
        }
        if let Some(domain_id) = ctx.env_var(OS_PROJECT_DOMAIN_ID) {
            provider = provider.with_project_domain_id(domain_id);
        }
        if let Some(project_name) = ctx.env_var(OS_PROJECT_NAME) {
            if !project_name.is_empty() {
                provider = provider.with_project_name(project_name);
            }
        }

        provider.provide_credential(ctx).await
    }
}
