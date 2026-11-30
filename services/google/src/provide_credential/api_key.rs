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

use std::fmt;

use reqsign_core::{Context, Error, ProvideCredential, Result};

use crate::Credential;

#[derive(Clone)]
enum Source {
    Key(String),
    Env(String),
}

/// Provides an explicitly configured Google API key for header authentication.
#[derive(Clone)]
pub struct ApiKeyCredentialProvider {
    source: Source,
}

impl fmt::Debug for ApiKeyCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyCredentialProvider")
            .finish_non_exhaustive()
    }
}

impl ApiKeyCredentialProvider {
    /// Use the supplied API key.
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            source: Source::Key(key.into()),
        }
    }

    /// Read the named variable from the signing context.
    ///
    /// An unset variable yields `Ok(None)`. An explicitly empty key is invalid.
    pub fn from_env(var: impl Into<String>) -> Self {
        Self {
            source: Source::Env(var.into()),
        }
    }
}

impl ProvideCredential for ApiKeyCredentialProvider {
    type Credential = Credential;

    async fn provide_credential(&self, ctx: &Context) -> Result<Option<Self::Credential>> {
        let key = match &self.source {
            Source::Key(key) => key.clone(),
            Source::Env(var) => match ctx.env_var(var) {
                Some(key) => key,
                None => return Ok(None),
            },
        };
        if key.is_empty() {
            return Err(Error::credential_invalid("Google API key is empty"));
        }
        Ok(Some(Credential::with_api_key(key)))
    }
}
