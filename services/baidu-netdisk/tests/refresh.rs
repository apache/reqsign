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

#![cfg(not(target_arch = "wasm32"))]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use reqsign_baidu_netdisk::{RefreshCredentialProvider, exchange_refresh_token};
use reqsign_core::{Context, Error, ErrorKind, HttpSend, ProvideCredential, Result};

#[derive(Debug)]
struct ResponseFor {
    token: &'static str,
    body: &'static str,
}

impl HttpSend for ResponseFor {
    async fn http_send(&self, request: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
        assert_eq!(request.method(), http::Method::GET);
        assert_eq!(request.uri().authority().unwrap(), "openapi.baidu.com");
        assert_eq!(request.uri().path(), "/oauth/2.0/token");
        let query = form_urlencoded::parse(request.uri().query().unwrap().as_bytes())
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(query["grant_type"], "refresh_token");
        assert_eq!(query["client_id"], "id");
        assert_eq!(query["client_secret"], "secret");
        assert_eq!(query["refresh_token"], self.token);
        Ok(http::Response::new(Bytes::from_static(
            self.body.as_bytes(),
        )))
    }
}

fn endpoint(token: &'static str, body: &'static str) -> Context {
    Context::new().with_http_send(ResponseFor { token, body })
}

const FIRST: &str =
    r#"{"access_token":"access1","refresh_token":"second+token","expires_in":3600}"#;

#[tokio::test]
async fn host_can_restart_with_the_saved_replacement() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let saved = dir.path().join("refresh-token");
    {
        let ctx = endpoint("first", FIRST);
        let result = exchange_refresh_token(&ctx, "id", "secret", "first").await?;
        fs::write(&saved, result.refresh_token).unwrap();
        let credential = result.credential?;
        assert_eq!(credential.access_token(), "access1");
        assert!(credential.expires_at().is_some());
    }

    let ctx = endpoint(
        "second+token",
        r#"{"access_token":"access2","refresh_token":"third","expires_in":3600}"#,
    );
    let token = fs::read_to_string(saved).unwrap();
    let result = exchange_refresh_token(&ctx, "id", "secret", &token).await?;
    assert_eq!(result.refresh_token, "third");
    assert_eq!(result.credential?.access_token(), "access2");
    Ok(())
}

#[tokio::test]
async fn host_receives_rotation_even_when_access_or_expiry_is_unusable() -> Result<()> {
    for body in [
        r#"{"refresh_token":"next","expires_in":3600}"#,
        r#"{"refresh_token":"next","access_token":"","expires_in":3600}"#,
        r#"{"refresh_token":"next","access_token":"a"}"#,
        r#"{"refresh_token":"next","access_token":"a","expires_in":"bad"}"#,
        r#"{"refresh_token":"next","access_token":"a","expires_in":1e999}"#,
        r#"{"refresh_token":"next","access_token":"a","expires_in":0}"#,
    ] {
        let result =
            exchange_refresh_token(&endpoint("first", body), "id", "secret", "first").await?;
        assert_eq!(result.refresh_token, "next");
        assert_eq!(
            result.credential.unwrap_err().kind(),
            ErrorKind::CredentialInvalid
        );
    }
    Ok(())
}

#[tokio::test]
async fn provider_retries_a_failed_save_before_reporting_the_access_error() -> Result<()> {
    let attempts = Arc::new(AtomicUsize::new(0));
    let provider = RefreshCredentialProvider::new("id", "secret", "first", {
        let attempts = Arc::clone(&attempts);
        move |replacement| {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                replacement,
                if attempt < 2 { "second+token" } else { "third" }
            );
            if attempt == 0 {
                return Err(Error::unexpected("store unavailable"));
            }
            Ok(())
        }
    })?;
    let ctx = endpoint("first", r#"{"refresh_token":"second+token"}"#);
    assert_eq!(
        provider.provide_credential(&ctx).await.unwrap_err().kind(),
        ErrorKind::Unexpected
    );
    // No transport is available for this retry. Only the save may run again.
    assert_eq!(
        provider
            .clone()
            .provide_credential(&Context::new())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CredentialInvalid
    );
    let ctx = endpoint(
        "second+token",
        r#"{"refresh_token":"third","access_token":"valid","expires_in":3600}"#,
    );
    assert_eq!(
        provider
            .provide_credential(&ctx)
            .await?
            .unwrap()
            .access_token(),
        "valid"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    Ok(())
}
