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

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response};
use reqsign_baidu_netdisk::{RefreshCredentialProvider, RequestSigner};
use reqsign_core::{Context, Error, ErrorKind, HttpSend, ProvideCredential, Result, Signer};

struct Transport<F>(F);

impl<F> fmt::Debug for Transport<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Transport")
    }
}

impl<F> HttpSend for Transport<F>
where
    F: Fn(Request<Bytes>) -> Result<Response<Bytes>> + Send + Sync + 'static,
{
    async fn http_send(&self, request: Request<Bytes>) -> Result<Response<Bytes>> {
        let response = (self.0)(request);
        // Keep each exchange in flight for one poll after dispatch.
        tokio::task::yield_now().await;
        response
    }
}

fn provider() -> RefreshCredentialProvider {
    RefreshCredentialProvider::new("id +", "secret&", "initial/?").unwrap()
}

#[tokio::test]
async fn signer_shares_inflight_refresh_then_renews_inside_the_expiry_window() -> Result<()> {
    let calls = AtomicUsize::new(0);
    let ctx = Context::new().with_http_send(Transport(move |req: Request<Bytes>| {
        assert_eq!(req.method(), http::Method::GET);
        assert_eq!(req.uri().scheme_str(), Some("https"));
        assert_eq!(req.uri().authority().unwrap(), "openapi.baidu.com");
        assert_eq!(req.uri().path(), "/oauth/2.0/token");
        assert!(req.body().is_empty());
        let (source, body) = match calls.fetch_add(1, Ordering::SeqCst) {
            0 => (
                "initial/?",
                r#"{"access_token":"first","refresh_token":"next +","expires_in":60}"#,
            ),
            1 => (
                "next +",
                r#"{"access_token":"second","refresh_token":"last","expires_in":3600}"#,
            ),
            _ => panic!("fresh access token should be cached"),
        };
        let query: BTreeMap<_, _> =
            form_urlencoded::parse(req.uri().query().unwrap().as_bytes()).collect();
        assert_eq!(query.len(), 4);
        assert_eq!(query["grant_type"], "refresh_token");
        assert_eq!(query["client_id"], "id +");
        assert_eq!(query["client_secret"], "secret&");
        assert_eq!(query["refresh_token"], source);
        Ok(Response::new(Bytes::from_static(body.as_bytes())))
    }));

    let signer = Signer::new(ctx, provider(), RequestSigner);
    let (first, waiter) = tokio::join!(signer.credential_for(None), signer.credential_for(None));
    assert_eq!(first?.access_token(), "first");
    assert_eq!(waiter?.access_token(), "first");
    for _ in 0..2 {
        let mut req = Request::get("https://pan.baidu.com/rest/2.0/xpan/file")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        signer.sign(&mut req, None).await?;
        assert_eq!(req.uri.query(), Some("access_token=second"));
    }
    Ok(())
}

#[tokio::test]
async fn rotation_survives_an_unusable_expiry_and_is_shared_by_provider_clones() -> Result<()> {
    let first = Context::new().with_http_send(Transport(|_| {
        Ok(Response::new(Bytes::from_static(
            br#"{"refresh_token":"replacement","expires_in":"invalid","access_token":"unusable"}"#,
        )))
    }));
    let provider = provider();
    let clone = provider.clone();
    assert_eq!(
        provider
            .provide_credential(&first)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CredentialInvalid
    );

    let next = Context::new().with_http_send(Transport(|req: Request<Bytes>| {
        assert!(
            req.uri()
                .query()
                .unwrap()
                .contains("refresh_token=replacement")
        );
        Ok(Response::new(Bytes::from_static(
            br#"{"access_token":"ok","refresh_token":"another","expires_in":3600}"#,
        )))
    }));
    assert_eq!(
        clone
            .provide_credential(&next)
            .await?
            .unwrap()
            .access_token(),
        "ok"
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_exchange_cannot_replay_the_spent_token() {
    let ctx = Context::new().with_http_send(Transport(|_| Ok(Response::new(Bytes::new()))));
    let provider = provider();
    tokio::select! {
        biased;
        _ = provider.provide_credential(&ctx) => panic!("exchange must be pending"),
        _ = std::future::ready(()) => {}
    }
    assert_spent(&provider).await;
}

async fn assert_spent(provider: &RefreshCredentialProvider) {
    let ctx =
        Context::new().with_http_send(Transport(|_| panic!("replayed a spent refresh token")));
    let err = provider.provide_credential(&ctx).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::CredentialInvalid);
    assert!(!err.is_retryable());
}

#[tokio::test]
async fn failed_exchanges_redact_secrets_and_require_a_new_grant() {
    let provider_debug = format!("{:?}", provider());
    for secret in ["id +", "secret&", "initial/?"] {
        assert!(!provider_debug.contains(secret));
    }
    for response in [
        Err(Error::unexpected("sensitive transport error").set_retryable(true)),
        Ok(Response::builder()
            .status(400)
            .body(Bytes::from_static(b"sensitive body"))
            .unwrap()),
        Ok(Response::new(Bytes::from_static(
            br#"{"error":"sensitive error"}"#,
        ))),
        Ok(Response::new(Bytes::from_static(
            b"malformed sensitive body",
        ))),
        Ok(Response::new(Bytes::from_static(
            br#"{"access_token":"sensitive","expires_in":3600}"#,
        ))),
        Ok(Response::new(Bytes::from_static(
            br#"{"refresh_token":"initial/?"}"#,
        ))),
    ] {
        let result = std::sync::Mutex::new(Some(response));
        let ctx = Context::new()
            .with_http_send(Transport(move |_| result.lock().unwrap().take().unwrap()));
        let provider = provider();
        let err = provider.provide_credential(&ctx).await.unwrap_err();
        assert!(!err.is_retryable());
        assert!(!format!("{err} {err:?}").contains("sensitive"));
        assert_spent(&provider).await;
    }
}
