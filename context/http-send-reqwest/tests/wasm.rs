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

#![cfg(target_arch = "wasm32")]

use bytes::Bytes;
use http::{Request, header};
use js_sys::wasm_bindgen::{JsCast, JsValue};
use js_sys::{Function, Promise};
use reqsign_core::HttpSend;
use reqsign_http_send_reqwest::ReqwestHttpSend;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::*;

#[wasm_bindgen_test]
async fn response_body_limit_is_inclusive() {
    let http_send = ReqwestHttpSend::default().with_max_response_body_size(10);
    // The authority lets http::Uri parse the URL. Fetch serves the data locally.
    let request = |payload: &str| {
        Request::get(format!("data://localhost/,{payload}"))
            .body(Bytes::new())
            .unwrap()
    };

    let response = http_send.http_send(request("0123456789")).await.unwrap();
    assert_eq!(response.body().as_ref(), b"0123456789");

    let error = http_send
        .http_send(request("01234567890"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
    assert!(
        error
            .to_string()
            .contains("HTTP response body exceeds configured limit")
    );
}

/// Start a one-request loopback server in the Node.js test runner.
async fn serve_gzip_response(payload: &str) -> String {
    let start = Function::new_with_args(
        "payload",
        r#"
        return (async () => {
            const { once } = await import('node:events');
            const { createServer } = await import('node:http');
            const { gzipSync } = await import('node:zlib');
            const compressed = gzipSync(payload);
            const server = createServer((_request, response) => {
                response.writeHead(200, {
                    'Content-Encoding': 'gzip',
                    'Content-Length': compressed.length,
                    'Connection': 'close',
                });
                response.end(compressed);
                server.close();
            });
            server.listen(0, '127.0.0.1');
            await once(server, 'listening');
            server.unref();
            return `http://127.0.0.1:${server.address().port}/`;
        })();
        "#,
    );
    let listening: Promise = start
        .call1(&JsValue::UNDEFINED, &JsValue::from_str(payload))
        .unwrap()
        .dyn_into()
        .unwrap();
    JsFuture::from(listening)
        .await
        .expect("gzip test server must start")
        .as_string()
        .unwrap()
}

#[wasm_bindgen_test]
async fn response_body_limit_counts_decoded_gzip_bytes() {
    const LIMIT: usize = 10;
    let http_send = ReqwestHttpSend::default().with_max_response_body_size(LIMIT);
    let request = |url: String| Request::get(url).body(Bytes::new()).unwrap();

    let url = serve_gzip_response("0123456789").await;
    let response = http_send.http_send(request(url)).await.unwrap();
    assert_eq!(response.body().as_ref(), b"0123456789");
    assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
    let encoded_size: usize = response.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(encoded_size > LIMIT);

    let url = serve_gzip_response("01234567890").await;
    let error = http_send.http_send(request(url)).await.unwrap_err();
    assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
    assert!(
        error
            .to_string()
            .contains("HTTP response body exceeds configured limit")
    );
}

#[wasm_bindgen_test]
async fn http_send_returns_error_for_unreachable_host() {
    let client = reqwest::Client::new();
    let http_send = ReqwestHttpSend::new(client);

    let req = Request::builder()
        .method("GET")
        .uri("https://nonexistent.invalid")
        .body(Bytes::new())
        .expect("request builds");

    let result = http_send.http_send(req).await;
    assert!(
        result.is_err(),
        "expected unreachable host to produce error"
    );
}
