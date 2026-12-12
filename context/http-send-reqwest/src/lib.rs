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

//! Reqwest-based HTTP client implementation for reqsign.
//!
//! This crate provides `ReqwestHttpSend`, an HTTP client that implements
//! the `HttpSend` trait from `reqsign_core` using the popular reqwest library.
//!
//! ## Overview
//!
//! `ReqwestHttpSend` enables reqsign to send HTTP requests using reqwest's
//! powerful and feature-rich HTTP client. It handles the conversion between
//! standard `http` types and reqwest's types seamlessly.
//!
//! ## Example
//!
//! ```no_run
//! use reqsign_core::Context;
//! use reqsign_http_send_reqwest::ReqwestHttpSend;
//! use reqwest::Client;
//!
//! #[tokio::main]
//! async fn main() {
//!     // Use default client
//!     let ctx = Context::new()
//!         .with_http_send(ReqwestHttpSend::default());
//!
//!     // Or use a custom configured client
//!     let client = Client::builder()
//!         .timeout(std::time::Duration::from_secs(30))
//!         .build()
//!         .unwrap();
//!
//!     let ctx = Context::new()
//!         .with_http_send(ReqwestHttpSend::new(client));
//! }
//! ```
//!
//! ## Usage with Service Signers
//!
//! ```no_run
//! use reqsign_core::{Context, Signer};
//! use reqsign_http_send_reqwest::ReqwestHttpSend;
//! use bytes::Bytes;
//!
//! # async fn example() -> anyhow::Result<()> {
//! // Create context with reqwest HTTP client
//! let ctx = Context::new()
//!     .with_http_send(ReqwestHttpSend::default());
//!
//! // The context can send HTTP requests
//! let req = http::Request::builder()
//!     .method("GET")
//!     .uri("https://api.example.com")
//!     .body(Bytes::new())?;
//!
//! let resp = ctx.http_send(req).await?;
//! println!("Response status: {}", resp.status());
//! # Ok(())
//! # }
//! ```
//!
//! ## Custom Client Configuration
//!
//! ```no_run
//! use reqsign_http_send_reqwest::ReqwestHttpSend;
//! use reqwest::Client;
//! use std::time::Duration;
//!
//! // Configure reqwest client with custom settings
//! let client = Client::builder()
//!     .timeout(Duration::from_secs(60))
//!     .pool_max_idle_per_host(10)
//!     .user_agent("my-app/1.0")
//!     .build()
//!     .unwrap();
//!
//! // Use the custom client
//! let http_send = ReqwestHttpSend::new(client);
//! ```
#[cfg(target_arch = "wasm32")]
use asyncband::oneshot;
use bytes::Bytes;
#[cfg(target_arch = "wasm32")]
use bytes::BytesMut;
#[cfg(target_arch = "wasm32")]
use futures_util::StreamExt;
#[cfg(not(target_arch = "wasm32"))]
use http_body_util::{BodyExt, LengthLimitError, Limited};
use reqsign_core::{Error, HttpSend, Result};
#[cfg(not(target_arch = "wasm32"))]
use reqwest::Response;
use reqwest::{Client, Request};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::spawn_local;

/// Reqwest-based implementation of the `HttpSend` trait.
///
/// This struct wraps a `reqwest::Client` and provides HTTP request
/// functionality for the reqsign ecosystem.
#[derive(Debug, Default)]
pub struct ReqwestHttpSend {
    client: Client,
    max_response_body_size: Option<usize>,
}

impl ReqwestHttpSend {
    /// Create a new ReqwestHttpSend with a custom reqwest::Client.
    ///
    /// This allows you to configure the client with specific settings
    /// like timeouts, proxies, or custom headers.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use reqsign_http_send_reqwest::ReqwestHttpSend;
    /// use reqwest::Client;
    ///
    /// let client = Client::builder()
    ///     .timeout(std::time::Duration::from_secs(30))
    ///     .build()
    ///     .unwrap();
    ///
    /// let http_send = ReqwestHttpSend::new(client);
    /// ```
    pub fn new(client: Client) -> Self {
        Self {
            client,
            max_response_body_size: None,
        }
    }

    /// Limit the number of response body bytes buffered by this adapter.
    ///
    /// The limit applies to both known and streaming response lengths. A
    /// response that exceeds it returns an error before it is handed to the
    /// caller. The default is unlimited for compatibility with existing users.
    pub fn with_max_response_body_size(mut self, limit: usize) -> Self {
        self.max_response_body_size = Some(limit);
        self
    }

    /// Remove a previously configured response body size limit.
    pub fn without_max_response_body_size(mut self) -> Self {
        self.max_response_body_size = None;
        self
    }

    /// Return the configured response body size limit, if any.
    pub fn max_response_body_size(&self) -> Option<usize> {
        self.max_response_body_size
    }
}
impl HttpSend for ReqwestHttpSend {
    async fn http_send(&self, req: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
        let req = Request::try_from(req)
            .map_err(|e| Error::unexpected("failed to convert request").with_source(e))?;

        #[cfg(not(target_arch = "wasm32"))]
        {
            return http_send_native(&self.client, req, self.max_response_body_size).await;
        }

        #[cfg(target_arch = "wasm32")]
        {
            return http_send_wasm(&self.client, req, self.max_response_body_size).await;
        }
    }
}

const RESPONSE_BODY_LIMIT_MESSAGE: &str = "HTTP response body exceeds configured limit";

fn response_body_limit_error(limit: usize) -> Error {
    Error::unexpected(RESPONSE_BODY_LIMIT_MESSAGE).with_context(format!("limit: {limit} bytes"))
}

#[cfg(any(target_arch = "wasm32", test))]
fn body_size_exceeds_limit(size: usize, chunk_size: usize, limit: usize) -> bool {
    chunk_size > limit.saturating_sub(size)
}

#[cfg(not(target_arch = "wasm32"))]
async fn http_send_native(
    client: &Client,
    req: Request,
    limit: Option<usize>,
) -> Result<http::Response<Bytes>> {
    let resp = client
        .execute(req)
        .await
        .map_err(|e| Error::unexpected("failed to send HTTP request").with_source(e))?;

    if let (Some(limit), Some(content_length)) = (limit, resp.content_length()) {
        if content_length > limit as u64 {
            return Err(response_body_limit_error(limit));
        }
    }

    collect_native_response(resp, limit).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn collect_native_response(
    resp: Response,
    limit: Option<usize>,
) -> Result<http::Response<Bytes>> {
    let (parts, body) = http::Response::from(resp).into_parts();
    let collected = match limit {
        Some(limit) => Limited::new(body, limit).collect().await.map_err(|error| {
            if error.is::<LengthLimitError>() {
                response_body_limit_error(limit)
            } else {
                Error::unexpected("failed to collect response body")
                    .with_source(anyhow::Error::from_boxed(error))
            }
        })?,
        None => body.collect().await.map_err(|error| {
            Error::unexpected("failed to collect response body").with_source(error)
        })?,
    };
    Ok(http::Response::from_parts(parts, collected.to_bytes()))
}

#[cfg(target_arch = "wasm32")]
async fn http_send_wasm(
    client: &Client,
    req: Request,
    max_body_size: Option<usize>,
) -> Result<http::Response<Bytes>> {
    let (tx, rx) = oneshot::channel();
    let client = client.clone();

    // reqwest's wasm client is !Send, so drive the request on the local executor
    // and forward the result back through a channel to satisfy HttpSend's Send requirement.
    spawn_local(async move {
        let result = collect_wasm_response(client, req, max_body_size).await;
        let _ = tx.send(result);
    });

    rx.await
        .map_err(|_| Error::unexpected("failed to receive response from wasm task"))?
}

#[cfg(target_arch = "wasm32")]
async fn collect_wasm_response(
    client: Client,
    req: Request,
    limit: Option<usize>,
) -> Result<http::Response<Bytes>> {
    let resp = client
        .execute(req)
        .await
        .map_err(|e| Error::unexpected("failed to send HTTP request").with_source(e))?;

    if let (Some(limit), Some(content_length)) = (limit, resp.content_length()) {
        if content_length > limit as u64 {
            return Err(response_body_limit_error(limit));
        }
    }

    let status = resp.status();
    let headers = resp.headers().clone();
    let mut body = BytesMut::new();
    let mut stream = resp.bytes_stream();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|e| Error::unexpected("failed to collect response body").with_source(e))?;
        if let Some(limit) = limit {
            if body_size_exceeds_limit(body.len(), chunk.len(), limit) {
                return Err(response_body_limit_error(limit));
            }
        }
        body.extend_from_slice(&chunk);
    }

    let mut response = http::Response::new(body.freeze());
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use bytes::Bytes;
    use reqsign_core::HttpSend;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn response_body_limit_is_optional_and_configurable() {
        let http_send = ReqwestHttpSend::new(Client::new()).with_max_response_body_size(16);
        assert_eq!(http_send.max_response_body_size(), Some(16));
        assert_eq!(
            http_send
                .without_max_response_body_size()
                .max_response_body_size(),
            None
        );
        assert_eq!(ReqwestHttpSend::default().max_response_body_size(), None);
    }

    #[test]
    fn body_size_check_accepts_exact_limit() {
        assert!(!body_size_exceeds_limit(0, 8, 8));
        assert!(!body_size_exceeds_limit(4, 4, 8));
        assert!(body_size_exceeds_limit(4, 5, 8));
        assert!(body_size_exceeds_limit(usize::MAX, 1, usize::MAX));
    }

    #[tokio::test]
    async fn native_collector_preserves_metadata_with_and_without_a_limit() {
        for limit in [None, Some(10)] {
            let response = http::Response::builder()
                .version(http::Version::HTTP_2)
                .status(http::StatusCode::CREATED)
                .header("x-test", "value")
                .extension("metadata-marker")
                .body("0123456789")
                .unwrap();

            let response = collect_native_response(response.into(), limit)
                .await
                .unwrap();
            assert_eq!(response.version(), http::Version::HTTP_2);
            assert_eq!(response.status(), http::StatusCode::CREATED);
            assert_eq!(response.headers()["x-test"], "value");
            assert_eq!(
                response.extensions().get::<&str>(),
                Some(&"metadata-marker")
            );
            assert_eq!(response.body().as_ref(), b"0123456789");
        }
    }

    #[tokio::test]
    async fn native_collector_rejects_one_byte_over_the_limit() {
        let response = http::Response::new("01234567890");
        let error = collect_native_response(response.into(), Some(10))
            .await
            .expect_err("body over the limit must fail");
        assert!(error.to_string().contains(RESPONSE_BODY_LIMIT_MESSAGE));
    }

    async fn serve_response(body: &[u8], content_length: bool) -> String {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test server must bind");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("address must exist")
        );
        let body = body.to_vec();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("request must connect");
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).await.expect("request must read");

            let header = if content_length {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            stream
                .write_all(header.as_bytes())
                .await
                .expect("response headers must write");
            if content_length {
                stream.write_all(&body).await.expect("body must write");
            } else {
                for chunk in body.chunks(3) {
                    stream
                        .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await
                        .expect("chunk header must write");
                    stream.write_all(chunk).await.expect("chunk must write");
                    stream
                        .write_all(b"\r\n")
                        .await
                        .expect("chunk ending must write");
                }
                stream
                    .write_all(b"0\r\n\r\n")
                    .await
                    .expect("end must write");
            }
        });

        url
    }

    async fn get(http_send: &ReqwestHttpSend, url: String) -> Result<http::Response<Bytes>> {
        let request = http::Request::get(url)
            .body(Bytes::new())
            .expect("request must build");
        http_send.http_send(request).await
    }

    #[tokio::test]
    async fn rejects_response_that_exceeds_declared_content_length() {
        let url = serve_response(b"0123456789", true).await;
        let http_send = ReqwestHttpSend::default().with_max_response_body_size(9);

        let error = get(&http_send, url)
            .await
            .expect_err("oversized response must fail");
        assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
        assert!(error.to_string().contains(RESPONSE_BODY_LIMIT_MESSAGE));
        assert!(error.context().iter().any(|item| item.contains("9 bytes")));
    }

    #[tokio::test]
    async fn accepts_response_at_the_configured_limit() {
        let url = serve_response(b"0123456789", true).await;
        let http_send = ReqwestHttpSend::default().with_max_response_body_size(10);

        let response = get(&http_send, url).await.expect("response must fit");
        assert_eq!(response.body().as_ref(), b"0123456789" as &[u8]);
    }

    #[tokio::test]
    async fn limits_chunked_response_without_content_length() {
        let url = serve_response(b"0123456789", false).await;
        let http_send = ReqwestHttpSend::default().with_max_response_body_size(9);

        let error = get(&http_send, url)
            .await
            .expect_err("oversized chunked response must fail");
        assert!(error.to_string().contains(RESPONSE_BODY_LIMIT_MESSAGE));
    }

    #[tokio::test]
    async fn default_adapter_remains_unlimited() {
        let body = vec![b'x'; 32 * 1024];
        let url = serve_response(&body, false).await;

        let response = get(&ReqwestHttpSend::default(), url)
            .await
            .expect("default adapter must accept the response");
        assert_eq!(response.body(), &body);
    }
}
