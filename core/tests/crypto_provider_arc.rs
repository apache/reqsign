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

use reqsign_core::crypto::{CryptoProvider, Hash, Hmac};
use reqsign_core::{Error, ErrorKind, Result};
use std::sync::Arc;

#[derive(Debug)]
struct Marker(u8);

impl Hash<32> for Marker {
    fn hash(&self, input: &[u8]) -> Result<[u8; 32]> {
        assert_eq!(input, b"message");
        Ok([self.0; 32])
    }
}

impl Hmac<32> for Marker {
    fn hmac(&self, key: &[u8], input: &[u8]) -> Result<[u8; 32]> {
        assert_eq!(key, b"key");
        self.hash(input)
    }
}

#[test]
fn compose_shared_components_and_clear_a_slot_on_a_clone() -> Result<()> {
    let hash: Arc<dyn Hash<32>> = Arc::new(Marker(1));
    let fallback = CryptoProvider::new()
        .with_sha256(Marker(2))
        .with_hmac_sha256(Arc::new(Marker(3)));
    let provider = CryptoProvider::new().with_sha256(hash).or(fallback.clone());
    assert_eq!(provider.sha256(b"message")?, [1; 32]);
    assert_eq!(provider.hmac_sha256(b"key", b"message")?, [3; 32]);

    let cleared = provider.clone().without_sha256();
    assert_eq!(
        cleared.sha256(b"message").unwrap_err().kind(),
        ErrorKind::ConfigInvalid
    );
    assert_eq!(cleared.or(fallback).sha256(b"message")?, [2; 32]);
    assert_eq!(provider.sha256(b"message")?, [1; 32]);
    Ok(())
}

#[test]
fn configured_errors_do_not_trigger_fallback() {
    #[derive(Debug)]
    struct Refuse;
    impl Hash<32> for Refuse {
        fn hash(&self, _: &[u8]) -> Result<[u8; 32]> {
            Err(Error::config_invalid("disabled by policy"))
        }
    }

    let provider = CryptoProvider::new()
        .with_sha256(Refuse)
        .or(CryptoProvider::new().with_sha256(Marker(2)));
    assert_eq!(
        provider.sha256(b"message").unwrap_err().to_string(),
        "disabled by policy"
    );
}
