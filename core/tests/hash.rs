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
use reqsign_core::hash::{
    base64_decode, base64_encode, base64_hmac_sha1, base64_hmac_sha256, hex_hmac_sha1,
    hex_hmac_sha256, hex_sha1, hex_sha256,
};

#[derive(Debug)]
struct Expected(u8);

impl<const N: usize> Hash<N> for Expected {
    fn hash(&self, input: &[u8]) -> reqsign_core::Result<[u8; N]> {
        assert_eq!(input, INPUT);
        Ok([self.0; N])
    }
}

impl<const N: usize> Hmac<N> for Expected {
    fn hmac(&self, key: &[u8], input: &[u8]) -> reqsign_core::Result<[u8; N]> {
        assert_eq!(key, KEY);
        self.hash(input)
    }
}

const INPUT: &[u8] = b"GET /bucket/object?partNumber=1&uploadId=example";
const KEY: &[u8] = b"reqsign-test-secret-key-material";

#[test]
fn encoded_hash_helpers_preserve_inputs_and_format_canned_bytes() {
    let provider = CryptoProvider::new()
        .with_sha1(Expected(1))
        .with_sha256(Expected(2))
        .with_hmac_sha1(Expected(3))
        .with_hmac_sha256(Expected(4));

    assert_eq!(
        hex_sha1(&provider, INPUT).expect("hex SHA-1 must succeed"),
        "0101010101010101010101010101010101010101"
    );
    assert_eq!(
        hex_sha256(&provider, INPUT).expect("hex SHA-256 must succeed"),
        "0202020202020202020202020202020202020202020202020202020202020202"
    );
    assert_eq!(
        hex_hmac_sha1(&provider, KEY, INPUT).expect("hex HMAC-SHA1 must succeed"),
        "0303030303030303030303030303030303030303"
    );
    assert_eq!(
        hex_hmac_sha256(&provider, KEY, INPUT).expect("hex HMAC-SHA256 must succeed"),
        "0404040404040404040404040404040404040404040404040404040404040404"
    );
    assert_eq!(
        base64_hmac_sha1(&provider, KEY, INPUT).expect("base64 HMAC-SHA1 must succeed"),
        "AwMDAwMDAwMDAwMDAwMDAwMDAwM="
    );
    assert_eq!(
        base64_hmac_sha256(&provider, KEY, INPUT).expect("base64 HMAC-SHA256 must succeed"),
        "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
    );
}

#[test]
fn base64_helpers_remain_pure_encoding_utilities() {
    let encoded = base64_encode(b"\x00binary\xff");
    assert_eq!(
        base64_decode(&encoded).expect("base64 decode must succeed"),
        b"\x00binary\xff"
    );
    assert_eq!(encoded, "AGJpbmFyef8=");
}
