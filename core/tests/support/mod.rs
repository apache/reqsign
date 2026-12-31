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

use reqsign_core::Result;
use reqsign_core::crypto::{CryptoProvider, Hash};

#[derive(Debug)]
struct ByteHash(u8);

impl Hash<32> for ByteHash {
    fn hash(&self, _: &[u8]) -> Result<[u8; 32]> {
        Ok([self.0; 32])
    }
}

pub fn provider(byte: u8) -> CryptoProvider {
    CryptoProvider::new().with_sha256(ByteHash(byte))
}
