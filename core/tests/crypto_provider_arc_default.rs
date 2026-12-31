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

use reqsign_core::crypto::{CryptoProvider, SecureRandom};
use std::sync::Arc;

#[derive(Debug)]
struct Fixed;

impl SecureRandom for Fixed {
    fn fill(&self, dest: &mut [u8]) -> reqsign_core::Result<()> {
        dest.fill(7);
        Ok(())
    }
}

#[test]
fn installed_provider_forwards_to_shared_random_source() {
    let random: Arc<dyn SecureRandom> = Arc::new(Fixed);
    CryptoProvider::new()
        .with_random(random)
        .install_default()
        .unwrap();
    let mut bytes = [0; 8];
    CryptoProvider::get_default()
        .unwrap()
        .fill_random(&mut bytes)
        .unwrap();
    assert_eq!(bytes, [7; 8]);
}
