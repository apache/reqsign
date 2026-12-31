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

//! The facade binds RustCrypto only when the global slot is empty.

#[cfg(all(feature = "default-context", feature = "default-crypto"))]
#[test]
fn default_context_binds_rustcrypto_without_installing_global() {
    use reqsign::crypto::{CryptoProvider, Hash};
    use reqsign::{Context, Result};

    #[derive(Debug)]
    struct TestProvider(u8);

    impl Hash<32> for TestProvider {
        fn hash(&self, _: &[u8]) -> Result<[u8; 32]> {
            Ok([self.0; 32])
        }
    }

    fn assert_sha256_abc(ctx: &Context) {
        assert_eq!(
            reqsign::hash::base64_encode(
                &ctx.crypto_provider()
                    .expect("provider must resolve")
                    .sha256(b"abc")
                    .expect("hashing must succeed")
            ),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
    }

    assert!(CryptoProvider::get_default().is_none());
    let ctx = reqsign::default_context();
    assert!(
        CryptoProvider::get_default().is_none(),
        "default_context must not install"
    );
    assert_sha256_abc(&ctx);

    CryptoProvider::new()
        .with_sha256(TestProvider(9))
        .install_default()
        .expect("global installation must succeed");
    assert_sha256_abc(&ctx);

    let after_global = reqsign::default_context();
    assert_eq!(
        after_global
            .crypto_provider()
            .expect("global must resolve")
            .sha256(b"x")
            .expect("global hashing must succeed"),
        [9; 32],
        "a default_context created after installation must use the global provider"
    );

    let explicit = Context::new().with_crypto(CryptoProvider::new().with_sha256(TestProvider(2)));
    assert_eq!(
        explicit
            .crypto_provider()
            .expect("explicit must resolve")
            .sha256(b"x")
            .expect("explicit hashing must succeed"),
        [2; 32],
        "an explicit binding must keep priority over the global provider"
    );

    let first = Context::new().with_crypto(CryptoProvider::new().with_sha256(TestProvider(4)));
    let second = Context::new().with_crypto(CryptoProvider::new().with_sha256(TestProvider(5)));
    assert_eq!(
        first
            .crypto_provider()
            .expect("first context must resolve")
            .sha256(b"x")
            .expect("first context hashing must succeed"),
        [4; 32]
    );
    assert_eq!(
        second
            .crypto_provider()
            .expect("second context must resolve")
            .sha256(b"x")
            .expect("second context hashing must succeed"),
        [5; 32]
    );
}
