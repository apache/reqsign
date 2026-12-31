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

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

#[cfg(feature = "rsa")]
mod rsa_signing {

    use reqsign_crypto_rustcrypto::default_provider;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::Verifier;
    use wasm_bindgen_test::wasm_bindgen_test;

    const KEY: &[u8] = include_bytes!("fixtures/rsa_pkcs8.pem");

    #[cfg(not(feature = "wasm-js"))]
    fn provider() -> reqsign_core::crypto::CryptoProvider {
        use reqsign_core::ErrorKind;
        use reqsign_core::crypto::SecureRandom;

        let empty = default_provider();
        assert_eq!(
            empty.fill_random(&mut [0; 8]).unwrap_err().kind(),
            ErrorKind::ConfigInvalid
        );
        assert_eq!(
            empty.rsa_pss_sha256_sign(KEY, b"x").unwrap_err().kind(),
            ErrorKind::ConfigInvalid
        );

        // Deterministic test input only. A real host must supply a CSPRNG.
        #[derive(Debug)]
        struct Fixture;
        impl SecureRandom for Fixture {
            fn fill(&self, dest: &mut [u8]) -> reqsign_core::Result<()> {
                dest.fill(0x42);
                Ok(())
            }
        }
        reqsign_crypto_rustcrypto::provider_with_random(Fixture)
    }

    #[wasm_bindgen_test]
    fn rsa_verifies_with_the_selected_random_source() {
        #[cfg(feature = "wasm-js")]
        let provider = default_provider();
        #[cfg(not(feature = "wasm-js"))]
        let provider = provider();

        let public = rsa::PrivateKey::from_pkcs8_pem(std::str::from_utf8(KEY).unwrap())
            .unwrap()
            .to_public_key();
        let message = b"wasm";
        let rs256 = provider.rsa_pkcs1v15_sha256_sign(KEY, message).unwrap();
        rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public.clone())
            .verify(message, &rs256.as_slice().try_into().unwrap())
            .unwrap();
        let ps256 = provider.rsa_pss_sha256_sign(KEY, message).unwrap();
        rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(public, 32)
            .verify(message, &ps256.as_slice().try_into().unwrap())
            .unwrap();
    }
}

#[cfg(feature = "wasm-js")]
mod web_random {
    use js_sys::{Function, Object, Reflect, Uint8Array};
    use reqsign_core::ErrorKind;
    use reqsign_crypto_rustcrypto::default_provider;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn fills_both_sides_of_the_web_crypto_quota() {
        let mut bytes = vec![0; 70_000];
        default_provider().fill_random(&mut bytes).unwrap();
        for chunk in bytes.chunks(65_536) {
            assert!(chunk.iter().any(|&byte| byte != 0));
        }
    }

    // Install the fixture only for the synchronous call and restore Node's
    // original property descriptor before any assertion or async work.
    fn with_crypto(crypto: &JsValue, dest: &mut [u8]) -> reqsign_core::Result<()> {
        let global = js_sys::global();
        let name = JsValue::from_str("crypto");
        let original = Object::get_own_property_descriptor(&global, &name);
        let descriptor = Object::new();
        Reflect::set(&descriptor, &"value".into(), crypto).unwrap();
        Reflect::set(&descriptor, &"configurable".into(), &JsValue::TRUE).unwrap();
        Object::define_property(&global, &name, &descriptor);
        let result = default_provider().fill_random(dest);
        Object::define_property(&global, &name, &original.unchecked_into());
        result
    }

    #[wasm_bindgen_test]
    fn empty_input_needs_no_crypto_and_missing_sources_fail_closed() {
        with_crypto(&JsValue::UNDEFINED, &mut []).unwrap();
        let invalid = Object::new();
        Reflect::set(&invalid, &"getRandomValues".into(), &JsValue::FALSE).unwrap();
        for source in [
            JsValue::UNDEFINED,
            JsValue::NULL,
            Object::new().into(),
            invalid.into(),
        ] {
            let err = with_crypto(&source, &mut [0; 8]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unexpected);
        }
    }

    #[wasm_bindgen_test]
    fn throwing_host_leaves_destination_untouched_and_temporary_buffer_cleared() {
        let crypto = Object::new();
        let throwing = Function::new_with_args(
            "buf",
            "this.buffer = buf; buf.fill(1); throw new Error('test exception');",
        );
        Reflect::set(&crypto, &"getRandomValues".into(), &throwing).unwrap();
        let mut dest = [42; 8];
        let err = with_crypto(&crypto, &mut dest).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unexpected);
        assert_eq!(dest, [42; 8]);
        let buffer = Reflect::get(&crypto, &"buffer".into())
            .unwrap()
            .dyn_into::<Uint8Array>()
            .unwrap();
        assert_eq!(buffer.to_vec(), [0; 8]);
    }
}
