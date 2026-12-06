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

//! Shared Access Signature token generation for Azure Service Bus and Event Hubs.

use percent_encoding::utf8_percent_encode;
use reqsign_core::crypto::CryptoProvider;
use reqsign_core::{Error, Result, hash};

use crate::TOKEN_COMPONENT;

/// Generate a Shared Access Signature for Azure Service Bus or Event Hubs.
///
/// `provider` supplies the HMAC-SHA256 operation; callers with a
/// [`Context`](reqsign_core::Context) pass `ctx.crypto_provider()?`.
///
/// `resource_uri` is the audience covered by the token, such as
/// `https://example.servicebus.windows.net/myqueue`. Pass the intended URI with
/// its existing percent escapes intact. This function percent-encodes the whole
/// audience as a token field, without decoding or changing its case.
///
/// `key_name` is the shared access policy name. `key` is the shared access key
/// exactly as Azure provides it: its text bytes are used directly, without
/// Base64 decoding. `expires_at` is an absolute Unix timestamp in seconds; the
/// caller chooses the expiry and is responsible for ensuring it is in the future.
///
/// The returned value includes the `SharedAccessSignature` prefix and can be
/// used directly as the HTTP `Authorization` header. Treat it as a secret.
///
/// # Errors
///
/// Returns an error if the resource URI, key name, or key is empty, or if the
/// configured [`CryptoProvider`] fails to compute HMAC-SHA256.
///
/// # References
///
/// - [Service Bus SAS authentication](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-sas)
/// - [Microsoft's token generation samples](https://learn.microsoft.com/en-us/rest/api/eventhub/generate-sas-token)
pub fn generate_sas_token(
    provider: &dyn CryptoProvider,
    resource_uri: &str,
    key_name: &str,
    key: &str,
    expires_at: u64,
) -> Result<String> {
    if resource_uri.is_empty() || key_name.is_empty() {
        return Err(Error::config_invalid(
            "Service Bus SAS requires a resource URI and key name",
        ));
    }
    if key.is_empty() {
        return Err(Error::credential_invalid("Service Bus SAS key is empty"));
    }

    let resource = utf8_percent_encode(resource_uri, TOKEN_COMPONENT);
    let string_to_sign = format!("{resource}\n{expires_at}");
    let signature = hash::base64_hmac_sha256(provider, key.as_bytes(), string_to_sign.as_bytes())?;
    let signature = utf8_percent_encode(&signature, TOKEN_COMPONENT);
    let key_name = utf8_percent_encode(key_name, TOKEN_COMPONENT);
    Ok(format!(
        "SharedAccessSignature sr={resource}&sig={signature}&se={expires_at}&skn={key_name}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqsign_core::ErrorKind;
    use reqsign_crypto_rustcrypto::RustCryptoProvider;

    #[derive(Debug)]
    struct FailingHmacProvider;

    impl CryptoProvider for FailingHmacProvider {
        fn sha1(&self, _: &[u8]) -> Result<[u8; 20]> {
            unreachable!()
        }

        fn sha256(&self, _: &[u8]) -> Result<[u8; 32]> {
            unreachable!()
        }

        fn hmac_sha1(&self, _: &[u8], _: &[u8]) -> Result<[u8; 20]> {
            unreachable!()
        }

        fn hmac_sha256(&self, _: &[u8], _: &[u8]) -> Result<[u8; 32]> {
            Err(Error::unexpected("simulated HMAC failure"))
        }
    }

    // Expected tokens come from Microsoft's Node.js sample with its clock fixed
    // so that ttl = 1438205742. The sample uses the key text directly.
    // https://learn.microsoft.com/en-us/rest/api/eventhub/generate-sas-token#nodejs
    #[test]
    fn microsoft_node_sample() -> Result<()> {
        let provider = RustCryptoProvider::new();
        let token = generate_sas_token(
            &provider,
            "https://NAMESPACENAME.servicebus.windows.net",
            "POLICYNAME",
            "KEYVALUE",
            1438205742,
        )?;
        assert_eq!(
            token,
            "SharedAccessSignature sr=https%3A%2F%2FNAMESPACENAME.servicebus.windows.net&sig=eMWUOUkyTCf8ecTaoMeiEQ0Ok3tO6w3TQyoHypzePOs%3D&se=1438205742&skn=POLICYNAME"
        );
        Ok(())
    }

    #[test]
    fn encoded_audience_and_key_name() -> Result<()> {
        // Existing escapes, case, query delimiters and literal '+' must survive
        // the token-field encoding. The Base64-looking key is still text.
        let provider = RustCryptoProvider::new();
        let token = generate_sas_token(
            &provider,
            "https://Example.servicebus.windows.net/Queue%2FName?x=a+b&x=%2B",
            "Send & Listen+é",
            "c2VjcmV0",
            1438205742,
        )?;
        assert_eq!(
            token,
            "SharedAccessSignature sr=https%3A%2F%2FExample.servicebus.windows.net%2FQueue%252FName%3Fx%3Da%2Bb%26x%3D%252B&sig=09EWQ0HK%2FgGisqsDQzGQ58gdJVQ7kQ2ELQJAnAXrMRM%3D&se=1438205742&skn=Send%20%26%20Listen%2B%C3%A9"
        );
        Ok(())
    }

    #[test]
    fn missing_inputs() {
        let provider = RustCryptoProvider::new();
        for (uri, name, key, kind) in [
            ("", "policy", "key", ErrorKind::ConfigInvalid),
            ("sb://example/queue", "", "key", ErrorKind::ConfigInvalid),
            (
                "sb://example/queue",
                "policy",
                "",
                ErrorKind::CredentialInvalid,
            ),
        ] {
            let error = generate_sas_token(&provider, uri, name, key, 1438205742).unwrap_err();
            assert_eq!(error.kind(), kind);
        }
    }

    #[test]
    fn crypto_provider_error_propagates() {
        let error = generate_sas_token(
            &FailingHmacProvider,
            "https://example.servicebus.windows.net/myqueue",
            "SendPolicy",
            "secret-key",
            1438205742,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unexpected);
    }
}
