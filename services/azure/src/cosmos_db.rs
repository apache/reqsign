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

//! Master key authorization generation for the Azure Cosmos DB SQL API.

use percent_encoding::utf8_percent_encode;
use reqsign_core::crypto::CryptoProvider;
use reqsign_core::{Error, Result, hash};
use zeroize::Zeroizing;

use crate::TOKEN_COMPONENT;

/// Generate a master key authorization header for the Azure Cosmos DB SQL API.
///
/// `provider` supplies the HMAC-SHA256 operation; callers with a
/// [`Context`](reqsign_core::Context) pass `ctx.crypto_provider()?`.
///
/// `method` is the HTTP method and `resource_type` is the resource category, such
/// as `dbs`, `colls`, or `docs` (or an empty string for account-level requests
/// such as `GET /` to read database account properties). `resource_link` is the
/// case-sensitive resource identity, without a leading slash or query string.
/// For operations on a set of resources (list, create, or query), pass the
/// parent resource's identity; use an empty string for operations on the
/// database account or the set of databases.
///
/// `date` must be an HTTP-date in UTC, such as `Thu, 27 Apr 2017 00:51:12 GMT`.
/// Send that same value in the request's `x-ms-date` header, and set
/// `x-ms-version` to the Cosmos DB API version you use (for example,
/// `2018-12-31`). This function lowercases the method, resource type, and date
/// for signing, while preserving the resource link exactly.
///
/// `master_key` is the Base64-encoded account key supplied by Azure. The returned
/// value is the percent-encoded `type=master&ver=1.0&sig=...` authorization
/// string, ready for the HTTP `Authorization` header. Do not encode it again.
/// Treat the returned value as a secret.
///
/// # Errors
///
/// Returns an error if the key is empty or malformed, if the method or date is
/// empty, if a signing field contains a newline, or if the configured
/// [`CryptoProvider`] fails to compute HMAC-SHA256.
///
/// # References
///
/// [Microsoft's master key signing specification and example](https://learn.microsoft.com/en-us/rest/api/cosmos-db/access-control-on-cosmosdb-resources)
pub fn generate_authorization(
    provider: &dyn CryptoProvider,
    method: &str,
    resource_type: &str,
    resource_link: &str,
    date: &str,
    master_key: &str,
) -> Result<String> {
    if method.is_empty() || date.is_empty() {
        return Err(Error::request_invalid(
            "Cosmos DB authorization requires a method and date",
        ));
    }
    if [method, resource_type, resource_link, date]
        .iter()
        .any(|value| value.contains(['\r', '\n']))
    {
        return Err(Error::request_invalid(
            "Cosmos DB signing fields must not contain newlines",
        ));
    }
    if master_key.is_empty() {
        return Err(Error::credential_invalid("Cosmos DB master key is empty"));
    }
    let key = Zeroizing::new(
        hash::base64_decode(master_key)
            .map_err(|_| Error::credential_invalid("Cosmos DB master key is not valid Base64"))?,
    );
    let payload = format!(
        "{}\n{}\n{}\n{}\n\n",
        method.to_ascii_lowercase(),
        resource_type.to_ascii_lowercase(),
        resource_link,
        date.to_ascii_lowercase(),
    );
    let signature = hash::base64_hmac_sha256(provider, &key, payload.as_bytes())?;
    let authorization = format!("type=master&ver=1.0&sig={signature}");
    Ok(utf8_percent_encode(&authorization, TOKEN_COMPONENT).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use percent_encoding::percent_decode_str;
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

    // Public example key from Microsoft's "Example Encoding" table.
    // https://learn.microsoft.com/en-us/rest/api/cosmos-db/access-control-on-cosmosdb-resources
    const EXAMPLE_KEY: &str = concat!(
        "dsZQi3KtZmCv1ljt3VNWNm7sQUF1y5rJ",
        "fC6kv5JiwvW0EndXdDku/dkKBp8/ufDT",
        "oSxLzR4y+O/0H/t4bQtVNw==",
    );
    const DATE: &str = "Thu, 27 Apr 2017 00:51:12 GMT";

    #[test]
    fn microsoft_documentation_vector() -> Result<()> {
        let provider = RustCryptoProvider::new();
        let authorization =
            generate_authorization(&provider, "GET", "dbs", "dbs/ToDoList", DATE, EXAMPLE_KEY)?;
        // The docs use lowercase percent escapes; URI escape hex is case-insensitive.
        let expected =
            "type%3dmaster%26ver%3d1.0%26sig%3dc09PEVJrgp2uQRkr934kFbTqhByc7TVr3OHyqlu%2bc%2bc%3d";
        assert_eq!(
            percent_decode_str(&authorization).decode_utf8().unwrap(),
            percent_decode_str(expected).decode_utf8().unwrap(),
        );
        assert_eq!(
            authorization,
            "type%3Dmaster%26ver%3D1.0%26sig%3Dc09PEVJrgp2uQRkr934kFbTqhByc7TVr3OHyqlu%2Bc%2Bc%3D"
        );
        Ok(())
    }

    #[test]
    fn case_normalization_preserves_resource_link() -> Result<()> {
        let provider = RustCryptoProvider::new();
        let authorization =
            generate_authorization(&provider, "GET", "dbs", "dbs/ToDoList", DATE, EXAMPLE_KEY)?;
        assert_eq!(
            authorization,
            generate_authorization(
                &provider,
                "get",
                "DBS",
                "dbs/ToDoList",
                &DATE.to_ascii_lowercase(),
                EXAMPLE_KEY
            )?,
        );
        assert_ne!(
            authorization,
            generate_authorization(&provider, "GET", "dbs", "dbs/todolist", DATE, EXAMPLE_KEY)?,
        );
        Ok(())
    }

    #[test]
    fn feed_item_and_account_resource_links() -> Result<()> {
        // Fixed vectors evaluated with Microsoft's Node.js sample. Account
        // metadata (GET /) uses empty resource_type and resource_link; feed
        // operations sign the parent link; item operations sign the full link.
        let provider = RustCryptoProvider::new();
        for (method, resource_type, link, expected) in [
            (
                "GET",
                "",
                "",
                "type%3Dmaster%26ver%3D1.0%26sig%3Drp533%2Fe%2BAfAi87cI2Vg1QmCqQY1Ki3ryYkABWMvF9xw%3D",
            ),
            (
                "GET",
                "dbs",
                "",
                "type%3Dmaster%26ver%3D1.0%26sig%3DoMt68ghyVEcS70kOZOWyTYEgUkWNd441wEjKJu6kvcA%3D",
            ),
            (
                "POST",
                "docs",
                "dbs/ToDoList/colls/Items",
                "type%3Dmaster%26ver%3D1.0%26sig%3D1hQoluJ9G3Ls4EgDpVtLQz7smI6yOp0mpX%2BexxeUT3g%3D",
            ),
            (
                "GET",
                "docs",
                "dbs/ToDoList/colls/Items/docs/Task%2FOne",
                "type%3Dmaster%26ver%3D1.0%26sig%3DQX0k4q2AvNb5nT%2BrQygurciYLO4XXECFJdrS3h9ekw8%3D",
            ),
        ] {
            assert_eq!(
                generate_authorization(&provider, method, resource_type, link, DATE, EXAMPLE_KEY)?,
                expected,
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_keys_do_not_leak() {
        let provider = RustCryptoProvider::new();
        for key in ["", "private-key-is-not-base64!"] {
            let error = generate_authorization(&provider, "GET", "dbs", "dbs/ToDoList", DATE, key)
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
            if !key.is_empty() {
                assert!(!format!("{error:?}").contains(key));
                assert!(!error.to_string().contains(key));
            }
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn malformed_signing_fields() {
        let provider = RustCryptoProvider::new();
        for (method, resource_type, resource_link, date) in [
            ("", "dbs", "", DATE),
            ("GET", "dbs", "", ""),
            ("GET\n", "dbs", "", DATE),
            ("GET", "dbs\n", "", DATE),
            ("GET", "dbs", "dbs/ToDoList\n", DATE),
            ("GET", "dbs", "", "Thu, 27 Apr 2017 00:51:12 GMT\r\n"),
        ] {
            let error = generate_authorization(
                &provider,
                method,
                resource_type,
                resource_link,
                date,
                EXAMPLE_KEY,
            )
            .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::RequestInvalid);
        }
    }

    #[test]
    fn crypto_provider_error_propagates() {
        let error = generate_authorization(
            &FailingHmacProvider,
            "GET",
            "dbs",
            "dbs/ToDoList",
            DATE,
            EXAMPLE_KEY,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unexpected);
    }
}
