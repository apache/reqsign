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

#![cfg(all(feature = "azure-auth", feature = "default-crypto"))]

use reqsign::azure_auth::{cosmos_db, service_bus};
use reqsign::{Context, Result, RustCryptoProvider};

#[test]
fn facade_reexports_service_bus_and_cosmos_db_primitives() -> Result<()> {
    let ctx = Context::new().with_crypto(RustCryptoProvider::new());
    let crypto = ctx.crypto_provider()?;

    let sas = service_bus::generate_sas_token(
        crypto,
        "https://NAMESPACENAME.servicebus.windows.net",
        "POLICYNAME",
        "KEYVALUE",
        1438205742,
    )?;
    assert_eq!(
        sas,
        "SharedAccessSignature sr=https%3A%2F%2FNAMESPACENAME.servicebus.windows.net&sig=eMWUOUkyTCf8ecTaoMeiEQ0Ok3tO6w3TQyoHypzePOs%3D&se=1438205742&skn=POLICYNAME"
    );

    let auth = cosmos_db::generate_authorization(
        crypto,
        "GET",
        "dbs",
        "dbs/ToDoList",
        "Thu, 27 Apr 2017 00:51:12 GMT",
        concat!(
            "dsZQi3KtZmCv1ljt3VNWNm7sQUF1y5rJ",
            "fC6kv5JiwvW0EndXdDku/dkKBp8/ufDT",
            "oSxLzR4y+O/0H/t4bQtVNw==",
        ),
    )?;
    assert_eq!(
        auth,
        "type%3Dmaster%26ver%3D1.0%26sig%3Dc09PEVJrgp2uQRkr934kFbTqhByc7TVr3OHyqlu%2Bc%2Bc%3D"
    );

    Ok(())
}
