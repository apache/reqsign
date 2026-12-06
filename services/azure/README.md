# reqsign-azure

Lightweight signing primitives for Azure Service Bus, Event Hubs, and the Cosmos
DB SQL API. Use this crate directly, or enable `azure-auth` on the `reqsign`
facade and import `reqsign::azure_auth::{service_bus, cosmos_db}`.

Both modules reuse `reqsign_core::crypto::CryptoProvider::hmac_sha256` and add
no new external dependencies to the workspace. They share one opt-in crate and
release entry because their small interfaces and dependencies do not justify
separate packages. Azure Storage authentication stays in `reqsign-azure-storage`.

These helpers return authorization strings. They do not implement `SignRequest`
or use `Signer`: a Service Bus SAS token signs an audience and absolute expiry,
while Cosmos DB requires an operation-specific resource identity. For example,
listing documents signs the parent container rather than the request's full
path. Callers supply those inputs and a [`CryptoProvider`](reqsign_core::crypto::CryptoProvider)
(for example from `ctx.crypto_provider()?`), then insert the returned
authorization value into their request. This keeps credential discovery, token
caching, routing, AMQP operations, and retries in the embedding application.

## Service Bus and Event Hubs SAS

```rust
use reqsign_azure::service_bus::generate_sas_token;
use reqsign_crypto_rustcrypto::RustCryptoProvider;

# fn example() -> reqsign_core::Result<()> {
let crypto = RustCryptoProvider::new();
let token = generate_sas_token(
    &crypto,
    "https://example.servicebus.windows.net/myqueue",
    "SendPolicy",
    "<shared-access-key>",
    1893456000, // Absolute Unix timestamp in seconds, chosen by the caller.
)?;
let mut authorization = http::HeaderValue::from_str(&token)?;
authorization.set_sensitive(true);
let request = http::Request::post(
    "https://example.servicebus.windows.net/myqueue/messages",
)
.header(http::header::AUTHORIZATION, authorization)
.body("message")?;
# let _ = request;
# Ok(())
# }
```

Pass the shared access key exactly as Azure provides it. Service Bus and Event
Hubs use the key's text bytes directly, even when the key looks like Base64.
Pass the intended audience URI with its case and percent escapes intact. The
helper encodes that URI as a token field and signs the encoded representation.
Policy names are also encoded to keep them within their token field.

For Event Hubs, use the event hub URI as the audience and send the returned token
in the same `Authorization` header. Tokens grant access until their expiry;
avoid logging them.

The signing format follows [Microsoft's SAS generation samples](https://learn.microsoft.com/en-us/rest/api/eventhub/generate-sas-token)
and [Service Bus SAS authentication](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-sas).

## Cosmos DB master key authorization

```rust
use reqsign_azure::cosmos_db::generate_authorization;
use reqsign_core::time::Timestamp;
use reqsign_crypto_rustcrypto::RustCryptoProvider;

# fn example() -> reqsign_core::Result<()> {
let crypto = RustCryptoProvider::new();
let date = Timestamp::now().format_http_date();
let authorization = generate_authorization(
    &crypto,
    "GET",
    "dbs",
    "dbs/ToDoList",
    &date,
    "c2FtcGxlLWtleQ==", // Replace with your Base64-encoded account key.
)?;
let mut authorization = http::HeaderValue::from_str(&authorization)?;
authorization.set_sensitive(true);
let request = http::Request::get("https://example.documents.azure.com/dbs/ToDoList")
    .header(http::header::AUTHORIZATION, authorization)
    .header("x-ms-date", &date)
    .header("x-ms-version", "2018-12-31")
    .body(())?;
# let _ = request;
# Ok(())
# }
```

Send the exact date used for signing in `x-ms-date`. Set `x-ms-version` to the
Cosmos DB API version your application uses. The helper returns the complete,
percent-encoded authorization value; insert it into the header without encoding
it again.

Choose the resource type and resource link for the operation:

| Operation | Resource type | Resource link |
| --- | --- | --- |
| Get database account | Empty string | Empty string |
| Get database | `dbs` | `dbs/ToDoList` |
| List or create databases | `dbs` | Empty string |
| List, create, or query documents | `docs` | `dbs/ToDoList/colls/Items` |
| Get document | `docs` | `dbs/ToDoList/colls/Items/docs/Task1` |

Resource links are case-sensitive identities, without a leading slash or query
string. The helper preserves them exactly and lowercases only the method,
resource type, and date for signing. Cosmos DB master keys are Base64-decoded
before signing. Invalid-key errors omit the key. Avoid logging authorization
values.

See [Microsoft's master key signing specification](https://learn.microsoft.com/en-us/rest/api/cosmos-db/access-control-on-cosmosdb-resources)
for the signing format and published test vector.
