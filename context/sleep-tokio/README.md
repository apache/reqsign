<!--
  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing,
  software distributed under the License is distributed on an
  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
  KIND, either express or implied.  See the License for the
  specific language governing permissions and limitations
  under the License.
-->

# reqsign-sleep-tokio

`TokioSleep` implements `reqsign_core::Sleep` with Tokio timers. Use it to
support deadlines such as AWS IMDSv2 region discovery in a custom context.

```rust
use reqsign_core::Context;
use reqsign_sleep_tokio::TokioSleep;

let ctx = Context::new().with_sleep(TokioSleep);
```

On native targets, run the wait inside a Tokio runtime with its time driver
enabled. On WebAssembly, `TokioSleep` returns an error. Supply a `Sleep`
implementation backed by your host's timer instead.

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
