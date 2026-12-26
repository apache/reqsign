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

#![doc = include_str!("../README.md")]

use reqsign_core::{Result, Sleep};
use std::time::Duration;

/// Waits using Tokio's time driver on native targets.
///
/// Polling the wait requires a Tokio runtime with time enabled and panics
/// without one. On WebAssembly, the wait returns an unsupported-operation error.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioSleep;

#[cfg(not(target_family = "wasm"))]
impl Sleep for TokioSleep {
    async fn sleep(&self, duration: Duration) -> Result<()> {
        tokio::time::sleep(duration).await;
        Ok(())
    }
}

#[cfg(target_family = "wasm")]
impl Sleep for TokioSleep {
    async fn sleep(&self, _duration: Duration) -> Result<()> {
        Err(reqsign_core::Error::unexpected(
            "TokioSleep is unsupported on wasm targets",
        ))
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn waits_for_the_requested_duration() {
        let start = Instant::now();
        let duration = Duration::from_secs(3);
        TokioSleep.sleep(duration).await.unwrap();
        assert_eq!(start.elapsed(), duration);
    }
}
