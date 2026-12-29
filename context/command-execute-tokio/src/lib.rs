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

//! Tokio-based command execution implementation for reqsign.
//!
//! This crate provides `TokioCommandExecute`, an async command executor that implements
//! the `CommandExecute` trait from `reqsign_core` using Tokio's process operations.
//!
//! ## Overview
//!
//! `TokioCommandExecute` enables reqsign to execute external commands asynchronously using
//! Tokio's process spawning capabilities. This is particularly useful when retrieving
//! credentials from external programs or CLI tools.
//!
//! ## Example
//!
//! ```ignore
//! use reqsign_core::Context;
//! use reqsign_command_execute_tokio::TokioCommandExecute;
//! use reqsign_file_read_tokio::TokioFileRead;
//! use reqsign_http_send_reqwest::ReqwestHttpSend;
//!
//! #[tokio::main]
//! async fn main() {
//!     // Create a context with Tokio command executor
//!     let ctx = Context::new()
//!         .with_file_read(TokioFileRead::default())
//!         .with_http_send(ReqwestHttpSend::default())
//!         .with_command_execute(TokioCommandExecute::default())
//!
//!         .unwrap();
//!
//!     // The context can now execute commands asynchronously
//!     match ctx.command_execute("echo", &["hello", "world"]).await {
//!         Ok(output) => {
//!             if output.success() {
//!                 println!("Output: {}", String::from_utf8_lossy(&output.stdout));
//!             }
//!         }
//!         Err(e) => eprintln!("Failed to execute command: {}", e),
//!     }
//! }
//! ```
//!
//! ## Usage with Service Signers
//!
//! ```ignore
//! use reqsign_core::{Context, Signer};
//! use reqsign_command_execute_tokio::TokioCommandExecute;
//! use reqsign_file_read_tokio::TokioFileRead;
//! use reqsign_http_send_reqwest::ReqwestHttpSend;
//!
//! # async fn example() -> anyhow::Result<()> {
//! // Cloud services that use external credential processes need command execution
//! let ctx = Context::new()
//!     .with_file_read(TokioFileRead::default())
//!     .with_http_send(ReqwestHttpSend::default())
//!     .with_command_execute(TokioCommandExecute::default())
//!     ?;
//!
//! // Create a signer that can execute credential helper processes
//! // let signer = Signer::new(ctx, credential_loader, request_builder);
//! # Ok(())
//! # }
//! ```
use reqsign_core::{CommandExecute, CommandOutput, Error, Result};
#[cfg(not(target_family = "wasm"))]
use std::process::{Output, Stdio};
use std::time::Duration;
#[cfg(not(target_family = "wasm"))]
use tokio::io::AsyncReadExt;
#[cfg(not(target_family = "wasm"))]
use tokio::process::{Child, Command};

/// Tokio-based implementation of the `CommandExecute` trait.
///
/// This struct provides async command execution capabilities using Tokio's
/// process spawning operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioCommandExecute;

impl TokioCommandExecute {
    /// Limit how long the adapter waits for command exit and output on native targets.
    ///
    /// On expiry, the adapter terminates and reaps the direct child if it is
    /// still running. The timeout does not cover spawning or termination itself.
    /// The Tokio runtime must have its time driver enabled.
    ///
    /// ```
    /// use reqsign_command_execute_tokio::TokioCommandExecute;
    /// use reqsign_core::Context;
    /// use std::time::Duration;
    ///
    /// let executor = TokioCommandExecute.with_timeout(Duration::from_secs(10));
    /// let context = Context::new().with_command_execute(executor);
    /// ```
    pub fn with_timeout(self, timeout: Duration) -> TimeoutTokioCommandExecute {
        TimeoutTokioCommandExecute { timeout }
    }
}

/// A [`TokioCommandExecute`] with a maximum command runtime.
#[derive(Debug, Clone, Copy)]
pub struct TimeoutTokioCommandExecute {
    timeout: Duration,
}

impl TimeoutTokioCommandExecute {
    /// Return the configured command runtime limit.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(not(target_family = "wasm"))]
async fn execute_command(
    program: &str,
    args: &[&str],
    timeout: Option<Duration>,
) -> Result<CommandOutput> {
    // `Command::output` forces stdout and stderr to pipes and leaves stdin
    // at its inherited default. Keep that behavior while separating the
    // spawn from the wait so only the actual spawn error can be classified.
    let mut command = Command::new(program);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(timeout.is_some());

    let mut child = command.spawn().map_err(|error| {
        // A missing program is the only spawn failure that confirms
        // command execution is unavailable here. Every other spawn
        // failure is an execution failure and stays unmarked.
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::command_unavailable(format!("failed to execute command '{program}'"))
                .with_source(error)
        } else {
            Error::unexpected(format!("failed to execute command '{program}'")).with_source(error)
        }
    })?;

    let output = match timeout {
        Some(timeout) => match tokio::time::timeout(timeout, wait_for_output(&mut child)).await {
            Ok(output) => output,
            Err(elapsed) => {
                // The output future owns the pipes, while this scope retains
                // the child handle so it can terminate and reap the process.
                child.kill().await.map_err(|error| {
                    Error::unexpected(format!("failed to terminate timed-out command '{program}'"))
                        .with_source(error)
                })?;
                return Err(Error::unexpected(format!(
                    "command '{program}' exceeded configured timeout"
                ))
                .with_context(format!("timeout: {timeout:?}"))
                .with_source(elapsed));
            }
        },
        None => child.wait_with_output().await,
    }
    .map_err(|error| {
        // Waiting and collecting output are not spawn failures. Propagate
        // these errors unmarked with the existing unexpected/source semantics.
        Error::unexpected(format!("failed to execute command '{program}'")).with_source(error)
    })?;

    Ok(CommandOutput {
        status: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

#[cfg(not(target_family = "wasm"))]
async fn wait_for_output(child: &mut Child) -> std::io::Result<Output> {
    async fn drain_pipe(
        pipe: Option<impl tokio::io::AsyncRead + Unpin>,
    ) -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut bytes).await?;
        }
        Ok(bytes)
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    // Drain both pipes while waiting so a full pipe cannot block the child.
    let (status, stdout, stderr) =
        try_join3(child.wait(), drain_pipe(stdout), drain_pipe(stderr)).await?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(not(target_family = "wasm"))]
async fn try_join3<A, B, C, E>(
    fut_a: impl std::future::Future<Output = std::result::Result<A, E>>,
    fut_b: impl std::future::Future<Output = std::result::Result<B, E>>,
    fut_c: impl std::future::Future<Output = std::result::Result<C, E>>,
) -> std::result::Result<(A, B, C), E> {
    let mut fut_a = std::pin::pin!(fut_a);
    let mut fut_b = std::pin::pin!(fut_b);
    let mut fut_c = std::pin::pin!(fut_c);

    let mut out_a = None;
    let mut out_b = None;
    let mut out_c = None;

    std::future::poll_fn(|cx| {
        if out_a.is_none() {
            if let std::task::Poll::Ready(res) = fut_a.as_mut().poll(cx) {
                match res {
                    Ok(val) => out_a = Some(val),
                    Err(err) => return std::task::Poll::Ready(Err(err)),
                }
            }
        }
        if out_b.is_none() {
            if let std::task::Poll::Ready(res) = fut_b.as_mut().poll(cx) {
                match res {
                    Ok(val) => out_b = Some(val),
                    Err(err) => return std::task::Poll::Ready(Err(err)),
                }
            }
        }
        if out_c.is_none() {
            if let std::task::Poll::Ready(res) = fut_c.as_mut().poll(cx) {
                match res {
                    Ok(val) => out_c = Some(val),
                    Err(err) => return std::task::Poll::Ready(Err(err)),
                }
            }
        }

        if out_a.is_some() && out_b.is_some() && out_c.is_some() {
            std::task::Poll::Ready(Ok((
                out_a.take().expect("value must be present"),
                out_b.take().expect("value must be present"),
                out_c.take().expect("value must be present"),
            )))
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

#[cfg(not(target_family = "wasm"))]
impl CommandExecute for TokioCommandExecute {
    async fn command_execute(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        execute_command(program, args, None).await
    }
}

#[cfg(not(target_family = "wasm"))]
impl CommandExecute for TimeoutTokioCommandExecute {
    async fn command_execute(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        execute_command(program, args, Some(self.timeout)).await
    }
}

#[cfg(target_family = "wasm")]
impl CommandExecute for TokioCommandExecute {
    async fn command_execute(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput> {
        Err(Error::command_unavailable(
            "TokioCommandExecute is unsupported on wasm targets",
        ))
    }
}

#[cfg(target_family = "wasm")]
impl CommandExecute for TimeoutTokioCommandExecute {
    async fn command_execute(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        TokioCommandExecute.command_execute(program, args).await
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_successful_command() {
        let executor = TokioCommandExecute;
        let output = executor.command_execute("echo", &["hello"]).await.unwrap();

        assert!(output.success());
        assert_eq!(output.status, 0);
        assert!(!output.stdout.is_empty());
    }

    #[tokio::test]
    async fn test_failed_command() {
        let executor = TokioCommandExecute;
        let result = executor
            .command_execute("nonexistent_command_xyz", &[])
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_missing_command_reports_command_unavailable() {
        let executor = TokioCommandExecute;
        let error = executor
            .command_execute("nonexistent_command_xyz", &[])
            .await
            .expect_err("a missing command must fail");

        assert!(error.is_command_unavailable());
        assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_execution_failure_is_not_command_unavailable() {
        let executor = TokioCommandExecute;
        // A directory exists but cannot be executed, so the spawn fails with a
        // kind other than `NotFound`.
        let error = executor
            .command_execute("/", &[])
            .await
            .expect_err("an executable directory is not a program");

        assert!(!error.is_command_unavailable());
        assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_captures_stdout_stderr_and_status() {
        let executor = TokioCommandExecute;

        let output = executor
            .command_execute("sh", &["-c", "printf out; printf err >&2; exit 7"])
            .await
            .expect("the command must run");

        assert_eq!(output.status, 7);
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_preserves_large_output_and_exit_status() {
        let executor = TokioCommandExecute.with_timeout(Duration::from_secs(10));
        assert_eq!(executor.timeout(), Duration::from_secs(10));

        // Write more than the pipe capacity to each stream before exiting.
        let output = executor
            .command_execute(
                "sh",
                &[
                    "-c",
                    "head -c 1048576 /dev/zero; head -c 1048576 /dev/zero >&2; exit 7",
                ],
            )
            .await
            .expect("the command and both pipes must finish before the deadline");

        assert_eq!(output.status, 7);
        assert_eq!(output.stdout, vec![0; 1024 * 1024]);
        assert_eq!(output.stderr, vec![0; 1024 * 1024]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_terminates_and_reaps_the_direct_child() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("pid");
        let context = reqsign_core::Context::new()
            .with_command_execute(TokioCommandExecute.with_timeout(Duration::from_secs(2)));

        let error = context
            .command_execute(
                "sh",
                &[
                    "-c",
                    "printf '%s' \"$$\" > \"$1\"; exec sleep 30",
                    "sh",
                    pid_file.to_str().unwrap(),
                ],
            )
            .await
            .expect_err("the command must time out");
        assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
        assert!(!error.is_command_unavailable());
        assert!(error.to_string().contains("exceeded configured timeout"));
        assert_eq!(error.context(), &["timeout: 2s"]);

        let pid: u32 = std::fs::read_to_string(pid_file).unwrap().parse().unwrap();
        let probe = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .await
            .unwrap();
        assert!(!probe.status.success(), "the direct child must be reaped");
    }

    #[tokio::test]
    async fn timeout_preserves_command_unavailable_errors() {
        let error = TokioCommandExecute
            .with_timeout(Duration::from_secs(10))
            .command_execute("nonexistent_command_xyz", &[])
            .await
            .expect_err("a missing command must fail");
        assert!(error.is_command_unavailable());
    }

    #[tokio::test]
    async fn test_command_with_non_zero_exit() {
        let executor = TokioCommandExecute;

        // Use 'false' command which always exits with status 1
        #[cfg(unix)]
        let output = executor.command_execute("false", &[]).await.unwrap();

        #[cfg(unix)]
        {
            assert!(!output.success());
            assert_eq!(output.status, 1);
        }
    }
}
