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

//! Tokio-based file reading implementation for reqsign.
//!
//! This crate provides `TokioFileRead`, an async file reader that implements
//! the `FileRead` trait from `reqsign_core` using Tokio's file system operations.
//!
//! ## Overview
//!
//! `TokioFileRead` enables reqsign to read files asynchronously using Tokio's
//! efficient async I/O primitives. This is particularly useful when loading
//! credentials or configuration from the file system.
//!
//! ## Example
//!
//! ```no_run
//! use reqsign_core::{Context, OsEnv};
//! use reqsign_file_read_tokio::TokioFileRead;
//!
//! #[tokio::main]
//! async fn main() {
//!     // Create a context with Tokio file reader
//!     let ctx = Context::new()
//!         .with_file_read(TokioFileRead::default())
//!         .with_env(OsEnv);
//!
//!     // The context can now read files asynchronously
//!     match ctx.file_read("/path/to/credentials.json").await {
//!         Ok(content) => println!("Read {} bytes", content.len()),
//!         Err(e) => eprintln!("Failed to read file: {}", e),
//!     }
//! }
//! ```
//!
//! ## Usage with Service Signers
//!
//! ```no_run
//! use reqsign_core::Context;
//! use reqsign_file_read_tokio::TokioFileRead;
//!
//! # async fn example() -> reqsign_core::Result<()> {
//! // Many cloud services require reading credentials from files
//! let ctx = Context::new()
//!     .with_file_read(TokioFileRead::default());
//!
//! // Create a signer that can load credentials from files
//! // let signer = Signer::new(ctx, credential_loader, request_builder);
//! # Ok(())
//! # }
//! ```
use reqsign_core::{Error, FileRead, Result};

/// Tokio-based implementation of the `FileRead` trait.
///
/// This struct provides async file reading capabilities using Tokio's
/// file system operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioFileRead;

impl TokioFileRead {
    /// Limit the number of bytes accepted from each file.
    ///
    /// The returned reader rejects the whole file if it exceeds `limit`.
    /// A limit of zero accepts only empty files. The original unit struct
    /// continues to read files without a size limit.
    ///
    /// ```
    /// use reqsign_core::Context;
    /// use reqsign_file_read_tokio::TokioFileRead;
    ///
    /// let reader = TokioFileRead.with_max_file_size(64 * 1024);
    /// let ctx = Context::new().with_file_read(reader);
    /// ```
    pub fn with_max_file_size(self, limit: usize) -> LimitedTokioFileRead {
        LimitedTokioFileRead { limit }
    }
}

/// A [`TokioFileRead`] with a per-file byte limit.
///
/// Construct it with [`TokioFileRead::with_max_file_size`]. The reader checks
/// the bytes actually read, even if the file grows after it is opened.
/// As with [`TokioFileRead`], filesystem access is unsupported on WASM.
#[derive(Debug, Clone, Copy)]
pub struct LimitedTokioFileRead {
    limit: usize,
}

impl LimitedTokioFileRead {
    /// Return the inclusive byte limit applied to each read.
    pub fn max_file_size(&self) -> usize {
        self.limit
    }
}

#[cfg(not(target_family = "wasm"))]
fn read_error(error: std::io::Error) -> Error {
    Error::unexpected("failed to read file").with_source(error)
}

#[cfg(not(target_family = "wasm"))]
impl FileRead for TokioFileRead {
    async fn file_read(&self, path: &str) -> Result<Vec<u8>> {
        tokio::fs::read(path).await.map_err(read_error)
    }
}

#[cfg(not(target_family = "wasm"))]
impl FileRead for LimitedTokioFileRead {
    async fn file_read(&self, path: &str) -> Result<Vec<u8>> {
        let file = tokio::fs::File::open(path).await.map_err(read_error)?;
        read_limited(file, self.limit).await
    }
}

#[cfg(not(target_family = "wasm"))]
async fn read_limited(reader: impl tokio::io::AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    // Probe one byte past the limit to distinguish EOF from a truncated file.
    // Do not size the allocation from the file's metadata or the caller's limit.
    let mut reader = reader.take((limit as u64).saturating_add(1));
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await.map_err(read_error)?;
    if bytes.len() > limit {
        return Err(Error::unexpected("file exceeds configured size limit")
            .with_context(format!("limit: {limit} bytes")));
    }
    Ok(bytes)
}

#[cfg(target_family = "wasm")]
impl FileRead for LimitedTokioFileRead {
    async fn file_read(&self, path: &str) -> Result<Vec<u8>> {
        TokioFileRead.file_read(path).await
    }
}

#[cfg(target_family = "wasm")]
impl FileRead for TokioFileRead {
    async fn file_read(&self, _path: &str) -> Result<Vec<u8>> {
        Err(Error::unexpected(
            "TokioFileRead is unsupported on wasm targets",
        ))
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use reqsign_core::FileRead;
    use std::io::Write;

    fn temporary_file(contents: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("temporary file must be created");
        file.write_all(contents)
            .expect("temporary file must be written");
        file
    }

    #[tokio::test]
    async fn limited_reader_accepts_file_at_limit() {
        let file = temporary_file(b"0123456789");
        let reader = TokioFileRead.with_max_file_size(10);

        let contents = reader
            .file_read(file.path().to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(contents, b"0123456789");
        assert_eq!(reader.max_file_size(), 10);
    }

    #[tokio::test]
    async fn limited_reader_rejects_file_over_limit() {
        let file = temporary_file(b"01234567890");
        let reader = TokioFileRead.with_max_file_size(10);

        let error = reader
            .file_read(file.path().to_str().unwrap())
            .await
            .expect_err("file over the limit must fail");
        assert_eq!(error.kind(), reqsign_core::ErrorKind::Unexpected);
        assert!(
            error
                .to_string()
                .contains("file exceeds configured size limit")
        );
        assert!(error.context().iter().any(|item| item.contains("10 bytes")));
    }

    #[tokio::test]
    async fn limited_reader_zero_accepts_only_empty_files() {
        let empty = temporary_file(b"");
        let non_empty = temporary_file(b"x");
        let reader = TokioFileRead.with_max_file_size(0);

        assert!(
            reader
                .file_read(empty.path().to_str().unwrap())
                .await
                .is_ok()
        );
        assert!(
            reader
                .file_read(non_empty.path().to_str().unwrap())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn default_reader_remains_unlimited() {
        let file = temporary_file(&vec![b'x'; 32 * 1024]);

        let contents = TokioFileRead
            .file_read(file.path().to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(contents.len(), 32 * 1024);
    }
}
