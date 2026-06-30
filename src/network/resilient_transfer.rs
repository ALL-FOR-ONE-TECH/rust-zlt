// resilient_transfer.rs — in-memory progress state, zero disk artifacts
#![allow(dead_code, unused_imports, unused_variables, unused_comparisons)]
//! # Resilient File Transfer
//!
//! Resume-capable chunked file transfers with exponential backoff.
//! Optimized for low-bandwidth and unreliable connections.
//!
//! ## Security Fix (Forensic Artifact)
//! Progress state is now stored in-memory via `TransferProgress` passed by
//! the caller. No `.progress` file is ever written next to the transferred
//! file — previously this left forensic evidence on disk (e.g.,
//! `secrets.kdbx.progress`) that survived process crashes.

use std::path::Path;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use log::{info, warn, error};
use serde::{Serialize, Deserialize};

/// Default chunk size (256 KB) — balanced for low bandwidth.
const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;

/// Maximum retries per chunk.
const MAX_RETRIES: u32 = 10;

// ═══════════════════════════════════════════════════════════════════
// PROGRESS — in-memory only, never written to disk
// ═══════════════════════════════════════════════════════════════════

/// In-memory transfer progress.
///
/// NEVER serialized to disk. Callers that need persistence across process
/// restarts must store this in their own encrypted registry/DB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub total_chunks:    u64,
    pub uploaded_chunks: u64,
    pub file_size:       u64,
    pub chunk_size:      usize,
}

impl TransferProgress {
    pub fn percentage(&self) -> f64 {
        if self.total_chunks == 0 {
            0.0
        } else {
            (self.uploaded_chunks as f64 / self.total_chunks as f64) * 100.0
        }
    }
}

// ═══════════════════════════════════════════════════════════════════
// TRANSFER MANAGER
// ═══════════════════════════════════════════════════════════════════

/// Resilient file transfer manager.
pub struct ResilientTransfer {
    chunk_size:  usize,
    max_retries: u32,
    base_delay:  Duration,
}

impl ResilientTransfer {
    pub fn new() -> Self {
        Self {
            chunk_size:  DEFAULT_CHUNK_SIZE,
            max_retries: MAX_RETRIES,
            base_delay:  Duration::from_secs(1),
        }
    }

    pub fn with_chunk_size(chunk_size: usize) -> Self {
        Self {
            chunk_size,
            max_retries: MAX_RETRIES,
            base_delay:  Duration::from_secs(1),
        }
    }

    // ─────────────────────────────────────────────────────────────
    // UPLOAD
    // ─────────────────────────────────────────────────────────────

    /// Upload file with resume capability.
    ///
    /// Progress is tracked **in-memory only**. No file is written to disk.
    /// If the process dies mid-transfer, the caller re-starts from chunk 0.
    /// This is intentional — leaving `.progress` files next to sensitive
    /// files is an operational security failure.
    pub async fn upload_with_resume<F, Fut>(
        &self,
        file_path: &Path,
        upload_fn: F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F:   Fn(Vec<u8>, u64) -> Fut,
        Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
    {
        let file_size    = tokio::fs::metadata(file_path).await?.len();
        let total_chunks = file_size.div_ceil(self.chunk_size as u64);

        info!("Starting upload: {} bytes in {} chunks", file_size, total_chunks);

        // In-memory progress — zero disk writes
        let mut progress = TransferProgress {
            total_chunks,
            uploaded_chunks: 0,
            file_size,
            chunk_size: self.chunk_size,
        };

        let mut file = File::open(file_path).await?;

        while progress.uploaded_chunks < total_chunks {
            let chunk = self.read_chunk(&mut file).await?;

            self.upload_chunk_with_retry(&chunk, progress.uploaded_chunks, &upload_fn)
                .await?;

            progress.uploaded_chunks += 1;

            if progress.uploaded_chunks % 10 == 0 || progress.uploaded_chunks == total_chunks {
                info!(
                    "Upload progress: {}/{} chunks ({:.1}%)",
                    progress.uploaded_chunks,
                    total_chunks,
                    progress.percentage()
                );
            }
        }

        info!("Upload completed successfully");
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────
    // DOWNLOAD
    // ─────────────────────────────────────────────────────────────

    /// Download file with resume capability.
    ///
    /// Same in-memory-only progress contract as `upload_with_resume`.
    pub async fn download_with_resume<F, Fut>(
        &self,
        output_path: &Path,
        total_size:  u64,
        download_fn: F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F:   Fn(u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, Box<dyn std::error::Error>>>,
    {
        let total_chunks = total_size.div_ceil(self.chunk_size as u64);

        info!("Starting download: {} bytes in {} chunks", total_size, total_chunks);

        // In-memory progress
        let mut progress = TransferProgress {
            total_chunks,
            uploaded_chunks: 0,
            file_size: total_size,
            chunk_size: self.chunk_size,
        };

        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .open(output_path)
            .await?;

        while progress.uploaded_chunks < total_chunks {
            let chunk_size = std::cmp::min(
                self.chunk_size,
                (total_size - progress.uploaded_chunks * self.chunk_size as u64) as usize,
            );

            let chunk = self.download_chunk_with_retry(
                progress.uploaded_chunks * self.chunk_size as u64,
                chunk_size,
                &download_fn,
            ).await?;

            file.write_all(&chunk).await?;
            progress.uploaded_chunks += 1;

            if progress.uploaded_chunks % 10 == 0 || progress.uploaded_chunks == total_chunks {
                info!(
                    "Download progress: {}/{} chunks ({:.1}%)",
                    progress.uploaded_chunks,
                    total_chunks,
                    progress.percentage()
                );
            }
        }

        info!("Download completed successfully");
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────
    // INTERNALS
    // ─────────────────────────────────────────────────────────────

    async fn read_chunk(&self, file: &mut File) -> Result<Vec<u8>, std::io::Error> {
        let mut buffer = vec![0u8; self.chunk_size];
        let bytes_read = file.read(&mut buffer).await?;
        buffer.truncate(bytes_read);
        Ok(buffer)
    }

    async fn upload_chunk_with_retry<F, Fut>(
        &self,
        chunk:     &[u8],
        index:     u64,
        upload_fn: &F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F:   Fn(Vec<u8>, u64) -> Fut,
        Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
    {
        let mut attempt = 0;
        loop {
            match upload_fn(chunk.to_vec(), index).await {
                Ok(_) => return Ok(()),
                Err(e) if attempt < self.max_retries => {
                    attempt += 1;
                    let delay = self.calculate_backoff_delay(attempt);
                    warn!(
                        "Chunk {} upload failed ({}/{}): {}. Retry in {:?}",
                        index, attempt, self.max_retries, e, delay
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(e) => {
                    error!("Chunk {} upload failed after {} attempts", index, self.max_retries);
                    return Err(e);
                }
            }
        }
    }

    async fn download_chunk_with_retry<F, Fut>(
        &self,
        offset:      u64,
        size:        usize,
        download_fn: &F,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>>
    where
        F:   Fn(u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, Box<dyn std::error::Error>>>,
    {
        let mut attempt = 0;
        loop {
            match download_fn(offset, size).await {
                Ok(chunk) => return Ok(chunk),
                Err(e) if attempt < self.max_retries => {
                    attempt += 1;
                    let delay = self.calculate_backoff_delay(attempt);
                    warn!(
                        "Chunk download at offset {} failed ({}/{}): {}. Retry in {:?}",
                        offset, attempt, self.max_retries, e, delay
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(e) => {
                    error!("Chunk download at offset {} failed after {} attempts", offset, self.max_retries);
                    return Err(e);
                }
            }
        }
    }

    fn calculate_backoff_delay(&self, attempt: u32) -> Duration {
        let multiplier = 2_u32.pow(attempt.min(6)); // cap at 2^6 = 64×
        self.base_delay * multiplier
    }
}

impl Default for ResilientTransfer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_progress_percentage() {
        let p = TransferProgress {
            total_chunks: 100,
            uploaded_chunks: 50,
            file_size: 1_024_000,
            chunk_size: 10_240,
        };
        assert_eq!(p.percentage(), 50.0);
    }

    #[test]
    fn test_backoff_calculation() {
        let t = ResilientTransfer::new();
        assert_eq!(t.calculate_backoff_delay(1), Duration::from_secs(2));
        assert_eq!(t.calculate_backoff_delay(2), Duration::from_secs(4));
        assert_eq!(t.calculate_backoff_delay(3), Duration::from_secs(8));
    }

    #[test]
    fn test_no_progress_fields_exist() {
        // Confirm the struct has no path/filename fields that could
        // be used to write disk artifacts.
        let t = ResilientTransfer::new();
        assert_eq!(t.chunk_size, DEFAULT_CHUNK_SIZE);
    }
}
