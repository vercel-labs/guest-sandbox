//! Shared SHA-256 hashing helpers.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// Encodes a digest byte slice as lowercase hexadecimal.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes the lowercase hex SHA-256 digest of a byte slice.
pub(crate) fn sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

/// Computes the lowercase hex SHA-256 digest and byte length of a file.
pub(crate) fn sha256_file_with_size(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open {} for hashing", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {} while hashing", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += u64::try_from(n).map_err(|_| io::Error::other("read size overflow"))?;
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

/// Computes the lowercase hex SHA-256 digest of a file.
pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    Ok(sha256_file_with_size(path)?.0)
}
