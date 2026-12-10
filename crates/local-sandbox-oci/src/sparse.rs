//! Streaming SHA-256 verified decompression (including sparse zero-skipping
//! restoration for multi-gigabyte ext4 images) and atomic symlink-safe file writes.

use crate::{
    error::{OciError, OciResult},
    reference::validate_sha256_digest,
};
use sha2::{Digest, Sha256};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const IO_BUFFER_SIZE: usize = 1024 * 1024;
const EXT4_SUPERBLOCK_MAGIC_OFFSET: u64 = 0x438;
const EXT4_SUPERBLOCK_MAGIC: [u8; 2] = [0x53, 0xEF];

/// Format a byte slice as lowercase hex.
#[must_use]
pub fn hex_digest(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

/// Compute lowercase SHA-256 hex digest of an in-memory buffer.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes).as_slice())
}

/// Stream-hash an existing regular file (refusing symlinks on Unix).
pub fn sha256_file_hex(path: &Path) -> OciResult<String> {
    let mut file = open_regular_nofollow(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; IO_BUFFER_SIZE];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex_digest(hasher.finalize().as_slice()))
}

/// Open an existing regular file without following symlinks (`O_NOFOLLOW` on Unix,
/// `FILE_FLAG_OPEN_REPARSE_POINT` + tag check on Windows).
pub fn open_regular_nofollow(path: &Path) -> OciResult<File> {
    #[cfg(windows)]
    {
        return local_sandbox_win32::open_regular_file_nofollow(path).map_err(OciError::Io);
    }
    #[cfg(not(windows))]
    {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW);
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(OciError::Io(std::io::Error::other(format!(
                "expected regular file at {}",
                path.display()
            ))));
        }
        Ok(file)
    }
}

/// Refuse pre-existing symlinks (and Windows directory junctions / mount points)
/// before replacing a destination path.
pub fn reject_if_symlink(path: &Path) -> OciResult<()> {
    #[cfg(windows)]
    {
        local_sandbox_win32::reject_symlink_or_mount_point(path).map_err(OciError::Io)
    }
    #[cfg(not(windows))]
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(OciError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to operate on symlink path {}", path.display()),
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(OciError::Io(err)),
    }
}

/// Atomically write `bytes` into `dest` via a private `0600` temp file in `dest.parent()`,
/// refusing to follow any symlink at `dest`.
pub fn atomic_write_bytes(dest: &Path, bytes: &[u8], mode: u32) -> OciResult<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            OciError::Io(std::io::Error::other("destination has no parent directory"))
        })?;
    fs::create_dir_all(parent)?;
    reject_if_symlink(dest)?;

    let temp = tempfile::Builder::new()
        .prefix(".tmp-oci-")
        .tempfile_in(parent)?;
    #[cfg(unix)]
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    temp.as_file().write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(dest).map_err(|err| OciError::Io(err.error))?;
    Ok(())
}

/// Atomically decompress a zstd-compressed file into `dest`, optionally writing sparsely
/// (seeking over all-zero chunks so multi-GiB ext4 disks use minimal APFS blocks).
///
/// Verifies `expected_expanded_size` and `expected_expanded_sha256` (64-hex or `sha256:...`),
/// and sets Unix permissions `mode` before atomically persisting into `dest`.
pub fn decompress_zstd_verified(
    archive: &Path,
    dest: &Path,
    expected_compressed_sha256: &str,
    expected_expanded_size: u64,
    expected_expanded_sha256: &str,
    sparse: bool,
    mode: u32,
) -> OciResult<()> {
    decompress_zstd_verified_cancellable(
        archive,
        dest,
        expected_compressed_sha256,
        expected_expanded_size,
        expected_expanded_sha256,
        sparse,
        mode,
        None,
    )
}

/// Cancellable variant of [`decompress_zstd_verified`] checked at chunk boundaries.
#[allow(clippy::too_many_arguments)]
pub fn decompress_zstd_verified_cancellable(
    archive: &Path,
    dest: &Path,
    expected_compressed_sha256: &str,
    expected_expanded_size: u64,
    expected_expanded_sha256: &str,
    sparse: bool,
    mode: u32,
    cancel: Option<&AtomicBool>,
) -> OciResult<()> {
    static ZERO_BLOCK: [u8; IO_BUFFER_SIZE] = [0; IO_BUFFER_SIZE];
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(OciError::Cancelled);
    }
    let expected_comp_hex = normalize_sha256_hex(expected_compressed_sha256)?;
    let expected_exp_hex = normalize_sha256_hex(expected_expanded_sha256)?;

    let actual_comp_hex = sha256_file_hex(archive)?;
    if actual_comp_hex != expected_comp_hex {
        return Err(OciError::DigestMismatch(format!(
            "compressed archive {} had sha256:{actual_comp_hex}, expected sha256:{expected_comp_hex}",
            archive.display()
        )));
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            OciError::Io(std::io::Error::other("destination has no parent directory"))
        })?;
    fs::create_dir_all(parent)?;
    reject_if_symlink(dest)?;

    let input = open_regular_nofollow(archive)?;
    let mut decoder = zstd::Decoder::new(input)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".tmp-zstd-")
        .tempfile_in(parent)?;
    #[cfg(unix)]
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;

    if sparse {
        #[cfg(windows)]
        {
            let _ = local_sandbox_win32::set_sparse(temp.as_file());
        }
        temp.as_file().set_len(expected_expanded_size)?;
    }

    let mut hasher = Sha256::new();
    let mut written = 0_u64;
    let mut buffer = vec![0_u8; IO_BUFFER_SIZE];
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(OciError::Cancelled);
        }
        let read = decoder.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let next = written
            .checked_add(u64::try_from(read).unwrap_or(u64::MAX))
            .ok_or_else(|| OciError::DigestMismatch("decompressed image size overflow".into()))?;
        if next > expected_expanded_size {
            return Err(OciError::DigestMismatch(format!(
                "decompressed stream for {} exceeded expected size {expected_expanded_size}",
                dest.display()
            )));
        }
        let chunk = &buffer[..read];
        hasher.update(chunk);
        if sparse && chunk == &ZERO_BLOCK[..chunk.len()] {
            temp.as_file_mut().seek(SeekFrom::Current(
                i64::try_from(chunk.len()).map_err(|e| OciError::Io(std::io::Error::other(e)))?,
            ))?;
        } else {
            temp.as_file_mut().write_all(chunk)?;
        }
        written = next;
    }

    if written != expected_expanded_size {
        return Err(OciError::DigestMismatch(format!(
            "decompressed {} size {written} differed from expected {expected_expanded_size}",
            dest.display()
        )));
    }

    let actual_exp_hex = hex_digest(hasher.finalize().as_slice());
    if actual_exp_hex != expected_exp_hex {
        return Err(OciError::DigestMismatch(format!(
            "decompressed {} had sha256:{actual_exp_hex}, expected sha256:{expected_exp_hex}",
            dest.display()
        )));
    }

    temp.as_file().sync_all()?;
    temp.persist(dest).map_err(|err| OciError::Io(err.error))?;
    Ok(())
}

/// Validate that a disk file contains an ext4 superblock magic (`0x53 0xEF` at `0x438`).
pub fn validate_ext4_magic(path: &Path) -> OciResult<()> {
    let mut file = open_regular_nofollow(path)?;
    let len = file.metadata()?.len();
    if len < EXT4_SUPERBLOCK_MAGIC_OFFSET + 2 {
        return Err(OciError::InvalidManifest(format!(
            "disk image {} is smaller than ext4 superblock",
            path.display()
        )));
    }
    file.seek(SeekFrom::Start(EXT4_SUPERBLOCK_MAGIC_OFFSET))?;
    let mut magic = [0_u8; 2];
    std::io::Read::read_exact(&mut file, &mut magic)?;
    if magic != EXT4_SUPERBLOCK_MAGIC {
        return Err(OciError::InvalidManifest(format!(
            "disk image {} does not carry ext4 superblock magic 0xEF53",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn normalize_sha256_hex(raw: &str) -> OciResult<String> {
    let normalized = if raw.starts_with("sha256:") {
        validate_sha256_digest(raw)?
    } else {
        validate_sha256_digest(&format!("sha256:{raw}"))?
    };
    Ok(normalized
        .strip_prefix("sha256:")
        .unwrap_or(&normalized)
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_zstd_decompression_verifies_hashes_and_ext4_magic() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.ext4");
        let zst = dir.path().join("src.ext4.zst");
        let dst = dir.path().join("dst.ext4");

        let mut buf = vec![0_u8; 4 * 1024 * 1024];
        buf[0x438] = 0x53;
        buf[0x439] = 0xEF;
        buf[3 * 1024 * 1024..3 * 1024 * 1024 + 4].copy_from_slice(b"tail");
        fs::write(&src, &buf).unwrap();

        let expanded_sha = sha256_file_hex(&src).unwrap();
        let zst_file = File::create(&zst).unwrap();
        let mut enc = zstd::Encoder::new(zst_file, 3).unwrap();
        enc.write_all(&buf).unwrap();
        enc.finish().unwrap();
        let comp_sha = sha256_file_hex(&zst).unwrap();

        decompress_zstd_verified(
            &zst,
            &dst,
            &comp_sha,
            buf.len() as u64,
            &expanded_sha,
            true,
            0o644,
        )
        .unwrap();
        validate_ext4_magic(&dst).unwrap();
        assert_eq!(sha256_file_hex(&dst).unwrap(), expanded_sha);

        let bad = decompress_zstd_verified(
            &zst,
            &dir.path().join("bad.ext4"),
            &comp_sha,
            buf.len() as u64,
            &"0".repeat(64),
            true,
            0o644,
        )
        .unwrap_err();
        assert!(matches!(bad, OciError::DigestMismatch(_)));
    }
}
