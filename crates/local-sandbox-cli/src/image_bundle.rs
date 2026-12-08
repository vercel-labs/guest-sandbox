//! Verified sparse zstd compression and restoration helpers for pure ext4
//! runtime disk image bundles.

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(crate) const IMAGE_BUNDLE_ARCHIVE: &str = "base.img.zst";
pub(crate) const MAX_RESTORED_IMAGE_SIZE_BYTES: u64 = 30 * 1024 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;
const IO_BUFFER_SIZE: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ImageBundleProducer {
    pub(crate) commit: String,
    pub(crate) tree: String,
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes).as_slice())
}

pub(crate) fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let mut input = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; IO_BUFFER_SIZE];
    loop {
        let read = input
            .read(&mut buffer)
            .with_context(|| format!("read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_digest(hasher.finalize().as_slice()))
}

pub(crate) fn validate_sha256(label: &str, digest: &str) -> anyhow::Result<()> {
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("{label} digest is not a 64-character hexadecimal sha256");
    }
    Ok(())
}

pub(crate) fn compress_image(image: &Path, archive: &Path) -> anyhow::Result<(String, u64)> {
    let mut input =
        fs::File::open(image).with_context(|| format!("open image {}", image.display()))?;
    let output =
        fs::File::create(archive).with_context(|| format!("create {}", archive.display()))?;
    let mut encoder =
        zstd::Encoder::new(output, ZSTD_LEVEL).context("create ext4 image zstd encoder")?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; IO_BUFFER_SIZE];
    loop {
        let read = input
            .read(&mut buffer)
            .with_context(|| format!("read image {}", image.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        encoder
            .write_all(&buffer[..read])
            .with_context(|| format!("compress image {}", image.display()))?;
        size = size
            .checked_add(u64::try_from(read)?)
            .context("ext4 image size overflow")?;
    }
    encoder
        .finish()
        .with_context(|| format!("finish compressed image {}", archive.display()))?;
    Ok((hex_digest(hasher.finalize().as_slice()), size))
}

pub(crate) fn restore_sparse_image(
    archive: &Path,
    output: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> anyhow::Result<()> {
    if expected_size > MAX_RESTORED_IMAGE_SIZE_BYTES {
        bail!(
            "restored image size limit {expected_size} exceeds hard limit {MAX_RESTORED_IMAGE_SIZE_BYTES}"
        );
    }
    let input =
        fs::File::open(archive).with_context(|| format!("open bundle {}", archive.display()))?;
    let mut decoder = zstd::Decoder::new(input).context("create ext4 image zstd decoder")?;
    let mut restored =
        fs::File::create(output).with_context(|| format!("create image {}", output.display()))?;
    restored
        .set_len(expected_size)
        .with_context(|| format!("set image size for {}", output.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; IO_BUFFER_SIZE];
    loop {
        let read = decoder
            .read(&mut buffer)
            .with_context(|| format!("decompress image {}", archive.display()))?;
        if read == 0 {
            break;
        }
        let next_size = size
            .checked_add(u64::try_from(read)?)
            .context("restored image size overflow")?;
        if next_size > expected_size {
            bail!("restored image exceeds manifest size {expected_size}");
        }
        let bytes = &buffer[..read];
        hasher.update(bytes);
        write_sparse_chunk(&mut restored, bytes)
            .with_context(|| format!("write sparse image {}", output.display()))?;
        size = next_size;
    }
    if size != expected_size {
        bail!("restored image size {size} does not match manifest {expected_size}");
    }
    restored
        .sync_all()
        .with_context(|| format!("sync image {}", output.display()))?;
    let actual_sha256 = hex_digest(hasher.finalize().as_slice());
    if actual_sha256 != expected_sha256 {
        bail!("restored image digest {actual_sha256} does not match manifest {expected_sha256}");
    }
    Ok(())
}

fn write_sparse_chunk<W>(output: &mut W, bytes: &[u8]) -> anyhow::Result<bool>
where
    W: Write + Seek,
{
    if bytes.iter().all(|byte| *byte == 0) {
        output.seek(SeekFrom::Current(i64::try_from(bytes.len())?))?;
        Ok(true)
    } else {
        output.write_all(bytes)?;
        Ok(false)
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sparse_round_trip_preserves_contents_and_length() {
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("source.ext4");
        let archive = root.path().join(IMAGE_BUNDLE_ARCHIVE);
        let restored = root.path().join("restored.ext4");
        let mut source = fs::File::create(&image).unwrap();
        source.set_len(8 * 1024 * 1024).unwrap();
        source.write_all(b"header").unwrap();
        source.seek(SeekFrom::Start(4 * 1024 * 1024)).unwrap();
        source.write_all(b"tail").unwrap();
        drop(source);

        let (expanded_sha256, expanded_size) = compress_image(&image, &archive).unwrap();
        assert_eq!(expanded_size, 8 * 1024 * 1024);
        restore_sparse_image(&archive, &restored, expanded_size, &expanded_sha256).unwrap();
        assert_eq!(fs::metadata(&restored).unwrap().len(), 8 * 1024 * 1024);
        assert_eq!(
            sha256_file(&image).unwrap(),
            sha256_file(&restored).unwrap()
        );
    }

    #[test]
    fn sparse_writer_seeks_over_zero_chunks() {
        let mut output = Cursor::new(Vec::new());
        assert!(write_sparse_chunk(&mut output, &[0; 4096]).unwrap());
        assert_eq!(output.position(), 4096);
        assert!(output.get_ref().is_empty());

        assert!(!write_sparse_chunk(&mut output, b"tail").unwrap());
        assert_eq!(output.position(), 4100);
        assert_eq!(&output.get_ref()[4096..], b"tail");
    }

    #[test]
    fn restore_rejects_digest_and_size_mismatch() {
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("source.ext4");
        let archive = root.path().join(IMAGE_BUNDLE_ARCHIVE);
        let restored = root.path().join("restored.ext4");
        fs::write(&image, vec![7_u8; 2 * IO_BUFFER_SIZE]).unwrap();
        let (digest, size) = compress_image(&image, &archive).unwrap();

        let bad_digest = restore_sparse_image(&archive, &restored, size, &"0".repeat(64))
            .unwrap_err()
            .to_string();
        assert!(bad_digest.contains("restored image digest"), "{bad_digest}");

        let bad_size = restore_sparse_image(&archive, &restored, size / 2, &digest)
            .unwrap_err()
            .to_string();
        assert!(bad_size.contains("exceeds manifest size"), "{bad_size}");
    }
}
