//! NTFS sparse file IOCTLs and handle-based physical allocated size queries.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileCompressionInfo, FileStandardInfo, GetFileInformationByHandleEx,
    GetVolumeInformationByHandleW, FILE_ATTRIBUTE_SPARSE_FILE, FILE_COMPRESSION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    DUPLICATE_EXTENTS_DATA, FILE_ALLOCATED_RANGE_BUFFER, FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    FSCTL_GET_INTEGRITY_INFORMATION, FSCTL_GET_INTEGRITY_INFORMATION_BUFFER,
    FSCTL_QUERY_ALLOCATED_RANGES, FSCTL_SET_INTEGRITY_INFORMATION,
    FSCTL_SET_INTEGRITY_INFORMATION_BUFFER, FSCTL_SET_SPARSE,
};
use windows_sys::Win32::System::SystemServices::FILE_SUPPORTS_BLOCK_REFCOUNTING;
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::acl::{
    create_file_owner_only, open_regular_file_nofollow, reject_symlink_or_mount_point, wide_null,
};

const COPY_CHUNK_BYTES: usize = 1024 * 1024;
const RANGE_BATCH_LEN: usize = 256;
/// Maximum byte count per `FSCTL_DUPLICATE_EXTENTS_TO_FILE` call.
///
/// `ReFS` requires every `ByteCount` to be strictly less than 4 GiB and a multiple
/// of the volume cluster size (`4 KiB` or `64 KiB`); 2 GiB is a clean power-of-two
/// multiple of both while staying safely below the 4 GiB ceiling.
const REFS_CLONE_MAX_CHUNK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn is_unsupported_ioctl_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == i32::try_from(ERROR_INVALID_FUNCTION).unwrap_or(1)
                || code == i32::try_from(ERROR_NOT_SUPPORTED).unwrap_or(50)
    )
}

/// Mark an open writable file as an NTFS/ReFS sparse file via `FSCTL_SET_SPARSE`.
pub fn set_sparse(file: &File) -> io::Result<()> {
    let mut bytes_returned: u32 = 0;
    // SAFETY: `file.as_raw_handle()` is a valid open file handle; `FSCTL_SET_SPARSE` takes no
    // input or output buffers when setting the sparse attribute.
    #[allow(unsafe_code)]
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &raw mut bytes_returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Return the physical allocated byte size on disk for an open file handle.
///
/// Queries `FileCompressionInfo` (`CompressedFileSize`), which reports physical
/// allocated bytes for both sparse and compressed NTFS/ReFS files, falling back
/// to `FileStandardInfo.AllocationSize` on filesystems that do not implement
/// `FileCompressionInfo`.
pub fn allocated_file_size(file: &File) -> io::Result<u64> {
    let mut comp = MaybeUninit::<FILE_COMPRESSION_INFO>::zeroed();
    let comp_size = u32::try_from(size_of::<FILE_COMPRESSION_INFO>()).map_err(io::Error::other)?;
    // SAFETY: `file.as_raw_handle()` is valid and `comp` has `comp_size` bytes.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileCompressionInfo,
            comp.as_mut_ptr().cast::<c_void>(),
            comp_size,
        )
    };
    if ok != 0 {
        // SAFETY: `GetFileInformationByHandleEx` succeeded and populated `FILE_COMPRESSION_INFO`.
        #[allow(unsafe_code)]
        let comp = unsafe { comp.assume_init() };
        return u64::try_from(comp.CompressedFileSize).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidData,
                "negative CompressedFileSize reported by Windows",
            )
        });
    }

    let err = io::Error::last_os_error();
    if !is_unsupported_ioctl_error(&err) {
        return Err(err);
    }

    let mut std_info = MaybeUninit::<FILE_STANDARD_INFO>::zeroed();
    let std_size = u32::try_from(size_of::<FILE_STANDARD_INFO>()).map_err(io::Error::other)?;
    // SAFETY: `file.as_raw_handle()` is valid and `std_info` has `std_size` bytes.
    #[allow(unsafe_code)]
    let std_ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            std_info.as_mut_ptr().cast::<c_void>(),
            std_size,
        )
    };
    if std_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandleEx` succeeded and populated `FILE_STANDARD_INFO`.
    #[allow(unsafe_code)]
    let std_info = unsafe { std_info.assume_init() };
    u64::try_from(std_info.AllocationSize).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidData,
            "negative AllocationSize reported by Windows",
        )
    })
}

/// Return the physical allocated byte size on disk for `path` without following
/// reparse points.
pub fn allocated_size_for_path(path: &Path) -> io::Result<u64> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_READ_ATTRIBUTES` suffices for
    // `GetFileInformationByHandleEx` without needing data read permissions.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    let file = File::from(owned);
    allocated_file_size(&file)
}

/// Compute the cluster-aligned extent chunks (`(offset, byte_count)`) required by
/// `ReFS` `FSCTL_DUPLICATE_EXTENTS_TO_FILE`.
///
/// Each chunk is a non-zero multiple of `cluster_size` strictly less than 4 GiB,
/// rounding the final tail up to the next cluster boundary as required by `ReFS`.
pub(crate) fn refs_clone_extents(logical_len: u64, cluster_size: u64) -> Option<Vec<(u64, u64)>> {
    if logical_len == 0 {
        return Some(Vec::new());
    }
    if cluster_size == 0
        || !cluster_size.is_power_of_two()
        || cluster_size > REFS_CLONE_MAX_CHUNK_BYTES
    {
        return None;
    }
    let aligned_total = logical_len.checked_add(cluster_size - 1)? / cluster_size * cluster_size;
    let max_chunk = (REFS_CLONE_MAX_CHUNK_BYTES / cluster_size) * cluster_size;
    if max_chunk == 0 {
        return None;
    }

    let mut chunks = Vec::new();
    let mut offset = 0_u64;
    while offset < aligned_total {
        let len = (aligned_total - offset).min(max_chunk);
        chunks.push((offset, len));
        offset = offset.checked_add(len)?;
    }
    Some(chunks)
}

fn volume_supports_block_refcounting(file: &File) -> Option<(u32, bool)> {
    let mut serial: u32 = 0;
    let mut flags: u32 = 0;
    // SAFETY: `file.as_raw_handle()` is a valid open file handle; `serial` and `flags`
    // are valid writable out-pointers.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            &raw mut serial,
            null_mut(),
            &raw mut flags,
            null_mut(),
            0,
        )
    };
    if ok == 0 {
        return None;
    }
    Some((serial, (flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0))
}

fn get_integrity_info(file: &File) -> io::Result<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER> {
    let mut info = MaybeUninit::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>::zeroed();
    let out_size = u32::try_from(size_of::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>())
        .map_err(io::Error::other)?;
    let mut returned: u32 = 0;
    // SAFETY: `file.as_raw_handle()` is valid and `info` is an aligned writable buffer of `out_size` bytes.
    #[allow(unsafe_code)]
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_INTEGRITY_INFORMATION,
            null(),
            0,
            info.as_mut_ptr().cast::<c_void>(),
            out_size,
            &raw mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `DeviceIoControl` succeeded and populated `FSCTL_GET_INTEGRITY_INFORMATION_BUFFER`.
    #[allow(unsafe_code)]
    Ok(unsafe { info.assume_init() })
}

fn set_integrity_info(file: &File, checksum_algorithm: u16, flags: u32) -> io::Result<()> {
    let input = FSCTL_SET_INTEGRITY_INFORMATION_BUFFER {
        ChecksumAlgorithm: checksum_algorithm,
        Reserved: 0,
        Flags: flags,
    };
    let in_size = u32::try_from(size_of::<FSCTL_SET_INTEGRITY_INFORMATION_BUFFER>())
        .map_err(io::Error::other)?;
    let mut returned: u32 = 0;
    // SAFETY: `file.as_raw_handle()` is valid and `input` is a valid buffer of `in_size` bytes.
    #[allow(unsafe_code)]
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_INTEGRITY_INFORMATION,
            (&raw const input).cast::<c_void>(),
            in_size,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Attempt instant copy-on-write `ReFS` block cloning via `FSCTL_DUPLICATE_EXTENTS_TO_FILE`.
///
/// Expects `dst` to be opened with read+write access (`FILE_READ_DATA | FILE_WRITE_DATA`,
/// required by `FSCTL_SET_INTEGRITY_INFORMATION`) and currently at length `0` (required
/// before modifying integrity stream settings on `ReFS`). Matches `src`'s sparse
/// attribute, syncs integrity metadata, extends `dst` to `logical_len`, and clones
/// cluster-aligned `< 4 GiB` extents.
///
/// Returns `Ok(true)` if the entire file was cloned via `ReFS` block refcounting,
/// `Ok(false)` when the source/destination do not share a block-refcounting `ReFS`
/// volume or the filesystem declines the IOCTL (caller should reset `dst` and fall
/// back to sparse extent copying).
fn try_clone_refs_extents(
    src: &File,
    dst: &File,
    logical_len: u64,
    src_is_sparse: bool,
) -> io::Result<bool> {
    let Some((src_serial, src_cow)) = volume_supports_block_refcounting(src) else {
        return Ok(false);
    };
    let Some((dst_serial, dst_cow)) = volume_supports_block_refcounting(dst) else {
        return Ok(false);
    };
    if !src_cow || !dst_cow || src_serial != dst_serial {
        return Ok(false);
    }

    let Ok(src_integrity) = get_integrity_info(src) else {
        return Ok(false);
    };
    let cluster_size = u64::from(src_integrity.ClusterSizeInBytes);
    let Some(chunks) = refs_clone_extents(logical_len, cluster_size) else {
        return Ok(false);
    };

    // ReFS requires source and destination to share the same sparse attribute and
    // integrity stream settings, and integrity settings must be applied while `dst`
    // is still 0 bytes.
    if src_is_sparse && set_sparse(dst).is_err() {
        return Ok(false);
    }
    if set_integrity_info(dst, src_integrity.ChecksumAlgorithm, src_integrity.Flags).is_err() {
        return Ok(false);
    }

    dst.set_len(logical_len)?;

    let in_size = u32::try_from(size_of::<DUPLICATE_EXTENTS_DATA>()).map_err(io::Error::other)?;
    for (offset, byte_count) in chunks {
        let Ok(offset_i64) = i64::try_from(offset) else {
            return Ok(false);
        };
        let Ok(count_i64) = i64::try_from(byte_count) else {
            return Ok(false);
        };
        let req = DUPLICATE_EXTENTS_DATA {
            FileHandle: src.as_raw_handle(),
            SourceFileOffset: offset_i64,
            TargetFileOffset: offset_i64,
            ByteCount: count_i64,
        };
        let mut returned: u32 = 0;
        // SAFETY: `dst` and `src` are valid open handles on the same ReFS volume; `req`
        // is a valid `DUPLICATE_EXTENTS_DATA` input buffer of `in_size` bytes.
        #[allow(unsafe_code)]
        let ok = unsafe {
            DeviceIoControl(
                dst.as_raw_handle(),
                FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                (&raw const req).cast::<c_void>(),
                in_size,
                null_mut(),
                0,
                &raw mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Clone `src` to `dst`, preferring instant `ReFS` copy-on-write block cloning
/// (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`, e.g. on a Windows 11 Dev Drive) and
/// falling back to NTFS/`ReFS` sparse extent copying (`FSCTL_SET_SPARSE` +
/// `FSCTL_QUERY_ALLOCATED_RANGES`), then standard copying on FAT32/exFAT.
pub fn clone_sparse_file(src: &Path, dst: &Path) -> io::Result<()> {
    let mut src_file = open_regular_file_nofollow(src)?;
    let src_meta = src_file.metadata()?;
    let logical_len = src_meta.len();
    let src_is_sparse = (src_meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE) != 0;

    reject_symlink_or_mount_point(dst)?;
    match std::fs::remove_file(dst) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut dst_file = create_file_owner_only(dst)?;

    if logical_len == 0 {
        let _ = set_sparse(&dst_file);
        return Ok(());
    }

    if try_clone_refs_extents(&src_file, &dst_file, logical_len, src_is_sparse)? {
        return Ok(());
    }

    // Reset destination to a clean 0-byte sparse file before falling back to
    // NTFS/ReFS sparse extent copying (or dense copy on FAT32/exFAT).
    dst_file.set_len(0)?;
    if let Err(err) = set_sparse(&dst_file) {
        if is_unsupported_ioctl_error(&err) {
            io::copy(&mut src_file, &mut dst_file)?;
            return Ok(());
        }
        return Err(err);
    }

    dst_file.set_len(logical_len)?;

    let logical_len_i64 = i64::try_from(logical_len)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "source file exceeds i64::MAX"))?;

    let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
    let mut ranges = vec![
        FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: 0,
            Length: 0,
        };
        RANGE_BATCH_LEN
    ];
    let out_bytes = u32::try_from(ranges.len() * size_of::<FILE_ALLOCATED_RANGE_BUFFER>())
        .map_err(io::Error::other)?;
    let in_bytes =
        u32::try_from(size_of::<FILE_ALLOCATED_RANGE_BUFFER>()).map_err(io::Error::other)?;

    let mut cursor: i64 = 0;
    while cursor < logical_len_i64 {
        let query = FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: cursor,
            Length: logical_len_i64 - cursor,
        };
        let mut returned_bytes: u32 = 0;
        // SAFETY: `src_file.as_raw_handle()` is valid; `query` is a valid input buffer of size
        // `in_bytes`; `ranges` is a valid writable output buffer of size `out_bytes`.
        #[allow(unsafe_code)]
        let ok = unsafe {
            DeviceIoControl(
                src_file.as_raw_handle(),
                FSCTL_QUERY_ALLOCATED_RANGES,
                (&raw const query).cast::<c_void>(),
                in_bytes,
                ranges.as_mut_ptr().cast::<c_void>(),
                out_bytes,
                &raw mut returned_bytes,
                null_mut(),
            )
        };

        let more_data = if ok != 0 {
            false
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(i32::try_from(ERROR_MORE_DATA).unwrap_or(234)) {
                true
            } else if is_unsupported_ioctl_error(&err) {
                return copy_skipping_zeros(&mut src_file, &mut dst_file, &mut buffer);
            } else {
                return Err(err);
            }
        };

        let count = usize::try_from(returned_bytes).map_err(io::Error::other)?
            / size_of::<FILE_ALLOCATED_RANGE_BUFFER>();
        if count == 0 {
            break;
        }

        for range in &ranges[..count] {
            if range.Length <= 0 || range.FileOffset < 0 {
                continue;
            }
            let offset = u64::try_from(range.FileOffset).map_err(io::Error::other)?;
            let length = u64::try_from(range.Length).map_err(io::Error::other)?;
            copy_range(&mut src_file, &mut dst_file, offset, length, &mut buffer)?;
            cursor = range.FileOffset.saturating_add(range.Length);
        }

        if !more_data {
            break;
        }
    }

    Ok(())
}

fn copy_range(
    src: &mut File,
    dst: &mut File,
    offset: u64,
    mut remaining: u64,
    buffer: &mut [u8],
) -> io::Result<()> {
    src.seek(SeekFrom::Start(offset))?;
    dst.seek(SeekFrom::Start(offset))?;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let n = src.read(&mut buffer[..to_read])?;
        if n == 0 {
            break;
        }
        dst.write_all(&buffer[..n])?;
        remaining = remaining.saturating_sub(n as u64);
    }
    Ok(())
}

fn copy_skipping_zeros(src: &mut File, dst: &mut File, buffer: &mut [u8]) -> io::Result<()> {
    src.seek(SeekFrom::Start(0))?;
    dst.seek(SeekFrom::Start(0))?;
    loop {
        let n = src.read(buffer)?;
        if n == 0 {
            break;
        }
        let chunk = &buffer[..n];
        if chunk.iter().all(|&byte| byte == 0) {
            dst.seek(SeekFrom::Current(
                i64::try_from(n).map_err(io::Error::other)?,
            ))?;
        } else {
            dst.write_all(chunk)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn refs_clone_extents_aligns_tail_and_chunks_under_4gib() {
        assert_eq!(refs_clone_extents(0, 4096), Some(Vec::new()));
        assert_eq!(refs_clone_extents(100, 0), None);
        assert_eq!(refs_clone_extents(100, 3000), None);

        // 4 KiB cluster: tail rounds up to cluster boundary.
        assert_eq!(refs_clone_extents(4097, 4096), Some(vec![(0, 8192)]));

        // 64 KiB cluster (common ReFS Dev Drive): 30 GiB splits into 15 x 2 GiB chunks.
        let thirty_gib = 30_u64 * 1024 * 1024 * 1024;
        let chunks = refs_clone_extents(thirty_gib, 65_536).expect("30 GiB chunks");
        assert_eq!(chunks.len(), 15);
        for (i, &(offset, len)) in chunks.iter().enumerate() {
            assert_eq!(offset, (i as u64) * REFS_CLONE_MAX_CHUNK_BYTES);
            assert_eq!(len, REFS_CLONE_MAX_CHUNK_BYTES);
            assert!(len < 4 * 1024 * 1024 * 1024);
            assert_eq!(len % 65_536, 0);
        }

        // Unaligned large file (> 2 GiB): 2 GiB + rounded tail.
        let two_gib_plus_one = REFS_CLONE_MAX_CHUNK_BYTES + 1;
        assert_eq!(
            refs_clone_extents(two_gib_plus_one, 65_536),
            Some(vec![
                (0, REFS_CLONE_MAX_CHUNK_BYTES),
                (REFS_CLONE_MAX_CHUNK_BYTES, 65_536),
            ])
        );
    }

    #[test]
    fn clone_sparse_file_preserves_holes_and_data() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src.img");
        let dst = tmp.path().join("dst.img");

        let logical_size = 64 * 1024 * 1024_u64; // 64 MiB
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&src)
                .expect("create src");
            set_sparse(&file).expect("set_sparse");
            file.set_len(logical_size).expect("set_len");

            file.seek(SeekFrom::Start(0)).expect("seek start");
            file.write_all(b"HEADER-MAGIC-0014").expect("write head");

            let middle = 32 * 1024 * 1024_u64;
            file.seek(SeekFrom::Start(middle)).expect("seek middle");
            file.write_all(b"MIDDLE-EXTENT").expect("write middle");

            let tail = logical_size - 16;
            file.seek(SeekFrom::Start(tail)).expect("seek tail");
            file.write_all(b"TAIL-MARKER-END!").expect("write tail");
            file.sync_all().expect("sync src");
        }

        clone_sparse_file(&src, &dst).expect("clone_sparse_file");

        let dst_meta = std::fs::metadata(&dst).expect("dst metadata");
        assert_eq!(dst_meta.len(), logical_size);

        let physical = allocated_size_for_path(&dst).expect("allocated_size_for_path");
        assert!(
            physical < logical_size / 4,
            "cloned sparse file should allocate far less than logical size: physical={physical}, logical={logical_size}"
        );

        let mut verify = File::open(&dst).expect("open dst");
        let mut head = [0_u8; 17];
        verify.read_exact(&mut head).expect("read head");
        assert_eq!(&head, b"HEADER-MAGIC-0014");

        let mut zero_probe = [0_u8; 4096];
        verify
            .seek(SeekFrom::Start(1024 * 1024))
            .expect("seek hole");
        verify.read_exact(&mut zero_probe).expect("read hole");
        assert!(zero_probe.iter().all(|&b| b == 0));

        let mut mid = [0_u8; 13];
        verify
            .seek(SeekFrom::Start(32 * 1024 * 1024))
            .expect("seek mid");
        verify.read_exact(&mut mid).expect("read mid");
        assert_eq!(&mid, b"MIDDLE-EXTENT");

        let mut tail = [0_u8; 16];
        verify
            .seek(SeekFrom::Start(logical_size - 16))
            .expect("seek tail");
        verify.read_exact(&mut tail).expect("read tail");
        assert_eq!(&tail, b"TAIL-MARKER-END!");
    }
}
