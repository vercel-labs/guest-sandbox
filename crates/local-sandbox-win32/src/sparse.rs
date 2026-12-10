//! NTFS sparse file IOCTLs and handle-based physical allocated size queries.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileCompressionInfo, FileStandardInfo, GetFileInformationByHandleEx,
    FILE_COMPRESSION_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FILE_ALLOCATED_RANGE_BUFFER, FSCTL_QUERY_ALLOCATED_RANGES, FSCTL_SET_SPARSE,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::acl::{open_regular_file_nofollow, wide_null};

const COPY_CHUNK_BYTES: usize = 1024 * 1024;
const RANGE_BATCH_LEN: usize = 256;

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

/// Clone `src` to `dst` preserving NTFS/ReFS sparseness by setting
/// `FSCTL_SET_SPARSE` on `dst`, sizing it to the logical length, and copying
/// only allocated extents returned by `FSCTL_QUERY_ALLOCATED_RANGES`.
///
/// Falls back cleanly to standard copying on filesystems (such as FAT32/exFAT)
/// that do not support sparse IOCTLs.
pub fn clone_sparse_file(src: &Path, dst: &Path) -> io::Result<()> {
    let mut src_file = open_regular_file_nofollow(src)?;
    let logical_len = src_file.metadata()?.len();

    let mut dst_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;

    if let Err(err) = set_sparse(&dst_file) {
        if is_unsupported_ioctl_error(&err) {
            io::copy(&mut src_file, &mut dst_file)?;
            return Ok(());
        }
        return Err(err);
    }

    dst_file.set_len(logical_len)?;
    if logical_len == 0 {
        return Ok(());
    }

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
