//! Verbatim `\\?\` path normalization and bounded-retry renames on Windows.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};

const RENAME_BACKOFF_MS: [u64; 8] = [10, 20, 40, 80, 100, 150, 200, 250];

/// Strip Windows verbatim path prefixes emitted by [`Path::canonicalize`].
///
/// - `\\?\UNC\server\share\path` -> `\\server\share\path`
/// - `\\?\C:\path` -> `C:\path`
///
/// Device paths such as `\\?\Volume{...}\` and non-verbatim paths are returned
/// unchanged. Operates on wide code units so non-UTF-8 paths never panic.
#[must_use]
pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    // `\\?\` in UTF-16
    const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if !wide.starts_with(&VERBATIM) {
        return path;
    }

    let rest = &wide[4..];
    // `UNC\` (case-insensitive)
    if rest.len() >= 4
        && (rest[0] == u16::from(b'U') || rest[0] == u16::from(b'u'))
        && (rest[1] == u16::from(b'N') || rest[1] == u16::from(b'n'))
        && (rest[2] == u16::from(b'C') || rest[2] == u16::from(b'c'))
        && rest[3] == u16::from(b'\\')
    {
        let mut unc = Vec::with_capacity(2 + (rest.len() - 4));
        unc.push(u16::from(b'\\'));
        unc.push(u16::from(b'\\'));
        unc.extend_from_slice(&rest[4..]);
        return PathBuf::from(OsString::from_wide(&unc));
    }

    // Drive letter `<A-Za-z>:` followed by `\` or end of string.
    if rest.len() >= 2
        && is_ascii_alpha_u16(rest[0])
        && rest[1] == u16::from(b':')
        && (rest.len() == 2 || rest[2] == u16::from(b'\\'))
    {
        return PathBuf::from(OsString::from_wide(rest));
    }

    path
}

const fn is_ascii_alpha_u16(unit: u16) -> bool {
    (unit >= b'A' as u16 && unit <= b'Z' as u16) || (unit >= b'a' as u16 && unit <= b'z' as u16)
}

/// Rename `from` to `to` with bounded retry/backoff on transient
/// `ERROR_ACCESS_DENIED` and `ERROR_SHARING_VIOLATION` errors caused by
/// Windows Defender real-time scanning handles.
pub fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    let mut last_err = None;
    for (attempt, delay_ms) in std::iter::once(0_u64).chain(RENAME_BACKOFF_MS).enumerate() {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if is_transient_rename_error(&err) => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("rename_with_retry exhausted")))
}

fn is_transient_rename_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == i32::try_from(ERROR_ACCESS_DENIED).unwrap_or(5)
                || code == i32::try_from(ERROR_SHARING_VIOLATION).unwrap_or(32)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_verbatim_drive_and_unc_prefixes_only() {
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\alice\sandbox")),
            PathBuf::from(r"C:\Users\alice\sandbox")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\Volume{01234567}\dir")),
            PathBuf::from(r"\\?\Volume{01234567}\dir")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"C:\plain\path")),
            PathBuf::from(r"C:\plain\path")
        );
    }

    #[test]
    fn rename_with_retry_replaces_existing_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = tmp.path().join("a.tmp");
        let b = tmp.path().join("b.json");
        fs::write(&a, b"new-content").expect("write a");
        fs::write(&b, b"old-content").expect("write b");
        rename_with_retry(&a, &b).expect("rename_with_retry");
        assert!(!a.exists());
        assert_eq!(fs::read(&b).expect("read b"), b"new-content");
    }
}
