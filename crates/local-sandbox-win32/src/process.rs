//! Process liveness probing and creation timestamps on Windows.

use std::io;
use std::mem::MaybeUninit;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Win32 `CREATE_NO_WINDOW` process creation flag for suppressing console windows
/// when spawning helper processes (such as Docker/OCI credential helpers or SCB sources).
pub const CREATE_NO_WINDOW_FLAG: u32 = CREATE_NO_WINDOW;

/// Returns `true` only when `pid` is provably dead on Windows.
///
/// Uses `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid)`
/// followed by `WaitForSingleObject(handle, 0) == WAIT_OBJECT_0` (never
/// `GetExitCodeProcess`, which suffers from the `STILL_ACTIVE (259)` ambiguity).
///
/// - `ERROR_INVALID_PARAMETER` from `OpenProcess` means no process with `pid` exists (`true`).
/// - `ERROR_ACCESS_DENIED` or any unexpected error conservatively returns `false`.
#[must_use]
pub fn process_definitely_dead(pid: u32) -> bool {
    if pid == 0 || pid == u32::MAX {
        return false;
    }

    // SAFETY: `OpenProcess` is safe to call with any non-zero PID; on failure it returns null.
    #[allow(unsafe_code)]
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(code) if code == i32::try_from(ERROR_INVALID_PARAMETER).unwrap_or(87) => true,
            Some(code) if code == i32::try_from(ERROR_ACCESS_DENIED).unwrap_or(5) => false,
            _ => false,
        };
    }

    // SAFETY: `OpenProcess` returned a valid non-null process handle owned by us.
    #[allow(unsafe_code)]
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

    // SAFETY: `handle` has `SYNCHRONIZE` access; timeout 0 performs a non-blocking poll.
    #[allow(unsafe_code)]
    let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
    wait == WAIT_OBJECT_0
}

/// Query the process creation timestamp as 100-nanosecond `FILETIME` ticks since
/// 1601-01-01 UTC, usable to guard against Windows PID reuse.
pub fn process_creation_time(pid: u32) -> io::Result<u64> {
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot query creation time for PID 0",
        ));
    }

    // SAFETY: `OpenProcess` returns null on failure.
    #[allow(unsafe_code)]
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `OpenProcess` returned a valid owned process handle.
    #[allow(unsafe_code)]
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

    let mut creation = MaybeUninit::<FILETIME>::zeroed();
    let mut exit = MaybeUninit::<FILETIME>::zeroed();
    let mut kernel = MaybeUninit::<FILETIME>::zeroed();
    let mut user = MaybeUninit::<FILETIME>::zeroed();
    // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION` and all four `FILETIME`
    // pointers are valid writable memory.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            creation.as_mut_ptr(),
            exit.as_mut_ptr(),
            kernel.as_mut_ptr(),
            user.as_mut_ptr(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetProcessTimes` succeeded and initialized `creation`.
    #[allow(unsafe_code)]
    let creation = unsafe { creation.assume_init() };
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn current_process_is_alive_and_exited_child_is_dead() {
        let self_pid = std::process::id();
        assert!(!process_definitely_dead(self_pid));
        assert!(process_creation_time(self_pid).expect("creation time") > 0);
        assert!(!process_definitely_dead(0));

        // Spawn a short-lived child that exits with code 259 (STILL_ACTIVE!) to prove
        // we never fall for the GetExitCodeProcess == STILL_ACTIVE bug.
        let mut child = Command::new("cmd")
            .args(["/C", "exit", "259"])
            .spawn()
            .expect("spawn cmd");
        let pid = child.id();
        let status = child.wait().expect("wait child");
        assert_eq!(status.code(), Some(259));
        assert!(
            process_definitely_dead(pid),
            "exited child (even with exit code 259) must report definitely dead"
        );
    }
}
