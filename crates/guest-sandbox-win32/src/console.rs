//! Safe Win32 console raw-mode guard and window-size queries for interactive PTY sessions.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::io;
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    System::Console::{
        GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle,
        SetConsoleCP, SetConsoleMode, SetConsoleOutputCP, CONSOLE_SCREEN_BUFFER_INFO,
        ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
        ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    },
};

const CP_UTF8: u32 = 65001;

/// RAII guard that puts the Windows console into raw VT mode (UTF-8 code pages,
/// Quick Edit disabled) and restores the previous console state on [`Drop`].
pub struct RawConsoleGuard {
    stdin_handle: HANDLE,
    stdout_handle: HANDLE,
    orig_stdin_mode: u32,
    orig_stdout_mode: u32,
    orig_input_cp: u32,
    orig_output_cp: u32,
}

impl RawConsoleGuard {
    /// Switch the current Windows console's standard input and output into raw
    /// virtual-terminal mode with UTF-8 code pages and Quick Edit disabled.
    pub fn enter() -> io::Result<Self> {
        // SAFETY: `GetStdHandle` returns a process-owned pseudo-handle (not closed on drop).
        let stdin_handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let stdout_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if stdin_handle.is_null()
            || stdin_handle == INVALID_HANDLE_VALUE
            || stdout_handle.is_null()
            || stdout_handle == INVALID_HANDLE_VALUE
        {
            return Err(io::Error::last_os_error());
        }

        let mut orig_stdin_mode: u32 = 0;
        // SAFETY: `stdin_handle` is a valid console handle and `orig_stdin_mode` is writable.
        if unsafe { GetConsoleMode(stdin_handle, &raw mut orig_stdin_mode) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut orig_stdout_mode: u32 = 0;
        // SAFETY: `stdout_handle` is a valid console handle and `orig_stdout_mode` is writable.
        if unsafe { GetConsoleMode(stdout_handle, &raw mut orig_stdout_mode) } == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: Console code page getters take no arguments and return 0 on failure.
        let orig_input_cp = unsafe { GetConsoleCP() };
        let orig_output_cp = unsafe { GetConsoleOutputCP() };

        let raw_stdin_mode = (orig_stdin_mode
            & !(ENABLE_LINE_INPUT
                | ENABLE_ECHO_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_QUICK_EDIT_MODE))
            | ENABLE_VIRTUAL_TERMINAL_INPUT
            | ENABLE_EXTENDED_FLAGS;
        // SAFETY: `stdin_handle` is a valid console input handle.
        if unsafe { SetConsoleMode(stdin_handle, raw_stdin_mode) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let raw_stdout_mode = orig_stdout_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        // SAFETY: `stdout_handle` is a valid console output handle.
        if unsafe { SetConsoleMode(stdout_handle, raw_stdout_mode) } == 0 {
            let err = io::Error::last_os_error();
            // Best-effort restore of stdin mode before returning the error.
            unsafe {
                SetConsoleMode(stdin_handle, orig_stdin_mode);
            }
            return Err(err);
        }

        // Best-effort switch to UTF-8 code pages so non-ASCII PTY output renders cleanly.
        unsafe {
            SetConsoleCP(CP_UTF8);
            SetConsoleOutputCP(CP_UTF8);
        }

        Ok(Self {
            stdin_handle,
            stdout_handle,
            orig_stdin_mode,
            orig_stdout_mode,
            orig_input_cp,
            orig_output_cp,
        })
    }
}

impl Drop for RawConsoleGuard {
    fn drop(&mut self) {
        // SAFETY: Both handles and saved modes/code pages were captured by `RawConsoleGuard::enter`.
        unsafe {
            SetConsoleMode(self.stdin_handle, self.orig_stdin_mode);
            SetConsoleMode(self.stdout_handle, self.orig_stdout_mode);
            if self.orig_input_cp != 0 {
                SetConsoleCP(self.orig_input_cp);
            }
            if self.orig_output_cp != 0 {
                SetConsoleOutputCP(self.orig_output_cp);
            }
        }
    }
}

/// Query the current Windows console window size as `(cols, rows)`.
pub fn console_size() -> io::Result<(u16, u16)> {
    // SAFETY: `GetStdHandle` returns the process stdout handle.
    let stdout_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if stdout_handle.is_null() || stdout_handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `stdout_handle` is valid and `info` is a properly aligned mutable buffer.
    if unsafe { GetConsoleScreenBufferInfo(stdout_handle, &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let cols = info
        .srWindow
        .Right
        .saturating_sub(info.srWindow.Left)
        .saturating_add(1);
    let rows = info
        .srWindow
        .Bottom
        .saturating_sub(info.srWindow.Top)
        .saturating_add(1);
    let cols = u16::try_from(cols.max(1)).unwrap_or(80);
    let rows = u16::try_from(rows.max(1)).unwrap_or(24);
    Ok((cols, rows))
}
