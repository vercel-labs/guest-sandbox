//! Atomic Windows Job Object + `STARTUPINFOEXW` child process management
//! (`PROC_THREAD_ATTRIBUTE_JOB_LIST` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` +
//! `CREATE_NO_WINDOW`) and Microsoft CRT command-line quoting.

use std::path::Path;

/// Quote a single argument according to Microsoft's C runtime `CommandLineToArgvW`
/// parsing rules so paths containing spaces, quotes, or trailing backslashes round-trip
/// losslessly through `CreateProcessW`.
#[must_use]
pub fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'"'));
    if !needs_quotes {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0_usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..=(backslashes * 2) {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Build a full Windows `CreateProcessW` command line from an executable path and
/// argument slice.
#[must_use]
pub fn build_windows_command_line(exe: &Path, args: &[String]) -> String {
    let mut cmdline = quote_windows_arg(&exe.to_string_lossy());
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(arg));
    }
    cmdline
}

#[cfg(windows)]
mod imp {
    use super::build_windows_command_line;
    use std::ffi::c_void;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::mem::{size_of, MaybeUninit};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        SetHandleInformation, ERROR_INSUFFICIENT_BUFFER, GENERIC_WRITE, HANDLE,
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
        CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
    };

    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    struct AttributeListGuard {
        _storage: Vec<u64>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    impl AttributeListGuard {
        fn new(attribute_count: u32) -> io::Result<Self> {
            let mut size: usize = 0;
            // SAFETY: Sizing call with null list pointer writes required byte count into `size`.
            #[allow(unsafe_code)]
            let _ = unsafe {
                InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &raw mut size)
            };
            if size == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error()
                    != Some(i32::try_from(ERROR_INSUFFICIENT_BUFFER).unwrap_or(122))
                {
                    return Err(err);
                }
                return Err(io::Error::other(
                    "InitializeProcThreadAttributeList returned zero byte size",
                ));
            }

            let words = size.div_ceil(size_of::<u64>());
            let mut storage = vec![0_u64; words];
            let ptr = storage.as_mut_ptr().cast::<c_void>();
            // SAFETY: `storage` is 8-byte aligned and at least `size` bytes long.
            #[allow(unsafe_code)]
            let ok = unsafe {
                InitializeProcThreadAttributeList(ptr, attribute_count, 0, &raw mut size)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                _storage: storage,
                ptr,
            })
        }

        fn update(&mut self, attribute: u32, value: *const c_void, size: usize) -> io::Result<()> {
            let attr = usize::try_from(attribute)
                .map_err(|_| io::Error::other("proc thread attribute out of range"))?;
            // SAFETY: `self.ptr` is an initialized attribute list and `value` points to `size`
            // readable bytes that the caller keeps alive across `CreateProcessW`.
            #[allow(unsafe_code)]
            let ok = unsafe {
                UpdateProcThreadAttribute(self.ptr, 0, attr, value, size, null_mut(), null())
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for AttributeListGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList` and
                // its backing `_storage` is still alive during `Drop::drop`.
                #[allow(unsafe_code)]
                unsafe {
                    DeleteProcThreadAttributeList(self.ptr);
                }
            }
        }
    }

    fn wide_null(raw: &str) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = raw.encode_utf16().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows process string contains interior NUL",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn wide_path_null(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path contains interior NUL: {}", path.display()),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn create_kill_on_close_job() -> io::Result<OwnedHandle> {
        // SAFETY: Null attributes and null name create an anonymous Job Object.
        #[allow(unsafe_code)]
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreateJobObjectW` returned a valid non-null owned Job handle.
        #[allow(unsafe_code)]
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };

        let info = MaybeUninit::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>::zeroed();
        // SAFETY: Zeroing `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` produces a valid POD struct.
        #[allow(unsafe_code)]
        let mut info = unsafe { info.assume_init() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `job` is a valid Job handle and `info` is an initialized
        // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` struct.
        #[allow(unsafe_code)]
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn create_stdin_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let mut read_raw: HANDLE = null_mut();
        let mut write_raw: HANDLE = null_mut();
        // SAFETY: `read_raw`, `write_raw`, and `sa` are valid aligned pointers.
        #[allow(unsafe_code)]
        let ok = unsafe { CreatePipe(&raw mut read_raw, &raw mut write_raw, &raw const sa, 0) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreatePipe` succeeded and returned two valid owned handles.
        #[allow(unsafe_code)]
        let read_end = unsafe { OwnedHandle::from_raw_handle(read_raw) };
        // SAFETY: `CreatePipe` succeeded and returned two valid owned handles.
        #[allow(unsafe_code)]
        let write_end = unsafe { OwnedHandle::from_raw_handle(write_raw) };

        // Ensure the parent's write end is NOT inheritable so the child never keeps its
        // own stdin open after the parent closes `stdin_write`.
        // SAFETY: `write_end` is a valid pipe handle.
        #[allow(unsafe_code)]
        let set_ok =
            unsafe { SetHandleInformation(write_end.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) };
        if set_ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((read_end, write_end))
    }

    fn open_inheritable_nul_write() -> io::Result<OwnedHandle> {
        let wide = wide_null("NUL")?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` is valid.
        #[allow(unsafe_code)]
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                SHARE_ALL,
                &raw const sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreateFileW` succeeded and returned a valid owned handle.
        #[allow(unsafe_code)]
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    fn create_stderr_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let mut read_raw: HANDLE = null_mut();
        let mut write_raw: HANDLE = null_mut();
        // SAFETY: `read_raw`, `write_raw`, and `sa` are valid aligned pointers.
        #[allow(unsafe_code)]
        let ok = unsafe { CreatePipe(&raw mut read_raw, &raw mut write_raw, &raw const sa, 0) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreatePipe` succeeded and returned two valid owned handles.
        #[allow(unsafe_code)]
        let read_end = unsafe { OwnedHandle::from_raw_handle(read_raw) };
        // SAFETY: `CreatePipe` succeeded and returned two valid owned handles.
        #[allow(unsafe_code)]
        let write_end = unsafe { OwnedHandle::from_raw_handle(write_raw) };

        // Keep the parent's read end non-inheritable so EOF fires as soon as the child exits.
        // SAFETY: `read_end` is a valid pipe handle.
        #[allow(unsafe_code)]
        let set_ok =
            unsafe { SetHandleInformation(read_end.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) };
        if set_ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((read_end, write_end))
    }

    fn spawn_bounded_pipe_drain(
        read_end: OwnedHandle,
        log_path: &Path,
        max_bytes: u64,
    ) -> io::Result<()> {
        let clean_log = guest_sandbox_win32::strip_verbatim_prefix(log_path.to_path_buf());
        guest_sandbox_win32::reject_symlink_or_mount_point(&clean_log)?;
        match fs::remove_file(&clean_log) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let mut out_file = guest_sandbox_win32::create_file_owner_only(&clean_log)?;
        let mut reader = File::from(read_end);
        thread::Builder::new()
            .name("openvmm-stderr-drain".to_string())
            .spawn(move || {
                let mut written = 0_u64;
                let mut buf = [0_u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let remaining = max_bytes.saturating_sub(written);
                            if remaining > 0 {
                                let to_write = usize::try_from(remaining).unwrap_or(n).min(n);
                                if out_file.write_all(&buf[..to_write]).is_ok() {
                                    written = written
                                        .saturating_add(u64::try_from(to_write).unwrap_or(0));
                                }
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })?;
        Ok(())
    }

    /// Child process atomically bound to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object
    /// via `CreateProcessW` + `STARTUPINFOEXW`, holding an open `stdin` pipe for clean exit.
    #[derive(Debug)]
    pub(crate) struct JobManagedProcess {
        pid: u32,
        process: OwnedHandle,
        job: OwnedHandle,
        stdin_write: Option<OwnedHandle>,
    }

    impl JobManagedProcess {
        #[allow(clippy::too_many_lines)]
        pub(crate) fn spawn(
            exe: &Path,
            args: &[String],
            cwd: &Path,
            stderr_log: Option<(&Path, u64)>,
        ) -> io::Result<Self> {
            let clean_exe = guest_sandbox_win32::strip_verbatim_prefix(exe.to_path_buf());
            let clean_cwd = guest_sandbox_win32::strip_verbatim_prefix(cwd.to_path_buf());
            let job = create_kill_on_close_job()?;
            let (stdin_read, stdin_write) = create_stdin_pipe()?;
            let stdout_nul = open_inheritable_nul_write()?;
            let (stderr_handle, stderr_drain_read) = match stderr_log {
                Some((path, max_bytes)) => {
                    let (read_end, write_end) = create_stderr_pipe()?;
                    (write_end, Some((read_end, path, max_bytes)))
                }
                None => (open_inheritable_nul_write()?, None),
            };

            let mut job_list: [HANDLE; 1] = [job.as_raw_handle()];
            let mut handle_list: [HANDLE; 3] = [
                stdin_read.as_raw_handle(),
                stdout_nul.as_raw_handle(),
                stderr_handle.as_raw_handle(),
            ];

            let mut attr_list = AttributeListGuard::new(2)?;
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                job_list.as_mut_ptr().cast::<c_void>(),
                size_of::<[HANDLE; 1]>(),
            )?;
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handle_list.as_mut_ptr().cast::<c_void>(),
                size_of::<[HANDLE; 3]>(),
            )?;

            let startup_ex = MaybeUninit::<STARTUPINFOEXW>::zeroed();
            // SAFETY: Zeroing `STARTUPINFOEXW` yields a valid POD struct.
            #[allow(unsafe_code)]
            let mut startup_ex = unsafe { startup_ex.assume_init() };
            startup_ex.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
            startup_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup_ex.StartupInfo.hStdInput = stdin_read.as_raw_handle();
            startup_ex.StartupInfo.hStdOutput = stdout_nul.as_raw_handle();
            startup_ex.StartupInfo.hStdError = stderr_handle.as_raw_handle();
            startup_ex.lpAttributeList = attr_list.as_ptr();

            let wide_exe = wide_path_null(&clean_exe)?;
            let cmdline_str = build_windows_command_line(&clean_exe, args);
            let mut wide_cmdline = wide_null(&cmdline_str)?;
            let wide_cwd = wide_path_null(&clean_cwd)?;

            let mut proc_info = MaybeUninit::<PROCESS_INFORMATION>::zeroed();
            // SAFETY: All pointers (`wide_exe`, `wide_cmdline`, `wide_cwd`, `startup_ex`,
            // `attr_list`, `job_list`, `handle_list`) remain valid for the duration of
            // `CreateProcessW`. `wide_cmdline` is mutable as required by `CreateProcessW`.
            #[allow(unsafe_code)]
            let ok = unsafe {
                CreateProcessW(
                    wide_exe.as_ptr(),
                    wide_cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                    null(),
                    wide_cwd.as_ptr(),
                    (&raw const startup_ex).cast::<STARTUPINFOW>(),
                    proc_info.as_mut_ptr(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `CreateProcessW` succeeded and populated `proc_info`.
            #[allow(unsafe_code)]
            let proc_info = unsafe { proc_info.assume_init() };
            // SAFETY: `hProcess` and `hThread` are valid owned handles returned by `CreateProcessW`.
            #[allow(unsafe_code)]
            let process = unsafe { OwnedHandle::from_raw_handle(proc_info.hProcess) };
            // SAFETY: `hThread` is closed immediately since we do not manage the main thread.
            #[allow(unsafe_code)]
            let _thread = unsafe { OwnedHandle::from_raw_handle(proc_info.hThread) };

            // Close child-side stdio handles in the parent immediately.
            drop(stdin_read);
            drop(stdout_nul);
            drop(stderr_handle);
            drop(attr_list);

            if let Some((read_end, log_path, max_bytes)) = stderr_drain_read {
                spawn_bounded_pipe_drain(read_end, log_path, max_bytes)?;
            }

            Ok(Self {
                pid: proc_info.dwProcessId,
                process,
                job,
                stdin_write: Some(stdin_write),
            })
        }

        pub(crate) const fn pid(&self) -> u32 {
            self.pid
        }

        pub(crate) fn close_stdin(&mut self) {
            let _ = self.stdin_write.take();
        }

        pub(crate) fn try_wait(&self) -> io::Result<Option<u32>> {
            self.wait_timeout(Duration::ZERO)
        }

        pub(crate) fn wait_timeout(&self, timeout: Duration) -> io::Result<Option<u32>> {
            let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
            // SAFETY: `self.process` is a valid process handle with `SYNCHRONIZE`.
            #[allow(unsafe_code)]
            let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle(), ms) };
            if wait == WAIT_FAILED {
                return Err(io::Error::last_os_error());
            }
            if wait != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code: u32 = 0;
            // SAFETY: Process has already signaled `WAIT_OBJECT_0`, so `GetExitCodeProcess`
            // returns its final exit code (no `STILL_ACTIVE` ambiguity).
            #[allow(unsafe_code)]
            let ok = unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(code))
        }

        pub(crate) fn terminate_and_wait(&mut self, timeout: Duration) {
            self.close_stdin();
            // SAFETY: `self.job` is a valid Job handle; terminates every process in the job.
            #[allow(unsafe_code)]
            unsafe {
                let _ = TerminateJobObject(self.job.as_raw_handle(), 1);
            }
            let _ = self.wait_timeout(timeout);
        }

        pub(crate) fn stop_gracefully(&mut self, grace: Duration) {
            self.close_stdin();
            if matches!(self.wait_timeout(grace), Ok(Some(_))) {
                return;
            }
            self.terminate_and_wait(Duration::from_secs(3));
        }
    }

    impl Drop for JobManagedProcess {
        fn drop(&mut self) {
            // Closing `stdin_write` first gives a well-behaved VMM a chance to stop cleanly,
            // and closing `self.job` enforces `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
            self.close_stdin();
        }
    }
}

#[cfg(windows)]
pub(crate) use imp::JobManagedProcess;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_command_line_quoting_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("--single-process"), "--single-process");
        assert_eq!(quote_windows_arg(""), r#""""#);
        assert_eq!(
            quote_windows_arg("console=ttyS0 8250.nr_uarts=1 panic=1"),
            r#""console=ttyS0 8250.nr_uarts=1 panic=1""#
        );
        assert_eq!(
            quote_windows_arg(r"file:C:\Users\Alice Smith\disk.img,pcie_port=rp0"),
            r#""file:C:\Users\Alice Smith\disk.img,pcie_port=rp0""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\trailing slash\"),
            r#""C:\trailing slash\\""#
        );
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);

        let full = build_windows_command_line(
            Path::new(r"C:\Program Files\guest-sandbox\openvmm.exe"),
            &[
                "--single-process".to_string(),
                "-c".to_string(),
                "console=ttyS0 panic=1".to_string(),
            ],
        );
        assert_eq!(
            full,
            r#""C:\Program Files\guest-sandbox\openvmm.exe" --single-process -c "console=ttyS0 panic=1""#
        );
    }

    #[cfg(windows)]
    #[test]
    fn job_managed_process_closes_stdin_cleanly_and_kills_on_job_close() {
        use std::time::{Duration, Instant};

        let tmp = tempfile::tempdir().expect("tempdir");
        let cmd_exe = std::env::var_os("ComSpec").map_or_else(
            || std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            std::path::PathBuf::from,
        );

        // 1. Closing stdin exits a child blocked on stdin cleanly.
        let mut stdin_child = JobManagedProcess::spawn(
            &cmd_exe,
            &["/C".to_string(), "more >NUL".to_string()],
            tmp.path(),
            None,
        )
        .expect("spawn stdin-blocked child");
        assert!(stdin_child.try_wait().expect("try_wait").is_none());
        stdin_child.stop_gracefully(Duration::from_secs(5));
        assert!(stdin_child
            .wait_timeout(Duration::from_secs(2))
            .expect("wait after stop")
            .is_some());

        // 2. Dropping a JobManagedProcess immediately kills a long-running child via
        //    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
        let stderr_log = tmp.path().join("child.stderr.log");
        let sleeper = JobManagedProcess::spawn(
            &cmd_exe,
            &["/C".to_string(), "ping -n 30 127.0.0.1 >NUL".to_string()],
            tmp.path(),
            Some((&stderr_log, 4096)),
        )
        .expect("spawn sleeper");
        let pid = sleeper.pid();
        assert!(!guest_sandbox_win32::process_definitely_dead(pid));
        drop(sleeper);

        let deadline = Instant::now() + Duration::from_secs(5);
        while !guest_sandbox_win32::process_definitely_dead(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            guest_sandbox_win32::process_definitely_dead(pid),
            "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE must kill pid {pid} on drop"
        );

        // 3. Bounded stderr drain caps output on disk even when the child floods stderr.
        let flood_log = tmp.path().join("flood.stderr.log");
        let cap: u64 = 128;
        let flooder = JobManagedProcess::spawn(
            &cmd_exe,
            &[
                "/C".to_string(),
                "for /L %i in (1,1,200) do @echo 0123456789abcdef0123456789abcdef 1>&2".to_string(),
            ],
            tmp.path(),
            Some((&flood_log, cap)),
        )
        .expect("spawn stderr flooder");
        assert!(flooder
            .wait_timeout(Duration::from_secs(10))
            .expect("wait flooder")
            .is_some());
        // Poll briefly for the detached stderr drain thread to flush up to `cap` bytes on EOF.
        let drain_deadline = Instant::now() + Duration::from_secs(5);
        let mut len = 0_u64;
        while Instant::now() < drain_deadline {
            len = std::fs::metadata(&flood_log)
                .expect("flood log metadata")
                .len();
            if len >= cap {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(len, cap, "bounded stderr drain must cap log at {cap} bytes");
    }
}
