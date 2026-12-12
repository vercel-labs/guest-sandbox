//! Linux interactive PTY session handling for `guest-sandbox-guest-agent`.

use guest_sandbox_protocol::{validate_pty_dimensions, write_frame, AgentErrorCode, AgentResponse};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(target_os = "linux")]
use crate::{
    cgroup, prepare_command_context, reaper, send_signal_to_group, write_bytes_no_alloc,
    CommandInvocation,
};
#[cfg(target_os = "linux")]
use guest_sandbox_protocol::{
    read_pty_frame, write_pty_frame, PtyFrame, MAX_PTY_FRAME_PAYLOAD_BYTES,
};
#[cfg(target_os = "linux")]
use std::{
    ffi::{CStr, CString},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;

/// Default `TERM` value when `StartPty.term` is omitted or empty.
#[cfg(target_os = "linux")]
const DEFAULT_PTY_TERM: &str = "xterm-256color";

/// Grace period between `SIGHUP` and `SIGKILL` when the host disconnects.
#[cfg(target_os = "linux")]
const PTY_DISCONNECT_GRACE: Duration = Duration::from_millis(500);

/// Parameters unpacked from `AgentRequest::StartPty`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct StartPtyParams {
    pub(crate) cmd: Option<String>,
    pub(crate) args: Vec<String>,
    pub(crate) cwd: Option<String>,
    pub(crate) env: Option<BTreeMap<String, String>>,
    pub(crate) cols: u16,
    pub(crate) rows: u16,
    pub(crate) term: Option<String>,
}

/// Resolve the executable and arguments for a PTY session.
///
/// When `cmd` is `None` or empty, returns `/bin/bash -l` if `/bin/bash` exists
/// and is executable, otherwise `/bin/sh`.
pub(crate) fn resolve_pty_command(cmd: Option<String>, args: Vec<String>) -> (String, Vec<String>) {
    match cmd.filter(|c| !c.is_empty()) {
        Some(cmd) => (cmd, args),
        None => resolve_default_login_shell(),
    }
}

fn resolve_default_login_shell() -> (String, Vec<String>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata("/bin/bash") {
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return ("/bin/bash".to_string(), vec!["-l".to_string()]);
            }
        }
    }
    ("/bin/sh".to_string(), Vec::new())
}

#[cfg(target_os = "linux")]
fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_pty_winsize(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &raw const ws) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_pty_master(cols: u16, rows: u16) -> io::Result<(OwnedFd, CString)> {
    let raw_master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if raw_master < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(raw_master) };

    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut name_buf = [0_u8; 256];
    let rc = unsafe {
        libc::ptsname_r(
            master.as_raw_fd(),
            name_buf.as_mut_ptr().cast::<libc::c_char>(),
            name_buf.len(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    let slave_cstr = CStr::from_bytes_until_nul(&name_buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ptsname_r missing NUL"))?
        .to_owned();

    set_pty_winsize(master.as_raw_fd(), cols, rows)?;
    set_nonblocking(master.as_raw_fd())?;
    Ok((master, slave_cstr))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
fn spawn_pty_child(
    session_id: &str,
    params: StartPtyParams,
) -> io::Result<(
    OwnedFd,
    tokio::process::Child,
    reaper::TrackedPidGuard<'static>,
    Option<cgroup::CommandCgroup>,
)> {
    let (exec_cmd, exec_args) = resolve_pty_command(params.cmd, params.args);
    // Never allow `sudo` in interactive PTY sessions to bypass `drop_privs` in `prepare_command_context`.
    if exec_cmd == "sudo" || exec_cmd.ends_with("/sudo") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sudo is not supported for interactive PTY sessions",
        ));
    }
    let mut env = params.env.unwrap_or_default();
    let term = params
        .term
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| DEFAULT_PTY_TERM.to_string());
    env.entry("TERM".to_string()).or_insert(term);

    let invocation = CommandInvocation {
        cmd: exec_cmd.clone(),
        args: exec_args.clone(),
        cwd: params.cwd,
        env,
        detached: false,
        timeout_ms: None,
    };
    let ctx = prepare_command_context(&invocation)?;
    let (master_fd, slave_path) = open_pty_master(params.cols, params.rows)?;

    let cmd_cgroup = cgroup::CommandCgroup::create_for_command(session_id);
    let cgroup_procs = cmd_cgroup.as_ref().map(|cg| cg.procs_cstr().clone());
    let drop_privs = ctx.drop_privs;

    let mut command = tokio::process::Command::new(&exec_cmd);
    command.args(&exec_args);
    if let Some(dir) = &ctx.cwd {
        command.current_dir(dir);
    }
    command.envs(&ctx.env);

    unsafe {
        command.pre_exec(move || {
            if let Some(ref procs_path) = cgroup_procs {
                write_bytes_no_alloc(procs_path, b"0\n")?;
            }
            if let Err(err) = write_bytes_no_alloc(c"/proc/self/oom_score_adj", b"0\n") {
                if !matches!(
                    err.raw_os_error(),
                    Some(libc::EACCES | libc::EPERM | libc::ENOENT)
                ) {
                    return Err(err);
                }
            }

            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }

            // Open slave PTY and acquire controlling terminal BEFORE dropping
            // privileges so `/dev/pts/N` never fails with EACCES.
            let slave_fd = libc::open(slave_path.as_ptr(), libc::O_RDWR);
            if slave_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some((uid, gid, _)) = drop_privs {
                if libc::fchown(slave_fd, uid, gid) == -1 {
                    let err = io::Error::last_os_error();
                    libc::close(slave_fd);
                    return Err(err);
                }
                if libc::fchmod(slave_fd, 0o600) == -1 {
                    let err = io::Error::last_os_error();
                    libc::close(slave_fd);
                    return Err(err);
                }
            }
            if libc::ioctl(slave_fd, libc::TIOCSCTTY, 0) == -1 {
                let err = io::Error::last_os_error();
                libc::close(slave_fd);
                return Err(err);
            }
            if libc::dup2(slave_fd, libc::STDIN_FILENO) == -1
                || libc::dup2(slave_fd, libc::STDOUT_FILENO) == -1
                || libc::dup2(slave_fd, libc::STDERR_FILENO) == -1
            {
                let err = io::Error::last_os_error();
                libc::close(slave_fd);
                return Err(err);
            }
            if slave_fd > libc::STDERR_FILENO {
                libc::close(slave_fd);
            }

            if let Some((uid, gid, ref supp_gids)) = drop_privs {
                if libc::setgroups(supp_gids.len(), supp_gids.as_ptr()) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    match reaper::tracked_children().spawn_tracked(&mut command) {
        Ok((child, tracked)) => Ok((master_fd, child, tracked, cmd_cgroup)),
        Err(error) => {
            if let Some(cg) = cmd_cgroup {
                cg.cleanup();
            }
            Err(error)
        }
    }
}

#[cfg(target_os = "linux")]
async fn read_pty_master(master: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut guard = master.readable().await?;
        match guard.try_io(|inner| loop {
            let n = unsafe {
                libc::read(
                    inner.get_ref().as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            #[allow(clippy::cast_sign_loss)]
            return Ok(n as usize);
        }) {
            Ok(result) => return result,
            Err(_would_block) => {}
        }
    }
}

#[cfg(target_os = "linux")]
async fn write_pty_master_all(master: &AsyncFd<OwnedFd>, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let mut guard = master.writable().await?;
        match guard.try_io(|inner| loop {
            let n = unsafe {
                libc::write(
                    inner.get_ref().as_raw_fd(),
                    data.as_ptr().cast::<libc::c_void>(),
                    data.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            #[allow(clippy::cast_sign_loss)]
            return Ok(n as usize);
        }) {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "PTY master write returned 0 bytes",
                ));
            }
            Ok(Ok(written)) => {
                data = &data[written..];
            }
            Ok(Err(err)) => return Err(err),
            Err(_would_block) => {}
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

#[cfg(target_os = "linux")]
fn signal_pty_tree(pgid: Option<i32>, cgroup_dir: Option<&Path>, signal: i32) {
    if let Some(pgid) = pgid {
        let _ = send_signal_to_group(pgid, signal);
    }
    if let Some(dir) = cgroup_dir {
        let _ = cgroup::signal_cgroup_dir(dir, signal);
    }
}

/// Handle `AgentRequest::StartPty` on its dedicated vsock stream.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_start_pty<S>(mut stream: S, params: StartPtyParams)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(err) = validate_pty_dimensions(params.cols, params.rows) {
        let _ = write_frame(
            &mut stream,
            &AgentResponse::Error {
                code: Some(AgentErrorCode::InvalidRequest),
                message: err.to_string(),
            },
        )
        .await;
        return;
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = params;
        let _ = write_frame(
            &mut stream,
            &AgentResponse::Error {
                code: None,
                message: "StartPty requires a Linux guest".to_string(),
            },
        )
        .await;
    }

    #[cfg(target_os = "linux")]
    {
        let session_id = format!("pty-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let (master_fd, mut child, tracked_pid, cmd_cgroup) =
            match spawn_pty_child(&session_id, params) {
                Ok(spawned) => spawned,
                Err(error) => {
                    let _ = write_frame(
                        &mut stream,
                        &AgentResponse::Error {
                            code: None,
                            message: format!("spawn PTY failed: {error}"),
                        },
                    )
                    .await;
                    return;
                }
            };

        let pgid = child.id().and_then(|pid| i32::try_from(pid).ok());
        // SAFETY: `master_fd` is a freshly opened, non-blocking `OwnedFd` owned exclusively
        // by this `AsyncFd` and closed only when the `AsyncFd` is dropped.
        let master = match unsafe { AsyncFd::register(master_fd) } {
            Ok(fd) => fd,
            Err(error) => {
                let _ = write_frame(
                    &mut stream,
                    &AgentResponse::Error {
                        code: None,
                        message: format!("register PTY AsyncFd failed: {error}"),
                    },
                )
                .await;
                signal_pty_tree(
                    pgid,
                    cmd_cgroup.as_ref().map(cgroup::CommandCgroup::dir),
                    libc::SIGKILL,
                );
                let _ = child.wait().await;
                drop(tracked_pid);
                if let Some(cg) = cmd_cgroup {
                    cg.cleanup();
                }
                return;
            }
        };

        if write_frame(&mut stream, &AgentResponse::PtyReady)
            .await
            .is_err()
        {
            drop(master);
            signal_pty_tree(
                pgid,
                cmd_cgroup.as_ref().map(cgroup::CommandCgroup::dir),
                libc::SIGKILL,
            );
            let _ = child.wait().await;
            drop(tracked_pid);
            if let Some(cg) = cmd_cgroup {
                cg.cleanup();
            }
            return;
        }

        let (mut vsock_read, mut vsock_write) = tokio::io::split(stream);

        let mut host_disconnected;
        let mut child_status: Option<io::Result<std::process::ExitStatus>> = None;

        {
            // Run PTY master -> vsock and vsock -> PTY master concurrently while monitoring
            // `child.wait()`. To ensure `write_pty_frame` is NEVER cancelled mid-frame when
            // `child.wait()` wins, the `pty_to_host` future only terminates after its current
            // `write_pty_frame` completes (signaled via `child_exited_rx`).
            let (child_exited_tx, mut child_exited_rx) = tokio::sync::oneshot::channel::<()>();

            let pty_to_host = async {
                let mut read_buf = vec![0_u8; MAX_PTY_FRAME_PAYLOAD_BYTES.min(16 * 1024)];
                loop {
                    tokio::select! {
                        biased;
                        read_res = read_pty_master(&master, &mut read_buf) => {
                            match read_res {
                                Ok(0) => return false,
                                Ok(n) => {
                                    let frame = PtyFrame::Data(read_buf[..n].to_vec());
                                    if write_pty_frame(&mut vsock_write, &frame).await.is_err() {
                                        return true;
                                    }
                                }
                                Err(err) if err.raw_os_error() == Some(libc::EIO) => {
                                    // Normal Linux slave EOF when last slave fd closes on child exit.
                                    return false;
                                }
                                Err(_) => return false,
                            }
                        }
                        _ = &mut child_exited_rx => {
                            // Leader exited while a descendant may still hold `/dev/pts/N` open.
                            // Briefly drain any remaining buffered output, then stop cleanly.
                            let drain_deadline =
                                tokio::time::Instant::now() + Duration::from_millis(50);
                            while let Ok(Ok(n)) = tokio::time::timeout_at(
                                drain_deadline,
                                read_pty_master(&master, &mut read_buf),
                            )
                            .await
                            {
                                if n == 0 {
                                    break;
                                }
                                let frame = PtyFrame::Data(read_buf[..n].to_vec());
                                if write_pty_frame(&mut vsock_write, &frame).await.is_err() {
                                    return true;
                                }
                            }
                            return false;
                        }
                    }
                }
            };

            let host_to_pty = async {
                loop {
                    match read_pty_frame(&mut vsock_read).await {
                        Ok(Some(PtyFrame::Data(bytes))) => {
                            if !bytes.is_empty()
                                && write_pty_master_all(&master, &bytes).await.is_err()
                            {
                                return false;
                            }
                        }
                        Ok(Some(PtyFrame::Resize { cols, rows })) => {
                            if validate_pty_dimensions(cols, rows).is_ok() {
                                let _ = set_pty_winsize(master.get_ref().as_raw_fd(), cols, rows);
                            }
                        }
                        Ok(Some(PtyFrame::Ready | PtyFrame::Exit(_)) | None) | Err(_) => {
                            return true;
                        }
                    }
                }
            };

            let mut child_exited_tx = Some(child_exited_tx);

            tokio::pin!(pty_to_host);
            tokio::pin!(host_to_pty);

            loop {
                tokio::select! {
                    disc = &mut pty_to_host => {
                        host_disconnected = disc;
                        break;
                    }
                    disc = &mut host_to_pty => {
                        host_disconnected = disc;
                        break;
                    }
                    status = child.wait(), if child_status.is_none() => {
                        child_status = Some(status);
                        if let Some(tx) = child_exited_tx.take() {
                            let _ = tx.send(());
                        }
                        // Keep looping so `pty_to_host` finishes any in-flight `write_pty_frame`
                        // and brief drain before we emit `PtyFrame::Exit`.
                    }
                }
            }
        }

        drop(master);

        if let Some(status_res) = child_status {
            if !host_disconnected {
                let exit_code = match status_res {
                    Ok(status) => exit_status_code(status),
                    Err(_) => 1,
                };
                let _ = write_pty_frame(&mut vsock_write, &PtyFrame::Exit(exit_code)).await;
            }
            let cg_dir = cmd_cgroup.as_ref().map(cgroup::CommandCgroup::dir);
            if let Some(dir) = cg_dir {
                let _ = cgroup::signal_cgroup_dir(dir, libc::SIGKILL);
            }
            if let Some(pgid) = pgid {
                let _ = send_signal_to_group(pgid, libc::SIGKILL);
            }
        } else {
            if !host_disconnected {
                // Monitor vsock for host disconnect even if the child closed stdio before exiting,
                // ignoring benign late Data/Resize frames while waiting for the child to exit.
                let wait_disconnect = async {
                    loop {
                        match read_pty_frame(&mut vsock_read).await {
                            Ok(Some(PtyFrame::Data(_) | PtyFrame::Resize { .. })) => {}
                            Ok(Some(PtyFrame::Ready | PtyFrame::Exit(_)) | None) | Err(_) => {
                                return;
                            }
                        }
                    }
                };
                let wait_res = tokio::select! {
                    status = child.wait() => Some(status),
                    () = wait_disconnect => {
                        host_disconnected = true;
                        None
                    }
                };

                if let Some(status_res) = wait_res {
                    let exit_code = match status_res {
                        Ok(status) => exit_status_code(status),
                        Err(_) => 1,
                    };
                    let _ = write_pty_frame(&mut vsock_write, &PtyFrame::Exit(exit_code)).await;
                    let cg_dir = cmd_cgroup.as_ref().map(cgroup::CommandCgroup::dir);
                    if let Some(dir) = cg_dir {
                        let _ = cgroup::signal_cgroup_dir(dir, libc::SIGKILL);
                    }
                    if let Some(pgid) = pgid {
                        let _ = send_signal_to_group(pgid, libc::SIGKILL);
                    }
                }
            }

            if host_disconnected {
                let cg_dir = cmd_cgroup.as_ref().map(cgroup::CommandCgroup::dir);
                signal_pty_tree(pgid, cg_dir, libc::SIGHUP);
                let exited = tokio::time::timeout(PTY_DISCONNECT_GRACE, child.wait()).await;
                // Always follow up with cgroup/group SIGKILL even if the leader exited on SIGHUP,
                // so any descendant that ignored SIGHUP or called setsid() is terminated too.
                if let Some(dir) = cg_dir {
                    let _ = cgroup::signal_cgroup_dir(dir, libc::SIGKILL);
                }
                if let Some(pgid) = pgid {
                    let _ = send_signal_to_group(pgid, libc::SIGKILL);
                }
                if exited.is_err() {
                    let _ = child.wait().await;
                }
            }
        }

        drop(tracked_pid);
        if let Some(cg) = cmd_cgroup {
            cg.cleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_pty_command_uses_explicit_or_default_shell() {
        assert_eq!(
            resolve_pty_command(Some("echo".to_string()), vec!["hi".to_string()]),
            ("echo".to_string(), vec!["hi".to_string()])
        );
        let (shell, args) = resolve_pty_command(None, Vec::new());
        assert!(shell == "/bin/bash" || shell == "/bin/sh");
        if shell == "/bin/bash" {
            assert_eq!(args, vec!["-l"]);
        } else {
            assert!(args.is_empty());
        }
    }
}
