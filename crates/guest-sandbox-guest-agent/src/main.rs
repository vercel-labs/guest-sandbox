//! Guest-side control agent and PID 1 init for local sandboxes.

#![cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))]

use anyhow::Result;
use guest_sandbox_protocol::{
    encode_base64, read_frame, validate_read_path, write_frame, AgentErrorCode, AgentFileEntry,
    AgentIdentity, AgentRequest, AgentResponse, AGENT_PROTOCOL_VERSION,
};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, OwnedMutexGuard, RwLock},
};

mod cgroup;
mod cmdline;
mod netlink;
mod oci_config;
mod pid1;
mod pty;
mod reaper;
mod trust;
mod unpacker;
mod vsock_net;
#[cfg(target_os = "linux")]
mod vsock_raw;

#[cfg(target_os = "linux")]
const VSOCK_PORT: u32 = 1024;

const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;
const COMMAND_STATE_TTL: Duration = Duration::from_mins(5);
const COMMAND_TIMEOUT_GRACE: Duration = Duration::from_millis(500);
const COMMAND_TIMEOUT_EXIT_CODE: i32 = 124;
const COMMAND_READER_JOIN_BUDGET: Duration = Duration::from_secs(1);
const PROCESS_GROUP_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_COMMAND_TIMEOUT_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_READ_FILE_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(not(test))]
const CONTROL_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_millis(250);
#[cfg(test)]
const CONTROL_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_millis(25);
const DEFAULT_COMMAND_PATH: &str = "/home/vercel-sandbox/.local/bin:/home/vercel-sandbox/bin:/home/vercel-sandbox/.global/pnpm/bin:/home/vercel-sandbox/.global/npm/bin:/vercel/runtimes/node24/bin:/vercel/runtimes/node22/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Debug, Default)]
struct BoundedOutputBuffer {
    storage: Vec<u8>,
    start: usize,
    incomplete: bool,
}

impl BoundedOutputBuffer {
    fn push(&mut self, chunk: impl AsRef<[u8]>) {
        self.storage.extend_from_slice(chunk.as_ref());

        let retained_len = self.storage.len().saturating_sub(self.start);
        if retained_len > MAX_COMMAND_OUTPUT_BYTES {
            self.incomplete = true;
            self.start += retained_len - MAX_COMMAND_OUTPUT_BYTES;
            while self.start < self.storage.len() && self.storage[self.start] & 0xc0 == 0x80 {
                self.start += 1;
            }
        }

        if self.start >= MAX_COMMAND_OUTPUT_BYTES {
            self.storage.drain(..self.start);
            self.start = 0;
        }
    }

    fn snapshot(&self) -> String {
        String::from_utf8_lossy(&self.storage[self.start..]).into_owned()
    }

    fn is_incomplete(&self, done: bool) -> bool {
        self.incomplete || (done && std::str::from_utf8(&self.storage[self.start..]).is_err())
    }
}

#[derive(Debug, Default)]
struct CommandState {
    stdout: BoundedOutputBuffer,
    stderr: BoundedOutputBuffer,
    exit_code: Option<i32>,
    done: bool,
    pgid: Option<i32>,
    cgroup_dir: Option<PathBuf>,
    supervision_error: Option<String>,
    last_kill_signal: Option<i32>,
}

impl CommandState {
    fn signal_group(&self, signal: i32) -> std::io::Result<()> {
        let mut first_err: Option<std::io::Error> = None;
        if let Some(pgid) = self.pgid {
            if let Err(error) = send_signal_to_group(pgid, signal) {
                if error.raw_os_error() != Some(libc::ESRCH) {
                    first_err = Some(error);
                }
            }
        }
        if let Some(cgroup_dir) = self.cgroup_dir.as_deref() {
            if let Err(error) = cgroup::signal_cgroup_dir(cgroup_dir, signal) {
                if first_err.is_none() {
                    first_err = Some(error);
                }
            }
        }
        match first_err {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CommandInvocation {
    cmd: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    detached: bool,
    timeout_ms: Option<u64>,
}

impl CommandInvocation {
    fn new(
        cmd: String,
        args: Vec<String>,
        cwd: Option<String>,
        env: Option<BTreeMap<String, String>>,
        detached: Option<bool>,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self {
            cmd,
            args,
            cwd,
            env: env.unwrap_or_default(),
            detached: detached.unwrap_or(false),
            timeout_ms,
        }
    }
}

#[derive(Clone)]
struct RunCommandRequest {
    cmd_id: Option<String>,
    expected_instance_id: Option<String>,
    invocation: CommandInvocation,
}

#[derive(Clone, Debug)]
enum CommandExecution {
    Starting,
    Started(Arc<RwLock<CommandState>>),
    Rejected(AgentResponse),
}

#[derive(Debug)]
struct CommandRecord {
    invocation: CommandInvocation,
    execution: Arc<Mutex<CommandExecution>>,
}

enum RunCommandReservation {
    Existing(Arc<Mutex<CommandExecution>>),
    Reserved(OwnedMutexGuard<CommandExecution>),
}

/// Default auto-thaw watchdog timeout for `FreezeFilesystem` (10 seconds).
const DEFAULT_FREEZE_TIMEOUT_MS: u64 = 10_000;
/// Maximum allowed auto-thaw watchdog timeout for `FreezeFilesystem` (30 seconds).
const MAX_FREEZE_TIMEOUT_MS: u64 = 30_000;
/// Minimum allowed auto-thaw watchdog timeout for `FreezeFilesystem` (100 ms).
const MIN_FREEZE_TIMEOUT_MS: u64 = 100;

/// Linux `FIFREEZE` (`_IOWR('X', 119, int)`) and `FITHAW` (`_IOWR('X', 120, int)`).
#[cfg(all(target_os = "linux", not(test)))]
const LINUX_FIFREEZE: libc::c_ulong = 0xC004_5877;
#[cfg(all(target_os = "linux", not(test)))]
const LINUX_FITHAW: libc::c_ulong = 0xC004_5878;

#[derive(Default)]
struct FreezeState {
    frozen: bool,
    generation: u64,
    #[cfg(all(target_os = "linux", not(test)))]
    root_fd: Option<std::fs::File>,
}

impl FreezeState {
    fn freeze_root(&mut self, timeout_ms: u64) -> Result<u64, String> {
        if self.frozen {
            return Err("root filesystem is already frozen".to_string());
        }
        let _ = timeout_ms;
        #[cfg(all(target_os = "linux", not(test)))]
        {
            use std::os::fd::AsRawFd;
            let file = std::fs::File::open("/")
                .map_err(|error| format!("open / for FIFREEZE: {error}"))?;
            let mut arg: libc::c_int = 0;
            // SAFETY: `file` is a valid open directory fd for `/` and `LINUX_FIFREEZE`
            // takes a pointer to a `c_int` argument (ignored by kernel).
            #[allow(clippy::cast_possible_truncation)]
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), LINUX_FIFREEZE as _, &raw mut arg) };
            if rc == -1 {
                let error = std::io::Error::last_os_error();
                return Err(format!("FIFREEZE on / failed: {error}"));
            }
            self.root_fd = Some(file);
        }
        self.frozen = true;
        self.generation = self.generation.wrapping_add(1);
        Ok(self.generation)
    }

    #[allow(clippy::unnecessary_wraps)]
    fn thaw_root(&mut self) -> Result<bool, String> {
        if !self.frozen {
            return Ok(false);
        }
        #[cfg(all(target_os = "linux", not(test)))]
        {
            use std::os::fd::AsRawFd;
            let file = match self.root_fd.take() {
                Some(file) => file,
                None => std::fs::File::open("/")
                    .map_err(|error| format!("open / for FITHAW: {error}"))?,
            };
            let mut arg: libc::c_int = 0;
            // SAFETY: `file` is a valid open directory fd for `/` and `LINUX_FITHAW`
            // takes a pointer to a `c_int` argument (ignored by kernel).
            #[allow(clippy::cast_possible_truncation)]
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), LINUX_FITHAW as _, &raw mut arg) };
            if rc == -1 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINVAL) {
                    self.root_fd = Some(file);
                    return Err(format!("FITHAW on / failed: {error}"));
                }
            }
        }
        self.frozen = false;
        self.generation = self.generation.wrapping_add(1);
        Ok(true)
    }

    fn watchdog_thaw(&mut self, expected_generation: u64) {
        if self.frozen && self.generation == expected_generation {
            let _ = self.thaw_root();
        }
    }
}

type Commands = Arc<RwLock<HashMap<String, CommandRecord>>>;

#[derive(Clone)]
struct AgentRuntime {
    commands: Commands,
    identity: AgentIdentity,
    freeze: Arc<std::sync::Mutex<FreezeState>>,
}

fn should_run_as_sandbox_user() -> bool {
    !cfg!(test)
}

#[cfg(target_os = "linux")]
fn sandbox_user_ids() -> Result<Option<(u32, u32)>, String> {
    if !should_run_as_sandbox_user() {
        return Ok(None);
    }
    let resolved = oci_config::resolve_guest_identity()?;
    if resolved.uid == 0 && resolved.gid == 0 {
        Ok(None)
    } else {
        Ok(Some((resolved.uid, resolved.gid)))
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn sandbox_user_ids() -> Result<Option<(u32, u32)>, String> {
    Ok(None)
}

fn dirs_requiring_sandbox_ownership(parent: &Path) -> Vec<PathBuf> {
    for workspace_root in [Path::new("/vercel/sandbox"), Path::new("/vercel/share")] {
        if parent.starts_with(workspace_root) {
            let mut dirs = Vec::new();
            let mut cursor = parent;
            while cursor != workspace_root {
                dirs.push(cursor.to_path_buf());
                let Some(next) = cursor.parent() else {
                    break;
                };
                cursor = next;
            }
            dirs.reverse();
            return dirs;
        }
    }

    let mut dirs = Vec::new();
    let mut cursor = Some(parent);
    while let Some(path) = cursor {
        if path.as_os_str().is_empty() || path.exists() {
            break;
        }
        dirs.push(path.to_path_buf());
        cursor = path.parent();
    }
    dirs.reverse();
    dirs
}

#[cfg(target_os = "linux")]
fn chown_path_to(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    let path = CString::new(path.as_os_str().as_bytes())?;
    let rc = unsafe { libc::chown(path.as_ptr(), uid, gid) };
    if rc == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn chown_path_to(_path: &Path, _uid: u32, _gid: u32) -> std::io::Result<()> {
    Ok(())
}

async fn get_command_execution(commands: &Commands, id: &str) -> Option<CommandExecution> {
    let execution = commands
        .read()
        .await
        .get(id)
        .map(|record| record.execution.clone())?;
    let execution = execution.lock().await.clone();
    Some(execution)
}

async fn get_command_state(commands: &Commands, id: &str) -> Option<Arc<RwLock<CommandState>>> {
    match get_command_execution(commands, id).await {
        Some(CommandExecution::Started(state)) => Some(state),
        Some(CommandExecution::Starting | CommandExecution::Rejected(_)) | None => None,
    }
}

async fn remove_command(commands: &Commands, id: &str) {
    commands.write().await.remove(id);
}

async fn reserve_run_command(
    commands: &Commands,
    cmd_id: &str,
    invocation: &CommandInvocation,
) -> Result<RunCommandReservation, AgentResponse> {
    let mut command_records = commands.write().await;
    if let Some(record) = command_records.get(cmd_id) {
        if record.invocation != *invocation {
            return Err(AgentResponse::Error {
                code: Some(AgentErrorCode::CommandIdConflict),
                message: format!("command id already exists with another payload: {cmd_id}"),
            });
        }
        return Ok(RunCommandReservation::Existing(record.execution.clone()));
    }

    let execution = Arc::new(Mutex::new(CommandExecution::Starting));
    let reservation = execution
        .clone()
        .try_lock_owned()
        .expect("a new command execution mutex must be available");
    command_records.insert(
        cmd_id.to_string(),
        CommandRecord {
            invocation: invocation.clone(),
            execution,
        },
    );
    Ok(RunCommandReservation::Reserved(reservation))
}

async fn replay_run_command(
    cmd_id: String,
    detached: bool,
    execution: Arc<Mutex<CommandExecution>>,
) -> AgentResponse {
    let execution = execution.lock().await.clone();
    match execution {
        CommandExecution::Starting => AgentResponse::Error {
            code: Some(AgentErrorCode::CommandStateLost),
            message: format!("command start state was lost: {cmd_id}"),
        },
        CommandExecution::Started(state) if detached => {
            let supervision_error = state.read().await.supervision_error.clone();
            match supervision_error {
                Some(error) => supervision_lost(&cmd_id, &error),
                None => AgentResponse::CommandStarted { cmd_id },
            }
        }
        CommandExecution::Started(state) => wait_for_state(&cmd_id, state).await,
        CommandExecution::Rejected(response) => response,
    }
}

async fn handle_run_command(
    commands: &Commands,
    identity: &AgentIdentity,
    request: RunCommandRequest,
) -> AgentResponse {
    if request
        .expected_instance_id
        .as_deref()
        .is_some_and(|expected| expected != identity.instance_id)
    {
        return AgentResponse::Error {
            code: Some(AgentErrorCode::AgentInstanceMismatch),
            message: format!(
                "command targeted another guest-agent instance: expected={} observed={}",
                request.expected_instance_id.as_deref().unwrap_or_default(),
                identity.instance_id
            ),
        };
    }

    let timeout = match validate_timeout(request.invocation.timeout_ms) {
        Ok(timeout) => timeout,
        Err(response) => return response,
    };
    let cmd_id = request
        .cmd_id
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let invocation = request.invocation;
    let mut command_execution = match reserve_run_command(commands, &cmd_id, &invocation).await {
        Ok(RunCommandReservation::Existing(execution)) => {
            return replay_run_command(cmd_id, invocation.detached, execution).await;
        }
        Ok(RunCommandReservation::Reserved(execution)) => execution,
        Err(response) => return response,
    };

    let (child, tracked_pid, cmd_cgroup) = match spawn_command(&cmd_id, &invocation) {
        Ok(spawned) => spawned,
        Err(error) => {
            let response = AgentResponse::Error {
                code: None,
                message: format!("spawn failed: {error}"),
            };
            *command_execution = CommandExecution::Rejected(response.clone());
            drop(command_execution);
            schedule_command_removal(commands.clone(), cmd_id);
            return response;
        }
    };

    let deadline = timeout.map(|timeout| {
        Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now)
    });
    let state = Arc::new(RwLock::new(CommandState {
        stdout: BoundedOutputBuffer::default(),
        stderr: BoundedOutputBuffer::default(),
        exit_code: None,
        done: false,
        pgid: child.id().and_then(|pid| i32::try_from(pid).ok()),
        cgroup_dir: cmd_cgroup.as_ref().map(|cg| cg.dir().to_path_buf()),
        supervision_error: None,
        last_kill_signal: None,
    }));
    *command_execution = CommandExecution::Started(state.clone());
    drop(command_execution);

    let commands_for_collect = commands.clone();
    let state_for_collect = state.clone();
    let cmd_id_for_collect = cmd_id.clone();
    tokio::spawn(async move {
        collect_output(
            child,
            tracked_pid,
            cmd_cgroup,
            state_for_collect,
            commands_for_collect,
            cmd_id_for_collect,
            deadline,
        )
        .await;
    });

    if invocation.detached {
        AgentResponse::CommandStarted { cmd_id }
    } else {
        wait_for_state(&cmd_id, state).await
    }
}

#[cfg(target_os = "linux")]
fn write_bytes_no_alloc(path: &std::ffi::CStr, data: &[u8]) -> std::io::Result<()> {
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut written = 0;
    while written < data.len() {
        let rc = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr().cast::<libc::c_void>(),
                data.len() - written,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            let _ = unsafe { libc::close(fd) };
            return Err(err);
        }
        if rc == 0 {
            let _ = unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "zero-byte write",
            ));
        }
        written += rc.cast_unsigned();
    }
    let _ = unsafe { libc::close(fd) };
    Ok(())
}

struct PreparedCommandContext {
    env: BTreeMap<String, String>,
    cwd: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    drop_privs: Option<(u32, u32, Vec<libc::gid_t>)>,
}

fn prepare_command_context(
    invocation: &CommandInvocation,
) -> std::io::Result<PreparedCommandContext> {
    let rosetta_lib_path = "/usr/x86_64-linux-gnu/lib";
    let has_rosetta_libs = Path::new(rosetta_lib_path).is_dir();

    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let mut cwd: Option<PathBuf> = invocation.cwd.as_ref().map(PathBuf::from);
    #[cfg(target_os = "linux")]
    let mut drop_privs: Option<(u32, u32, Vec<libc::gid_t>)> = None;

    if should_run_as_sandbox_user() {
        let identity = oci_config::resolve_guest_identity()
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;
        env.extend(identity.default_env.clone());
        if let Some(trust_env) = trust::current_trust_env() {
            env.extend(trust_env.to_env_vars());
        }
        if cwd.is_none() {
            let default_dir = identity.default_cwd.clone();
            if !default_dir.exists() {
                let to_chown = dirs_requiring_sandbox_ownership(&default_dir);
                let _ = std::fs::create_dir_all(&default_dir);
                if identity.uid != 0 || identity.gid != 0 {
                    for dir in to_chown {
                        let _ = chown_path_to(&dir, identity.uid, identity.gid);
                    }
                    let _ = chown_path_to(&default_dir, identity.uid, identity.gid);
                }
            }
            if default_dir.is_dir() {
                cwd = Some(default_dir);
            }
        }
        #[cfg(target_os = "linux")]
        if unsafe { libc::geteuid() } == 0 && (identity.uid != 0 || identity.gid != 0) {
            drop_privs = Some((
                identity.uid,
                identity.gid,
                identity.supplementary_gids.clone(),
            ));
        }
    } else {
        env.insert("PATH".to_string(), DEFAULT_COMMAND_PATH.to_string());
    }

    if has_rosetta_libs {
        env.entry("LD_LIBRARY_PATH".to_string())
            .or_insert_with(|| rosetta_lib_path.to_string());
    }
    env.extend(invocation.env.iter().map(|(k, v)| (k.clone(), v.clone())));

    Ok(PreparedCommandContext {
        env,
        cwd,
        #[cfg(target_os = "linux")]
        drop_privs,
    })
}

fn spawn_command(
    cmd_id: &str,
    invocation: &CommandInvocation,
) -> std::io::Result<(
    tokio::process::Child,
    reaper::TrackedPidGuard<'static>,
    Option<cgroup::CommandCgroup>,
)> {
    let ctx = prepare_command_context(invocation)?;

    let cmd_cgroup = cgroup::CommandCgroup::create_for_command(cmd_id);
    #[cfg(target_os = "linux")]
    let cgroup_procs = cmd_cgroup.as_ref().map(|cg| cg.procs_cstr().clone());

    let mut command = tokio::process::Command::new(&invocation.cmd);
    command.args(&invocation.args);
    if let Some(dir) = &ctx.cwd {
        command.current_dir(dir);
    }
    command.envs(&ctx.env);
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    unsafe {
        #[cfg(target_os = "linux")]
        let drop_privs = ctx.drop_privs;
        command.pre_exec(move || {
            #[cfg(target_os = "linux")]
            {
                if let Some(ref procs_path) = cgroup_procs {
                    write_bytes_no_alloc(procs_path, b"0\n")?;
                }
                // Always reset oom_score_adj to 0 so user workloads never inherit
                // PID 1's -900 OOM immunity (best-effort when unprivileged or procfs lacks it).
                if let Err(err) = write_bytes_no_alloc(c"/proc/self/oom_score_adj", b"0\n") {
                    if !matches!(
                        err.raw_os_error(),
                        Some(libc::EACCES | libc::EPERM | libc::ENOENT)
                    ) {
                        return Err(err);
                    }
                }
            }
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            if let Some((uid, gid, ref supp_gids)) = drop_privs {
                if libc::setgroups(supp_gids.len(), supp_gids.as_ptr()) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(gid) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(uid) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    match reaper::tracked_children().spawn_tracked(&mut command) {
        Ok((child, tracked)) => Ok((child, tracked, cmd_cgroup)),
        Err(error) => {
            if let Some(cg) = cmd_cgroup {
                cg.cleanup();
            }
            Err(error)
        }
    }
}

fn schedule_command_removal(commands: Commands, cmd_id: String) {
    tokio::spawn(async move {
        tokio::time::sleep(COMMAND_STATE_TTL).await;
        remove_command(&commands, &cmd_id).await;
    });
}

fn validate_timeout(timeout_ms: Option<u64>) -> Result<Option<Duration>, AgentResponse> {
    let Some(ms) = timeout_ms else {
        return Ok(None);
    };
    if ms == 0 || ms > MAX_COMMAND_TIMEOUT_MS {
        return Err(AgentResponse::Error {
            code: Some(AgentErrorCode::InvalidRequest),
            message: format!("invalid timeout_ms: {ms}"),
        });
    }
    Ok(Some(Duration::from_millis(ms)))
}

fn record_supervision_error(state: &mut CommandState, error: String) {
    state.supervision_error.get_or_insert(error);
}

/// Wait for the leader to exit, returning `None` when the deadline passes first.
async fn wait_for_leader(
    child: &mut tokio::process::Child,
    deadline: Option<Instant>,
) -> Option<std::io::Result<std::process::ExitStatus>> {
    let Some(deadline) = deadline else {
        return Some(child.wait().await);
    };
    tokio::select! {
        status = child.wait() => Some(status),
        () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => None,
    }
}

/// Signal the command's process group, recording any failure as supervision loss.
async fn signal_process_group(state: &Arc<RwLock<CommandState>>, signal: i32) -> bool {
    let mut guard = state.write().await;
    if let Err(error) = guard.signal_group(signal) {
        record_supervision_error(&mut guard, format!("signal {signal} failed: {error}"));
        if signal == libc::SIGKILL {
            guard.pgid = None;
        }
        return false;
    }
    true
}

/// SIGTERM the whole process group, wait the grace period, then SIGKILL it.
async fn terminate_process_group(
    state: &Arc<RwLock<CommandState>>,
    child: &mut tokio::process::Child,
) {
    let _ = signal_process_group(state, libc::SIGTERM).await;
    tokio::time::sleep(COMMAND_TIMEOUT_GRACE).await;
    let _ = child.try_wait();
    if signal_process_group(state, libc::SIGKILL).await {
        let _ = child.wait().await;
    } else {
        let _ = child.try_wait();
    }
}

/// Whether any process in the command's process group or leaf cgroup still exists;
/// `EPERM` on `kill(-pgid, 0)` counts as alive.
fn command_tree_is_alive(pgid: Option<i32>, cgroup_dir: Option<&Path>) -> bool {
    if let Some(dir) = cgroup_dir {
        if !cgroup::cgroup_events_is_unpopulated(dir) {
            return true;
        }
    }
    if let Some(pgid) = pgid {
        if unsafe { libc::kill(-pgid, 0) } == 0 {
            return true;
        }
        if !matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        ) {
            return true;
        }
    }
    false
}

/// Wait for the whole command process tree (process group and leaf cgroup, including
/// descendants that called `setsid()`) to exit, returning false when the deadline passes first.
async fn wait_for_group_exit(
    pgid: Option<i32>,
    cgroup_dir: Option<&Path>,
    deadline: Instant,
) -> bool {
    loop {
        if !command_tree_is_alive(pgid, cgroup_dir) {
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        tokio::time::sleep(remaining.min(PROCESS_GROUP_POLL_INTERVAL)).await;
    }
}

async fn collect_output(
    mut child: tokio::process::Child,
    tracked_pid: reaper::TrackedPidGuard<'static>,
    cmd_cgroup: Option<cgroup::CommandCgroup>,
    state: Arc<RwLock<CommandState>>,
    commands: Commands,
    cmd_id: String,
    deadline: Option<Instant>,
) {
    let stdout_pipe = child.stdout.take();
    let stdout_state = Arc::clone(&state);
    let mut stdout_task = tokio::spawn(async move {
        if let Some(mut stdout) = stdout_pipe {
            collect_stream(&mut stdout, stdout_state, true).await;
        }
    });
    let stderr_pipe = child.stderr.take();
    let stderr_state = Arc::clone(&state);
    let mut stderr_task = tokio::spawn(async move {
        if let Some(mut stderr) = stderr_pipe {
            collect_stream(&mut stderr, stderr_state, false).await;
        }
    });

    let (mut timed_out, status) = match wait_for_leader(&mut child, deadline).await {
        Some(Ok(status)) if deadline.is_none_or(|deadline| Instant::now() < deadline) => {
            (false, Some(status))
        }
        Some(Err(error)) => {
            let mut output = state.write().await;
            record_supervision_error(&mut output, format!("wait failed: {error}"));
            drop(output);
            terminate_process_group(&state, &mut child).await;
            (false, None)
        }
        _ => {
            terminate_process_group(&state, &mut child).await;
            (true, None)
        }
    };

    let reader_budget = match (deadline, timed_out) {
        (Some(deadline), false) => deadline.saturating_duration_since(Instant::now()),
        _ => COMMAND_READER_JOIN_BUDGET,
    };
    let joined = {
        let readers = async {
            let stdout_ok = (&mut stdout_task).await.is_ok();
            let stderr_ok = (&mut stderr_task).await.is_ok();
            stdout_ok && stderr_ok
        };
        tokio::time::timeout(reader_budget, readers)
            .await
            .unwrap_or(false)
    };
    if !joined {
        stdout_task.abort();
        stderr_task.abort();
        let mut output = state.write().await;
        output.stdout.incomplete = true;
        output.stderr.incomplete = true;
        drop(output);
        if deadline.is_some() && !timed_out {
            timed_out = true;
            terminate_process_group(&state, &mut child).await;
        }
    }

    let pgid = state.read().await.pgid;
    let cgroup_dir = cmd_cgroup.as_ref().map(cgroup::CommandCgroup::dir);
    let group_outlived_deadline = match deadline {
        Some(deadline) if !timed_out && (pgid.is_some() || cgroup_dir.is_some()) => {
            !wait_for_group_exit(pgid, cgroup_dir, deadline).await
        }
        _ => false,
    };
    if group_outlived_deadline {
        timed_out = true;
        terminate_process_group(&state, &mut child).await;
    }

    let exit_code = if timed_out {
        Some(COMMAND_TIMEOUT_EXIT_CODE)
    } else {
        status.map(|status| {
            use std::os::unix::process::ExitStatusExt;
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
        })
    };
    let mut guard = state.write().await;
    guard.exit_code = exit_code;
    guard.pgid = None;
    guard.cgroup_dir = None;
    guard.done = true;
    drop(guard);
    drop(tracked_pid);
    if let Some(cg) = cmd_cgroup {
        cg.cleanup();
    }
    schedule_command_removal(commands, cmd_id);
}

async fn collect_stream<R>(reader: &mut R, state: Arc<RwLock<CommandState>>, stdout: bool)
where
    R: AsyncRead + Unpin,
{
    let mut buffer = vec![0_u8; 4096];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => break,
            Err(_) => {
                let mut state = state.write().await;
                if stdout {
                    state.stdout.incomplete = true;
                } else {
                    state.stderr.incomplete = true;
                }
                break;
            }
            Ok(read) => {
                let mut state = state.write().await;
                if stdout {
                    state.stdout.push(&buffer[..read]);
                } else {
                    state.stderr.push(&buffer[..read]);
                }
            }
        }
    }
}

fn supervision_lost(cmd_id: &str, error: &str) -> AgentResponse {
    AgentResponse::Error {
        code: Some(AgentErrorCode::CommandStateLost),
        message: format!("command supervision lost: {cmd_id}: {error}"),
    }
}

async fn wait_for_state(cmd_id: &str, state: Arc<RwLock<CommandState>>) -> AgentResponse {
    loop {
        {
            let state = state.read().await;
            if let Some(error) = &state.supervision_error {
                return supervision_lost(cmd_id, error);
            }
            if state.done {
                return AgentResponse::CommandOutput {
                    cmd_id: cmd_id.to_string(),
                    stdout: state.stdout.snapshot(),
                    stderr: state.stderr.snapshot(),
                    exit_code: state.exit_code,
                    output_incomplete: state.stdout.is_incomplete(true)
                        || state.stderr.is_incomplete(true),
                    done: true,
                };
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn handle_get_command(
    commands: &Commands,
    cmd_id: String,
    wait: Option<bool>,
) -> AgentResponse {
    let Some(execution) = get_command_execution(commands, &cmd_id).await else {
        return AgentResponse::Error {
            code: Some(AgentErrorCode::CommandNotFound),
            message: format!("unknown command: {cmd_id}"),
        };
    };
    let state = match execution {
        CommandExecution::Starting => {
            return AgentResponse::Error {
                code: Some(AgentErrorCode::CommandStateLost),
                message: format!("command start state was lost: {cmd_id}"),
            };
        }
        CommandExecution::Started(state) => state,
        CommandExecution::Rejected(response) => return response,
    };
    if wait.unwrap_or(false) {
        return wait_for_state(&cmd_id, state).await;
    }
    let state = state.read().await;
    if let Some(error) = &state.supervision_error {
        return supervision_lost(&cmd_id, error);
    }
    AgentResponse::CommandOutput {
        cmd_id,
        stdout: state.stdout.snapshot(),
        stderr: state.stderr.snapshot(),
        exit_code: state.exit_code,
        output_incomplete: state.stdout.is_incomplete(state.done)
            || state.stderr.is_incomplete(state.done),
        done: state.done,
    }
}

async fn handle_kill_command(
    commands: &Commands,
    cmd_id: String,
    signal: Option<i32>,
) -> AgentResponse {
    let Some(state) = get_command_state(commands, &cmd_id).await else {
        return AgentResponse::Error {
            code: None,
            message: format!("unknown command: {cmd_id}"),
        };
    };

    let signal = signal.unwrap_or(libc::SIGTERM);
    if signal <= 0 {
        return AgentResponse::Error {
            code: None,
            message: format!("invalid signal for {cmd_id}: {signal}"),
        };
    }

    let mut guard = state.write().await;
    if let Some(error) = guard.supervision_error.clone() {
        return supervision_lost(&cmd_id, &error);
    }
    if guard.done || guard.last_kill_signal == Some(signal) {
        return AgentResponse::KillOk;
    }
    if let Err(error) = guard.signal_group(signal) {
        return AgentResponse::Error {
            code: None,
            message: format!("kill {cmd_id} failed: {error}"),
        };
    }
    guard.last_kill_signal = Some(signal);
    AgentResponse::KillOk
}

fn send_signal_to_group(pgid: i32, signal: i32) -> std::io::Result<()> {
    let rc = unsafe { libc::kill(-pgid, signal) };
    if rc == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_child_no_follow(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    flags: i32,
) -> std::io::Result<std::fs::File> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};

    let child = Path::new("/proc/self/fd")
        .join(dir.as_raw_fd().to_string())
        .join(name);
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(child)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum OpenedFile {
    Regular(std::fs::File),
    Symlink,
    NotRegular,
}

#[cfg(target_os = "linux")]
fn open_read_only_no_symlinks(path: &Path) -> std::io::Result<OpenedFile> {
    use std::{os::fd::AsRawFd, path::Component};

    if !Path::new("/proc/self/fd").is_dir() {
        return Err(std::io::Error::other(
            "procfs is unavailable: /proc/self/fd is missing",
        ));
    }
    let mut held = std::fs::File::open(if path.is_absolute() { "/" } else { "." })?;
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                let flags = if components.peek().is_none() {
                    libc::O_PATH | libc::O_NOFOLLOW
                } else {
                    libc::O_DIRECTORY | libc::O_NOFOLLOW
                };
                held = open_child_no_follow(&held, name, flags)?;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
        }
    }
    let file_type = held.metadata()?.file_type();
    if file_type.is_symlink() {
        return Ok(OpenedFile::Symlink);
    }
    if !file_type.is_file() {
        return Ok(OpenedFile::NotRegular);
    }
    let reopened = std::fs::OpenOptions::new()
        .read(true)
        .open(Path::new("/proc/self/fd").join(held.as_raw_fd().to_string()))?;
    Ok(OpenedFile::Regular(reopened))
}

#[cfg(not(target_os = "linux"))]
fn open_read_only_no_symlinks(_path: &Path) -> std::io::Result<OpenedFile> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "ReadFile requires a Linux guest",
    ))
}

/// Outcome of a bounded stream read.
#[derive(Debug)]
enum ReadFailure {
    TooLarge,
    Io(std::io::Error),
}

fn read_file_error(code: Option<AgentErrorCode>, message: String) -> AgentResponse {
    AgentResponse::Error { code, message }
}

fn read_file_too_large(path: &str) -> AgentResponse {
    read_file_error(
        Some(AgentErrorCode::FileTooLarge),
        format!("file exceeds {MAX_READ_FILE_BYTES} bytes: {path}"),
    )
}

fn read_file_open_error(path: &str, error: &std::io::Error) -> AgentResponse {
    let code = match (error.kind(), error.raw_os_error()) {
        (std::io::ErrorKind::NotFound, _) => Some(AgentErrorCode::FileNotFound),
        (std::io::ErrorKind::Unsupported, _) => {
            return read_file_error(
                Some(AgentErrorCode::InvalidRequest),
                format!("ReadFile requires a Linux guest: {path}"),
            );
        }
        (_, Some(libc::ENOTDIR | libc::ELOOP)) => Some(AgentErrorCode::InvalidRequest),
        _ => None,
    };
    match code {
        Some(code) => read_file_error(Some(code), format!("refusing to read {path}: {error}")),
        None => read_file_error(None, format!("open {path}: {error}")),
    }
}

/// Read a stream up to the size cap, failing instead of buffering more.
async fn read_capped<R>(reader: &mut R) -> Result<Vec<u8>, ReadFailure>
where
    R: AsyncRead + Unpin,
{
    let mut content = Vec::new();
    if let Err(error) = reader
        .take(MAX_READ_FILE_BYTES + 1)
        .read_to_end(&mut content)
        .await
    {
        return Err(ReadFailure::Io(error));
    }
    if u64::try_from(content.len()).unwrap_or(u64::MAX) > MAX_READ_FILE_BYTES {
        return Err(ReadFailure::TooLarge);
    }
    Ok(content)
}

async fn handle_read_file(path: String) -> AgentResponse {
    if let Err(reason) = validate_read_path(&path) {
        return read_file_error(
            Some(AgentErrorCode::InvalidRequest),
            format!("invalid path {path:?}: {reason}"),
        );
    }

    let mut file = match open_read_only_no_symlinks(Path::new(&path)) {
        Ok(OpenedFile::Regular(file)) => tokio::fs::File::from_std(file),
        Ok(OpenedFile::Symlink | OpenedFile::NotRegular) => {
            return read_file_error(
                Some(AgentErrorCode::InvalidRequest),
                format!("not a regular file: {path}"),
            );
        }
        Err(error) => return read_file_open_error(&path, &error),
    };

    match file.metadata().await {
        Ok(metadata) if metadata.len() > MAX_READ_FILE_BYTES => return read_file_too_large(&path),
        Ok(_) => {}
        Err(error) => return read_file_error(None, format!("stat {path}: {error}")),
    }

    let content = match read_capped(&mut file).await {
        Ok(content) => content,
        Err(ReadFailure::TooLarge) => return read_file_too_large(&path),
        Err(ReadFailure::Io(error)) => {
            return read_file_error(None, format!("read {path}: {error}"));
        }
    };
    AgentResponse::ReadFileOk {
        content_base64: encode_base64(&content),
    }
}

fn valid_public_certificate(certificate: &str) -> bool {
    certificate.len() <= 16_384
        && certificate.starts_with("-----BEGIN CERTIFICATE-----\n")
        && certificate
            .trim_end()
            .ends_with("-----END CERTIFICATE-----")
        && certificate.matches("-----BEGIN CERTIFICATE-----").count() == 1
        && !certificate.contains("PRIVATE KEY")
        && certificate.is_ascii()
}

// The protocol remains async in host tests; only the Linux guest runs trust tools.
#[cfg_attr(not(target_os = "linux"), allow(clippy::unused_async))]
async fn handle_install_trust(
    identity: &AgentIdentity,
    expected: String,
    certificate: String,
) -> AgentResponse {
    if identity.instance_id != expected || !valid_public_certificate(&certificate) {
        return AgentResponse::Error {
            code: None,
            message: "invalid public-trust bootstrap".into(),
        };
    }
    #[cfg(target_os = "linux")]
    {
        let image_env = oci_config::load_oci_env();
        match trust::install(&certificate, &image_env).await {
            Ok(state) => AgentResponse::InstallTrustOk {
                ca_path: Some(state.ca_path.display().to_string()),
                bundle_path: state
                    .combined_bundle_path
                    .map(|path| path.display().to_string()),
            },
            Err(error) => AgentResponse::Error {
                code: None,
                message: format!("could not install public broker trust: {error}"),
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    AgentResponse::Error {
        code: None,
        message: "broker trust requires the Linux guest".into(),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn write_file_no_symlinks(
    path: &Path,
    content: &[u8],
    mode: Option<u32>,
    sandbox_owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    use std::{
        ffi::CString,
        io::Write as _,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStrExt,
        },
        path::Component,
    };

    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path must not be empty",
        ));
    }

    let mut dir_parts: Vec<CString> = Vec::new();
    let mut is_absolute = false;
    for component in path.components() {
        match component {
            Component::RootDir => {
                is_absolute = true;
            }
            Component::CurDir => {}
            Component::Normal(name) => {
                let cstr = CString::new(name.as_bytes()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
                })?;
                dir_parts.push(cstr);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
        }
    }

    let Some(file_name) = dir_parts.pop() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path has no file name",
        ));
    };

    let root_cstr = if is_absolute { c"/" } else { c"." };
    let root_fd = unsafe {
        libc::open(
            root_cstr.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut cur_dir = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for part in &dir_parts {
        let mut created = false;
        let next_fd = loop {
            let fd = unsafe {
                libc::openat(
                    cur_dir.as_raw_fd(),
                    part.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                break fd;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                let mk = unsafe { libc::mkdirat(cur_dir.as_raw_fd(), part.as_ptr(), 0o755) };
                if mk == 0 {
                    created = true;
                    continue;
                }
                let mk_err = std::io::Error::last_os_error();
                if mk_err.kind() == std::io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(mk_err);
            }
            return Err(err);
        };
        cur_dir = unsafe { OwnedFd::from_raw_fd(next_fd) };
        if created {
            if let Some((uid, gid)) = sandbox_owner {
                if unsafe { libc::fchown(cur_dir.as_raw_fd(), uid, gid) } == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
    }

    let create_mode: libc::mode_t = mode.map_or(0o644, |m| {
        #[allow(clippy::cast_possible_truncation)]
        {
            (m & 0o7777) as libc::mode_t
        }
    });
    let file_fd = unsafe {
        libc::openat(
            cur_dir.as_raw_fd(),
            file_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            libc::c_uint::from(create_mode),
        )
    };
    if file_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned_file = unsafe { OwnedFd::from_raw_fd(file_fd) };
    let mut file = std::fs::File::from(owned_file);
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    file.write_all(content)?;

    if let Some(m) = mode {
        #[allow(clippy::cast_possible_truncation)]
        let raw_mode = (m & 0o7777) as libc::mode_t;
        if unsafe { libc::fchmod(file.as_raw_fd(), raw_mode) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some((uid, gid)) = sandbox_owner {
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

async fn handle_write_files(files: Vec<AgentFileEntry>) -> AgentResponse {
    let sandbox_owner = match sandbox_user_ids() {
        Ok(owner) => owner,
        Err(error) => {
            return AgentResponse::Error {
                code: None,
                message: format!("invalid guest execution identity: {error}"),
            };
        }
    };
    for file in files {
        #[cfg(unix)]
        {
            let path = PathBuf::from(&file.path);
            let content = file.content;
            let mode = file.mode;
            let write_res = tokio::task::spawn_blocking(move || {
                write_file_no_symlinks(&path, &content, mode, sandbox_owner)
            })
            .await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    let code = matches!(
                        error.raw_os_error(),
                        Some(libc::ELOOP | libc::ENOTDIR | libc::EINVAL)
                    )
                    .then_some(AgentErrorCode::InvalidRequest);
                    return AgentResponse::Error {
                        code,
                        message: format!("write {}: {error}", file.path),
                    };
                }
                Err(error) => {
                    return AgentResponse::Error {
                        code: None,
                        message: format!("write {}: {error}", file.path),
                    };
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (file, sandbox_owner);
            return AgentResponse::Error {
                code: None,
                message: "WriteFiles requires a Unix guest".to_string(),
            };
        }
    }
    AgentResponse::WriteFilesOk
}

fn handle_sync() -> AgentResponse {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::sync();
    }
    AgentResponse::SyncOk
}

fn handle_freeze_filesystem(runtime: &AgentRuntime, timeout_ms: u64) -> AgentResponse {
    let effective_ms = if timeout_ms == 0 {
        DEFAULT_FREEZE_TIMEOUT_MS
    } else {
        timeout_ms.clamp(MIN_FREEZE_TIMEOUT_MS, MAX_FREEZE_TIMEOUT_MS)
    };
    let generation = {
        let Ok(mut state) = runtime.freeze.lock() else {
            return AgentResponse::Error {
                code: None,
                message: "freeze state lock poisoned".to_string(),
            };
        };
        match state.freeze_root(effective_ms) {
            Ok(generation) => generation,
            Err(message) => {
                return AgentResponse::Error {
                    code: None,
                    message,
                };
            }
        }
    };

    // Spawn a dedicated OS thread (not a Tokio worker task) for the auto-thaw
    // watchdog so a blocked synchronous filesystem operation on Tokio's worker
    // threads can never prevent `FITHAW` from firing.
    let freeze = Arc::clone(&runtime.freeze);
    if let Err(error) = std::thread::Builder::new()
        .name("fs-freeze-watchdog".to_string())
        .spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(effective_ms));
            if let Ok(mut state) = freeze.lock() {
                state.watchdog_thaw(generation);
            }
        })
    {
        if let Ok(mut state) = runtime.freeze.lock() {
            let _ = state.thaw_root();
        }
        return AgentResponse::Error {
            code: None,
            message: format!("failed spawning fs-freeze watchdog thread: {error}"),
        };
    }

    AgentResponse::FreezeFilesystemOk
}

fn handle_thaw_filesystem(runtime: &AgentRuntime) -> AgentResponse {
    let Ok(mut state) = runtime.freeze.lock() else {
        return AgentResponse::Error {
            code: None,
            message: "freeze state lock poisoned".to_string(),
        };
    };
    match state.thaw_root() {
        Ok(still_frozen) => AgentResponse::ThawFilesystemOk { still_frozen },
        Err(message) => AgentResponse::Error {
            code: None,
            message,
        },
    }
}

fn handle_set_clock(seconds: i64, nanos: u32) -> AgentResponse {
    if seconds < 0 || nanos >= 1_000_000_000 {
        return AgentResponse::Error {
            code: Some(AgentErrorCode::InvalidRequest),
            message: format!("invalid clock timestamp: unix_sec={seconds} unix_nsec={nanos}"),
        };
    }

    #[cfg(target_os = "linux")]
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_lossless)]
        let ts = libc::timespec {
            tv_sec: seconds as _,
            tv_nsec: i64::from(nanos) as _,
        };
        if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const ts) } == -1 {
            let error = std::io::Error::last_os_error();
            return AgentResponse::Error {
                code: None,
                message: format!("clock_settime failed: {error}"),
            };
        }
        AgentResponse::SetClockOk
    }

    #[cfg(not(target_os = "linux"))]
    {
        AgentResponse::Error {
            code: None,
            message: "SetClock requires a Linux guest".to_string(),
        }
    }
}

/// Sensitive guest system directories that host directory mounts must never target
/// (either directly or underneath them).
const FORBIDDEN_MOUNT_GUEST_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/etc", "/run", "/bin", "/sbin", "/usr", "/lib", "/lib64",
];

/// Validate a virtio-fs share tag received in `AgentRequest::MountShare`.
fn validate_mount_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > 64 {
        return Err("mount tag must be between 1 and 64 ASCII characters".to_string());
    }
    if !tag
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mount tag {tag:?} contains unsupported characters (allowed: [a-zA-Z0-9._-])"
        ));
    }
    if matches!(tag, "oci-layers" | "vz-rosetta") {
        return Err(format!("mount tag {tag:?} is reserved"));
    }
    Ok(())
}

/// Validate a guest mountpoint path received in `AgentRequest::MountShare`.
///
/// Requires a normalized absolute POSIX path with no trailing slash, no `..` or `.`
/// components, no duplicate slashes, and no NUL bytes, and refuses `/` as well as
/// sensitive system directories (`/proc`, `/sys`, `/dev`, `/etc`, `/run`, `/bin`,
/// `/sbin`, `/usr`, `/lib`, `/lib64` and anything underneath them).
fn validate_mount_guest_path(guest_path: &str) -> Result<(), String> {
    if guest_path.is_empty() {
        return Err("mount guest_path must not be empty".to_string());
    }
    if guest_path.contains('\0') {
        return Err("mount guest_path must not contain NUL".to_string());
    }
    if !guest_path.starts_with('/') {
        return Err(format!(
            "mount guest_path {guest_path:?} must be an absolute path"
        ));
    }
    if guest_path == "/" {
        return Err("mount guest_path must not be '/'".to_string());
    }
    if guest_path.ends_with('/') {
        return Err(format!(
            "mount guest_path {guest_path:?} must be normalized without a trailing slash"
        ));
    }
    if guest_path.contains("//") {
        return Err(format!(
            "mount guest_path {guest_path:?} must be normalized without duplicate slashes"
        ));
    }
    for segment in guest_path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "mount guest_path {guest_path:?} must be a normalized path without '.' or '..' segments"
            ));
        }
    }
    for forbidden in FORBIDDEN_MOUNT_GUEST_PREFIXES {
        if guest_path == *forbidden
            || guest_path
                .strip_prefix(forbidden)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(format!(
                "mount guest_path {guest_path:?} targets reserved system directory {forbidden}"
            ));
        }
    }
    Ok(())
}

/// Safely create and verify a mountpoint directory without following any symlinks.
#[cfg(unix)]
fn create_mountpoint_no_symlinks(path: &Path) -> std::io::Result<()> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStrExt,
        },
        path::Component,
    };

    let mut parts: Vec<CString> = Vec::new();
    let mut is_absolute = false;
    for component in path.components() {
        match component {
            Component::RootDir => {
                is_absolute = true;
            }
            Component::Normal(name) => {
                let cstr = CString::new(name.as_bytes()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
                })?;
                parts.push(cstr);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
        }
    }
    if !is_absolute || parts.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mountpoint must be a non-root absolute path",
        ));
    }

    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut cur_dir = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for part in &parts {
        let next_fd = loop {
            let fd = unsafe {
                libc::openat(
                    cur_dir.as_raw_fd(),
                    part.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                break fd;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                let mk = unsafe { libc::mkdirat(cur_dir.as_raw_fd(), part.as_ptr(), 0o755) };
                if mk == 0 {
                    continue;
                }
                let mk_err = std::io::Error::last_os_error();
                if mk_err.kind() == std::io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(mk_err);
            }
            return Err(err);
        };
        cur_dir = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(clippy::unused_async))]
async fn handle_mount_share(tag: String, guest_path: String, read_only: bool) -> AgentResponse {
    if let Err(message) = validate_mount_tag(&tag) {
        return AgentResponse::Error {
            code: Some(AgentErrorCode::InvalidRequest),
            message,
        };
    }
    if let Err(message) = validate_mount_guest_path(&guest_path) {
        return AgentResponse::Error {
            code: Some(AgentErrorCode::InvalidRequest),
            message,
        };
    }

    #[cfg(target_os = "linux")]
    {
        let mount_path = PathBuf::from(&guest_path);
        let tag_for_mount = tag.clone();
        let guest_path_for_mount = guest_path.clone();
        let res = tokio::task::spawn_blocking(move || -> Result<(), (Option<AgentErrorCode>, String)> {
            create_mountpoint_no_symlinks(&mount_path).map_err(|error| {
                let code = matches!(
                    error.raw_os_error(),
                    Some(libc::ELOOP | libc::ENOTDIR | libc::EINVAL)
                )
                .then_some(AgentErrorCode::InvalidRequest);
                (
                    code,
                    format!("prepare mountpoint {guest_path_for_mount}: {error}"),
                )
            })?;

            let tag_cstr = std::ffi::CString::new(tag_for_mount.as_str()).map_err(|_| {
                (
                    Some(AgentErrorCode::InvalidRequest),
                    "mount tag contains NUL byte".to_string(),
                )
            })?;
            let target_cstr = std::ffi::CString::new(guest_path_for_mount.as_str()).map_err(|_| {
                (
                    Some(AgentErrorCode::InvalidRequest),
                    "mount guest_path contains NUL byte".to_string(),
                )
            })?;
            let flags = libc::MS_NOSUID
                | libc::MS_NODEV
                | if read_only { libc::MS_RDONLY } else { 0 };
            let rc = unsafe {
                libc::mount(
                    tag_cstr.as_ptr(),
                    target_cstr.as_ptr(),
                    c"virtiofs".as_ptr(),
                    flags,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                let error = std::io::Error::last_os_error();
                return Err((
                    None,
                    format!(
                        "mount virtiofs share {tag_for_mount:?} on {guest_path_for_mount} failed: {error}"
                    ),
                ));
            }
            Ok(())
        })
        .await;

        match res {
            Ok(Ok(())) => AgentResponse::MountShareOk,
            Ok(Err((code, message))) => AgentResponse::Error { code, message },
            Err(error) => AgentResponse::Error {
                code: None,
                message: format!("mount share task failed for {guest_path}: {error}"),
            },
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = read_only;
        AgentResponse::Error {
            code: None,
            message: "MountShare requires a Linux guest".to_string(),
        }
    }
}

/// Relay bytes between an accepted agent stream and a local guest TCP socket.
///
/// Unlike `tokio::io::copy_bidirectional`, this returns as soon as the guest
/// TCP peer finishes writing (`tcp -> stream` reaches EOF and flushes):
/// Firecracker's vsock UDS mux ignores write-only half-close
/// (`VSOCK_FLAGS_SHUTDOWN_SEND`) and only closes the host UDS once both `RCV`
/// and `SEND` shutdown flags are set. Returning immediately drops `stream` so
/// host clients waiting for EOF (such as HTTP/1.1 `Connection: close`) do not
/// deadlock.
///
/// If the host closes or half-closes first (`stream -> tcp` hits EOF), we
/// propagate `SHUT_WR` to `tcp` and finish draining `tcp -> stream`.
async fn relay_connect_stream<S>(stream: S, tcp: tokio::net::TcpStream)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut vsock_read, mut vsock_write) = tokio::io::split(stream);
    let (mut tcp_read, mut tcp_write) = tcp.into_split();

    let mut vsock_to_tcp = std::pin::pin!(async {
        let result = tokio::io::copy(&mut vsock_read, &mut tcp_write).await;
        let _ = tcp_write.shutdown().await;
        result
    });
    let mut tcp_to_vsock = std::pin::pin!(async {
        let result = tokio::io::copy(&mut tcp_read, &mut vsock_write).await;
        let _ = vsock_write.flush().await;
        let _ = vsock_write.shutdown().await;
        result
    });

    tokio::select! {
        _ = &mut tcp_to_vsock => {
            // Guest TCP server finished writing; drop `stream` on return so
            // Firecracker receives full `SHUT_RDWR` and delivers EOF to host.
        }
        _ = &mut vsock_to_tcp => {
            // Host closed or half-closed first; `tcp_write.shutdown()` already
            // delivered EOF to the guest server, so finish draining its reply.
            let _ = tcp_to_vsock.await;
        }
    }
}

async fn handle_connect<S>(mut stream: S, port: u16)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    eprintln!("guest-sandbox-guest-agent: Connect start port={port}");
    let tcp = match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
        Ok(tcp) => tcp,
        Err(error) => {
            eprintln!("guest-sandbox-guest-agent: Connect failed port={port} error={error}");
            let _ = write_frame(
                &mut stream,
                &AgentResponse::Error {
                    code: None,
                    message: format!("connect to port {port}: {error}"),
                },
            )
            .await;
            return;
        }
    };

    if write_frame(&mut stream, &AgentResponse::ConnectOk)
        .await
        .is_err()
    {
        eprintln!("guest-sandbox-guest-agent: ConnectOk write failed port={port}");
        return;
    }
    eprintln!("guest-sandbox-guest-agent: ConnectOk port={port}");
    relay_connect_stream(stream, tcp).await;
    eprintln!("guest-sandbox-guest-agent: Connect pipe closed port={port}");
}

#[allow(clippy::too_many_lines)]
async fn handle_connection<S>(stream: S, runtime: AgentRuntime)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);

    loop {
        let request: AgentRequest =
            match tokio::time::timeout(CONTROL_CONNECTION_IDLE_TIMEOUT, read_frame(&mut reader))
                .await
            {
                Ok(Ok(request)) => request,
                Ok(Err(_)) | Err(_) => return,
            };
        eprintln!(
            "guest-sandbox-guest-agent: request kind={}",
            agent_request_kind(&request)
        );

        if let AgentRequest::Connect { port } = request {
            let stream = reader.unsplit(writer);
            handle_connect(stream, port).await;
            return;
        }
        if let AgentRequest::StartPty {
            cmd,
            args,
            cwd,
            env,
            cols,
            rows,
            term,
        } = request
        {
            let stream = reader.unsplit(writer);
            pty::handle_start_pty(
                stream,
                pty::StartPtyParams {
                    cmd,
                    args,
                    cwd,
                    env,
                    cols,
                    rows,
                    term,
                },
            )
            .await;
            return;
        }

        let response = match request {
            AgentRequest::RunCommand {
                cmd_id,
                expected_instance_id,
                cmd,
                args,
                cwd,
                env,
                detached,
                timeout_ms,
            } => {
                handle_run_command(
                    &runtime.commands,
                    &runtime.identity,
                    RunCommandRequest {
                        cmd_id,
                        expected_instance_id,
                        invocation: CommandInvocation::new(
                            cmd, args, cwd, env, detached, timeout_ms,
                        ),
                    },
                )
                .await
            }
            AgentRequest::GetCommand { cmd_id, wait } => {
                handle_get_command(&runtime.commands, cmd_id, wait).await
            }
            AgentRequest::KillCommand { cmd_id, signal } => {
                handle_kill_command(&runtime.commands, cmd_id, signal).await
            }
            AgentRequest::InstallTrust {
                expected_instance_id,
                ca_certificate_pem,
            } => {
                handle_install_trust(&runtime.identity, expected_instance_id, ca_certificate_pem)
                    .await
            }
            AgentRequest::WriteFiles { files } => handle_write_files(files).await,
            AgentRequest::Connect { .. } | AgentRequest::StartPty { .. } => {
                unreachable!("handled before match")
            }
            AgentRequest::Ping => AgentResponse::Pong {
                identity: Some(runtime.identity.clone()),
            },
            AgentRequest::Sync => handle_sync(),
            AgentRequest::ReadFile { path } => handle_read_file(path).await,
            AgentRequest::SetClock {
                unix_sec,
                unix_nsec,
            } => handle_set_clock(unix_sec, unix_nsec),
            AgentRequest::FreezeFilesystem { timeout_ms } => {
                handle_freeze_filesystem(&runtime, timeout_ms)
            }
            AgentRequest::ThawFilesystem => handle_thaw_filesystem(&runtime),
            AgentRequest::MountShare {
                tag,
                guest_path,
                read_only,
            } => handle_mount_share(tag, guest_path, read_only).await,
        };

        if write_frame(&mut writer, &response).await.is_err() {
            eprintln!("guest-sandbox-guest-agent: response write failed");
            return;
        }
        eprintln!("guest-sandbox-guest-agent: response written");
    }
}

fn agent_request_kind(request: &AgentRequest) -> &'static str {
    match request {
        AgentRequest::RunCommand { .. } => "RunCommand",
        AgentRequest::GetCommand { .. } => "GetCommand",
        AgentRequest::KillCommand { .. } => "KillCommand",
        AgentRequest::InstallTrust { .. } => "InstallTrust",
        AgentRequest::WriteFiles { .. } => "WriteFiles",
        AgentRequest::Connect { .. } => "Connect",
        AgentRequest::Ping => "Ping",
        AgentRequest::Sync => "Sync",
        AgentRequest::ReadFile { .. } => "ReadFile",
        AgentRequest::SetClock { .. } => "SetClock",
        AgentRequest::FreezeFilesystem { .. } => "FreezeFilesystem",
        AgentRequest::ThawFilesystem => "ThawFilesystem",
        AgentRequest::StartPty { .. } => "StartPty",
        AgentRequest::MountShare { .. } => "MountShare",
    }
}

#[cfg(target_os = "linux")]
async fn run_vsock_listener(runtime: AgentRuntime) -> Result<()> {
    use std::sync::Arc;

    const VMADDR_CID_ANY: u32 = u32::MAX;
    const TRANSIENT_ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

    let listener = Arc::new(vsock_raw::RawVsockListener::bind(
        VMADDR_CID_ANY,
        VSOCK_PORT,
    )?);
    eprintln!("guest-sandbox-guest-agent: listening on vsock port {VSOCK_PORT}");

    loop {
        let listener = listener.clone();
        let accepted = match tokio::task::spawn_blocking(move || listener.accept()).await {
            Ok(Ok(accepted)) => accepted,
            Ok(Err(err)) => {
                eprintln!("guest-sandbox-guest-agent: vsock accept error (retrying): {err}");
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                ) {
                    tokio::time::sleep(TRANSIENT_ACCEPT_BACKOFF).await;
                }
                continue;
            }
            Err(join_err) => {
                eprintln!(
                    "guest-sandbox-guest-agent: vsock accept task failed (retrying): {join_err}"
                );
                tokio::time::sleep(TRANSIENT_ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let (fd, cid) = accepted;
        if cid != vsock_raw::VMADDR_CID_HOST {
            eprintln!(
                "guest-sandbox-guest-agent: rejecting vsock connection from non-host CID {cid}"
            );
            drop(fd);
            continue;
        }
        eprintln!("guest-sandbox-guest-agent: connection from CID {cid}");
        let stream = match vsock_raw::AsyncVsockStream::new(fd) {
            Ok(stream) => stream,
            Err(err) => {
                eprintln!(
                    "guest-sandbox-guest-agent: failed to register vsock stream (continuing): {err}"
                );
                continue;
            }
        };
        let runtime = runtime.clone();
        tokio::spawn(async move {
            handle_connection(stream, runtime).await;
        });
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unused_async)]
async fn run_vsock_listener(_runtime: AgentRuntime) -> Result<()> {
    anyhow::bail!("vsock listener is only available on Linux");
}

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    pid1::bootstrap_before_runtime();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async_main());

    #[cfg(target_os = "linux")]
    if pid1::is_pid1() {
        if let Err(ref error) = result {
            eprintln!("guest-sandbox-guest-agent: PID 1 fatal error: {error:#}");
        }
        pid1::shutdown_and_power_off();
    }

    result
}

async fn async_main() -> Result<()> {
    #[cfg(target_os = "linux")]
    if pid1::is_pid1() {
        reaper::spawn_pid1_reaper_task();
        pid1::spawn_pid1_shutdown_task();
    }

    let started_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX);
    let runtime = AgentRuntime {
        commands: Arc::new(RwLock::new(HashMap::new())),
        identity: AgentIdentity {
            instance_id: uuid::Uuid::new_v4().to_string(),
            started_at_unix_ms,
            protocol_version: AGENT_PROTOCOL_VERSION,
        },
        freeze: Arc::new(std::sync::Mutex::new(FreezeState::default())),
    };
    run_vsock_listener(runtime).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn public_trust_input_rejects_keys_and_multiple_certificates() {
        let certificate = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
        assert!(super::valid_public_certificate(certificate));
        assert!(!super::valid_public_certificate(&certificate.repeat(2)));
        assert!(!super::valid_public_certificate(
            "-----BEGIN PRIVATE KEY-----\nsecret"
        ));
        assert!(!super::valid_public_certificate(&"x".repeat(16_385)));
    }

    use super::*;

    #[test]
    fn output_decodes_utf8_after_stream_chunks_are_reassembled() {
        let mut output = BoundedOutputBuffer::default();
        for byte in "hello 🟢\n".as_bytes() {
            output.push([*byte]);
            assert!(!output.is_incomplete(false));
        }
        assert_eq!(output.snapshot(), "hello 🟢\n");
        assert!(!output.is_incomplete(true));
        output.push([0xff]);
        assert!(output.is_incomplete(true));
    }

    #[test]
    fn bounded_output_retains_tail_with_amortized_compaction() {
        let mut output = BoundedOutputBuffer::default();
        let chunk = "0123456789abcdef".repeat(256);
        let mut complete = String::new();

        for _ in 0..768 {
            output.push(&chunk);
            complete.push_str(&chunk);
        }

        let expected = &complete[complete.len() - MAX_COMMAND_OUTPUT_BYTES..];
        assert_eq!(output.snapshot(), expected);
        assert!(output.incomplete);
        assert!(output.snapshot().len() <= MAX_COMMAND_OUTPUT_BYTES);
        assert!(output.storage.len() < MAX_COMMAND_OUTPUT_BYTES * 2 + chunk.len());
    }

    #[test]
    fn bounded_output_preserves_utf8_boundaries() {
        let complete = format!(
            "{}{}",
            "e\u{301}".repeat(MAX_COMMAND_OUTPUT_BYTES / 3 + 64),
            "\u{1f7e2}".repeat(128)
        );
        let mut output = BoundedOutputBuffer::default();
        output.push(&complete);

        let mut expected_start = complete.len() - MAX_COMMAND_OUTPUT_BYTES;
        while !complete.is_char_boundary(expected_start) {
            expected_start += 1;
        }
        assert_eq!(output.snapshot(), complete[expected_start..]);
    }

    async fn run_test_session<F, Fut>(test: F)
    where
        F: FnOnce(tokio::io::DuplexStream) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let runtime = AgentRuntime {
            commands: Arc::new(RwLock::new(HashMap::new())),
            identity: AgentIdentity {
                instance_id: "test-agent".to_string(),
                started_at_unix_ms: 42,
                protocol_version: AGENT_PROTOCOL_VERSION,
            },
            freeze: Arc::new(std::sync::Mutex::new(FreezeState::default())),
        };
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            handle_connection(server, runtime).await;
        });
        test(client).await;
        let _ = server.await;
    }

    fn test_agent_identity() -> AgentIdentity {
        AgentIdentity {
            instance_id: "test-agent".to_string(),
            started_at_unix_ms: 42,
            protocol_version: AGENT_PROTOCOL_VERSION,
        }
    }

    fn detached_run_request(
        cmd_id: impl Into<String>,
        expected_instance_id: impl Into<String>,
        cmd: impl Into<String>,
        args: Vec<String>,
    ) -> RunCommandRequest {
        RunCommandRequest {
            cmd_id: Some(cmd_id.into()),
            expected_instance_id: Some(expected_instance_id.into()),
            invocation: CommandInvocation::new(cmd.into(), args, None, None, Some(true), None),
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/guest-agent-tests")
            .join(format!("{name}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    fn process_is_alive(pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
                return false;
            };
            let state = status
                .lines()
                .find_map(|line| line.strip_prefix("State:"))
                .map(str::trim);
            !matches!(
                state.and_then(|value| value.chars().next()),
                Some('Z' | 'X' | 'x')
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::process::Command::new("kill")
                .arg("-0")
                .arg(pid.to_string())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        }
    }

    #[tokio::test]
    async fn ping_pong() {
        run_test_session(|stream| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            write_frame(&mut writer, &AgentRequest::Ping).await.unwrap();
            let response: AgentResponse = read_frame(&mut reader).await.unwrap();
            assert_eq!(
                response,
                AgentResponse::Pong {
                    identity: Some(AgentIdentity {
                        instance_id: "test-agent".to_string(),
                        started_at_unix_ms: 42,
                        protocol_version: AGENT_PROTOCOL_VERSION,
                    })
                }
            );
        })
        .await;
    }

    #[tokio::test]
    async fn control_connection_accepts_multiple_requests_before_idle_timeout() {
        run_test_session(|stream| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            for _ in 0..2 {
                write_frame(&mut writer, &AgentRequest::Ping).await.unwrap();
                let response: AgentResponse = read_frame(&mut reader).await.unwrap();
                assert!(matches!(response, AgentResponse::Pong { .. }));
            }
        })
        .await;
    }

    #[tokio::test]
    async fn control_connection_closes_after_idle_timeout() {
        run_test_session(|mut stream| async move {
            write_frame(&mut stream, &AgentRequest::Ping).await.unwrap();
            let response: AgentResponse = read_frame(&mut stream).await.unwrap();
            assert!(matches!(response, AgentResponse::Pong { .. }));

            tokio::time::sleep(CONTROL_CONNECTION_IDLE_TIMEOUT * 2).await;
            let error = read_frame::<_, AgentResponse>(&mut stream)
                .await
                .expect_err("guest should close an idle control connection");
            assert!(matches!(
                error,
                guest_sandbox_protocol::FrameError::Io(error)
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn run_command_captures_output() {
        run_test_session(|stream| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            write_frame(
                &mut writer,
                &AgentRequest::RunCommand {
                    cmd_id: Some("run-command-captures-output".to_string()),
                    expected_instance_id: Some("test-agent".to_string()),
                    cmd: "echo".to_string(),
                    args: vec!["hello".to_string()],
                    cwd: None,
                    env: None,
                    detached: None,
                    timeout_ms: None,
                },
            )
            .await
            .unwrap();
            let response: AgentResponse = read_frame(&mut reader).await.unwrap();
            match response {
                AgentResponse::CommandOutput {
                    stdout,
                    exit_code,
                    done,
                    ..
                } => {
                    assert_eq!(stdout.trim(), "hello");
                    assert_eq!(exit_code, Some(0));
                    assert!(done);
                }
                other => panic!("unexpected response: {other:?}"),
            }
        })
        .await;
    }

    #[tokio::test]
    async fn same_run_command_id_executes_once_and_rejects_another_payload() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();
        let dir = std::env::temp_dir().join(format!(
            "guest-sandbox-command-dedup-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("marker");
        let args = vec![
            "-c".to_string(),
            "printf x >> \"$1\"; sleep 0.1".to_string(),
            "sh".to_string(),
            marker.display().to_string(),
        ];
        let cmd_id = "deduplicated-command".to_string();

        let (first, while_running) = tokio::join!(
            handle_run_command(
                &commands,
                &identity,
                detached_run_request(
                    cmd_id.clone(),
                    identity.instance_id.clone(),
                    "sh",
                    args.clone(),
                ),
            ),
            handle_run_command(
                &commands,
                &identity,
                detached_run_request(
                    cmd_id.clone(),
                    identity.instance_id.clone(),
                    "sh",
                    args.clone(),
                ),
            )
        );
        assert_eq!(
            first,
            AgentResponse::CommandStarted {
                cmd_id: cmd_id.clone()
            }
        );
        assert_eq!(while_running, first);

        let completed = handle_get_command(&commands, cmd_id.clone(), Some(true)).await;
        assert!(matches!(
            completed,
            AgentResponse::CommandOutput {
                done: true,
                exit_code: Some(0),
                ..
            }
        ));

        let after_completion = handle_run_command(
            &commands,
            &identity,
            detached_run_request(cmd_id.clone(), identity.instance_id.clone(), "sh", args),
        )
        .await;
        assert_eq!(after_completion, first);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "x");

        let conflict = handle_run_command(
            &commands,
            &identity,
            detached_run_request(
                cmd_id,
                identity.instance_id.clone(),
                "printf",
                vec!["different".to_string()],
            ),
        )
        .await;
        assert!(matches!(
            conflict,
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandIdConflict),
                ..
            }
        ));
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "x");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn starting_command_serializes_only_the_same_id() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();
        let starting_request = detached_run_request(
            "starting-command",
            identity.instance_id.clone(),
            "true",
            Vec::new(),
        );
        let starting_execution = Arc::new(Mutex::new(CommandExecution::Starting));
        let starting_guard = starting_execution
            .clone()
            .try_lock_owned()
            .expect("new execution mutex should be available");
        commands.write().await.insert(
            "starting-command".to_string(),
            CommandRecord {
                invocation: starting_request.invocation.clone(),
                execution: starting_execution,
            },
        );

        let duplicate_commands = commands.clone();
        let duplicate_identity = identity.clone();
        let mut duplicate = tokio::spawn(async move {
            handle_run_command(&duplicate_commands, &duplicate_identity, starting_request).await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut duplicate)
                .await
                .is_err(),
            "same-id retry should wait for the reserved execution"
        );
        let conflict = tokio::time::timeout(
            Duration::from_secs(1),
            handle_run_command(
                &commands,
                &identity,
                detached_run_request(
                    "starting-command",
                    identity.instance_id.clone(),
                    "false",
                    Vec::new(),
                ),
            ),
        )
        .await
        .expect("a conflicting payload should not wait for the starting command");
        assert!(matches!(
            conflict,
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandIdConflict),
                ..
            }
        ));

        let unrelated_id = "unrelated-command".to_string();
        let unrelated = tokio::time::timeout(
            Duration::from_secs(1),
            handle_run_command(
                &commands,
                &identity,
                detached_run_request(
                    unrelated_id.clone(),
                    identity.instance_id.clone(),
                    "true",
                    Vec::new(),
                ),
            ),
        )
        .await
        .expect("another command should not wait for the starting command");
        assert_eq!(
            unrelated,
            AgentResponse::CommandStarted {
                cmd_id: unrelated_id.clone()
            }
        );
        let unrelated_read = tokio::time::timeout(
            Duration::from_secs(1),
            handle_get_command(&commands, unrelated_id.clone(), None),
        )
        .await
        .expect("another command read should not wait for the starting command");
        assert!(matches!(
            unrelated_read,
            AgentResponse::CommandOutput { .. }
        ));
        let unrelated_kill = tokio::time::timeout(
            Duration::from_secs(1),
            handle_kill_command(&commands, unrelated_id, None),
        )
        .await
        .expect("another command kill should not wait for the starting command");
        assert_eq!(unrelated_kill, AgentResponse::KillOk);

        drop(starting_guard);
        assert!(matches!(
            duplicate.await.unwrap(),
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandStateLost),
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_command_replays_the_same_spawn_failure() {
        use std::os::unix::fs::PermissionsExt;

        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();
        let dir = std::env::temp_dir().join(format!(
            "guest-sandbox-command-rejection-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let command = dir.join("late-command");
        let marker = dir.join("marker");
        let cmd_id = "rejected-command".to_string();

        let first = handle_run_command(
            &commands,
            &identity,
            detached_run_request(
                cmd_id.clone(),
                identity.instance_id.clone(),
                command.display().to_string(),
                Vec::new(),
            ),
        )
        .await;
        assert!(matches!(&first, AgentResponse::Error { code: None, .. }));
        assert_eq!(
            handle_get_command(&commands, cmd_id.clone(), Some(true)).await,
            first
        );

        std::fs::write(
            &command,
            format!("#!/bin/sh\nprintf x > '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();

        let replay = handle_run_command(
            &commands,
            &identity,
            detached_run_request(
                cmd_id,
                identity.instance_id.clone(),
                command.display().to_string(),
                Vec::new(),
            ),
        )
        .await;
        assert_eq!(replay, first);
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn run_command_rejects_another_guest_instance_before_execution() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();

        let response = handle_run_command(
            &commands,
            &identity,
            detached_run_request("fenced-command", "another-agent", "true", Vec::new()),
        )
        .await;

        assert!(matches!(
            response,
            AgentResponse::Error {
                code: Some(AgentErrorCode::AgentInstanceMismatch),
                ..
            }
        ));
        assert!(commands.read().await.is_empty());
    }

    #[tokio::test]
    async fn deadline_and_cancellation_stop_the_same_workload_group() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();
        let root = std::env::temp_dir().join(format!("guest-deadline-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        for cancel in [false, true] {
            let id = format!("deadline-{cancel}");
            let marker = root.join(&id);
            let mut request = detached_run_request(
                &id,
                &identity.instance_id,
                "sh",
                vec![
                    "-c".into(),
                    "(echo ready; sleep 1; touch \"$1\") & wait".into(),
                    "probe".into(),
                    marker.display().to_string(),
                ],
            );
            request.invocation.timeout_ms = Some(if cancel { 10_000 } else { 500 });
            assert!(matches!(
                handle_run_command(&commands, &identity, request.clone()).await,
                AgentResponse::CommandStarted { .. }
            ));
            // Wait for the workload to start, not an arbitrary scheduling delay.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let AgentResponse::CommandOutput { stdout, .. } =
                        handle_get_command(&commands, id.clone(), None).await
                    {
                        if stdout.contains("ready") {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            // A deadline is part of the immutable same-id request identity.
            request.invocation.timeout_ms = Some(20_000);
            assert!(matches!(
                handle_run_command(&commands, &identity, request).await,
                AgentResponse::Error {
                    code: Some(AgentErrorCode::CommandIdConflict),
                    ..
                }
            ));
            if cancel {
                assert_eq!(
                    handle_kill_command(&commands, id.clone(), Some(libc::SIGKILL)).await,
                    AgentResponse::KillOk
                );
            }
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                handle_get_command(&commands, id, Some(true)),
            )
            .await
            .unwrap();
            let expected_exit = if cancel {
                137
            } else {
                COMMAND_TIMEOUT_EXIT_CODE
            };
            assert!(
                matches!(response, AgentResponse::CommandOutput { exit_code: Some(code), done: true, output_incomplete: false, ref stdout, .. } if code == expected_exit && stdout == "ready\n"),
                "{response:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            0,
            "no descendant may outlive cancellation or its deadline"
        );
        std::fs::remove_dir(root).unwrap();
    }

    #[tokio::test]
    async fn detached_command_can_be_force_killed_with_numeric_exit_status() {
        run_test_session(|stream| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            write_frame(
                &mut writer,
                &AgentRequest::RunCommand {
                    cmd_id: Some("detached-command-can-be-killed".to_string()),
                    expected_instance_id: Some("test-agent".to_string()),
                    cmd: "sh".to_string(),
                    args: vec!["-c".to_string(), "while true; do sleep 1; done".to_string()],
                    cwd: None,
                    env: None,
                    detached: Some(true),
                    timeout_ms: None,
                },
            )
            .await
            .unwrap();
            let cmd_id = match read_frame(&mut reader).await.unwrap() {
                AgentResponse::CommandStarted { cmd_id } => cmd_id,
                other => panic!("expected started command, got {other:?}"),
            };

            write_frame(
                &mut writer,
                &AgentRequest::KillCommand {
                    cmd_id: cmd_id.clone(),
                    signal: Some(libc::SIGKILL),
                },
            )
            .await
            .unwrap();
            assert_eq!(
                read_frame::<_, AgentResponse>(&mut reader).await.unwrap(),
                AgentResponse::KillOk
            );

            write_frame(
                &mut writer,
                &AgentRequest::GetCommand {
                    cmd_id,
                    wait: Some(true),
                },
            )
            .await
            .unwrap();
            match read_frame::<_, AgentResponse>(&mut reader).await.unwrap() {
                AgentResponse::CommandOutput {
                    done, exit_code, ..
                } => {
                    assert!(done);
                    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
                }
                other => panic!("unexpected response: {other:?}"),
            }
        })
        .await;
    }

    #[tokio::test]
    async fn writes_files_with_mode() {
        run_test_session(|stream| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let temp_root = std::fs::canonicalize(std::env::temp_dir()).unwrap();
            let dir = temp_root.join(format!(
                "guest-sandbox-guest-agent-test-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let file = dir.join("nested/test.txt");

            write_frame(
                &mut writer,
                &AgentRequest::WriteFiles {
                    files: vec![AgentFileEntry {
                        path: file.display().to_string(),
                        content: b"hello".to_vec(),
                        mode: Some(0o644),
                    }],
                },
            )
            .await
            .unwrap();
            assert_eq!(
                read_frame::<_, AgentResponse>(&mut reader).await.unwrap(),
                AgentResponse::WriteFilesOk
            );
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello");
            let _ = std::fs::remove_dir_all(&dir);
        })
        .await;
    }

    #[test]
    fn workspace_paths_get_project_directories_for_sandbox_ownership() {
        assert_eq!(
            dirs_requiring_sandbox_ownership(Path::new("/vercel/sandbox/app/src")),
            vec![
                PathBuf::from("/vercel/sandbox/app"),
                PathBuf::from("/vercel/sandbox/app/src"),
            ]
        );
    }

    #[test]
    fn non_share_paths_only_get_missing_directories() {
        let dir = std::env::temp_dir().join(format!(
            "guest-sandbox-guest-agent-existing-{}",
            std::process::id()
        ));
        let nested = dir.join("created/later");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(
            dirs_requiring_sandbox_ownership(&nested),
            vec![dir.join("created"), nested]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn error_code(response: &AgentResponse) -> Option<AgentErrorCode> {
        match response {
            AgentResponse::Error { code, .. } => *code,
            _ => None,
        }
    }

    fn timed_run_request(cmd_id: &str, script: &str, timeout_ms: u64) -> RunCommandRequest {
        RunCommandRequest {
            cmd_id: Some(cmd_id.to_string()),
            expected_instance_id: Some("test-agent".to_string()),
            invocation: CommandInvocation::new(
                "sh".to_string(),
                vec!["-c".to_string(), script.to_string()],
                None,
                None,
                None,
                Some(timeout_ms),
            ),
        }
    }

    async fn insert_command_state(
        commands: &Commands,
        cmd_id: &str,
        state: CommandState,
    ) -> Arc<RwLock<CommandState>> {
        let state = Arc::new(RwLock::new(state));
        commands.write().await.insert(
            cmd_id.to_string(),
            CommandRecord {
                invocation: CommandInvocation::new(
                    "true".to_string(),
                    Vec::new(),
                    None,
                    None,
                    None,
                    None,
                ),
                execution: Arc::new(Mutex::new(CommandExecution::Started(Arc::clone(&state)))),
            },
        );
        state
    }

    async fn timed_output(
        commands: &Commands,
        cmd_id: &str,
        script: &str,
        timeout_ms: u64,
    ) -> AgentResponse {
        handle_run_command(
            commands,
            &test_agent_identity(),
            timed_run_request(cmd_id, script, timeout_ms),
        )
        .await
    }

    fn assert_exit(response: &AgentResponse, code: i32) {
        assert!(
            matches!(
                response,
                AgentResponse::CommandOutput {
                    done: true,
                    exit_code: Some(exit),
                    ..
                } if *exit == code
            ),
            "{response:?}"
        );
    }

    fn read_pid(pidfile: &Path) -> u32 {
        std::fs::read_to_string(pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    async fn wait_until_dead(pid: u32) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        while process_is_alive(pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        !process_is_alive(pid)
    }

    #[cfg(target_os = "linux")]
    async fn read_file_error(path: impl AsRef<Path>) -> Option<AgentErrorCode> {
        error_code(&handle_read_file(path.as_ref().display().to_string()).await)
    }

    #[tokio::test]
    async fn supervision_error_surfaces_on_every_command_surface() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        insert_command_state(
            &commands,
            "lost",
            CommandState {
                supervision_error: Some("signal 15 failed: EPERM".to_string()),
                pgid: Some(1),
                ..CommandState::default()
            },
        )
        .await;

        for response in [
            handle_get_command(&commands, "lost".to_string(), Some(true)).await,
            handle_get_command(&commands, "lost".to_string(), None).await,
            handle_kill_command(&commands, "lost".to_string(), None).await,
        ] {
            assert_eq!(
                error_code(&response),
                Some(AgentErrorCode::CommandStateLost),
                "{response:?}"
            );
        }
    }

    #[tokio::test]
    async fn terminal_state_ignores_late_kills() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        insert_command_state(
            &commands,
            "finished",
            CommandState {
                exit_code: Some(0),
                done: true,
                ..CommandState::default()
            },
        )
        .await;

        assert_eq!(
            handle_kill_command(&commands, "finished".to_string(), None).await,
            AgentResponse::KillOk
        );
        assert_eq!(
            handle_get_command(&commands, "finished".to_string(), Some(true)).await,
            AgentResponse::CommandOutput {
                cmd_id: "finished".to_string(),
                stdout: String::new(),
                stderr: String::new(),
                exit_code: Some(0),
                output_incomplete: false,
                done: true,
            }
        );
    }

    #[tokio::test]
    async fn timed_sleep_is_enforced_with_exit_124() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let started = Instant::now();

        let response = timed_output(&commands, "timeout-terminates", "sleep 30", 200).await;

        assert_exit(&response, 124);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn invalid_timeouts_are_rejected_before_spawn() {
        for timeout_ms in [0, MAX_COMMAND_TIMEOUT_MS + 1, u64::MAX] {
            let commands = Arc::new(RwLock::new(HashMap::new()));
            let response = timed_output(&commands, "invalid-timeout", "true", timeout_ms).await;

            assert_eq!(
                error_code(&response),
                Some(AgentErrorCode::InvalidRequest),
                "{timeout_ms}"
            );
            assert!(commands.read().await.is_empty());
        }
    }

    #[tokio::test]
    async fn explicit_kill_resolves_to_one_terminal_outcome() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();
        let cmd_id = "kill-once".to_string();

        let started = handle_run_command(
            &commands,
            &identity,
            RunCommandRequest {
                cmd_id: Some(cmd_id.clone()),
                expected_instance_id: Some(identity.instance_id.clone()),
                invocation: CommandInvocation::new(
                    "sleep".to_string(),
                    vec!["30".to_string()],
                    None,
                    None,
                    Some(true),
                    Some(2_000),
                ),
            },
        )
        .await;
        assert_eq!(
            started,
            AgentResponse::CommandStarted {
                cmd_id: cmd_id.clone()
            }
        );

        assert_eq!(
            handle_kill_command(&commands, cmd_id.clone(), Some(libc::SIGKILL)).await,
            AgentResponse::KillOk
        );
        match handle_get_command(&commands, cmd_id, Some(true)).await {
            AgentResponse::CommandOutput {
                done, exit_code, ..
            } => {
                assert!(done);
                assert_ne!(exit_code, Some(0));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn replay_with_a_different_timeout_is_rejected() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let first = timed_output(&commands, "replay", "true", 5_000).await;
        assert!(
            matches!(first, AgentResponse::CommandOutput { done: true, .. }),
            "{first:?}"
        );

        let replay = timed_output(&commands, "replay", "true", 1_000).await;
        assert_eq!(error_code(&replay), Some(AgentErrorCode::CommandIdConflict));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timed_command_kills_same_group_descendants() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let dir = test_dir("descendant-group");
        let marker = dir.join("escaped");
        let script = format!(
            "sh -c 'sleep 2; echo escaped > {}' & exit 0",
            marker.display()
        );

        let response = timed_output(&commands, "descendant-group", &script, 200).await;
        assert_exit(&response, 124);

        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert!(
            !marker.exists(),
            "a same-group descendant outlived the command deadline"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn timed_command_reaps_redirected_background_descendants() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let identity = test_agent_identity();
        let dir = test_dir("redirected-descendant");
        let child_pid = dir.join("child.pid");
        let script = format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > '{}'; exit 0",
            child_pid.display()
        );

        let started = Instant::now();
        let response = handle_run_command(
            &commands,
            &identity,
            timed_run_request("redirected-descendant", &script, 1_000),
        )
        .await;

        assert!(
            matches!(
                response,
                AgentResponse::CommandOutput {
                    done: true,
                    exit_code: Some(124),
                    ..
                }
            ),
            "{response:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        let pid: u32 = std::fs::read_to_string(&child_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while process_is_alive(pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !process_is_alive(pid),
            "{pid} outlived the command deadline"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn capped_reader_enforces_the_in_memory_limit() {
        let cap = usize::try_from(MAX_READ_FILE_BYTES).unwrap();
        let exact = vec![b'a'; cap];
        let mut reader = exact.as_slice();
        let content = read_capped(&mut reader)
            .await
            .expect("a stream at the cap must be accepted");
        assert_eq!(content.len(), cap);

        let overflow = vec![b'a'; cap + 1];
        let mut reader = overflow.as_slice();
        assert!(matches!(
            read_capped(&mut reader).await,
            Err(ReadFailure::TooLarge)
        ));
    }

    #[tokio::test]
    async fn fast_exiting_leader_reports_its_own_status_before_the_deadline() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let started = Instant::now();

        let response = timed_output(&commands, "fast-exit", "exit 7", 5_000).await;

        assert_exit(&response, 7);
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[tokio::test]
    async fn term_resistant_group_is_killed_after_the_grace_period() {
        let commands = Arc::new(RwLock::new(HashMap::new()));
        let dir = test_dir("term-resistant");
        let leader_pid = dir.join("leader.pid");
        let child_pid = dir.join("child.pid");
        let script = format!(
            "trap '' TERM; sleep 30 >/dev/null 2>&1 & echo $! > '{}'; echo $$ > '{}'; wait",
            child_pid.display(),
            leader_pid.display()
        );

        let started = Instant::now();
        let response = timed_output(&commands, "term-resistant", &script, 1_000).await;

        assert_exit(&response, 124);
        assert!(
            started.elapsed() >= Duration::from_millis(1_400),
            "KILL must wait for the TERM grace period"
        );
        for pidfile in [&leader_pid, &child_pid] {
            let pid = read_pid(pidfile);
            assert!(wait_until_dead(pid).await, "{pid} survived the group KILL");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn read_file_refuses_a_symlinked_parent_directory() {
        let dir = test_dir("read-file-symlink-parent");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("secret"), "hidden").unwrap();
        std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();

        assert_eq!(
            read_file_error(dir.join("link/secret")).await,
            Some(AgentErrorCode::InvalidRequest)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn read_file_reports_unsupported_without_a_linux_guest() {
        assert_eq!(
            error_code(&handle_read_file("/etc/hosts".to_string()).await),
            Some(AgentErrorCode::InvalidRequest)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_file_rejects_a_fifo_without_blocking() {
        let dir = test_dir("read-file-fifo");
        let fifo = dir.join("pipe");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());

        let read = tokio::spawn(handle_read_file(fifo.display().to_string()));
        let response = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("ReadFile must not block on a FIFO")
            .unwrap();
        assert_eq!(
            error_code(&response),
            Some(AgentErrorCode::InvalidRequest),
            "{response:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn read_file_rejects_a_device_node() {
        assert_eq!(
            read_file_error("/dev/null").await,
            Some(AgentErrorCode::InvalidRequest)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn read_file_returns_content_and_typed_errors() {
        let dir = test_dir("read-file");
        let file = dir.join("hello.txt");
        std::fs::write(&file, "hello").unwrap();

        assert_eq!(
            handle_read_file(file.display().to_string()).await,
            AgentResponse::ReadFileOk {
                content_base64: "aGVsbG8=".to_string(),
            }
        );
        for invalid in ["", "../escape", "..\\escape", "a\0b"] {
            assert_eq!(
                read_file_error(invalid).await,
                Some(AgentErrorCode::InvalidRequest),
                "{invalid:?}"
            );
        }
        assert_eq!(
            read_file_error(dir.join("missing")).await,
            Some(AgentErrorCode::FileNotFound)
        );
        assert_eq!(
            read_file_error(&dir).await,
            Some(AgentErrorCode::InvalidRequest)
        );
        let nested = dir.join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("hello.txt"), "hello").unwrap();
        assert_eq!(
            handle_read_file(nested.join("hello.txt").display().to_string()).await,
            AgentResponse::ReadFileOk {
                content_base64: "aGVsbG8=".to_string(),
            }
        );
        assert_eq!(
            read_file_error(dir.join("no-such-dir/file.txt")).await,
            Some(AgentErrorCode::FileNotFound)
        );
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(
            read_file_error(&link).await,
            Some(AgentErrorCode::InvalidRequest)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn read_file_enforces_the_size_cap() {
        let dir = test_dir("read-file-cap");
        let file = dir.join("big.bin");
        let cap = usize::try_from(MAX_READ_FILE_BYTES).unwrap();

        std::fs::write(&file, vec![b'a'; cap]).unwrap();
        match handle_read_file(file.display().to_string()).await {
            AgentResponse::ReadFileOk { content_base64 } => {
                assert_eq!(content_base64.len(), cap.div_ceil(3) * 4);
            }
            other => panic!("expected content at the cap, got {other:?}"),
        }

        std::fs::write(&file, vec![b'a'; cap + 1]).unwrap();
        assert_eq!(
            read_file_error(&file).await,
            Some(AgentErrorCode::FileTooLarge)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn set_clock_rejects_invalid_timestamps_over_session() {
        run_test_session(|stream| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            for (unix_sec, unix_nsec) in [(-1, 0), (1_765_000_000, 1_000_000_000), (-42, u32::MAX)]
            {
                write_frame(
                    &mut writer,
                    &AgentRequest::SetClock {
                        unix_sec,
                        unix_nsec,
                    },
                )
                .await
                .unwrap();
                let response: AgentResponse = read_frame(&mut reader).await.unwrap();
                assert_eq!(
                    error_code(&response),
                    Some(AgentErrorCode::InvalidRequest),
                    "expected InvalidRequest for ({unix_sec}, {unix_nsec}), got {response:?}"
                );
            }
        })
        .await;
    }

    fn test_runtime() -> AgentRuntime {
        AgentRuntime {
            commands: Arc::new(RwLock::new(HashMap::new())),
            identity: AgentIdentity {
                instance_id: "test-agent".to_string(),
                started_at_unix_ms: 42,
                protocol_version: AGENT_PROTOCOL_VERSION,
            },
            freeze: Arc::new(std::sync::Mutex::new(FreezeState::default())),
        }
    }

    #[tokio::test]
    async fn freeze_and_thaw_tracks_watchdog_expiry_over_session() {
        let runtime = test_runtime();

        // 1. Freeze and thaw before watchdog fires -> still_frozen == true.
        let (client1, server1) = tokio::io::duplex(64 * 1024);
        let rt1 = runtime.clone();
        let srv1 = tokio::spawn(async move {
            handle_connection(server1, rt1).await;
        });
        {
            let (mut reader, mut writer) = tokio::io::split(client1);
            write_frame(
                &mut writer,
                &AgentRequest::FreezeFilesystem { timeout_ms: 5_000 },
            )
            .await
            .unwrap();
            let resp: AgentResponse = read_frame(&mut reader).await.unwrap();
            assert_eq!(resp, AgentResponse::FreezeFilesystemOk);

            write_frame(&mut writer, &AgentRequest::ThawFilesystem)
                .await
                .unwrap();
            let resp: AgentResponse = read_frame(&mut reader).await.unwrap();
            assert_eq!(resp, AgentResponse::ThawFilesystemOk { still_frozen: true });
        }
        srv1.await.unwrap();

        // 2. Freeze with minimum watchdog (100ms), wait past expiry, thaw on a new
        //    connection -> still_frozen == false.
        let (client2, server2) = tokio::io::duplex(64 * 1024);
        let rt2 = runtime.clone();
        let srv2 = tokio::spawn(async move {
            handle_connection(server2, rt2).await;
        });
        {
            let (mut reader, mut writer) = tokio::io::split(client2);
            write_frame(
                &mut writer,
                &AgentRequest::FreezeFilesystem { timeout_ms: 100 },
            )
            .await
            .unwrap();
            let resp: AgentResponse = read_frame(&mut reader).await.unwrap();
            assert_eq!(resp, AgentResponse::FreezeFilesystemOk);
        }
        srv2.await.unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;

        let (client3, server3) = tokio::io::duplex(64 * 1024);
        let rt3 = runtime.clone();
        let srv3 = tokio::spawn(async move {
            handle_connection(server3, rt3).await;
        });
        {
            let (mut reader, mut writer) = tokio::io::split(client3);
            write_frame(&mut writer, &AgentRequest::ThawFilesystem)
                .await
                .unwrap();
            let resp: AgentResponse = read_frame(&mut reader).await.unwrap();
            assert_eq!(
                resp,
                AgentResponse::ThawFilesystemOk {
                    still_frozen: false
                }
            );
        }
        srv3.await.unwrap();
    }

    /// Wrapper emulating Firecracker's vsock UDS mux, which ignores write-only
    /// half-close (`poll_shutdown`) and only delivers EOF to the host peer once
    /// the entire stream is dropped (`SHUT_RDWR` / `close`).
    struct NoHalfCloseStream<S>(S);

    impl<S: AsyncRead + Unpin> AsyncRead for NoHalfCloseStream<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for NoHalfCloseStream<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn connect_closes_stream_on_guest_server_eof_without_half_close_support() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0_u8; 64];
            let n = sock.read(&mut req).await.unwrap();
            assert!(std::str::from_utf8(&req[..n])
                .unwrap()
                .starts_with("GET /state"));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            drop(sock);
        });

        let (mut client, server) = tokio::io::duplex(4096);
        let runtime = test_runtime();
        let agent_task = tokio::spawn(async move {
            handle_connection(NoHalfCloseStream(server), runtime).await;
        });

        write_frame(&mut client, &AgentRequest::Connect { port })
            .await
            .unwrap();
        let response: AgentResponse = read_frame(&mut client).await.unwrap();
        assert_eq!(response, AgentResponse::ConnectOk);

        // Client sends HTTP/1.1 Connection: close WITHOUT calling shutdown(SHUT_WR),
        // then reads until EOF — this deadlocked under Firecracker with copy_bidirectional.
        client
            .write_all(b"GET /state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("read_to_end must receive EOF without deadlocking")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp).ends_with("\r\n\r\nok"),
            "unexpected HTTP response: {:?}",
            String::from_utf8_lossy(&resp)
        );

        server_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), agent_task)
            .await
            .expect("agent task should finish cleanly")
            .unwrap();
    }

    #[tokio::test]
    async fn connect_preserves_response_when_client_half_closes_first() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            sock.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"ping-then-eof");
            sock.write_all(b"pong-after-eof").await.unwrap();
            drop(sock);
        });

        let (mut client, server) = tokio::io::duplex(4096);
        let runtime = test_runtime();
        let agent_task = tokio::spawn(async move {
            handle_connection(server, runtime).await;
        });

        write_frame(&mut client, &AgentRequest::Connect { port })
            .await
            .unwrap();
        let response: AgentResponse = read_frame(&mut client).await.unwrap();
        assert_eq!(response, AgentResponse::ConnectOk);

        client.write_all(b"ping-then-eof").await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("client must receive full response after half-close")
            .unwrap();
        assert_eq!(resp, b"pong-after-eof");

        server_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), agent_task)
            .await
            .expect("agent task should finish cleanly")
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handle_write_files_rejects_symlink_target_and_leaves_target_untouched() {
        let temp_root = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = temp_root.join(format!(
            "guest-sandbox-write-symlink-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"original-secret").unwrap();

        let link_file = dir.join("link.txt");
        std::os::unix::fs::symlink(&victim, &link_file).unwrap();

        let resp = handle_write_files(vec![AgentFileEntry {
            path: link_file.display().to_string(),
            content: b"overwritten".to_vec(),
            mode: Some(0o644),
        }])
        .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: Some(AgentErrorCode::InvalidRequest),
                    ..
                }
            ),
            "expected InvalidRequest for symlink target, got {resp:?}"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"original-secret");

        // Also verify symlinked intermediate directory component is rejected.
        let real_sub = dir.join("real-sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        let link_dir = dir.join("link-dir");
        std::os::unix::fs::symlink(&real_sub, &link_dir).unwrap();
        let nested_target = link_dir.join("child.txt");

        let resp2 = handle_write_files(vec![AgentFileEntry {
            path: nested_target.display().to_string(),
            content: b"escaped".to_vec(),
            mode: Some(0o644),
        }])
        .await;
        assert!(
            matches!(
                resp2,
                AgentResponse::Error {
                    code: Some(AgentErrorCode::InvalidRequest),
                    ..
                }
            ),
            "expected InvalidRequest for symlink directory component, got {resp2:?}"
        );
        assert!(!real_sub.join("child.txt").exists());

        // Normal file creation with nested directory still succeeds.
        let normal_target = dir.join("nested").join("ok.txt");
        let resp3 = handle_write_files(vec![AgentFileEntry {
            path: normal_target.display().to_string(),
            content: b"hello".to_vec(),
            mode: Some(0o640),
        }])
        .await;
        assert_eq!(resp3, AgentResponse::WriteFilesOk);
        assert_eq!(std::fs::read(&normal_target).unwrap(), b"hello");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_mount_tag_accepts_safe_tags_and_rejects_reserved_or_invalid() {
        assert!(validate_mount_tag("mount-0").is_ok());
        assert!(validate_mount_tag("share_1.data").is_ok());
        assert!(validate_mount_tag("A-Z_0.9").is_ok());

        assert!(validate_mount_tag("").is_err());
        assert!(validate_mount_tag(&"a".repeat(65)).is_err());
        assert!(validate_mount_tag("oci-layers").is_err());
        assert!(validate_mount_tag("vz-rosetta").is_err());
        assert!(validate_mount_tag("mount/0").is_err());
        assert!(validate_mount_tag("mount 0").is_err());
        assert!(validate_mount_tag("mount:0").is_err());
        assert!(validate_mount_tag("mount\0").is_err());
    }

    #[test]
    fn validate_mount_guest_path_enforces_normalization_and_blocks_system_paths() {
        for valid in [
            "/mnt/data",
            "/vercel/sandbox/data",
            "/workspace/src",
            "/tmp/shared",
            "/home/vercel-sandbox/project",
            "/opt/tools",
            "/var/data",
            "/srv/app",
            "/etcetera/data",
            "/usrlocal/data",
        ] {
            assert!(
                validate_mount_guest_path(valid).is_ok(),
                "expected valid guest mount path: {valid}"
            );
        }

        for invalid in [
            "",
            "mnt/data",
            "/",
            "/mnt/data/",
            "/mnt//data",
            "/mnt/../etc",
            "/mnt/./data",
            "/mnt/data\0",
            "/proc",
            "/proc/self",
            "/sys",
            "/sys/fs",
            "/dev",
            "/dev/shm",
            "/etc",
            "/etc/hosts",
            "/run",
            "/run/guest-sandbox",
            "/bin",
            "/bin/sh",
            "/sbin",
            "/sbin/init",
            "/usr",
            "/usr/local/bin",
            "/lib",
            "/lib/modules",
            "/lib64",
            "/lib64/ld-linux.so",
        ] {
            assert!(
                validate_mount_guest_path(invalid).is_err(),
                "expected invalid guest mount path: {invalid:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn create_mountpoint_no_symlinks_creates_real_dirs_and_rejects_symlinks() {
        let temp_root = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = temp_root.join(format!(
            "guest-sandbox-mountpoint-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let real_mountpoint = dir.join("nested").join("mnt");
        create_mountpoint_no_symlinks(&real_mountpoint).unwrap();
        assert!(real_mountpoint.is_dir());

        // Calling again on an existing real directory is idempotent.
        create_mountpoint_no_symlinks(&real_mountpoint).unwrap();

        // Symlink as final component must fail with ELOOP/ENOTDIR.
        let target_dir = dir.join("target-dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        let link_leaf = dir.join("link-leaf");
        std::os::unix::fs::symlink(&target_dir, &link_leaf).unwrap();
        assert!(create_mountpoint_no_symlinks(&link_leaf).is_err());

        // Symlink as intermediate component must fail.
        let nested_under_link = link_leaf.join("child");
        assert!(create_mountpoint_no_symlinks(&nested_under_link).is_err());
        assert!(!target_dir.join("child").exists());

        // Regular file at mountpoint must fail.
        let regular_file = dir.join("regular");
        std::fs::write(&regular_file, b"nope").unwrap();
        assert!(create_mountpoint_no_symlinks(&regular_file).is_err());

        let _ = std::fs::remove_dir_all(dir);
    }
}
