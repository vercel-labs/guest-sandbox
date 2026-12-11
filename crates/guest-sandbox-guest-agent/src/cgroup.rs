//! Cgroup v2 hierarchy setup and per-command leaf cgroup management.
//!
//! Keeps `/sys/fs/cgroup/workloads` strictly process-free with domain
//! controllers enabled, isolates PID 1 in `/sys/fs/cgroup/guest-agent`, and
//! places every spawned user command into its own leaf directory
//! `/sys/fs/cgroup/workloads/cmd-<sanitized-id>` before `exec`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    ffi::CString,
    io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

/// Default cgroup v2 root mountpoint.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// Process-free delegating parent for user command leaf cgroups.
pub const WORKLOADS_CGROUP: &str = "/sys/fs/cgroup/workloads";

/// Sanitize a command identifier for safe use in a cgroup directory name `cmd-<id>`.
#[must_use]
pub fn sanitize_cmd_cgroup_name(cmd_id: &str) -> String {
    let mut sanitized = String::with_capacity(cmd_id.len().min(64) + 4);
    sanitized.push_str("cmd-");
    let mut added = 0_usize;
    for ch in cmd_id.chars() {
        if added >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
        added += 1;
    }
    if added == 0 {
        sanitized.push_str("unnamed");
    }
    sanitized
}

/// Enable every available controller listed in `<dir>/cgroup.controllers` inside
/// `<dir>/cgroup.subtree_control`, one controller at a time so an unsupported
/// controller does not block the remaining ones.
pub fn enable_subtree_controllers(cgroup_dir: &Path) {
    let controllers_path = cgroup_dir.join("cgroup.controllers");
    let subtree_path = cgroup_dir.join("cgroup.subtree_control");
    let Ok(controllers) = std::fs::read_to_string(&controllers_path) else {
        return;
    };
    for controller in controllers.split_whitespace() {
        if controller.is_empty() {
            continue;
        }
        let directive = format!("+{controller}\n");
        if let Err(error) = std::fs::write(&subtree_path, directive) {
            eprintln!(
                "guest-sandbox-guest-agent: warning: enabling cgroup controller {controller} in {}: {error}",
                cgroup_dir.display()
            );
        }
    }
}

/// Initialize the PID 1 cgroup v2 hierarchy under `root`:
/// 1. Enable available controllers in `<root>/cgroup.subtree_control`.
/// 2. Create `<root>/guest-agent` and move `pid` into it.
/// 3. Create process-free `<root>/workloads` and enable its domain controllers.
pub fn init_hierarchy(root: &Path, pid: u32) -> std::io::Result<()> {
    enable_subtree_controllers(root);

    let agent_dir = root.join("guest-agent");
    std::fs::create_dir_all(&agent_dir)?;
    std::fs::write(agent_dir.join("cgroup.procs"), format!("{pid}\n"))?;

    let workloads_dir = root.join("workloads");
    std::fs::create_dir_all(&workloads_dir)?;
    enable_subtree_controllers(&workloads_dir);
    Ok(())
}

/// Dedicated leaf cgroup created for a single `RunCommand` invocation.
#[derive(Debug)]
pub struct CommandCgroup {
    dir: PathBuf,
    procs_cstr: CString,
}

impl CommandCgroup {
    /// Create a leaf cgroup directory under `/sys/fs/cgroup/workloads` when the
    /// workloads delegating cgroup exists. Returns `None` outside PID 1 / non-Linux.
    #[must_use]
    pub fn create_for_command(cmd_id: &str) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            Self::create_in(Path::new(WORKLOADS_CGROUP), cmd_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cmd_id;
            None
        }
    }

    /// Create a unique leaf cgroup directory under `workloads_root`.
    #[must_use]
    pub fn create_in(workloads_root: &Path, cmd_id: &str) -> Option<Self> {
        if !workloads_root.is_dir() {
            return None;
        }
        let base_name = sanitize_cmd_cgroup_name(cmd_id);
        let candidate = workloads_root.join(&base_name);
        let dir = match std::fs::create_dir(&candidate) {
            Ok(()) => candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let unique = workloads_root.join(format!(
                    "{base_name}-{}",
                    &uuid::Uuid::new_v4().simple().to_string()[..8]
                ));
                if let Err(err) = std::fs::create_dir(&unique) {
                    eprintln!(
                        "guest-sandbox-guest-agent: warning: failed creating leaf cgroup {}: {err}",
                        unique.display()
                    );
                    return None;
                }
                unique
            }
            Err(error) => {
                eprintln!(
                    "guest-sandbox-guest-agent: warning: failed creating leaf cgroup {}: {error}",
                    candidate.display()
                );
                return None;
            }
        };

        let procs_path = dir.join("cgroup.procs");
        let procs_cstr = {
            use std::os::unix::ffi::OsStrExt;
            CString::new(procs_path.as_os_str().as_bytes()).ok()?
        };
        Some(Self { dir, procs_cstr })
    }

    /// Null-terminated path to `<leaf>/cgroup.procs` suitable for async-signal-safe `pre_exec`.
    #[must_use]
    pub fn procs_cstr(&self) -> &CString {
        &self.procs_cstr
    }

    /// Path to the leaf cgroup directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Clean up the leaf cgroup directory after the command is reaped.
    ///
    /// If background descendants still occupy the cgroup (`EBUSY` or
    /// `DirectoryNotEmpty`), the directory is enqueued in
    /// [`pending_cgroup_cleanups`] so the PID 1 reaper sweeps it once
    /// `cgroup.events` reports `populated 0`.
    pub fn cleanup(self) {
        if let Err(err) = std::fs::remove_dir(&self.dir) {
            if is_retryable_rmdir_error(&err) {
                pending_cgroup_cleanups().enqueue(self.dir);
            }
        }
    }
}

fn is_retryable_rmdir_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EBUSY) || err.kind() == io::ErrorKind::DirectoryNotEmpty
}

/// Inspect `<cgroup_dir>/cgroup.events` when present and return `false` if the
/// cgroup is still populated (`populated != 0`).
#[must_use]
pub fn cgroup_events_is_unpopulated(cgroup_dir: &Path) -> bool {
    let Ok(events) = std::fs::read_to_string(cgroup_dir.join("cgroup.events")) else {
        return true;
    };
    for line in events.lines() {
        if let Some(rest) = line.strip_prefix("populated") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return trimmed == "0";
            }
        }
    }
    true
}

/// Signal every process in a leaf command cgroup, including descendants that
/// created a new session (`setsid`) or process group (`setpgid`).
///
/// For `SIGKILL`, writes `1` to `<cgroup_dir>/cgroup.kill` so the kernel
/// atomically kills the entire cgroup tree (including concurrent forks). When
/// `cgroup.kill` is absent or for non-`SIGKILL` signals, falls back to reading
/// `<cgroup_dir>/cgroup.procs` and signaling each PID individually.
pub fn signal_cgroup_dir(cgroup_dir: &Path, signal: i32) -> io::Result<()> {
    if signal == libc::SIGKILL {
        match std::fs::write(cgroup_dir.join("cgroup.kill"), b"1\n") {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    let procs = match std::fs::read_to_string(cgroup_dir.join("cgroup.procs")) {
        Ok(contents) => contents,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    let mut first_error: Option<io::Error> = None;
    for line in procs.lines() {
        let trimmed = line.trim();
        let Ok(pid) = trimmed.parse::<i32>() else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        let rc = unsafe { libc::kill(pid, signal) };
        if rc == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) && first_error.is_none() {
                first_error = Some(err);
            }
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Queue of leaf command cgroup directories whose immediate `rmdir` returned
/// `EBUSY` because detached/background descendants were still running.
#[derive(Debug, Default)]
pub struct PendingCgroupCleanups {
    dirs: Mutex<Vec<PathBuf>>,
}

static GLOBAL_PENDING_CGROUPS: OnceLock<PendingCgroupCleanups> = OnceLock::new();

/// Access the process-wide [`PendingCgroupCleanups`] queue.
#[must_use]
pub fn pending_cgroup_cleanups() -> &'static PendingCgroupCleanups {
    GLOBAL_PENDING_CGROUPS.get_or_init(PendingCgroupCleanups::default)
}

impl PendingCgroupCleanups {
    /// Enqueue a leaf cgroup directory for deferred removal once empty.
    pub fn enqueue(&self, dir: PathBuf) {
        let mut guard = self
            .dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.contains(&dir) {
            guard.push(dir);
        }
    }

    /// Number of cgroup directories currently awaiting cleanup.
    #[cfg(test)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Attempt to remove any queued leaf cgroups that are now unpopulated.
    pub fn sweep(&self) -> usize {
        self.sweep_with(|dir| std::fs::remove_dir(dir))
    }

    /// Attempt to remove queued leaf cgroups using a custom `rmdir` function.
    pub fn sweep_with<F>(&self, mut rmdir_fn: F) -> usize
    where
        F: FnMut(&Path) -> io::Result<()>,
    {
        let mut guard = self
            .dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = 0_usize;
        guard.retain(|dir| {
            if !dir.exists() {
                return false;
            }
            if !cgroup_events_is_unpopulated(dir) {
                return true;
            }
            match rmdir_fn(dir) {
                Ok(()) => {
                    removed += 1;
                    false
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                Err(err) if is_retryable_rmdir_error(&err) => true,
                Err(err) => {
                    eprintln!(
                        "guest-sandbox-guest-agent: warning: dropping failed cgroup cleanup {}: {err}",
                        dir.display()
                    );
                    false
                }
            }
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_command_cgroup_names_safely() {
        assert_eq!(sanitize_cmd_cgroup_name("cmd-123_abc"), "cmd-cmd-123_abc");
        assert_eq!(
            sanitize_cmd_cgroup_name("../escape/dir"),
            "cmd-___escape_dir"
        );
        assert_eq!(sanitize_cmd_cgroup_name(""), "cmd-unnamed");
        let long = "a".repeat(200);
        assert_eq!(sanitize_cmd_cgroup_name(&long).len(), 68);
    }

    #[test]
    fn creates_and_cleans_up_leaf_cgroup_directories() {
        let root = tempfile::tempdir().unwrap();
        let workloads = root.path().join("workloads");
        std::fs::create_dir(&workloads).unwrap();

        let first = CommandCgroup::create_in(&workloads, "build/step:1").unwrap();
        assert!(first.dir().is_dir());
        assert_eq!(
            first.dir().file_name().unwrap().to_str().unwrap(),
            "cmd-build_step_1"
        );

        let second = CommandCgroup::create_in(&workloads, "build/step:1").unwrap();
        assert!(second.dir().is_dir());
        assert_ne!(first.dir(), second.dir());

        let first_dir = first.dir().to_path_buf();
        let second_dir = second.dir().to_path_buf();
        first.cleanup();
        second.cleanup();
        assert!(!first_dir.exists());
        assert!(!second_dir.exists());
    }

    #[test]
    fn retries_populated_and_ebusy_leaf_cgroup_cleanup_until_empty() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("cmd-bg");
        std::fs::create_dir(&leaf).unwrap();
        let events_file = leaf.join("cgroup.events");
        std::fs::write(&events_file, "populated 1\nfrozen 0\n").unwrap();

        let queue = PendingCgroupCleanups::default();
        queue.enqueue(leaf.clone());
        assert_eq!(queue.len(), 1);

        // While `populated 1`, rmdir must not even be attempted.
        let mut rmdir_calls = 0_usize;
        assert_eq!(
            queue.sweep_with(|_| {
                rmdir_calls += 1;
                Ok(())
            }),
            0
        );
        assert_eq!(rmdir_calls, 0);
        assert_eq!(queue.len(), 1);

        // Once `populated 0` is reported, if rmdir still races with EBUSY, retain it.
        std::fs::write(&events_file, "populated 0\nfrozen 0\n").unwrap();
        assert_eq!(
            queue.sweep_with(|_| {
                rmdir_calls += 1;
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            }),
            0
        );
        assert_eq!(rmdir_calls, 1);
        assert_eq!(queue.len(), 1);

        // Once rmdir succeeds, the entry is drained from the queue.
        assert_eq!(
            queue.sweep_with(|dir| {
                std::fs::remove_file(dir.join("cgroup.events"))?;
                std::fs::remove_dir(dir)
            }),
            1
        );
        assert_eq!(queue.len(), 0);
        assert!(!leaf.exists());
    }

    #[test]
    fn signal_cgroup_dir_writes_cgroup_kill_on_sigkill() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("cmd-kill");
        std::fs::create_dir(&leaf).unwrap();
        let kill_file = leaf.join("cgroup.kill");
        std::fs::write(&kill_file, "").unwrap();

        signal_cgroup_dir(&leaf, libc::SIGKILL).unwrap();
        assert_eq!(std::fs::read_to_string(&kill_file).unwrap(), "1\n");
    }

    #[test]
    fn signal_cgroup_dir_handles_missing_files_gracefully() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("cmd-empty");
        std::fs::create_dir(&leaf).unwrap();

        signal_cgroup_dir(&leaf, libc::SIGTERM).unwrap();
        signal_cgroup_dir(&leaf, libc::SIGKILL).unwrap();
    }
}
