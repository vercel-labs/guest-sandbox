//! Safe PID 1 zombie reaper that never steals tracked `tokio::process::Child` exits.
//!
//! Instead of calling `waitpid(-1, WNOHANG)` blindly on `SIGCHLD`, direct
//! children spawned by the guest agent are registered in [`TrackedChildren`]
//! while holding the reaper mutex across `spawn()`. The reaper scans `/proc`
//! for processes with `State: Z` and `PPid: 1` whose PID is outside the tracked
//! set and reaps each specific zombie via `waitpid(pid, WNOHANG)`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    collections::HashSet,
    path::Path,
    sync::{Mutex, OnceLock},
};

/// Shared set of direct child PIDs currently owned by `tokio::process::Child`.
#[derive(Debug, Default)]
pub struct TrackedChildren {
    pids: Mutex<HashSet<u32>>,
}

static GLOBAL_TRACKED_CHILDREN: OnceLock<TrackedChildren> = OnceLock::new();

/// Access the process-wide [`TrackedChildren`] registry.
#[must_use]
pub fn tracked_children() -> &'static TrackedChildren {
    GLOBAL_TRACKED_CHILDREN.get_or_init(TrackedChildren::default)
}

/// RAII guard that removes a tracked child PID if dropped before explicit release.
pub struct TrackedPidGuard<'a> {
    registry: &'a TrackedChildren,
    pid: Option<u32>,
}

impl Drop for TrackedPidGuard<'_> {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            self.registry.untrack(pid);
        }
    }
}

impl TrackedChildren {
    /// Spawn a `tokio::process::Command` while holding the tracker lock so the
    /// PID 1 reaper can never observe or reap the child before its PID is tracked.
    pub fn spawn_tracked(
        &self,
        command: &mut tokio::process::Command,
    ) -> std::io::Result<(tokio::process::Child, TrackedPidGuard<'_>)> {
        let mut guard = self
            .pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let child = command.spawn()?;
        let pid = child.id();
        if let Some(pid) = pid {
            guard.insert(pid);
        }
        drop(guard);
        Ok((
            child,
            TrackedPidGuard {
                registry: self,
                pid,
            },
        ))
    }

    /// Manually insert a PID into the tracked set (used in tests).
    #[cfg(test)]
    pub fn track(&self, pid: u32) {
        let mut guard = self
            .pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(pid);
    }

    /// Remove a PID from the tracked set after `Child::wait()` has finished reaping it.
    pub fn untrack(&self, pid: u32) {
        let mut guard = self
            .pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&pid);
    }

    /// Collect untracked zombie PIDs from `proc_root` while holding the lock,
    /// then invoke `reap_fn` for each PID while the lock is held.
    pub fn scan_and_reap_in<F>(&self, proc_root: &Path, mut reap_fn: F) -> usize
    where
        F: FnMut(u32) -> bool,
    {
        let guard = self
            .pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let zombies = find_untracked_pid1_zombies(proc_root, &guard);
        let mut reaped = 0;
        for pid in zombies {
            if reap_fn(pid) {
                reaped += 1;
            }
        }
        reaped
    }

    /// Scan `/proc` for untracked PID 1 zombies and reap each via `waitpid(pid, WNOHANG)`.
    #[cfg(target_os = "linux")]
    pub fn reap_untracked_zombies(&self) -> usize {
        self.scan_and_reap_in(Path::new("/proc"), |pid| {
            let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
                return false;
            };
            let mut status: libc::c_int = 0;
            let waited = unsafe { libc::waitpid(raw_pid, &raw mut status, libc::WNOHANG) };
            waited == raw_pid
        })
    }
}

/// Inspect a `/proc/<pid>/status` file body and return `true` if `State` is `Z`
/// (zombie) and `PPid` is `1`.
#[must_use]
pub fn is_pid1_zombie_status(status_text: &str) -> bool {
    let mut is_zombie = false;
    let mut ppid_is_one = false;

    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            is_zombie = rest.trim_start().starts_with('Z');
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid_is_one = rest.trim().parse::<u32>() == Ok(1);
        }
        if is_zombie && ppid_is_one {
            return true;
        }
    }
    false
}

/// Scan `proc_root` (typically `/proc`) for zombie processes with `PPid == 1`
/// whose PID is not in `tracked`.
#[must_use]
pub fn find_untracked_pid1_zombies(proc_root: &Path, tracked: &HashSet<u32>) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut zombies = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(ToString::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid <= 1 || tracked.contains(&pid) {
            continue;
        }
        let status_path = entry.path().join("status");
        if let Ok(content) = std::fs::read_to_string(status_path) {
            if is_pid1_zombie_status(&content) {
                zombies.push(pid);
            }
        }
    }
    zombies.sort_unstable();
    zombies
}

/// Background Tokio task that reaps adopted orphan zombies on `SIGCHLD` and on
/// a periodic fallback ticker (every 2 seconds) when running as PID 1.
#[cfg(target_os = "linux")]
pub fn spawn_pid1_reaper_task() {
    use std::time::Duration;
    use tokio::signal::unix::{signal, SignalKind};

    tokio::spawn(async move {
        let mut sigchld = match signal(SignalKind::child()) {
            Ok(stream) => Some(stream),
            Err(error) => {
                eprintln!(
                    "local-sandbox-guest-agent: warning: failed installing SIGCHLD handler: {error}"
                );
                None
            }
        };
        let mut fallback = tokio::time::interval(Duration::from_secs(2));
        fallback.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            match sigchld.as_mut() {
                Some(stream) => {
                    tokio::select! {
                        _ = stream.recv() => {}
                        _ = fallback.tick() => {}
                    }
                }
                None => {
                    fallback.tick().await;
                }
            }
            let _ = tracked_children().reap_untracked_zombies();
            let _ = crate::cgroup::pending_cgroup_cleanups().sweep();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_status_for_pid1_zombies() {
        let zombie = "Name:\torphan\nState:\tZ (zombie)\nTgid:\t42\nPPid:\t1\n";
        assert!(is_pid1_zombie_status(zombie));

        let running = "Name:\tsleep\nState:\tS (sleeping)\nPPid:\t1\n";
        assert!(!is_pid1_zombie_status(running));

        let other_parent = "Name:\tzombie\nState:\tZ (zombie)\nPPid:\t99\n";
        assert!(!is_pid1_zombie_status(other_parent));
    }

    #[test]
    fn skips_tracked_direct_children_and_reaps_untracked_zombies() {
        let proc_dir = tempfile::tempdir().unwrap();
        let make_proc = |pid: u32, body: &str| {
            let p = proc_dir.path().join(pid.to_string());
            std::fs::create_dir(&p).unwrap();
            std::fs::write(p.join("status"), body).unwrap();
        };

        make_proc(1, "Name:\tinit\nState:\tS (sleeping)\nPPid:\t0\n");
        make_proc(10, "Name:\ttracked\nState:\tZ (zombie)\nPPid:\t1\n");
        make_proc(20, "Name:\torphan\nState:\tZ (zombie)\nPPid:\t1\n");
        make_proc(30, "Name:\tgrandchild\nState:\tZ (zombie)\nPPid:\t10\n");
        make_proc(40, "Name:\talive\nState:\tR (running)\nPPid:\t1\n");

        let registry = TrackedChildren::default();
        registry.track(10);

        let mut reaped = Vec::new();
        let count = registry.scan_and_reap_in(proc_dir.path(), |pid| {
            reaped.push(pid);
            true
        });
        assert_eq!(count, 1);
        assert_eq!(reaped, vec![20]);

        registry.untrack(10);
        reaped.clear();
        let count2 = registry.scan_and_reap_in(proc_dir.path(), |pid| {
            reaped.push(pid);
            true
        });
        assert_eq!(count2, 2);
        assert_eq!(reaped, vec![10, 20]);
    }
}
