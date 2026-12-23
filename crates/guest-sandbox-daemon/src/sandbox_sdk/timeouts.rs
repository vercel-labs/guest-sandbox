//! Daemon-side command timeout scheduler and SIGTERM -> SIGKILL termination worker.

use super::observe_sdk_provider_result;
use crate::{
    poll_command_until_terminal,
    session::{run_admitted_pinned_session_operation, PinnedSession},
    DaemonError, DaemonState, COMMAND_READBACK_DEFAULT_TIMEOUT,
};
use guest_sandbox_core::{
    CommandId, CommandInfo, CommandWait, SandboxError, SandboxErrorCode, SandboxId,
    MAX_SANDBOX_TIMEOUT_MS,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Mutex,
    time::Duration,
};
use tokio::sync::Notify;

pub(super) const SDK_COMMAND_WAIT_GRACE: Duration = Duration::from_secs(5);
const SDK_COMMAND_WAIT_CEILING: Duration =
    Duration::from_millis(MAX_SANDBOX_TIMEOUT_MS).saturating_add(SDK_COMMAND_WAIT_GRACE);
const SDK_COMMAND_TIMEOUT_EXIT_CODE: i32 = 124;
const SDK_COMMAND_TIMEOUT_TERM_GRACE: Duration = Duration::from_millis(500);
const SDK_COMMAND_TIMEOUT_KILL_WAIT: Duration = Duration::from_secs(2);
const MAX_PENDING_SDK_COMMAND_TIMEOUTS: usize = 1_024;
const MAX_TIMED_OUT_SDK_COMMAND_RECORDS: usize = 4_096;

#[derive(Clone, Copy)]
struct PendingSdkCommandTimeout {
    deadline: tokio::time::Instant,
    pinned: PinnedSession,
}

#[derive(Default)]
struct SdkCommandTimeoutState {
    pending: HashMap<(SandboxId, CommandId), PendingSdkCommandTimeout>,
    in_flight: HashSet<(SandboxId, CommandId)>,
    reserved: usize,
    timed_out_set: HashSet<(SandboxId, CommandId)>,
    timed_out_order: VecDeque<(SandboxId, CommandId)>,
    worker_active: bool,
}

/// Bounded scheduler and exit-code tracker for daemon-enforced SDK command timeouts.
#[derive(Default)]
pub(crate) struct SdkCommandTimeouts {
    inner: Mutex<SdkCommandTimeoutState>,
    notify: Notify,
}

pub(super) struct SdkCommandTimeoutReservation {
    state: DaemonState,
    timeout: Duration,
    committed: bool,
}

impl SdkCommandTimeoutReservation {
    pub(super) fn commit(mut self, pinned: PinnedSession, command_id: CommandId) {
        self.committed = true;
        let deadline = tokio::time::Instant::now() + self.timeout;
        let should_spawn = {
            let mut guard = self
                .state
                .sdk_timeouts
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.reserved = guard.reserved.saturating_sub(1);
            guard.pending.insert(
                (pinned.sandbox_id, command_id),
                PendingSdkCommandTimeout { deadline, pinned },
            );
            if guard.worker_active {
                false
            } else {
                guard.worker_active = true;
                true
            }
        };
        if should_spawn {
            let worker_state = self.state.clone();
            tokio::spawn(async move {
                run_sdk_command_timeout_worker(worker_state).await;
            });
        } else {
            self.state.sdk_timeouts.notify.notify_one();
        }
    }
}

impl Drop for SdkCommandTimeoutReservation {
    fn drop(&mut self) {
        if !self.committed {
            let mut guard = self
                .state
                .sdk_timeouts
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.reserved = guard.reserved.saturating_sub(1);
        }
    }
}

struct InFlightTimeoutGuard {
    state: DaemonState,
    key: (SandboxId, CommandId),
}

impl Drop for InFlightTimeoutGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .sdk_timeouts
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight.remove(&self.key);
    }
}

impl SdkCommandTimeouts {
    pub(super) fn reserve(
        &self,
        state: &DaemonState,
        timeout: Duration,
    ) -> Result<SdkCommandTimeoutReservation, SandboxError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard.pending.len() + guard.in_flight.len() + guard.reserved;
        if active >= MAX_PENDING_SDK_COMMAND_TIMEOUTS {
            return Err(SandboxError::invalid_request(format!(
                "too many active command timeouts (limit {MAX_PENDING_SDK_COMMAND_TIMEOUTS})"
            )));
        }
        guard.reserved += 1;
        Ok(SdkCommandTimeoutReservation {
            state: state.clone(),
            timeout,
            committed: false,
        })
    }

    fn mark_timed_out(&self, sandbox_id: SandboxId, command_id: CommandId) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pending.remove(&(sandbox_id, command_id));
        if guard.timed_out_set.insert((sandbox_id, command_id)) {
            guard.timed_out_order.push_back((sandbox_id, command_id));
            while guard.timed_out_order.len() > MAX_TIMED_OUT_SDK_COMMAND_RECORDS {
                if let Some(evicted) = guard.timed_out_order.pop_front() {
                    guard.timed_out_set.remove(&evicted);
                }
            }
        }
    }

    pub(super) fn normalize_exit_code(&self, sandbox_id: SandboxId, command: &mut CommandInfo) {
        if command.exit_code.is_none() {
            return;
        }
        let timed_out = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.timed_out_set.contains(&(sandbox_id, command.id))
        };
        if timed_out {
            command.exit_code = Some(SDK_COMMAND_TIMEOUT_EXIT_CODE);
        }
    }

    pub(crate) fn cancel_command(&self, sandbox_id: SandboxId, command_id: CommandId) {
        let removed = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending.remove(&(sandbox_id, command_id)).is_some()
        };
        if removed {
            self.notify.notify_one();
        }
    }

    pub(crate) fn cancel_sandbox(&self, sandbox_id: SandboxId) {
        let removed = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.pending.len();
            guard.pending.retain(|(id, _), _| *id != sandbox_id);
            guard.timed_out_set.retain(|(id, _)| *id != sandbox_id);
            guard.timed_out_order.retain(|(id, _)| *id != sandbox_id);
            guard.pending.len() != before
        };
        if removed {
            self.notify.notify_one();
        }
    }
}

async fn run_sdk_command_timeout_worker(state: DaemonState) {
    loop {
        let next = {
            let mut guard = state
                .sdk_timeouts
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.shutdown_token.is_cancelled() {
                guard.pending.clear();
                guard.worker_active = false;
                return;
            }
            let now = tokio::time::Instant::now();
            let mut due = Vec::new();
            let mut earliest: Option<tokio::time::Instant> = None;
            for (&key, &entry) in &guard.pending {
                if entry.deadline <= now {
                    due.push((key, entry));
                } else {
                    earliest = Some(match earliest {
                        Some(current) => current.min(entry.deadline),
                        None => entry.deadline,
                    });
                }
            }
            if !due.is_empty() {
                for &(key, _) in &due {
                    guard.pending.remove(&key);
                    guard.in_flight.insert(key);
                }
                Ok(due)
            } else if let Some(deadline) = earliest {
                Err(deadline)
            } else {
                guard.worker_active = false;
                return;
            }
        };

        match next {
            Ok(due) => {
                for ((sandbox_id, command_id), entry) in due {
                    let in_flight = InFlightTimeoutGuard {
                        state: state.clone(),
                        key: (sandbox_id, command_id),
                    };
                    let task_state = state.clone();
                    tokio::spawn(async move {
                        let _in_flight = in_flight;
                        let _ =
                            terminate_timed_out_sdk_command(&task_state, entry.pinned, command_id)
                                .await;
                    });
                }
            }
            Err(deadline) => {
                tokio::select! {
                    () = state.shutdown_token.cancelled() => {
                        let mut guard = state
                            .sdk_timeouts
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.pending.clear();
                        guard.worker_active = false;
                        return;
                    }
                    () = tokio::time::sleep_until(deadline) => {}
                    () = state.sdk_timeouts.notify.notified() => {}
                }
            }
        }
    }
}

pub(super) fn sdk_command_wait_duration(explicit_timeout_ms: Option<u64>) -> Duration {
    explicit_timeout_ms
        .map_or(COMMAND_READBACK_DEFAULT_TIMEOUT, |timeout_ms| {
            Duration::from_millis(timeout_ms).saturating_add(SDK_COMMAND_WAIT_GRACE)
        })
        .min(SDK_COMMAND_WAIT_CEILING)
}

pub(super) fn validate_sdk_command_timeout(timeout_ms: u64) -> Result<(), SandboxError> {
    if timeout_ms == 0 || timeout_ms > MAX_SANDBOX_TIMEOUT_MS {
        return Err(SandboxError::invalid_request(format!(
            "timeout must be between 1 and {MAX_SANDBOX_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

pub(super) async fn signal_sdk_command(
    state: &DaemonState,
    pinned: PinnedSession,
    command_id: CommandId,
    signal: i32,
) -> Result<CommandInfo, DaemonError> {
    observe_sdk_provider_result(
        "cancel command",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            state,
            "cancel command",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .signal_command(pinned.sandbox_id, command_id, signal)
                    .await
            },
        )
        .await,
    )
}

async fn terminate_timed_out_sdk_command(
    state: &DaemonState,
    pinned: PinnedSession,
    command_id: CommandId,
) -> Result<CommandInfo, DaemonError> {
    let current = observe_sdk_provider_result(
        "get_command",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            state,
            "get command",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .get_command(pinned.sandbox_id, command_id, CommandWait::default())
                    .await
            },
        )
        .await,
    )?;
    if current.exit_code.is_some() {
        return Ok(current);
    }

    state
        .sdk_timeouts
        .mark_timed_out(pinned.sandbox_id, command_id);
    let term_started = tokio::time::Instant::now();
    let signaled = signal_sdk_command(state, pinned, command_id, 15).await?;
    let mut finished = if signaled.exit_code.is_some() {
        signaled
    } else {
        let remaining_grace = SDK_COMMAND_TIMEOUT_TERM_GRACE.saturating_sub(term_started.elapsed());
        let after_grace = if remaining_grace.is_zero() {
            Err(DaemonError::Sandbox(SandboxError::timeout("term grace")))
        } else {
            wait_for_sdk_command(state, pinned, command_id, remaining_grace).await
        };
        match after_grace {
            Ok(finished) => finished,
            Err(DaemonError::Sandbox(error)) if error.code() == SandboxErrorCode::Timeout => {
                let killed = signal_sdk_command(state, pinned, command_id, 9).await?;
                if killed.exit_code.is_some() {
                    killed
                } else {
                    wait_for_sdk_command(state, pinned, command_id, SDK_COMMAND_TIMEOUT_KILL_WAIT)
                        .await?
                }
            }
            Err(error) => return Err(error),
        }
    };
    finished.exit_code = Some(SDK_COMMAND_TIMEOUT_EXIT_CODE);
    Ok(finished)
}

pub(super) async fn wait_for_sdk_command(
    state: &DaemonState,
    pinned: PinnedSession,
    command_id: CommandId,
    wait: Duration,
) -> Result<CommandInfo, DaemonError> {
    let deadline = tokio::time::Instant::now() + wait;
    let result =
        poll_command_until_terminal(pinned.sandbox_id, command_id, deadline, |command_wait| {
            state.run_admitted_provider_operation("get command", move |provider| async move {
                pinned.ensure_active(provider.as_ref()).await?;
                provider
                    .get_command(pinned.sandbox_id, command_id, command_wait)
                    .await
            })
        })
        .await;
    observe_sdk_provider_result("wait_for_command", pinned.sandbox_id, result)
}
