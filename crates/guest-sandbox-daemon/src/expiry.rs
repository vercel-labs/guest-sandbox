//! Background TTL expiry schedulers (sandboxes and snapshots), orphan snapshot cleanup,
//! and bounded command-readback polling.

use crate::DaemonState;
use guest_sandbox_core::{
    CommandId, CommandInfo, CommandStatus, CommandWait, ListSnapshotsRequest, SandboxError,
    SandboxId, SandboxProvider, SandboxStatus, SnapshotId,
};
use std::{future::Future, sync::atomic::Ordering, time::Duration};

pub(crate) const COMMAND_READBACK_DEFAULT_TIMEOUT: Duration = Duration::from_mins(10);
const COMMAND_READBACK_SLICE: Duration = Duration::from_millis(250);
const COMMAND_READBACK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Scheduled within admitted create/resume operations so disconnecting a caller
/// after acceptance cannot abandon the sandbox deadline.
pub(crate) fn schedule_expiry(state: DaemonState, id: SandboxId, expires: Option<u64>) {
    if expires.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            if state.mutation_admission.closed.load(Ordering::SeqCst) {
                break;
            }
            let Ok(guest) = state.provider.get_sandbox(id).await else {
                break;
            };
            if guest.status == SandboxStatus::Failed {
                state.scb.teardown_sandbox(id).await;
                break;
            }
            if guest.status == SandboxStatus::Stopped {
                break;
            }
            let Some(expires) = guest.expires_at_unix_ms else {
                break;
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                });
            if expires > now {
                tokio::select! {
                    () = state.shutdown_token.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(expires - now)) => continue,
                }
            }
            match state.stop_sandbox(id).await {
                Ok(_)
                | Err(SandboxError::SandboxNotFound { .. } | SandboxError::Unsupported { .. }) => {
                    break
                }
                Err(SandboxError::Conflict { .. })
                    if state.mutation_admission.closed.load(Ordering::SeqCst) =>
                {
                    break;
                }
                Err(error) => {
                    tracing::error!(
                        %id,
                        %error,
                        "deadline stop failed; retaining cleanup ownership"
                    );
                    tokio::select! {
                        () = state.shutdown_token.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    });
}

pub(crate) async fn delete_sandbox_snapshots_with_provider(
    provider: &dyn SandboxProvider,
    sandbox_id: SandboxId,
) -> Result<(), SandboxError> {
    let mut cursor = None;
    let mut ids = Vec::new();
    loop {
        let page = match provider
            .list_snapshots(ListSnapshotsRequest {
                sandbox_id: Some(sandbox_id),
                cursor: cursor.clone(),
                ..ListSnapshotsRequest::default()
            })
            .await
        {
            Ok(page) => page,
            Err(SandboxError::Unsupported { .. }) => return Ok(()),
            Err(error) => return Err(error),
        };
        ids.extend(page.snapshots.into_iter().map(|snapshot| snapshot.id));
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => {
                cursor = Some(next);
            }
            _ => break,
        }
    }
    for snapshot_id in ids {
        match provider.delete_snapshot(snapshot_id).await {
            Ok(())
            | Err(SandboxError::SnapshotNotFound { .. } | SandboxError::Unsupported { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Scheduled within admitted snapshot creation and daemon recovery so expired
/// snapshots are reclaimed on disk even when no subsequent API calls arrive.
pub(crate) fn schedule_snapshot_expiry(
    state: DaemonState,
    snapshot_id: SnapshotId,
    expires: Option<u64>,
) {
    let Some(expires) = expires else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if state.mutation_admission.closed.load(Ordering::SeqCst) {
                break;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                });
            if expires > now {
                tokio::select! {
                    () = state.shutdown_token.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(expires - now)) => continue,
                }
            }
            match state
                .run_admitted_provider_operation("expire snapshot", move |provider| async move {
                    // Defer to the provider's own clock so reaping happens consistently
                    // across both production wall clocks and deterministic test clocks.
                    let _ = provider.get_snapshot(snapshot_id).await?;
                    Ok(())
                })
                .await
            {
                Ok(())
                | Err(SandboxError::SnapshotNotFound { .. } | SandboxError::Unsupported { .. }) => {
                    break
                }
                Err(SandboxError::Conflict { .. })
                    if state.mutation_admission.closed.load(Ordering::SeqCst) =>
                {
                    break;
                }
                Err(error) => {
                    tracing::error!(
                        %snapshot_id,
                        %error,
                        "snapshot expiry cleanup failed; retrying"
                    );
                    tokio::select! {
                        () = state.shutdown_token.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    });
}

pub(crate) async fn schedule_recovered_snapshot_expiries(state: &DaemonState) {
    let mut cursor = None;
    loop {
        let Ok(page) = state
            .provider
            .list_snapshots(ListSnapshotsRequest {
                cursor: cursor.clone(),
                ..ListSnapshotsRequest::default()
            })
            .await
        else {
            break;
        };
        for snapshot in page.snapshots {
            schedule_snapshot_expiry(state.clone(), snapshot.id, snapshot.expires_at_unix_ms);
        }
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
            _ => break,
        }
    }
}

/// Poll a command until it is terminal or the deadline expires.
pub(crate) async fn poll_command_until_terminal<Poll, PollFuture>(
    sandbox_id: SandboxId,
    command_id: CommandId,
    deadline: tokio::time::Instant,
    mut poll: Poll,
) -> Result<CommandInfo, SandboxError>
where
    Poll: FnMut(CommandWait) -> PollFuture,
    PollFuture: Future<Output = Result<CommandInfo, SandboxError>>,
{
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(command_wait_timeout(sandbox_id, command_id));
        }
        let provider_wait = remaining.min(COMMAND_READBACK_SLICE);
        let command_wait = CommandWait {
            wait: true,
            timeout_ms: Some(u64::try_from(provider_wait.as_millis()).unwrap_or(u64::MAX)),
        };
        let command = match tokio::time::timeout_at(deadline, poll(command_wait)).await {
            Ok(result) => result?,
            Err(_elapsed) => return Err(command_wait_timeout(sandbox_id, command_id)),
        };
        if !matches!(
            command.status,
            CommandStatus::Queued | CommandStatus::Running
        ) {
            return Ok(command);
        }
        tokio::time::sleep(COMMAND_READBACK_POLL_INTERVAL.min(remaining)).await;
    }
}

fn command_wait_timeout(sandbox_id: SandboxId, command_id: CommandId) -> SandboxError {
    SandboxError::timeout(format!(
        "command_wait_timeout: command {command_id} in sandbox {sandbox_id}"
    ))
}
