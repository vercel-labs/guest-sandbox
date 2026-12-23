//! Daemon-wide structural session fencing shared across SDK routes, SCB grants,
//! and interactive PTY sessions.

use crate::DaemonState;
use guest_sandbox_core::{
    parse_sandbox_uuid, ResolvedSession, SandboxError, SandboxId, SandboxInfo, SandboxProvider,
    SessionId,
};
use std::future::Future;
use tokio::sync::OwnedMutexGuard;

/// Resolve a sandbox name or UUID into its durable [`SandboxId`].
pub(crate) async fn resolve_sdk_sandbox_id(
    state: &DaemonState,
    name_or_id: &str,
) -> Result<SandboxId, SandboxError> {
    match parse_sandbox_uuid(name_or_id) {
        Some(sandbox_id) => Ok(sandbox_id),
        None => state.provider.resolve_sandbox_id(name_or_id).await,
    }
}

/// Resolve a raw `se_...` session identifier through the provider.
pub(crate) async fn resolve_sdk_session(
    state: &DaemonState,
    raw_session_id: &str,
) -> Result<ResolvedSession, SandboxError> {
    let session_id = raw_session_id
        .parse::<SessionId>()
        .map_err(|_| SandboxError::session_not_found(raw_session_id))?;
    state.provider.resolve_session(session_id).await
}

/// Active runtime session pinned to its owning sandbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PinnedSession {
    pub(crate) sandbox_id: SandboxId,
    pub(crate) session_id: SessionId,
}

impl PinnedSession {
    /// Resolve a `se_...` session reference and require that it is still the sandbox's
    /// current session (returning `410 sandbox_stopped` if retired).
    pub(crate) async fn resolve_active(
        state: &DaemonState,
        raw_session_id: &str,
    ) -> Result<Self, SandboxError> {
        match resolve_sdk_session(state, raw_session_id).await? {
            ResolvedSession::Current(sandbox) => Ok(Self {
                sandbox_id: sandbox.id,
                session_id: sandbox.current_session_id,
            }),
            ResolvedSession::Retired { sandbox, .. } => {
                Err(SandboxError::sandbox_stopped(sandbox.id))
            }
        }
    }

    /// Re-verify under the provider that this pinned session is still the sandbox's
    /// active session, returning the latest [`SandboxInfo`] or `410 sandbox_stopped`.
    pub(crate) async fn ensure_active(
        self,
        provider: &dyn SandboxProvider,
    ) -> Result<SandboxInfo, SandboxError> {
        match provider.resolve_session(self.session_id).await? {
            ResolvedSession::Current(sandbox) if sandbox.id == self.sandbox_id => Ok(sandbox),
            ResolvedSession::Current(_) | ResolvedSession::Retired { .. } => {
                Err(SandboxError::sandbox_stopped(self.sandbox_id))
            }
        }
    }
}

/// Target for local endpoints that accept either a strict `SessionId` or a legacy
/// sandbox name/UUID alias pointing at the sandbox's current session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionTarget {
    /// Targets whatever session is currently active for `sandbox_id`.
    CurrentByName(SandboxId),
    /// Strictly pinned to one session; fails with `410 sandbox_stopped` if retired.
    PinnedSession(PinnedSession),
}

impl SessionTarget {
    /// Resolve a strict `SessionId` reference into [`SessionTarget::PinnedSession`].
    pub(crate) async fn resolve_pinned(
        state: &DaemonState,
        raw_session_id: &str,
    ) -> Result<Self, SandboxError> {
        Ok(Self::PinnedSession(
            PinnedSession::resolve_active(state, raw_session_id).await?,
        ))
    }

    /// Resolve a `/v1/local/sandboxes/{id}/*` alias target.
    ///
    /// A `se_...` session ID resolves with strict pinning; a sandbox UUID or name
    /// resolves to [`SessionTarget::CurrentByName`].
    pub(crate) async fn resolve_alias(
        state: &DaemonState,
        raw_id: &str,
    ) -> Result<Self, SandboxError> {
        if raw_id.parse::<SessionId>().is_ok() {
            Self::resolve_pinned(state, raw_id).await
        } else {
            Ok(Self::CurrentByName(
                resolve_sdk_sandbox_id(state, raw_id).await?,
            ))
        }
    }

    #[must_use]
    pub(crate) const fn sandbox_id(self) -> SandboxId {
        match self {
            Self::CurrentByName(sandbox_id) => sandbox_id,
            Self::PinnedSession(pinned) => pinned.sandbox_id,
        }
    }

    #[must_use]
    pub(crate) const fn is_pinned(self) -> bool {
        matches!(self, Self::PinnedSession(_))
    }

    /// Verify that `sandbox` still satisfies this target's session fence and return the
    /// resolved [`PinnedSession`].
    pub(crate) fn verify_current(
        self,
        sandbox: &SandboxInfo,
    ) -> Result<PinnedSession, SandboxError> {
        match self {
            Self::CurrentByName(_) => Ok(PinnedSession {
                sandbox_id: sandbox.id,
                session_id: sandbox.current_session_id,
            }),
            Self::PinnedSession(pinned) => {
                if sandbox.id != pinned.sandbox_id
                    || sandbox.current_session_id != pinned.session_id
                {
                    return Err(SandboxError::sandbox_stopped(pinned.sandbox_id));
                }
                Ok(pinned)
            }
        }
    }
}

/// RAII guard holding a sandbox's lifecycle lock after proving its targeted session
/// is still active.
pub(crate) struct ActiveSessionGuard {
    _lifecycle: OwnedMutexGuard<()>,
    sandbox: SandboxInfo,
}

impl ActiveSessionGuard {
    /// Acquire the sandbox lifecycle lock and verify `pinned` is still active.
    pub(crate) async fn acquire_pinned(
        state: &DaemonState,
        pinned: PinnedSession,
    ) -> Result<Self, SandboxError> {
        let lifecycle = state.sandbox_lifecycle.lock(pinned.sandbox_id).await;
        let sandbox = pinned.ensure_active(state.provider.as_ref()).await?;
        Ok(Self {
            _lifecycle: lifecycle,
            sandbox,
        })
    }

    /// Wrap an already-held lifecycle lock after verifying `target` against `sandbox`.
    pub(crate) fn from_locked(
        lifecycle: OwnedMutexGuard<()>,
        target: SessionTarget,
        sandbox: SandboxInfo,
    ) -> Result<Self, SandboxError> {
        target.verify_current(&sandbox)?;
        Ok(Self {
            _lifecycle: lifecycle,
            sandbox,
        })
    }

    #[must_use]
    pub(crate) const fn sandbox(&self) -> &SandboxInfo {
        &self.sandbox
    }

    #[must_use]
    pub(crate) const fn sandbox_id(&self) -> SandboxId {
        self.sandbox.id
    }

    #[must_use]
    pub(crate) const fn session_id(&self) -> SessionId {
        self.sandbox.current_session_id
    }
}

/// Run an admitted provider operation serialized under the sandbox lifecycle lock after
/// proving `pinned` is still the sandbox's active session.
pub(crate) async fn run_admitted_pinned_session_operation<T, F, Fut>(
    state: &DaemonState,
    operation: &'static str,
    pinned: PinnedSession,
    f: F,
) -> Result<T, SandboxError>
where
    F: FnOnce(DaemonState, SandboxInfo) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, SandboxError>> + Send,
    T: Send + 'static,
{
    let lifecycle_state = state.clone();
    state
        .run_admitted_provider_operation(operation, move |_provider| async move {
            let active = ActiveSessionGuard::acquire_pinned(&lifecycle_state, pinned).await?;
            let sandbox = active.sandbox().clone();
            let result = f(lifecycle_state.clone(), sandbox).await;
            drop(active);
            result
        })
        .await
}
