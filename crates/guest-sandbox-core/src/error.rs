//! Typed sandbox errors.

use crate::{CommandId, SandboxId, SnapshotId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable error code for clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxErrorCode {
    /// Requested sandbox does not exist.
    SandboxNotFound,
    /// Requested route does not exist within the sandbox.
    RouteNotFound,
    /// Requested command does not exist within the sandbox.
    CommandNotFound,
    /// Requested snapshot does not exist.
    SnapshotNotFound,
    /// No live sandbox has the requested name.
    SandboxNameNotFound,
    /// Requested runtime session does not exist.
    SessionNotFound,
    /// Requested file does not exist within the sandbox.
    FileNotFound,
    /// Requested file exceeds the maximum readable size.
    FileTooLarge,
    /// Sandbox is stopped and cannot execute live session operations.
    SandboxStopped,
    /// Operation is not supported by the active provider.
    Unsupported,
    /// Request failed validation.
    InvalidRequest,
    /// Request conflicts with existing state.
    Conflict,
    /// Operation exceeded its deadline.
    Timeout,
    /// Provider failed while executing the request.
    Provider,
}

/// Product-neutral local sandbox errors.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SandboxError {
    /// Requested sandbox does not exist.
    #[error("sandbox not found: {sandbox_id}")]
    SandboxNotFound {
        /// Missing sandbox identifier.
        sandbox_id: SandboxId,
    },
    /// Requested command does not exist within the sandbox.
    #[error("command not found: {command_id} in sandbox {sandbox_id}")]
    CommandNotFound {
        /// Sandbox identifier.
        sandbox_id: SandboxId,
        /// Missing command identifier.
        command_id: CommandId,
    },
    /// Requested snapshot does not exist.
    #[error("snapshot not found: {snapshot_id}")]
    SnapshotNotFound {
        /// Missing snapshot identifier.
        snapshot_id: SnapshotId,
    },
    /// No live sandbox has the requested name.
    #[error("sandbox name not found: {name}")]
    SandboxNameNotFound {
        /// Missing sandbox name.
        name: String,
    },
    /// Requested runtime session does not exist.
    #[error("session not found: {session_id}")]
    SessionNotFound {
        /// Missing or invalid session identifier.
        session_id: String,
    },
    /// Requested file does not exist within the sandbox.
    #[error("file not found: {path}")]
    FileNotFound {
        /// Missing sandbox-relative file path.
        path: String,
    },
    /// Requested file exceeds the maximum readable size.
    #[error("file too large: {path} exceeds {max_bytes} bytes")]
    FileTooLarge {
        /// Sandbox-relative file path.
        path: String,
        /// Maximum number of bytes that may be read.
        max_bytes: usize,
    },
    /// Sandbox is stopped and cannot execute live session operations.
    #[error("sandbox is stopped: {sandbox_id}")]
    SandboxStopped {
        /// Stopped sandbox identifier.
        sandbox_id: SandboxId,
    },
    /// Operation is not supported by the active provider.
    #[error("unsupported operation: {operation}")]
    Unsupported {
        /// Unsupported operation name.
        operation: String,
    },
    /// Request failed validation.
    #[error("invalid request: {message}")]
    InvalidRequest {
        /// Validation message.
        message: String,
    },
    /// Request conflicts with existing state.
    #[error("conflict: {message}")]
    Conflict {
        /// Conflict message.
        message: String,
    },
    /// Operation exceeded its deadline.
    #[error("timeout: {message}")]
    Timeout {
        /// Timeout message.
        message: String,
    },
    /// Provider failed while executing the request.
    #[error("provider error: {message}")]
    Provider {
        /// Provider error message.
        message: String,
    },
}

impl SandboxError {
    /// Return the stable error code for this error.
    #[must_use]
    pub const fn code(&self) -> SandboxErrorCode {
        match self {
            Self::SandboxNotFound { .. } => SandboxErrorCode::SandboxNotFound,
            Self::CommandNotFound { .. } => SandboxErrorCode::CommandNotFound,
            Self::SnapshotNotFound { .. } => SandboxErrorCode::SnapshotNotFound,
            Self::SandboxNameNotFound { .. } => SandboxErrorCode::SandboxNameNotFound,
            Self::SessionNotFound { .. } => SandboxErrorCode::SessionNotFound,
            Self::FileNotFound { .. } => SandboxErrorCode::FileNotFound,
            Self::FileTooLarge { .. } => SandboxErrorCode::FileTooLarge,
            Self::SandboxStopped { .. } => SandboxErrorCode::SandboxStopped,
            Self::Unsupported { .. } => SandboxErrorCode::Unsupported,
            Self::InvalidRequest { .. } => SandboxErrorCode::InvalidRequest,
            Self::Conflict { .. } => SandboxErrorCode::Conflict,
            Self::Timeout { .. } => SandboxErrorCode::Timeout,
            Self::Provider { .. } => SandboxErrorCode::Provider,
        }
    }

    /// Build a snapshot-not-found error.
    #[must_use]
    pub const fn snapshot_not_found(snapshot_id: SnapshotId) -> Self {
        Self::SnapshotNotFound { snapshot_id }
    }

    /// Build a sandbox-stopped error.
    #[must_use]
    pub const fn sandbox_stopped(sandbox_id: SandboxId) -> Self {
        Self::SandboxStopped { sandbox_id }
    }

    /// Build a sandbox-name-not-found error.
    #[must_use]
    pub fn sandbox_name_not_found(name: impl Into<String>) -> Self {
        Self::SandboxNameNotFound { name: name.into() }
    }

    /// Build a session-not-found error.
    #[must_use]
    pub fn session_not_found(session_id: impl Into<String>) -> Self {
        Self::SessionNotFound {
            session_id: session_id.into(),
        }
    }

    /// Build an unsupported-operation error.
    #[must_use]
    pub fn unsupported(operation: impl Into<String>) -> Self {
        Self::Unsupported {
            operation: operation.into(),
        }
    }

    /// Build an invalid-request error.
    #[must_use]
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::InvalidRequest {
            message: message.into(),
        }
    }

    /// Build a conflict error.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
        }
    }

    /// Build a deadline-exceeded error.
    #[must_use]
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::Timeout {
            message: message.into(),
        }
    }

    /// Build a provider error.
    #[must_use]
    pub fn provider(message: impl Into<String>) -> Self {
        Self::Provider {
            message: message.into(),
        }
    }
}

/// Result type for sandbox operations.
pub type SandboxResult<T> = Result<T, SandboxError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_errors_map_to_codes_and_messages() {
        let missing = SandboxError::FileNotFound {
            path: "a.txt".to_string(),
        };
        assert_eq!(missing.code(), SandboxErrorCode::FileNotFound);
        assert_eq!(missing.to_string(), "file not found: a.txt");

        let large = SandboxError::FileTooLarge {
            path: "big.bin".to_string(),
            max_bytes: 16,
        };
        assert_eq!(large.code(), SandboxErrorCode::FileTooLarge);
        assert_eq!(
            large.to_string(),
            "file too large: big.bin exceeds 16 bytes"
        );
    }
}
