//! Typed network and policy errors and `SandboxError` conversions.

use guest_sandbox_core::SandboxError;
use thiserror::Error;

/// Crate-wide result alias.
pub type NetResult<T> = Result<T, NetError>;

/// Errors produced by policy validation, egress control, and the `smoltcp` stack.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum NetError {
    /// Policy authority was permanently revoked (`ErrAuthorityRevoked`).
    #[error("policy authority has been revoked")]
    AuthorityRevoked,

    /// Policy lease expired and renewal with the same revision was rejected (`ErrLeaseExpired`).
    #[error("expired policy requires a new revision")]
    LeaseExpired,

    /// Service authority was permanently revoked (`ErrServicesRevoked`).
    #[error("service authority has been revoked")]
    ServicesRevoked,

    /// Policy revision is older than or conflicts with the current policy.
    #[error("{0}")]
    RevisionConflict(String),

    /// Input failed policy, rule, subnet, or service validation.
    #[error("{0}")]
    InvalidInput(String),

    /// Requested operation or feature is unsupported on this target or configuration.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// Internal or I/O failure in the network backend.
    #[error("{0}")]
    Backend(String),
}

impl NetError {
    /// Converts this error into a [`SandboxError`] preserving error-isolation semantics:
    /// validation and lease/revision rejections become `InvalidRequest`, unsupported features
    /// become `Unsupported`, and authority-revoked or backend errors become `Provider`.
    #[must_use]
    pub fn into_sandbox_error(self) -> SandboxError {
        match self {
            Self::LeaseExpired => SandboxError::invalid_request(
                "network_apply_policy: expired lease requires a new revision",
            ),
            Self::InvalidInput(message) => SandboxError::invalid_request(message),
            Self::Unsupported(operation) => SandboxError::unsupported(operation),
            Self::AuthorityRevoked => SandboxError::provider("policy authority has been revoked"),
            Self::ServicesRevoked => SandboxError::provider("service authority has been revoked"),
            Self::RevisionConflict(message) | Self::Backend(message) => {
                SandboxError::provider(message)
            }
        }
    }
}

impl From<NetError> for SandboxError {
    fn from(value: NetError) -> Self {
        value.into_sandbox_error()
    }
}
