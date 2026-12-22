//! Error types and stable SCB v0.1 error codes.

use std::fmt;

use http::StatusCode;
use serde::{Deserialize, Serialize};

/// Stable machine-readable error codes defined by SCB v0.1 §8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    /// Conflicting `inject` grants target overlapping `(host, port)` endpoints (`scb_grant_conflict`).
    #[serde(rename = "scb_grant_conflict")]
    GrantConflict,
    /// Grant payload failed schema, ABNF, or validation checks (`scb_invalid_grant`).
    #[serde(rename = "scb_invalid_grant")]
    InvalidGrant,
    /// Grant requires a capability not supported by this proxy (`scb_unsupported`).
    #[serde(rename = "scb_unsupported")]
    Unsupported,
    /// TLS SNI and HTTP `Host`/authority disagree (`scb_authority_mismatch`).
    #[serde(rename = "scb_authority_mismatch")]
    AuthorityMismatch,
    /// Placeholder was sent over plaintext HTTP (`scb_plaintext_refused`).
    #[serde(rename = "scb_plaintext_refused")]
    PlaintextRefused,
    /// Request target path failed RFC 3986 validation (`scb_malformed_path`).
    #[serde(rename = "scb_malformed_path")]
    MalformedPath,
    /// Duplicate credential slot header or query parameter (`scb_duplicate_slot`).
    #[serde(rename = "scb_duplicate_slot")]
    DuplicateSlot,
    /// Placeholder was used on wrong host, port, scheme, or placement (`scb_placeholder_misbound`).
    #[serde(rename = "scb_placeholder_misbound")]
    PlaceholderMisbound,
    /// Request path or method was denied by endpoint L7 rules (`scb_endpoint_denied`).
    #[serde(rename = "scb_endpoint_denied")]
    EndpointDenied,
    /// Matched grant is past its `expires_at` cutoff (`scb_grant_expired`).
    #[serde(rename = "scb_grant_expired")]
    GrantExpired,
    /// Matched placeholder belonged to a revoked grant (`scb_grant_revoked`).
    #[serde(rename = "scb_grant_revoked")]
    GrantRevoked,
    /// Upstream TCP/TLS connection or HTTP roundtrip failed (`scb_upstream_failed`).
    #[serde(rename = "scb_upstream_failed")]
    UpstreamFailed,
}

impl ErrorCode {
    /// Returns the wire string representation (`scb_*`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidGrant => "scb_invalid_grant",
            Self::GrantConflict => "scb_grant_conflict",
            Self::Unsupported => "scb_unsupported",
            Self::AuthorityMismatch => "scb_authority_mismatch",
            Self::PlaintextRefused => "scb_plaintext_refused",
            Self::MalformedPath => "scb_malformed_path",
            Self::DuplicateSlot => "scb_duplicate_slot",
            Self::PlaceholderMisbound => "scb_placeholder_misbound",
            Self::EndpointDenied => "scb_endpoint_denied",
            Self::GrantExpired => "scb_grant_expired",
            Self::GrantRevoked => "scb_grant_revoked",
            Self::UpstreamFailed => "scb_upstream_failed",
        }
    }

    /// Returns the HTTP status code used when this error terminates a proxied request.
    #[must_use]
    pub const fn http_status(self) -> StatusCode {
        match self {
            Self::InvalidGrant | Self::MalformedPath | Self::DuplicateSlot => {
                StatusCode::BAD_REQUEST
            }
            Self::GrantConflict => StatusCode::CONFLICT,
            Self::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Self::AuthorityMismatch
            | Self::PlaintextRefused
            | Self::PlaceholderMisbound
            | Self::EndpointDenied
            | Self::GrantExpired
            | Self::GrantRevoked => StatusCode::FORBIDDEN,
            Self::UpstreamFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// JSON-serializable HTTP error payload emitted by the proxy on rejection (SCB §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Machine-readable SCB error code (`"error": "scb_..."`).
    pub error: ErrorCode,
    /// Human-readable, secret-redacted diagnostic message.
    pub message: String,
    /// Missing capabilities when `error` is [`ErrorCode::Unsupported`].
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub missing_capabilities: Vec<String>,
}

/// Typed error returned by SCB admission, path normalization, evaluation, and proxy layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScbError {
    /// Stable SCB error code.
    pub code: ErrorCode,
    /// Diagnostic message (never containing resolved secret material).
    pub message: String,
    /// Missing capability identifiers (populated for [`ErrorCode::Unsupported`]).
    pub missing_capabilities: Vec<String>,
}

impl ScbError {
    /// Creates a new [`ScbError`] with the given code and message.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            missing_capabilities: Vec::new(),
        }
    }

    /// Creates an [`ErrorCode::Unsupported`] error listing all missing capabilities.
    #[must_use]
    pub fn unsupported(missing_capabilities: Vec<String>, message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Unsupported,
            message: message.into(),
            missing_capabilities,
        }
    }

    /// Converts this error into its wire [`ErrorBody`].
    #[must_use]
    pub fn to_body(&self) -> ErrorBody {
        ErrorBody {
            error: self.code,
            message: self.message.clone(),
            missing_capabilities: self.missing_capabilities.clone(),
        }
    }
}

impl fmt::Display for ScbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ScbError {}
