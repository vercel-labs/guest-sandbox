//! Typed errors for OCI Distribution v2 client and runtime artifact installation.

use thiserror::Error;

/// Convenience result alias for `local-sandbox-oci`.
pub type OciResult<T> = Result<T, OciError>;

/// Errors produced while parsing references, communicating with OCI registries,
/// verifying digests, or installing local runtime artifacts.
#[derive(Debug, Error)]
pub enum OciError {
    /// Image reference syntax or scheme is invalid.
    #[error("invalid OCI image reference: {0}")]
    InvalidReference(String),

    /// Requested image or manifest does not contain a compatible Linux platform.
    #[error("unsupported platform for {reference}: {detail}")]
    PlatformNotFound {
        /// Normalized OCI image reference.
        reference: String,
        /// Human-readable reason (including missing architecture or OS).
        detail: String,
    },

    /// Registry authentication or authorization failed (HTTP 401/403).
    #[error("registry authentication failed for {registry}: {detail}")]
    Unauthorized {
        /// Registry host.
        registry: String,
        /// Failure description without credentials.
        detail: String,
    },

    /// Requested repository, tag, manifest, or blob does not exist (HTTP 404).
    #[error("OCI artifact not found: {0}")]
    NotFound(String),

    /// Unexpected HTTP response status from registry or CDN mirror.
    #[error("registry HTTP {status} for {url}: {detail}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Request URL (without query/token parameters when sensitive).
        url: String,
        /// Short summary from response.
        detail: String,
    },

    /// Network transport, DNS resolution, TLS handshake, or request timeout failure.
    #[error("registry network error: {0}")]
    Network(String),

    /// Downloaded manifest or blob failed cryptographic digest or size verification.
    #[error("digest verification failed: {0}")]
    DigestMismatch(String),

    /// Downloaded or cached manifest JSON did not match expected schema.
    #[error("invalid OCI manifest or metadata: {0}")]
    InvalidManifest(String),

    /// Offline mode blocked a required registry fetch.
    #[error("offline mode prevented fetching {0}")]
    Offline(String),

    /// Operation was cancelled while waiting on lock or decompression.
    #[error("OCI operation cancelled")]
    Cancelled,

    /// Filesystem or decompression failure while staging artifacts.
    #[error("OCI cache I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl OciError {
    /// Return `true` when this error reflects transient offline/network unreachability
    /// (allowing cached mutable-tag fallback), as opposed to auth/not-found/validation errors.
    #[must_use]
    pub const fn is_offline_fallback_eligible(&self) -> bool {
        matches!(self, Self::Network(_) | Self::Offline(_))
    }
}
