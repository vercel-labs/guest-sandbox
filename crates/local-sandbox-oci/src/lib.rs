//! Native Rust OCI Distribution v2 client and pinned runtime installer.

pub mod auth;
pub mod client;
pub mod error;
pub mod reference;
pub mod runtime_install;
pub mod runtime_lock;
pub mod sparse;

pub use auth::{
    parse_bearer_challenge, resolve_registry_credential, BearerChallenge, CredentialLookupOptions,
    RegistryCredential,
};
pub use client::{
    find_artifact_descriptor, Descriptor, FetchedManifest, ManifestHead, OciClient,
    OciClientConfig, OciImageIndex, OciImageManifest, OciRuntimeMetadata, PlatformArch,
    PlatformSpec, ResolvedImageManifest,
};
pub use error::{OciError, OciResult};
pub use reference::{validate_sha256_digest, ImageReference};
pub use runtime_install::{
    ArtifactCacheState, RuntimeArtifactStatus, RuntimeComponent, RuntimeInstallPaths,
    RuntimeInstallReport, RuntimeInstaller,
};
pub use runtime_lock::{
    CompressedExt4Artifact, CompressedKernelArtifact, DefaultImageLockEntry, KernelLockEntry,
    PlainArtifact, RunnerLockEntry, RuntimeLock, EMBEDDED_RUNTIME_LOCK_JSON,
};
pub use sparse::{
    atomic_write_bytes, decompress_zstd_verified, hex_digest, open_regular_nofollow,
    reject_if_symlink, sha256_bytes, sha256_file_hex, validate_ext4_magic,
};
