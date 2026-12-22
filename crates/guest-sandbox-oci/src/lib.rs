//! Native Rust OCI Distribution v2 client, pinned runtime installer, and
//! architecture-aware OCI rootfs image cache.

pub mod auth;
pub mod client;
pub mod error;
pub mod image_cache;
pub mod reference;
pub mod runtime_install;
pub mod runtime_lock;
pub mod sparse;
pub mod unpack;

pub use auth::{
    parse_basic_challenge, parse_bearer_challenge, resolve_registry_credential, BearerChallenge,
    CredentialLookupOptions, RegistryCredential,
};
pub use client::{
    find_artifact_descriptor, Descriptor, FetchedManifest, ManifestHead, OciClient,
    OciClientConfig, OciImageIndex, OciImageManifest, OciRuntimeMetadata, PlatformArch,
    PlatformSpec, ResolvedImageManifest, DEFAULT_TOTAL_IMAGE_PULL_TIMEOUT,
};
pub use error::{OciError, OciResult};
pub use image_cache::{
    cancel_inflight_oci_pulls, is_default_image_alias, reset_inflight_oci_pull_cancellation,
    sanitize_working_dir, CachedImageEntry, CachedImageMetadata, OciImageResolver,
    RemovedImageReport,
};
pub use reference::{validate_sha256_digest, ImageReference};
pub use runtime_install::{
    ArtifactCacheState, RuntimeArtifactStatus, RuntimeComponent, RuntimeInstallPaths,
    RuntimeInstallReport, RuntimeInstaller,
};
pub use runtime_lock::{
    current_host_arch, current_host_target, ArtifactReference, CompressedBinaryArtifact,
    CompressedExt4Artifact, CompressedKernelArtifact, DefaultImageArchArtifacts,
    DefaultImageLockEntry, FirecrackerRunnerLockEntry, KernelArchArtifacts, KernelLockEntry,
    OpenvmmRunnerLockEntry, PlainArtifact, RunnerLockEntry, RunnersLockEntry, RuntimeLock,
    EMBEDDED_RUNTIME_LOCK_JSON, RUNTIME_LOCK_SCHEMA_VERSION,
};
pub use sparse::{
    atomic_write_bytes, decompress_zstd_verified, hex_digest, open_regular_nofollow,
    reject_if_symlink, sha256_bytes, sha256_file_hex, validate_ext4_magic,
};
pub use unpack::{
    compute_unpack_disk_size_mib, LayerCompression, OciImageConfig, OciLayerInput, UnpackOciReport,
    UnpackVmRequest, UnpackVmRunner, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL,
    DEFAULT_UNPACK_MEMORY_MIB, DEFAULT_UNPACK_TIMEOUT, DEFAULT_UNPACK_VCPUS,
    MAX_AUTO_UNPACK_DISK_SIZE_MIB,
};
