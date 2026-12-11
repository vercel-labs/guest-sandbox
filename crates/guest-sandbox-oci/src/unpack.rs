//! Hypervisor-agnostic OCI-to-ext4 microVM unpacker types and [`UnpackVmRunner`] trait.
//!
//! Each virtualization backend (`guest-sandbox-vz` on macOS using virtio-fs, and
//! `guest-sandbox-linux` on Linux using Firecracker + virtio-vsock) implements
//! [`UnpackVmRunner`] so [`crate::OciImageResolver`] can pull, cache, and unpack
//! OCI images without coupling to any single VMM.

use guest_sandbox_core::SandboxResult;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration};

/// Default sparse ext4 image size in mebibytes (30 GiB).
pub const DEFAULT_UNPACK_DISK_SIZE_MIB: u64 = 30_720;
/// Maximum sparse ext4 image size computed automatically from OCI layer sizes (128 GiB).
pub const MAX_AUTO_UNPACK_DISK_SIZE_MIB: u64 = 131_072;
/// Default ext4 volume label written by `mke2fs`.
pub const DEFAULT_UNPACK_LABEL: &str = "guest-sandbox";
/// Default timeout for an air-gapped OCI unpacker microVM run.
pub const DEFAULT_UNPACK_TIMEOUT: Duration = Duration::from_mins(2);
/// Default vCPU count for the unpacker microVM.
pub const DEFAULT_UNPACK_VCPUS: u16 = 2;
/// Default memory in MiB for the unpacker microVM.
pub const DEFAULT_UNPACK_MEMORY_MIB: u64 = 512;

/// Compute the sparse ext4 virtual disk size in mebibytes from the sum of
/// compressed OCI layer sizes (minimum 30 GiB, maximum 128 GiB).
#[must_use]
pub fn compute_unpack_disk_size_mib(total_compressed_layer_bytes: u64) -> u64 {
    total_compressed_layer_bytes
        .saturating_mul(6)
        .div_ceil(1024 * 1024)
        .saturating_add(4096)
        .clamp(DEFAULT_UNPACK_DISK_SIZE_MIB, MAX_AUTO_UNPACK_DISK_SIZE_MIB)
}

/// Compression codec for an OCI layer tarball (matches `guest-agent::unpacker::LayerCompression`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerCompression {
    /// Detect compression from file magic bytes (gzip/zstd), else uncompressed tar.
    #[default]
    Auto,
    /// Uncompressed tar stream.
    None,
    /// Gzip-compressed tar stream.
    Gzip,
    /// Zstd-compressed tar stream.
    Zstd,
}

/// One host OCI layer file to unpack into the ext4 image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OciLayerInput {
    /// Host path to the layer tarball.
    pub path: PathBuf,
    /// Compression codec (`LayerCompression::Auto` inspects magic bytes).
    pub compression: LayerCompression,
}

impl OciLayerInput {
    /// Construct a layer input using automatic compression detection.
    #[must_use]
    pub fn auto(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            compression: LayerCompression::Auto,
        }
    }
}

/// Optional OCI runtime defaults persisted to `/etc/guest-sandbox/oci-config.json`
/// inside the unpacked ext4 rootfs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciImageConfig {
    /// OCI `USER` specification (`user`, `uid`, `user:group`, `uid:gid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// OCI `WORKDIR` path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    /// OCI `ENV` entries formatted as `KEY=VALUE`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
}

/// Hypervisor-agnostic request to materialize ordered OCI tar layers into a pure ext4 disk image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnpackVmRequest {
    /// Ordered OCI layer tarballs (applied from base layer to top layer).
    pub layers: Vec<OciLayerInput>,
    /// Optional OCI image metadata persisted inside the rootfs.
    pub oci_config: Option<OciImageConfig>,
    /// Destination path for the materialized ext4 image (atomically renamed into place).
    pub output_disk: PathBuf,
    /// Virtual sparse size of the output ext4 disk in mebibytes.
    pub disk_size_mib: u64,
    /// Optional ext4 volume label (at most 16 safe ASCII chars).
    pub label: Option<String>,
    /// Virtual CPUs for the unpacker microVM.
    pub vcpus: u16,
    /// Guest RAM in MiB for the unpacker microVM.
    pub memory_mib: u64,
    /// Maximum wall-clock time allowed for the unpacker microVM to complete.
    pub timeout: Duration,
}

impl UnpackVmRequest {
    /// Create a request with sensible defaults for disk size, label, resources, and timeout.
    #[must_use]
    pub fn new(layers: Vec<OciLayerInput>, output_disk: PathBuf) -> Self {
        Self {
            layers,
            oci_config: None,
            output_disk,
            disk_size_mib: DEFAULT_UNPACK_DISK_SIZE_MIB,
            label: Some(DEFAULT_UNPACK_LABEL.to_string()),
            vcpus: DEFAULT_UNPACK_VCPUS,
            memory_mib: DEFAULT_UNPACK_MEMORY_MIB,
            timeout: DEFAULT_UNPACK_TIMEOUT,
        }
    }
}

/// Report returned after an air-gapped OCI-to-ext4 unpack succeeds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnpackOciReport {
    /// Path of the materialized ext4 image.
    pub output_disk: PathBuf,
    /// Apparent file size of the sparse ext4 image in bytes.
    pub disk_size_bytes: u64,
    /// Number of OCI layers applied.
    pub layers_applied: usize,
    /// Total tar entries extracted inside the guest.
    pub entries_extracted: u64,
    /// Number of PAX `SCHILY.xattr.*` attributes observed.
    pub xattrs_seen: u64,
    /// Total host wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
    /// OCI runtime config persisted into `/etc/guest-sandbox/oci-config.json`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciImageConfig>,
}

/// Hypervisor-specific air-gapped microVM runner that unpacks ordered OCI layers
/// into a pure ext4 filesystem image.
pub trait UnpackVmRunner: Send + Sync {
    /// Materialize `request.layers` into a pure ext4 disk image at `request.output_disk`.
    fn unpack(&self, request: UnpackVmRequest) -> SandboxResult<UnpackOciReport>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_unpack_disk_size_scales_and_clamps() {
        assert_eq!(compute_unpack_disk_size_mib(0), 30_720);
        assert_eq!(compute_unpack_disk_size_mib(100 * 1024 * 1024), 30_720);
        let ten_gib_compressed = 10_u64 * 1024 * 1024 * 1024;
        assert_eq!(compute_unpack_disk_size_mib(ten_gib_compressed), 65_536);
        assert_eq!(
            compute_unpack_disk_size_mib(u64::MAX),
            MAX_AUTO_UNPACK_DISK_SIZE_MIB
        );
    }
}
