//! Pinned GHCR runtime artifact lockfile schema and verification helpers.

use crate::error::{OciError, OciResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default embedded runtime lockfile pinned to exact verified GHCR digests.
pub const EMBEDDED_RUNTIME_LOCK_JSON: &str = include_str!("../../../runtime-lock.json");

/// Top-level `runtime-lock.json` pinning digest-addressed GHCR runtime artifacts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeLock {
    /// Lock schema version (currently `1`).
    pub schema_version: u32,
    /// Pinned Kata kernel + initrd OCI artifact.
    pub kernel: KernelLockEntry,
    /// Pinned `local-sandbox-vz` Swift runner OCI artifact.
    pub vz_runner: RunnerLockEntry,
    /// Pinned prebuilt default pure-ext4 rootfs image (`node24`).
    pub default_image: DefaultImageLockEntry,
}

/// Pinned kernel and initramfs artifact descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelLockEntry {
    /// Exact `ghcr.io/.../kernel@sha256:...` digest reference.
    pub reference: String,
    /// Upstream-derived build key from `kernel-ghcr.yml`.
    pub build_key: String,
    /// Layer metadata for `vmlinux-arm64.zst`.
    pub vmlinux_zst: CompressedKernelArtifact,
    /// Layer metadata for `initrd-arm64.cpio.gz`.
    pub initrd_gz: PlainArtifact,
}

/// Compressed kernel artifact entry (`vmlinux-arm64.zst` -> `vmlinux-arm64`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompressedKernelArtifact {
    /// ORAS layer filename (`vmlinux-arm64.zst`).
    pub file: String,
    /// Layer blob SHA-256 (64 lowercase hex).
    pub compressed_sha256: String,
    /// Compressed byte length.
    pub compressed_size: u64,
    /// Uncompressed kernel SHA-256 (64 lowercase hex).
    pub uncompressed_sha256: String,
    /// Uncompressed kernel byte length.
    pub uncompressed_size: u64,
}

/// Plain (single-hash) ORAS layer artifact entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlainArtifact {
    /// ORAS layer filename.
    pub file: String,
    /// Blob SHA-256 (64 lowercase hex).
    pub sha256: String,
    /// Blob size in bytes.
    pub size: u64,
}

/// Pinned `local-sandbox-vz` Swift runner artifact descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunnerLockEntry {
    /// Exact `ghcr.io/.../vz-runner@sha256:...` digest reference.
    pub reference: String,
    /// Expected control protocol version (`1`).
    pub protocol_version: u16,
    /// Expected build key (`vz-v1-...`).
    pub build_key: String,
    /// Signing level (`ad-hoc` or `developer-id-notarized`).
    pub signing: String,
    /// Per-target runner binaries (`darwin-arm64`).
    pub binaries: BTreeMap<String, PlainArtifact>,
}

/// Pinned prebuilt `node24` sparse ext4 rootfs artifact descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DefaultImageLockEntry {
    /// Runtime profile name (`node24`).
    pub runtime: String,
    /// Exact `ghcr.io/.../runtime-node24@sha256:...` digest reference.
    pub reference: String,
    /// Deterministic build key (`node24-arm64-...`).
    pub build_key: String,
    /// Compressed ext4 zstd layer metadata (`node24-arm64.ext4.zst`).
    pub disk_zst: CompressedExt4Artifact,
}

/// Compressed sparse ext4 rootfs entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompressedExt4Artifact {
    /// ORAS layer filename (`node24-arm64.ext4.zst`).
    pub file: String,
    /// Compressed zstd SHA-256 (64 lowercase hex).
    pub compressed_sha256: String,
    /// Compressed zstd size in bytes.
    pub compressed_size: u64,
    /// Logical uncompressed ext4 SHA-256 (64 lowercase hex).
    pub expanded_sha256: String,
    /// Logical uncompressed ext4 size in bytes.
    pub expanded_size: u64,
}

impl RuntimeLock {
    /// Parse the compiled-in `runtime-lock.json` bundled with this binary.
    pub fn embedded() -> OciResult<Self> {
        Self::from_json_str(EMBEDDED_RUNTIME_LOCK_JSON)
    }

    /// Parse and validate a `runtime-lock.json` document.
    pub fn from_json_str(raw: &str) -> OciResult<Self> {
        let lock: Self = serde_json::from_str(raw)
            .map_err(|err| OciError::InvalidManifest(format!("parse runtime-lock.json: {err}")))?;
        lock.validate()?;
        Ok(lock)
    }

    /// Validate schema version, digest references, and 64-hex hashes.
    pub fn validate(&self) -> OciResult<()> {
        if self.schema_version != 1 {
            return Err(OciError::InvalidManifest(format!(
                "unsupported runtime-lock schema_version {}",
                self.schema_version
            )));
        }
        validate_pinned_ref("kernel", &self.kernel.reference)?;
        validate_pinned_ref("vz_runner", &self.vz_runner.reference)?;
        validate_pinned_ref("default_image", &self.default_image.reference)?;

        validate_hex64(
            "kernel.vmlinux_zst.compressed_sha256",
            &self.kernel.vmlinux_zst.compressed_sha256,
        )?;
        validate_hex64(
            "kernel.vmlinux_zst.uncompressed_sha256",
            &self.kernel.vmlinux_zst.uncompressed_sha256,
        )?;
        validate_hex64("kernel.initrd_gz.sha256", &self.kernel.initrd_gz.sha256)?;
        validate_hex64(
            "default_image.disk_zst.compressed_sha256",
            &self.default_image.disk_zst.compressed_sha256,
        )?;
        validate_hex64(
            "default_image.disk_zst.expanded_sha256",
            &self.default_image.disk_zst.expanded_sha256,
        )?;

        for (arch, bin) in &self.vz_runner.binaries {
            validate_hex64(&format!("vz_runner.binaries.{arch}"), &bin.sha256)?;
        }
        Ok(())
    }
}

fn validate_pinned_ref(label: &str, raw: &str) -> OciResult<()> {
    let parsed = crate::ImageReference::parse(raw)?;
    if !parsed.is_digest_pinned() {
        return Err(OciError::InvalidManifest(format!(
            "runtime lock entry {label} ({raw}) must be pinned with @sha256:..."
        )));
    }
    Ok(())
}

fn validate_hex64(label: &str, hex: &str) -> OciResult<()> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OciError::InvalidManifest(format!(
            "runtime lock hash {label} ({hex:?}) is not 64 hex chars"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_runtime_lock_is_valid_and_non_placeholder() {
        let lock = RuntimeLock::embedded().expect("embedded runtime-lock.json must parse");
        let zero = "0".repeat(64);
        assert_ne!(lock.kernel.vmlinux_zst.compressed_sha256, zero);
        assert_ne!(lock.kernel.initrd_gz.sha256, zero);
        assert_ne!(lock.default_image.disk_zst.expanded_sha256, zero);
        assert!(!lock.kernel.reference.contains(&zero));
        assert!(!lock.vz_runner.reference.contains(&zero));
        assert!(!lock.default_image.reference.contains(&zero));
    }
}
