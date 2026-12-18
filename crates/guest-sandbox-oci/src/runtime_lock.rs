//! Pinned runtime artifact lockfile schema (v2) and verification helpers.

use crate::error::{OciError, OciResult};
use crate::reference::ImageReference;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default embedded runtime lockfile pinned to exact verified artifact hashes.
pub const EMBEDDED_RUNTIME_LOCK_JSON: &str = include_str!("../../../runtime-lock.json");

/// Parsed runtime artifact source from `runtime-lock.json`.
///
/// Supports both direct HTTPS release base URLs (for example GitHub Releases
/// `https://github.com/vercel-labs/guest-sandbox/releases/download/<tag>`, where
/// every downloaded file is verified against its pinned SHA-256 and byte size in
/// the lockfile) and digest-pinned OCI Distribution v2 references
/// (`ghcr.io/.../artifact@sha256:...`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArtifactReference {
    /// Base HTTPS release URL; individual asset URLs are formed as `<base>/<file>`.
    HttpsBaseUrl(Url),
    /// Digest-pinned OCI Distribution v2 reference (`...@sha256:...`).
    OciDigest(ImageReference),
}

impl ArtifactReference {
    /// Parse a pinned runtime artifact reference from `runtime-lock.json`.
    pub fn parse(raw: &str) -> OciResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed != raw
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(OciError::InvalidReference(format!(
                "invalid runtime artifact reference {raw:?}"
            )));
        }

        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            if let Some((_, rest)) = trimmed.split_once("://") {
                if let Some((_, raw_path)) = rest.split_once('/') {
                    if raw_path.split('/').any(|seg| seg == "." || seg == "..") {
                        return Err(OciError::InvalidReference(format!(
                            "release URL {raw:?} must not contain relative path segments"
                        )));
                    }
                }
            }
            let url = Url::parse(trimmed).map_err(|err| {
                OciError::InvalidReference(format!("invalid release URL {raw:?}: {err}"))
            })?;
            if url.scheme() == "http" && !is_localhost_url(&url) {
                return Err(OciError::InvalidReference(format!(
                    "release URL {raw:?} must use https://"
                )));
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err(OciError::InvalidReference(format!(
                    "release URL {raw:?} must not contain credentials"
                )));
            }
            if url.query().is_some() || url.fragment().is_some() {
                return Err(OciError::InvalidReference(format!(
                    "release URL {raw:?} must not contain query parameters or fragments"
                )));
            }
            if url.host_str().is_none_or(str::is_empty) {
                return Err(OciError::InvalidReference(format!(
                    "release URL {raw:?} is missing a host"
                )));
            }
            let Some(segments) = url.path_segments() else {
                return Err(OciError::InvalidReference(format!(
                    "release URL {raw:?} cannot be a base URL"
                )));
            };
            let mut non_empty = 0usize;
            for seg in segments {
                if seg == "." || seg == ".." {
                    return Err(OciError::InvalidReference(format!(
                        "release URL {raw:?} must not contain relative path segments"
                    )));
                }
                if !seg.is_empty() {
                    non_empty += 1;
                }
            }
            if non_empty == 0 {
                return Err(OciError::InvalidReference(format!(
                    "release URL {raw:?} must include a release path"
                )));
            }
            return Ok(Self::HttpsBaseUrl(url));
        }

        let parsed = ImageReference::parse(trimmed)?;
        if !parsed.is_digest_pinned() {
            return Err(OciError::InvalidManifest(format!(
                "runtime lock reference {raw:?} must be an HTTPS release URL or pinned with @sha256:..."
            )));
        }
        Ok(Self::OciDigest(parsed))
    }

    /// Construct the direct asset URL `<base>/<file>` for an HTTPS release reference.
    pub fn asset_url_for_base(base: &Url, file: &str) -> OciResult<Url> {
        validate_artifact_filename("artifact.file", file)?;
        let mut url = base.clone();
        {
            let mut segs = url.path_segments_mut().map_err(|()| {
                OciError::InvalidReference(format!("release URL {base} cannot be a base URL"))
            })?;
            segs.pop_if_empty();
            segs.push(file);
        }
        Ok(url)
    }
}

fn is_localhost_url(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1"
}

/// Supported `runtime-lock.json` schema version.
pub const RUNTIME_LOCK_SCHEMA_VERSION: u32 = 2;

/// Map the current host CPU architecture to its `runtime-lock.json` arch key
/// (`"arm64"` or `"x86_64"`).
pub fn current_host_arch() -> OciResult<&'static str> {
    host_arch_for(std::env::consts::ARCH)
}

/// Map the current host OS and CPU architecture to its `runtime-lock.json` target key
/// (`"darwin-arm64"`, `"linux-x86_64"`, `"linux-arm64"`, `"windows-x86_64"`, or `"windows-arm64"`).
pub fn current_host_target() -> OciResult<&'static str> {
    host_target_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub(crate) fn host_arch_for(rust_arch: &str) -> OciResult<&'static str> {
    match rust_arch {
        "aarch64" | "arm64" => Ok("arm64"),
        "x86_64" | "amd64" => Ok("x86_64"),
        other => Err(OciError::PlatformNotFound {
            reference: "runtime-lock.json".to_string(),
            detail: format!("unsupported host CPU architecture {other:?}"),
        }),
    }
}

pub(crate) fn host_target_for(rust_os: &str, rust_arch: &str) -> OciResult<&'static str> {
    match (rust_os, rust_arch) {
        ("macos" | "darwin", "aarch64" | "arm64") => Ok("darwin-arm64"),
        ("linux", "x86_64" | "amd64") => Ok("linux-x86_64"),
        ("linux", "aarch64" | "arm64") => Ok("linux-arm64"),
        ("windows", "x86_64" | "amd64") => Ok("windows-x86_64"),
        ("windows", "aarch64" | "arm64") => Ok("windows-arm64"),
        (os, arch) => Err(OciError::PlatformNotFound {
            reference: "runtime-lock.json".to_string(),
            detail: format!("unsupported host target {os}-{arch}"),
        }),
    }
}

/// Top-level `runtime-lock.json` (schema v2) pinning digest-addressed GHCR runtime artifacts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeLock {
    /// Lock schema version (currently `2`).
    pub schema_version: u32,
    /// Pinned Kata kernel + initrd OCI artifact keyed by guest architecture.
    pub kernel: KernelLockEntry,
    /// Pinned hypervisor runner OCI artifacts (`vz` on macOS, `firecracker` on Linux,
    /// `openvmm` on Windows).
    pub runners: RunnersLockEntry,
    /// Pinned prebuilt default pure-ext4 rootfs image (`node24`) keyed by guest architecture.
    pub default_image: DefaultImageLockEntry,
}

/// Pinned kernel and initramfs OCI artifact descriptor across guest architectures.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelLockEntry {
    /// Exact `ghcr.io/.../kernel@sha256:...` digest reference.
    pub reference: String,
    /// Upstream-derived build key from `kernel-ghcr.yml`.
    pub build_key: String,
    /// Per-architecture kernel and initrd layers (`arm64`, `x86_64`).
    pub arches: BTreeMap<String, KernelArchArtifacts>,
}

/// Kernel and initramfs layer metadata for a single guest architecture.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelArchArtifacts {
    /// Layer metadata for `vmlinux-<arch>.zst`.
    pub vmlinux_zst: CompressedKernelArtifact,
    /// Layer metadata for `initrd-<arch>.cpio.gz`.
    pub initrd_gz: PlainArtifact,
}

/// Compressed kernel artifact entry (`vmlinux-<arch>.zst` -> `vmlinux-<arch>`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompressedKernelArtifact {
    /// ORAS layer filename (`vmlinux-arm64.zst`, `vmlinux-x86_64.zst`).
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

/// Pinned hypervisor runners grouped by provider (`vz` on macOS, `firecracker` on Linux,
/// `openvmm` on Windows).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunnersLockEntry {
    /// Pinned `guest-sandbox-vz` Swift runner OCI artifact (macOS).
    pub vz: RunnerLockEntry,
    /// Optional pinned upstream Firecracker static VMM OCI artifact (Linux).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker: Option<FirecrackerRunnerLockEntry>,
    /// Optional pinned `OpenVMM` native WHP VMM OCI artifact (Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvmm: Option<OpenvmmRunnerLockEntry>,
}

/// Pinned `guest-sandbox-vz` Swift runner artifact descriptor.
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

/// Pinned Firecracker static VMM binary artifact descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirecrackerRunnerLockEntry {
    /// Exact `ghcr.io/.../firecracker@sha256:...` digest reference.
    pub reference: String,
    /// Upstream Firecracker release tag (e.g. `v1.18.0`).
    pub version: String,
    /// Per-target static binaries (`linux-x86_64`, `linux-arm64`).
    pub binaries: BTreeMap<String, PlainArtifact>,
}

/// Pinned `OpenVMM` WHP VMM binary artifact descriptor (Windows).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenvmmRunnerLockEntry {
    /// Exact `ghcr.io/.../openvmm@sha256:...` digest reference.
    pub reference: String,
    /// Upstream `OpenVMM` release tag (e.g. `v0.6.0`).
    pub version: String,
    /// Deterministic build key from `openvmm-ghcr.yml`.
    pub build_key: String,
    /// Per-target zstd-compressed binaries (`windows-x86_64`).
    pub binaries: BTreeMap<String, CompressedBinaryArtifact>,
}

/// Compressed executable artifact entry (e.g. `openvmm-windows-x86_64.exe.zst` -> `openvmm.exe`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompressedBinaryArtifact {
    /// ORAS layer filename (`openvmm-windows-x86_64.exe.zst`).
    pub file: String,
    /// Compressed zstd layer blob SHA-256 (64 lowercase hex).
    pub compressed_sha256: String,
    /// Compressed zstd layer byte length.
    pub compressed_size: u64,
    /// Uncompressed binary SHA-256 (64 lowercase hex).
    pub uncompressed_sha256: String,
    /// Uncompressed binary byte length.
    pub uncompressed_size: u64,
}

/// Pinned prebuilt `node24` sparse ext4 rootfs artifact descriptor across guest architectures.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DefaultImageLockEntry {
    /// Runtime profile name (`node24`).
    pub runtime: String,
    /// Exact `ghcr.io/.../runtime-node24@sha256:...` digest reference.
    pub reference: String,
    /// Deterministic build key (`node24-...`).
    pub build_key: String,
    /// Per-architecture compressed ext4 disk layers (`arm64`, `x86_64`).
    pub arches: BTreeMap<String, DefaultImageArchArtifacts>,
}

/// Default rootfs image layer metadata for a single guest architecture.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DefaultImageArchArtifacts {
    /// Compressed ext4 zstd layer metadata (`node24-<arch>.ext4.zst`).
    pub disk_zst: CompressedExt4Artifact,
}

/// Compressed sparse ext4 rootfs entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompressedExt4Artifact {
    /// ORAS layer filename (`node24-arm64.ext4.zst`, `node24-x86_64.ext4.zst`).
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

    /// Resolve the pinned kernel and initrd metadata for `arch` (`"arm64"` or `"x86_64"`).
    pub fn kernel_for_arch(&self, arch: &str) -> OciResult<&KernelArchArtifacts> {
        self.kernel
            .arches
            .get(arch)
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: self.kernel.reference.clone(),
                detail: format!("missing pinned kernel artifacts for architecture {arch:?}"),
            })
    }

    /// Resolve the pinned default `node24` rootfs metadata for `arch` (`"arm64"` or `"x86_64"`).
    pub fn default_image_for_arch(&self, arch: &str) -> OciResult<&DefaultImageArchArtifacts> {
        self.default_image
            .arches
            .get(arch)
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: self.default_image.reference.clone(),
                detail: format!(
                    "missing pinned {} runtime image for architecture {arch:?}",
                    self.default_image.runtime
                ),
            })
    }

    /// Resolve the pinned `guest-sandbox-vz` runner binary for `target` (e.g. `"darwin-arm64"`).
    pub fn vz_binary_for_target(&self, target: &str) -> OciResult<&PlainArtifact> {
        self.runners
            .vz
            .binaries
            .get(target)
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: self.runners.vz.reference.clone(),
                detail: format!("missing vz-runner binary for target {target:?}"),
            })
    }

    /// Return the pinned Firecracker runner lock entry when configured.
    pub fn firecracker_runner(&self) -> OciResult<&FirecrackerRunnerLockEntry> {
        self.runners
            .firecracker
            .as_ref()
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: "runtime-lock.json".to_string(),
                detail: "firecracker runner is not yet pinned in runtime-lock.json".to_string(),
            })
    }

    /// Resolve the pinned Firecracker static binary for `target` (e.g. `"linux-x86_64"` or `"linux-arm64"`).
    pub fn firecracker_binary_for_target(&self, target: &str) -> OciResult<&PlainArtifact> {
        let fc = self.firecracker_runner()?;
        fc.binaries
            .get(target)
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: fc.reference.clone(),
                detail: format!("missing firecracker binary for target {target:?}"),
            })
    }

    /// Return the pinned `OpenVMM` runner lock entry when configured.
    pub fn openvmm_runner(&self) -> OciResult<&OpenvmmRunnerLockEntry> {
        self.runners
            .openvmm
            .as_ref()
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: "runtime-lock.json".to_string(),
                detail: "openvmm runner is not yet pinned in runtime-lock.json".to_string(),
            })
    }

    /// Resolve the pinned `OpenVMM` binary for `target` (e.g. `"windows-x86_64"`).
    pub fn openvmm_binary_for_target(&self, target: &str) -> OciResult<&CompressedBinaryArtifact> {
        let ov = self.openvmm_runner()?;
        ov.binaries
            .get(target)
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: ov.reference.clone(),
                detail: format!("missing openvmm binary for target {target:?}"),
            })
    }

    /// Validate schema version, digest references, and 64-hex hashes.
    pub fn validate(&self) -> OciResult<()> {
        if self.schema_version != RUNTIME_LOCK_SCHEMA_VERSION {
            return Err(OciError::InvalidManifest(format!(
                "unsupported runtime-lock schema_version {} (expected {RUNTIME_LOCK_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        validate_pinned_ref("kernel", &self.kernel.reference)?;
        validate_pinned_ref("runners.vz", &self.runners.vz.reference)?;
        validate_pinned_ref("default_image", &self.default_image.reference)?;

        if self.kernel.arches.is_empty() {
            return Err(OciError::InvalidManifest(
                "runtime lock kernel.arches must contain at least one architecture".to_string(),
            ));
        }
        for (arch, entry) in &self.kernel.arches {
            validate_artifact_filename(
                &format!("kernel.arches.{arch}.vmlinux_zst.file"),
                &entry.vmlinux_zst.file,
            )?;
            validate_hex64(
                &format!("kernel.arches.{arch}.vmlinux_zst.compressed_sha256"),
                &entry.vmlinux_zst.compressed_sha256,
            )?;
            validate_hex64(
                &format!("kernel.arches.{arch}.vmlinux_zst.uncompressed_sha256"),
                &entry.vmlinux_zst.uncompressed_sha256,
            )?;
            validate_artifact_filename(
                &format!("kernel.arches.{arch}.initrd_gz.file"),
                &entry.initrd_gz.file,
            )?;
            validate_hex64(
                &format!("kernel.arches.{arch}.initrd_gz.sha256"),
                &entry.initrd_gz.sha256,
            )?;
        }

        if self.default_image.arches.is_empty() {
            return Err(OciError::InvalidManifest(
                "runtime lock default_image.arches must contain at least one architecture"
                    .to_string(),
            ));
        }
        for (arch, entry) in &self.default_image.arches {
            validate_artifact_filename(
                &format!("default_image.arches.{arch}.disk_zst.file"),
                &entry.disk_zst.file,
            )?;
            validate_hex64(
                &format!("default_image.arches.{arch}.disk_zst.compressed_sha256"),
                &entry.disk_zst.compressed_sha256,
            )?;
            validate_hex64(
                &format!("default_image.arches.{arch}.disk_zst.expanded_sha256"),
                &entry.disk_zst.expanded_sha256,
            )?;
        }

        self.validate_runners()
    }

    fn validate_runners(&self) -> OciResult<()> {
        for (target, bin) in &self.runners.vz.binaries {
            validate_artifact_filename(&format!("runners.vz.binaries.{target}.file"), &bin.file)?;
            validate_hex64(&format!("runners.vz.binaries.{target}"), &bin.sha256)?;
        }

        if let Some(fc) = &self.runners.firecracker {
            validate_pinned_ref("runners.firecracker", &fc.reference)?;
            if fc.version.trim().is_empty() {
                return Err(OciError::InvalidManifest(
                    "runtime lock runners.firecracker.version must not be empty".to_string(),
                ));
            }
            for (target, bin) in &fc.binaries {
                validate_artifact_filename(
                    &format!("runners.firecracker.binaries.{target}.file"),
                    &bin.file,
                )?;
                validate_hex64(
                    &format!("runners.firecracker.binaries.{target}"),
                    &bin.sha256,
                )?;
            }
        }

        if let Some(ov) = &self.runners.openvmm {
            validate_pinned_ref("runners.openvmm", &ov.reference)?;
            if ov.version.trim().is_empty() {
                return Err(OciError::InvalidManifest(
                    "runtime lock runners.openvmm.version must not be empty".to_string(),
                ));
            }
            if ov.build_key.trim().is_empty() {
                return Err(OciError::InvalidManifest(
                    "runtime lock runners.openvmm.build_key must not be empty".to_string(),
                ));
            }
            for (target, bin) in &ov.binaries {
                validate_artifact_filename(
                    &format!("runners.openvmm.binaries.{target}.file"),
                    &bin.file,
                )?;
                validate_hex64(
                    &format!("runners.openvmm.binaries.{target}.compressed_sha256"),
                    &bin.compressed_sha256,
                )?;
                validate_hex64(
                    &format!("runners.openvmm.binaries.{target}.uncompressed_sha256"),
                    &bin.uncompressed_sha256,
                )?;
            }
        }
        Ok(())
    }
}

fn validate_pinned_ref(label: &str, raw: &str) -> OciResult<()> {
    ArtifactReference::parse(raw).map_err(|err| {
        OciError::InvalidManifest(format!("runtime lock entry {label} ({raw}): {err}"))
    })?;
    Ok(())
}

fn validate_artifact_filename(label: &str, file: &str) -> OciResult<()> {
    let valid_chars = file
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
    if file.is_empty()
        || file.starts_with('.')
        || file == "."
        || file == ".."
        || file.contains("..")
        || !valid_chars
    {
        return Err(OciError::InvalidManifest(format!(
            "runtime lock filename {label} ({file:?}) must be a single safe filename"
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
    fn embedded_runtime_lock_is_valid_v2_and_non_placeholder() {
        let lock = RuntimeLock::embedded().expect("embedded runtime-lock.json must parse");
        assert_eq!(lock.schema_version, 2);
        let zero = "0".repeat(64);
        let arm_kernel = lock.kernel_for_arch("arm64").expect("arm64 kernel pinned");
        let arm_img = lock
            .default_image_for_arch("arm64")
            .expect("arm64 node24 image pinned");
        let vz_bin = lock
            .vz_binary_for_target("darwin-arm64")
            .expect("darwin-arm64 vz-runner pinned");
        let openvmm_runner = lock.openvmm_runner().expect("openvmm runner pinned");
        let openvmm_bin = lock
            .openvmm_binary_for_target("windows-x86_64")
            .expect("windows-x86_64 openvmm pinned");
        assert_ne!(arm_kernel.vmlinux_zst.compressed_sha256, zero);
        assert_ne!(arm_kernel.initrd_gz.sha256, zero);
        assert_ne!(arm_img.disk_zst.expanded_sha256, zero);
        assert_ne!(vz_bin.sha256, zero);
        assert_ne!(openvmm_bin.compressed_sha256, zero);
        assert_ne!(openvmm_bin.uncompressed_sha256, zero);
        assert!(!lock.kernel.reference.contains(&zero));
        assert!(!lock.runners.vz.reference.contains(&zero));
        assert!(!openvmm_runner.reference.contains(&zero));
        assert!(!lock.default_image.reference.contains(&zero));
        assert!(matches!(
            lock.openvmm_binary_for_target("windows-arm64"),
            Err(OciError::PlatformNotFound { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_multiarch_v2_lock_with_firecracker_and_x86_64() {
        let hex_a = "a".repeat(64);
        let hex_b = "b".repeat(64);
        let hex_c = "c".repeat(64);
        let hex_d = "d".repeat(64);
        let json = serde_json::json!({
            "schema_version": 2,
            "kernel": {
                "reference": format!("ghcr.io/vercel-labs/guest-sandbox/kernel@sha256:{hex_a}"),
                "build_key": "kata-4.4.0-linux-6.18.62-test",
                "arches": {
                    "arm64": {
                        "vmlinux_zst": {
                            "file": "vmlinux-arm64.zst",
                            "compressed_sha256": hex_a,
                            "compressed_size": 100,
                            "uncompressed_sha256": hex_b,
                            "uncompressed_size": 200
                        },
                        "initrd_gz": {
                            "file": "initrd-arm64.cpio.gz",
                            "sha256": hex_c,
                            "size": 50
                        }
                    },
                    "x86_64": {
                        "vmlinux_zst": {
                            "file": "vmlinux-x86_64.zst",
                            "compressed_sha256": hex_b,
                            "compressed_size": 150,
                            "uncompressed_sha256": hex_c,
                            "uncompressed_size": 300
                        },
                        "initrd_gz": {
                            "file": "initrd-x86_64.cpio.gz",
                            "sha256": hex_d,
                            "size": 60
                        }
                    }
                }
            },
            "runners": {
                "vz": {
                    "reference": format!("ghcr.io/vercel-labs/guest-sandbox/vz-runner@sha256:{hex_b}"),
                    "protocol_version": 1,
                    "build_key": "vz-v1-test",
                    "signing": "ad-hoc",
                    "binaries": {
                        "darwin-arm64": {
                            "file": "guest-sandbox-vz-darwin-arm64",
                            "sha256": hex_a,
                            "size": 1000
                        }
                    }
                },
                "firecracker": {
                    "reference": format!("ghcr.io/vercel-labs/guest-sandbox/firecracker@sha256:{hex_c}"),
                    "version": "v1.18.0",
                    "binaries": {
                        "linux-x86_64": {
                            "file": "firecracker-linux-x86_64",
                            "sha256": hex_c,
                            "size": 4000
                        },
                        "linux-arm64": {
                            "file": "firecracker-linux-arm64",
                            "sha256": hex_d,
                            "size": 3900
                        }
                    }
                }
            },
            "default_image": {
                "runtime": "node24",
                "reference": format!("ghcr.io/vercel-labs/guest-sandbox/runtime-node24@sha256:{hex_d}"),
                "build_key": "node24-test",
                "arches": {
                    "arm64": {
                        "disk_zst": {
                            "file": "node24-arm64.ext4.zst",
                            "compressed_sha256": hex_a,
                            "compressed_size": 500,
                            "expanded_sha256": hex_b,
                            "expanded_size": 1024
                        }
                    },
                    "x86_64": {
                        "disk_zst": {
                            "file": "node24-x86_64.ext4.zst",
                            "compressed_sha256": hex_c,
                            "compressed_size": 520,
                            "expanded_sha256": hex_d,
                            "expanded_size": 1024
                        }
                    }
                }
            }
        });
        let lock = RuntimeLock::from_json_str(&json.to_string()).unwrap();
        assert_eq!(
            lock.kernel_for_arch("x86_64").unwrap().vmlinux_zst.file,
            "vmlinux-x86_64.zst"
        );
        assert_eq!(
            lock.default_image_for_arch("x86_64").unwrap().disk_zst.file,
            "node24-x86_64.ext4.zst"
        );
        assert_eq!(
            lock.firecracker_binary_for_target("linux-x86_64")
                .unwrap()
                .file,
            "firecracker-linux-x86_64"
        );
        assert_eq!(
            lock.firecracker_binary_for_target("linux-arm64")
                .unwrap()
                .file,
            "firecracker-linux-arm64"
        );
        assert!(matches!(
            lock.kernel_for_arch("riscv64"),
            Err(OciError::PlatformNotFound { .. })
        ));
    }

    #[test]
    fn host_arch_and_target_mapping_handles_supported_and_unsupported_platforms() {
        assert_eq!(host_arch_for("aarch64").unwrap(), "arm64");
        assert_eq!(host_arch_for("x86_64").unwrap(), "x86_64");
        assert!(host_arch_for("mips").is_err());

        assert_eq!(host_target_for("macos", "aarch64").unwrap(), "darwin-arm64");
        assert_eq!(host_target_for("linux", "x86_64").unwrap(), "linux-x86_64");
        assert_eq!(host_target_for("linux", "aarch64").unwrap(), "linux-arm64");
        assert_eq!(
            host_target_for("windows", "x86_64").unwrap(),
            "windows-x86_64"
        );
        assert_eq!(
            host_target_for("windows", "aarch64").unwrap(),
            "windows-arm64"
        );
        assert!(host_target_for("freebsd", "x86_64").is_err());
    }

    #[test]
    fn artifact_reference_parses_https_release_urls_and_rejects_unsafe_forms() {
        let parsed = ArtifactReference::parse(
            "https://github.com/vercel-labs/guest-sandbox/releases/download/runtime-kernel-test",
        )
        .expect("https release URL must parse");
        let ArtifactReference::HttpsBaseUrl(base) = parsed else {
            panic!("expected HttpsBaseUrl");
        };
        let asset = ArtifactReference::asset_url_for_base(&base, "vmlinux-arm64.zst").unwrap();
        assert_eq!(
            asset.as_str(),
            "https://github.com/vercel-labs/guest-sandbox/releases/download/runtime-kernel-test/vmlinux-arm64.zst"
        );

        let with_slash = ArtifactReference::parse(
            "https://github.com/vercel-labs/guest-sandbox/releases/download/runtime-kernel-test/",
        )
        .unwrap();
        let ArtifactReference::HttpsBaseUrl(base_slash) = with_slash else {
            panic!("expected HttpsBaseUrl");
        };
        assert_eq!(
            ArtifactReference::asset_url_for_base(&base_slash, "initrd-arm64.cpio.gz")
                .unwrap()
                .as_str(),
            "https://github.com/vercel-labs/guest-sandbox/releases/download/runtime-kernel-test/initrd-arm64.cpio.gz"
        );

        // Localhost HTTP allowed at parse time for tests; client enforces allow_insecure_localhost.
        assert!(matches!(
            ArtifactReference::parse("http://127.0.0.1:8080/releases/download/test"),
            Ok(ArtifactReference::HttpsBaseUrl(_))
        ));

        for invalid in [
            "http://github.com/vercel-labs/guest-sandbox/releases/download/tag",
            "https://user:pass@github.com/vercel-labs/guest-sandbox/releases/download/tag",
            "https://github.com/vercel-labs/guest-sandbox/releases/download/tag?foo=bar",
            "https://github.com/vercel-labs/guest-sandbox/releases/download/tag#frag",
            "https://github.com/",
            "https://github.com/vercel-labs/../etc",
            "ghcr.io/vercel-labs/guest-sandbox/kernel:latest",
            "",
        ] {
            assert!(
                ArtifactReference::parse(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }

        for bad_file in [
            "", ".", "..", "../evil", "dir/file", ".hidden", "a?b", "a b",
        ] {
            assert!(
                ArtifactReference::asset_url_for_base(&base, bad_file).is_err(),
                "expected filename {bad_file:?} to fail"
            );
        }
    }
}
