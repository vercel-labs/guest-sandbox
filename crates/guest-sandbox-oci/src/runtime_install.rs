//! Pinned runtime artifact installer and local cache verifier.

use crate::{
    client::{find_artifact_descriptor, FetchedManifest, OciClient, OciClientConfig},
    error::{OciError, OciResult},
    reference::ImageReference,
    runtime_lock::{
        current_host_arch, current_host_target, ArtifactReference, CompressedBinaryArtifact,
        KernelArchArtifacts, PlainArtifact, RuntimeLock, RUNTIME_LOCK_SCHEMA_VERSION,
    },
    sparse::{
        atomic_write_bytes, decompress_zstd_verified_cancellable, open_regular_nofollow,
        reject_if_symlink, sha256_bytes, sha256_file_hex, validate_ext4_magic,
    },
};
use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const INSTALLED_LOCK_FILENAME: &str = ".installed-lock.json";
const PULL_LOCK_FILENAME: &str = ".pull.lock";
const VMLINUX_MEDIA_TYPE: &str = "application/vnd.vercel.guest-sandbox.kernel.image.v1+zstd";
const INITRD_MEDIA_TYPE: &str = "application/vnd.vercel.guest-sandbox.initrd.v1+gzip";
const VZ_RUNNER_MEDIA_TYPE: &str = "application/vnd.vercel.guest-sandbox.vz-runner.binary.v1";
const FIRECRACKER_MEDIA_TYPE: &str = "application/vnd.vercel.guest-sandbox.firecracker.binary.v1";
const OPENVMM_MEDIA_TYPE: &str = "application/vnd.vercel.guest-sandbox.openvmm.binary.v1+zstd";
const NODE24_DISK_MEDIA_TYPE: &str =
    "application/vnd.vercel.guest-sandbox.runtime-image.disk.v1+zstd";
const MAX_KERNEL_OR_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_COMPRESSED_ROOTFS_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Selectable runtime components managed by `runtime-lock.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeComponent {
    /// Guest Linux kernel (`vmlinux-<arch>`) and initramfs (`initrd-<arch>.cpio.gz`).
    Kernel,
    /// Native macOS `Virtualization.framework` Swift runner (`guest-sandbox-vz`).
    VzRunner,
    /// Upstream Linux KVM Firecracker static VMM binary (`firecracker`).
    Firecracker,
    /// Native Windows Hypervisor Platform `OpenVMM` binary (`openvmm.exe`).
    Openvmm,
    /// Default prebuilt `node24` 30 GiB sparse ext4 root filesystem (`default.ext4`).
    Node24,
}

impl RuntimeComponent {
    /// Default runtime components for the current host OS in installation order.
    #[cfg(target_os = "macos")]
    pub const ALL: &'static [Self] = &[Self::Kernel, Self::VzRunner, Self::Node24];

    /// Default runtime components for the current host OS in installation order.
    #[cfg(target_os = "linux")]
    pub const ALL: &'static [Self] = &[Self::Kernel, Self::Firecracker, Self::Node24];

    /// Default runtime components for the current host OS in installation order.
    #[cfg(target_os = "windows")]
    pub const ALL: &'static [Self] = &[Self::Kernel, Self::Openvmm, Self::Node24];

    /// Default runtime components for the current host OS in installation order.
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    pub const ALL: &'static [Self] = &[Self::Kernel, Self::Node24];

    /// Default runtime components for a given `runtime-lock.json` target key
    /// (`darwin-*` selects `VzRunner`; `linux-*` selects `Firecracker`; `windows-*`
    /// selects `Openvmm`).
    #[must_use]
    pub fn default_for_target(target: &str) -> &'static [Self] {
        if target.starts_with("darwin-") {
            &[Self::Kernel, Self::VzRunner, Self::Node24]
        } else if target.starts_with("linux-") {
            &[Self::Kernel, Self::Firecracker, Self::Node24]
        } else if target.starts_with("windows-") {
            &[Self::Kernel, Self::Openvmm, Self::Node24]
        } else {
            &[Self::Kernel, Self::Node24]
        }
    }

    /// Default runtime components for the current host OS.
    #[must_use]
    pub const fn default_for_host() -> &'static [Self] {
        Self::ALL
    }

    /// CLI/JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::VzRunner => "vz-runner",
            Self::Firecracker => "firecracker",
            Self::Openvmm => "openvmm",
            Self::Node24 => "node24",
        }
    }
}

/// Destination layout and policy flags for installing pinned runtime artifacts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeInstallPaths {
    /// Runtime binaries directory (e.g. `~/.cache/guest-sandbox/runtime`).
    pub runtime_dir: PathBuf,
    /// Images directory (e.g. `~/.cache/guest-sandbox/images`).
    pub images_dir: PathBuf,
    /// Filename of the default base disk image inside `images_dir` (e.g. `default.ext4`).
    pub default_image_filename: String,
}

impl RuntimeInstallPaths {
    /// Path to the host-architecture guest kernel (`vmlinux-arm64` or `vmlinux-x86_64`).
    #[must_use]
    pub fn kernel_path(&self) -> PathBuf {
        self.kernel_path_for_arch(default_arch_name())
    }

    /// Path to `vmlinux-<arch>`.
    #[must_use]
    pub fn kernel_path_for_arch(&self, arch: &str) -> PathBuf {
        self.runtime_dir.join(format!("vmlinux-{arch}"))
    }

    /// Path to the host-architecture guest initrd (`initrd-arm64.cpio.gz` or `initrd-x86_64.cpio.gz`).
    #[must_use]
    pub fn initrd_path(&self) -> PathBuf {
        self.initrd_path_for_arch(default_arch_name())
    }

    /// Path to `initrd-<arch>.cpio.gz`.
    #[must_use]
    pub fn initrd_path_for_arch(&self, arch: &str) -> PathBuf {
        self.runtime_dir.join(format!("initrd-{arch}.cpio.gz"))
    }

    /// Path to `guest-sandbox-vz`.
    #[must_use]
    pub fn vz_runner_path(&self) -> PathBuf {
        self.runtime_dir.join("guest-sandbox-vz")
    }

    /// Path to `firecracker`.
    #[must_use]
    pub fn firecracker_path(&self) -> PathBuf {
        self.runtime_dir.join("firecracker")
    }

    /// Path to the default pure-ext4 `node24` disk image.
    #[must_use]
    pub fn default_image_path(&self) -> PathBuf {
        self.images_dir.join(&self.default_image_filename)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct InstalledLockState {
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, InstalledArtifactReceipt>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct InstalledArtifactReceipt {
    reference: String,
    expected_sha256: String,
    expected_size: u64,
    mtime_nanos: u128,
}

/// Health state of one local pinned artifact relative to `runtime-lock.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCacheState {
    /// Present on disk and matches expected lock receipt/checksum.
    Verified,
    /// Present on disk, but from an older lock pin or corrupted contents.
    StaleOrModified,
    /// Absent from local cache.
    Missing,
}

/// Status report entry for a single runtime file.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeArtifactStatus {
    /// Component owning this file.
    pub component: RuntimeComponent,
    /// Local target file path.
    pub path: PathBuf,
    /// Expected pinned OCI digest reference.
    pub reference: String,
    /// Expected SHA-256 hex digest of the unpacked file on disk.
    pub expected_sha256: String,
    /// Expected file size in bytes.
    pub expected_size: u64,
    /// Cache state on disk.
    pub state: ArtifactCacheState,
}

/// Summary returned by [`RuntimeInstaller::ensure_components`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeInstallReport {
    /// Components newly pulled/refreshed during this call.
    pub pulled: Vec<RuntimeComponent>,
    /// Components already valid on disk.
    pub cached: Vec<RuntimeComponent>,
    /// Target path to `vmlinux-<arch>`.
    pub kernel_path: PathBuf,
    /// Immutable digest-keyed path to `vmlinux-<arch>`.
    pub immutable_kernel_path: PathBuf,
    /// Target path to `initrd-<arch>.cpio.gz`.
    pub initrd_path: PathBuf,
    /// Immutable digest-keyed path to `initrd-<arch>.cpio.gz`.
    pub immutable_initrd_path: PathBuf,
    /// Target path to `guest-sandbox-vz`.
    pub vz_runner_path: PathBuf,
    /// Immutable digest-keyed path to `guest-sandbox-vz` when pinned for this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable_vz_runner_path: Option<PathBuf>,
    /// Target path to `firecracker`.
    pub firecracker_path: PathBuf,
    /// Immutable digest-keyed path to `firecracker` when pinned for this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable_firecracker_path: Option<PathBuf>,
    /// Immutable digest-keyed path to `openvmm.exe` when pinned for this target.
    ///
    /// Windows intentionally omits a mutable `runtime_dir\openvmm.exe` alias so
    /// upgrades install side-by-side without contending with running VMM image locks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable_openvmm_path: Option<PathBuf>,
    /// Target path to `default.ext4`.
    pub default_image_path: PathBuf,
    /// Expected expanded SHA-256 hex digest of `default.ext4` from `runtime-lock.json`.
    pub default_image_expected_sha256: String,
}

struct StatusCheck {
    component: RuntimeComponent,
    path: PathBuf,
    reference: String,
    expected_sha256: String,
    expected_size: u64,
    is_ext4: bool,
    requires_executable: bool,
    key: String,
}

/// Installs and verifies runtime artifacts pinned in a [`RuntimeLock`].
#[derive(Debug)]
pub struct RuntimeInstaller {
    lock: RuntimeLock,
    paths: RuntimeInstallPaths,
    client_config: OciClientConfig,
    target_arch: String,
    target_platform: String,
}

impl RuntimeInstaller {
    /// Construct an installer backed by an explicit lockfile and target directories,
    /// targeting the current host OS and CPU architecture.
    #[must_use]
    pub fn new(
        lock: RuntimeLock,
        paths: RuntimeInstallPaths,
        client_config: OciClientConfig,
    ) -> Self {
        Self {
            lock,
            paths,
            client_config,
            target_arch: default_arch_name().to_string(),
            target_platform: default_target_name(),
        }
    }

    /// Construct an installer using the compiled-in `runtime-lock.json`.
    pub fn with_embedded_lock(
        paths: RuntimeInstallPaths,
        client_config: OciClientConfig,
    ) -> OciResult<Self> {
        Ok(Self::new(RuntimeLock::embedded()?, paths, client_config))
    }

    /// Override the target guest architecture (`"arm64"` or `"x86_64"`) and host platform
    /// (`"darwin-arm64"`, `"linux-x86_64"`, `"linux-arm64"`, `"windows-x86_64"`, or
    /// `"windows-arm64"`).
    #[must_use]
    pub fn with_target(
        mut self,
        arch: impl Into<String>,
        target_platform: impl Into<String>,
    ) -> Self {
        self.target_arch = arch.into();
        self.target_platform = target_platform.into();
        self
    }

    /// Return the default component set for this installer's target platform.
    #[must_use]
    pub fn default_components(&self) -> &'static [RuntimeComponent] {
        RuntimeComponent::default_for_target(&self.target_platform)
    }

    /// Inspect cache status for all locked components applicable to this host target
    /// without making network requests.
    pub fn status(&self) -> OciResult<Vec<RuntimeArtifactStatus>> {
        let receipt = read_installed_lock(&self.paths.runtime_dir);
        let kernel = self.lock.kernel_for_arch(&self.target_arch)?;
        let default_img = self.lock.default_image_for_arch(&self.target_arch)?;

        let mut checks = vec![
            StatusCheck {
                component: RuntimeComponent::Kernel,
                path: self.paths.kernel_path_for_arch(&self.target_arch),
                reference: self.lock.kernel.reference.clone(),
                expected_sha256: kernel.vmlinux_zst.uncompressed_sha256.clone(),
                expected_size: kernel.vmlinux_zst.uncompressed_size,
                is_ext4: false,
                requires_executable: false,
                key: format!("kernel.{}.vmlinux", self.target_arch),
            },
            StatusCheck {
                component: RuntimeComponent::Kernel,
                path: self.paths.initrd_path_for_arch(&self.target_arch),
                reference: self.lock.kernel.reference.clone(),
                expected_sha256: kernel.initrd_gz.sha256.clone(),
                expected_size: kernel.initrd_gz.size,
                is_ext4: false,
                requires_executable: false,
                key: format!("kernel.{}.initrd", self.target_arch),
            },
        ];

        if let Some(runner_check) = self.runner_status_check()? {
            checks.push(runner_check);
        }

        checks.push(StatusCheck {
            component: RuntimeComponent::Node24,
            path: self.paths.default_image_path(),
            reference: self.lock.default_image.reference.clone(),
            expected_sha256: default_img.disk_zst.expanded_sha256.clone(),
            expected_size: default_img.disk_zst.expanded_size,
            is_ext4: true,
            requires_executable: false,
            key: format!("default_image.{}", self.target_arch),
        });

        let mut statuses = Vec::with_capacity(checks.len());
        for check in checks {
            let state = classify_cached_artifact(
                &check.path,
                &check.reference,
                &check.expected_sha256,
                check.expected_size,
                check.is_ext4,
                check.requires_executable,
                receipt.entries.get(&check.key),
            );
            statuses.push(RuntimeArtifactStatus {
                component: check.component,
                path: check.path,
                reference: check.reference,
                expected_sha256: check.expected_sha256,
                expected_size: check.expected_size,
                state,
            });
        }
        Ok(statuses)
    }

    fn runner_status_check(&self) -> OciResult<Option<StatusCheck>> {
        if self.target_platform.starts_with("darwin-") {
            let runner_bin = self.selected_vz_runner_binary()?;
            return Ok(Some(StatusCheck {
                component: RuntimeComponent::VzRunner,
                path: self.paths.vz_runner_path(),
                reference: self.lock.runners.vz.reference.clone(),
                expected_sha256: runner_bin.sha256.clone(),
                expected_size: runner_bin.size,
                is_ext4: false,
                requires_executable: true,
                key: "vz_runner".to_string(),
            }));
        }
        if self.target_platform.starts_with("linux-") {
            if let Ok(fc_entry) = self.lock.firecracker_runner() {
                let fc_bin = self.selected_firecracker_binary()?;
                return Ok(Some(StatusCheck {
                    component: RuntimeComponent::Firecracker,
                    path: self.paths.firecracker_path(),
                    reference: fc_entry.reference.clone(),
                    expected_sha256: fc_bin.sha256.clone(),
                    expected_size: fc_bin.size,
                    is_ext4: false,
                    requires_executable: true,
                    key: "firecracker".to_string(),
                }));
            }
        } else if self.target_platform.starts_with("windows-") {
            let ov_entry = self.lock.openvmm_runner()?;
            let ov_bin = self.selected_openvmm_binary()?;
            return Ok(Some(StatusCheck {
                component: RuntimeComponent::Openvmm,
                path: self.immutable_binary_path(&ov_bin.uncompressed_sha256, "openvmm.exe"),
                reference: ov_entry.reference.clone(),
                expected_sha256: ov_bin.uncompressed_sha256.clone(),
                expected_size: ov_bin.uncompressed_size,
                is_ext4: false,
                requires_executable: false,
                key: "openvmm".to_string(),
            }));
        }
        Ok(None)
    }

    /// Ensure all requested `components` exist locally and match the pinned lockfile.
    ///
    /// When `offline` is `true`, no network requests are made and missing/stale components
    /// fail with [`OciError::Offline`].
    pub async fn ensure_components(
        &self,
        components: &[RuntimeComponent],
        offline: bool,
        force: bool,
        progress: Option<&(dyn Fn(&str) + Send + Sync)>,
    ) -> OciResult<RuntimeInstallReport> {
        fs::create_dir_all(&self.paths.runtime_dir)?;
        fs::create_dir_all(&self.paths.images_dir)?;
        reject_if_symlink(&self.paths.runtime_dir)?;
        reject_if_symlink(&self.paths.images_dir)?;

        let lock_file = open_pull_lock(&self.paths.runtime_dir)?;
        acquire_pull_lock_async(&lock_file).await?;
        let _lock_guard = PullLockGuard(lock_file);
        self.ensure_components_locked(components, offline, force, progress)
            .await
    }

    async fn ensure_components_locked(
        &self,
        components: &[RuntimeComponent],
        offline: bool,
        force: bool,
        progress: Option<&(dyn Fn(&str) + Send + Sync)>,
    ) -> OciResult<RuntimeInstallReport> {
        let mut receipt = read_installed_lock(&self.paths.runtime_dir);
        let mut needed = Vec::new();
        let mut cached = Vec::new();

        for &component in components {
            if !force
                && matches!(
                    component,
                    RuntimeComponent::Kernel
                        | RuntimeComponent::VzRunner
                        | RuntimeComponent::Firecracker
                )
            {
                self.mirror_verified_artifacts_if_needed(component, &receipt)?;
            }
            if !force && self.is_component_valid(component, &receipt)? {
                cached.push(component);
            } else {
                needed.push(component);
            }
        }

        if needed.is_empty() {
            return Ok(self.report(Vec::new(), cached));
        }

        if offline {
            let names: Vec<&str> = needed.iter().map(|c| c.as_str()).collect();
            return Err(OciError::Offline(format!(
                "missing or stale runtime artifacts ({}); run `guest-sandbox runtime pull` while online",
                names.join(", ")
            )));
        }

        let client = OciClient::new(self.client_config.clone())?;
        let mut pulled = Vec::new();
        for component in needed {
            if let Some(cb) = progress {
                cb(&format!(
                    "Pulling pinned {} runtime artifact",
                    component.as_str()
                ));
            }
            match component {
                RuntimeComponent::Kernel => {
                    self.install_kernel(&client, &mut receipt).await?;
                }
                RuntimeComponent::VzRunner => {
                    self.install_vz_runner(&client, &mut receipt).await?;
                }
                RuntimeComponent::Firecracker => {
                    self.install_firecracker(&client, &mut receipt).await?;
                }
                RuntimeComponent::Openvmm => {
                    self.install_openvmm(&client, &mut receipt).await?;
                }
                RuntimeComponent::Node24 => {
                    self.install_node24(&client, &mut receipt).await?;
                }
            }
            write_installed_lock(&self.paths.runtime_dir, &receipt)?;
            pulled.push(component);
        }

        Ok(self.report(pulled, cached))
    }

    fn report(
        &self,
        pulled: Vec<RuntimeComponent>,
        cached: Vec<RuntimeComponent>,
    ) -> RuntimeInstallReport {
        let kernel_path = self.paths.kernel_path_for_arch(&self.target_arch);
        let initrd_path = self.paths.initrd_path_for_arch(&self.target_arch);
        let (immutable_kernel_path, immutable_initrd_path) =
            if let Ok(kernel_arch) = self.lock.kernel_for_arch(&self.target_arch) {
                self.immutable_kernel_paths(kernel_arch)
            } else {
                (kernel_path.clone(), initrd_path.clone())
            };
        let immutable_vz_runner_path = self
            .selected_vz_runner_binary()
            .ok()
            .map(|bin| self.immutable_binary_path(&bin.sha256, "guest-sandbox-vz"));
        let immutable_firecracker_path = self
            .selected_firecracker_binary()
            .ok()
            .map(|bin| self.immutable_binary_path(&bin.sha256, "firecracker"));
        let immutable_openvmm_path = self
            .selected_openvmm_binary()
            .ok()
            .map(|bin| self.immutable_binary_path(&bin.uncompressed_sha256, "openvmm.exe"));
        let default_image_expected_sha256 = self
            .lock
            .default_image_for_arch(&self.target_arch)
            .map(|img| img.disk_zst.expanded_sha256.clone())
            .unwrap_or_default();

        RuntimeInstallReport {
            pulled,
            cached,
            kernel_path,
            immutable_kernel_path,
            initrd_path,
            immutable_initrd_path,
            vz_runner_path: self.paths.vz_runner_path(),
            immutable_vz_runner_path,
            firecracker_path: self.paths.firecracker_path(),
            immutable_firecracker_path,
            immutable_openvmm_path,
            default_image_path: self.paths.default_image_path(),
            default_image_expected_sha256,
        }
    }

    fn immutable_binary_path(&self, sha256: &str, filename: &str) -> PathBuf {
        self.paths
            .runtime_dir
            .join("by-sha256")
            .join(sha256.to_ascii_lowercase())
            .join(filename)
    }

    fn immutable_kernel_paths(&self, kernel_arch: &KernelArchArtifacts) -> (PathBuf, PathBuf) {
        let dir_key = if let Some((_, hex)) = self.lock.kernel.reference.split_once("@sha256:") {
            hex.to_ascii_lowercase()
        } else {
            // Hash both kernel and initrd content digests together so updating only the
            // initrd never collides with an earlier cached pair under by-sha256/.
            let combined = format!(
                "{}:{}",
                kernel_arch
                    .vmlinux_zst
                    .uncompressed_sha256
                    .to_ascii_lowercase(),
                kernel_arch.initrd_gz.sha256.to_ascii_lowercase(),
            );
            sha256_bytes(combined.as_bytes())
        };
        (
            self.immutable_binary_path(&dir_key, &format!("vmlinux-{}", self.target_arch)),
            self.immutable_binary_path(&dir_key, &format!("initrd-{}.cpio.gz", self.target_arch)),
        )
    }

    fn mirror_verified_artifacts_if_needed(
        &self,
        component: RuntimeComponent,
        receipt: &InstalledLockState,
    ) -> OciResult<()> {
        if component == RuntimeComponent::Kernel {
            let kernel_arch = self.lock.kernel_for_arch(&self.target_arch)?;
            let (immutable_kernel, immutable_initrd) = self.immutable_kernel_paths(kernel_arch);
            let vmlinux_key = format!("kernel.{}.vmlinux", self.target_arch);
            let initrd_key = format!("kernel.{}.initrd", self.target_arch);
            let pairs = [
                (
                    self.paths.kernel_path_for_arch(&self.target_arch),
                    immutable_kernel,
                    &kernel_arch.vmlinux_zst.uncompressed_sha256,
                    kernel_arch.vmlinux_zst.uncompressed_size,
                    vmlinux_key.as_str(),
                ),
                (
                    self.paths.initrd_path_for_arch(&self.target_arch),
                    immutable_initrd,
                    &kernel_arch.initrd_gz.sha256,
                    kernel_arch.initrd_gz.size,
                    initrd_key.as_str(),
                ),
            ];
            for (dest, immutable_dest, sha, size, key) in pairs {
                let dest_ok = classify_cached_artifact(
                    &dest,
                    &self.lock.kernel.reference,
                    sha,
                    size,
                    false,
                    false,
                    receipt.entries.get(key),
                ) == ArtifactCacheState::Verified;
                let immutable_ok = classify_cached_artifact(
                    &immutable_dest,
                    &self.lock.kernel.reference,
                    sha,
                    size,
                    false,
                    false,
                    None,
                ) == ArtifactCacheState::Verified;
                if dest_ok && !immutable_ok {
                    persist_file_atomic(&dest, &immutable_dest, 0o644)?;
                }
            }
            return Ok(());
        }
        let (dest, immutable_dest, reference, bin, receipt_key) = match component {
            RuntimeComponent::VzRunner => {
                let bin = self.selected_vz_runner_binary()?;
                (
                    self.paths.vz_runner_path(),
                    self.immutable_binary_path(&bin.sha256, "guest-sandbox-vz"),
                    &self.lock.runners.vz.reference,
                    bin,
                    "vz_runner",
                )
            }
            RuntimeComponent::Firecracker => {
                let fc = self.lock.firecracker_runner()?;
                let bin = self.selected_firecracker_binary()?;
                (
                    self.paths.firecracker_path(),
                    self.immutable_binary_path(&bin.sha256, "firecracker"),
                    &fc.reference,
                    bin,
                    "firecracker",
                )
            }
            _ => return Ok(()),
        };
        let dest_ok = classify_cached_artifact(
            &dest,
            reference,
            &bin.sha256,
            bin.size,
            false,
            true,
            receipt.entries.get(receipt_key),
        ) == ArtifactCacheState::Verified;
        let immutable_ok = classify_cached_artifact(
            &immutable_dest,
            reference,
            &bin.sha256,
            bin.size,
            false,
            true,
            None,
        ) == ArtifactCacheState::Verified;
        if dest_ok && !immutable_ok {
            persist_file_atomic(&dest, &immutable_dest, 0o755)?;
        }
        Ok(())
    }

    fn selected_vz_runner_binary(&self) -> OciResult<&PlainArtifact> {
        self.lock.vz_binary_for_target(&self.target_platform)
    }

    fn selected_firecracker_binary(&self) -> OciResult<&PlainArtifact> {
        self.lock
            .firecracker_binary_for_target(&self.target_platform)
    }

    fn selected_openvmm_binary(&self) -> OciResult<&CompressedBinaryArtifact> {
        self.lock.openvmm_binary_for_target(&self.target_platform)
    }

    fn is_executable_pair_valid(
        dest: &Path,
        immutable: &Path,
        reference: &str,
        bin: &PlainArtifact,
        receipt: Option<&InstalledArtifactReceipt>,
    ) -> bool {
        classify_cached_artifact(dest, reference, &bin.sha256, bin.size, false, true, receipt)
            == ArtifactCacheState::Verified
            && classify_cached_artifact(
                immutable,
                reference,
                &bin.sha256,
                bin.size,
                false,
                true,
                None,
            ) == ArtifactCacheState::Verified
    }

    fn is_component_valid(
        &self,
        component: RuntimeComponent,
        receipt: &InstalledLockState,
    ) -> OciResult<bool> {
        Ok(match component {
            RuntimeComponent::Kernel => {
                let kernel_arch = self.lock.kernel_for_arch(&self.target_arch)?;
                let (immutable_kernel, immutable_initrd) = self.immutable_kernel_paths(kernel_arch);
                let vmlinux_key = format!("kernel.{}.vmlinux", self.target_arch);
                let initrd_key = format!("kernel.{}.initrd", self.target_arch);
                classify_cached_artifact(
                    &self.paths.kernel_path_for_arch(&self.target_arch),
                    &self.lock.kernel.reference,
                    &kernel_arch.vmlinux_zst.uncompressed_sha256,
                    kernel_arch.vmlinux_zst.uncompressed_size,
                    false,
                    false,
                    receipt.entries.get(&vmlinux_key),
                ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &immutable_kernel,
                        &self.lock.kernel.reference,
                        &kernel_arch.vmlinux_zst.uncompressed_sha256,
                        kernel_arch.vmlinux_zst.uncompressed_size,
                        false,
                        false,
                        None,
                    ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &self.paths.initrd_path_for_arch(&self.target_arch),
                        &self.lock.kernel.reference,
                        &kernel_arch.initrd_gz.sha256,
                        kernel_arch.initrd_gz.size,
                        false,
                        false,
                        receipt.entries.get(&initrd_key),
                    ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &immutable_initrd,
                        &self.lock.kernel.reference,
                        &kernel_arch.initrd_gz.sha256,
                        kernel_arch.initrd_gz.size,
                        false,
                        false,
                        None,
                    ) == ArtifactCacheState::Verified
            }
            RuntimeComponent::VzRunner => {
                let bin = self.selected_vz_runner_binary()?;
                let immutable = self.immutable_binary_path(&bin.sha256, "guest-sandbox-vz");
                Self::is_executable_pair_valid(
                    &self.paths.vz_runner_path(),
                    &immutable,
                    &self.lock.runners.vz.reference,
                    bin,
                    receipt.entries.get("vz_runner"),
                )
            }
            RuntimeComponent::Firecracker => {
                let fc = self.lock.firecracker_runner()?;
                let bin = self.selected_firecracker_binary()?;
                let immutable = self.immutable_binary_path(&bin.sha256, "firecracker");
                Self::is_executable_pair_valid(
                    &self.paths.firecracker_path(),
                    &immutable,
                    &fc.reference,
                    bin,
                    receipt.entries.get("firecracker"),
                )
            }
            RuntimeComponent::Openvmm => {
                let ov = self.lock.openvmm_runner()?;
                let bin = self.selected_openvmm_binary()?;
                let immutable = self.immutable_binary_path(&bin.uncompressed_sha256, "openvmm.exe");
                classify_cached_artifact(
                    &immutable,
                    &ov.reference,
                    &bin.uncompressed_sha256,
                    bin.uncompressed_size,
                    false,
                    false,
                    receipt.entries.get("openvmm"),
                ) == ArtifactCacheState::Verified
            }
            RuntimeComponent::Node24 => {
                let default_img = self.lock.default_image_for_arch(&self.target_arch)?;
                let image_key = format!("default_image.{}", self.target_arch);
                classify_cached_artifact(
                    &self.paths.default_image_path(),
                    &self.lock.default_image.reference,
                    &default_img.disk_zst.expanded_sha256,
                    default_img.disk_zst.expanded_size,
                    true,
                    false,
                    receipt.entries.get(&image_key),
                ) == ArtifactCacheState::Verified
            }
        })
    }

    async fn install_kernel(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let kernel_arch = self.lock.kernel_for_arch(&self.target_arch)?;
        let staging = tempfile::Builder::new()
            .prefix(".tmp-kernel-")
            .tempdir_in(&self.paths.runtime_dir)?;
        let zst_path = staging.path().join(&kernel_arch.vmlinux_zst.file);
        let initrd_tmp = staging.path().join(&kernel_arch.initrd_gz.file);

        download_kernel_assets(
            client,
            &self.lock.kernel.reference,
            kernel_arch,
            &zst_path,
            &initrd_tmp,
        )
        .await?;

        let kernel_staged = staging.path().join(format!("vmlinux-{}", self.target_arch));
        decompress_zstd_blocking(
            zst_path,
            kernel_staged.clone(),
            kernel_arch.vmlinux_zst.compressed_sha256.clone(),
            kernel_arch.vmlinux_zst.uncompressed_size,
            kernel_arch.vmlinux_zst.uncompressed_sha256.clone(),
            false,
            0o644,
        )
        .await?;

        // Publish both files into an immutable digest-keyed pair before updating shared aliases
        // so concurrent pulls never expose a mismatched kernel/initrd pair.
        let (immutable_kernel_dest, immutable_initrd_dest) =
            self.immutable_kernel_paths(kernel_arch);
        persist_file_atomic(&kernel_staged, &immutable_kernel_dest, 0o644)?;
        persist_file_atomic(&initrd_tmp, &immutable_initrd_dest, 0o644)?;

        let kernel_dest = self.paths.kernel_path_for_arch(&self.target_arch);
        let initrd_dest = self.paths.initrd_path_for_arch(&self.target_arch);
        persist_file_atomic(&kernel_staged, &kernel_dest, 0o644)?;
        persist_file_atomic(&initrd_tmp, &initrd_dest, 0o644)?;

        receipt.schema_version = RUNTIME_LOCK_SCHEMA_VERSION;
        receipt.entries.insert(
            format!("kernel.{}.vmlinux", self.target_arch),
            record_receipt(
                &kernel_dest,
                &self.lock.kernel.reference,
                &kernel_arch.vmlinux_zst.uncompressed_sha256,
                kernel_arch.vmlinux_zst.uncompressed_size,
            )?,
        );
        receipt.entries.insert(
            format!("kernel.{}.initrd", self.target_arch),
            record_receipt(
                &initrd_dest,
                &self.lock.kernel.reference,
                &kernel_arch.initrd_gz.sha256,
                kernel_arch.initrd_gz.size,
            )?,
        );
        Ok(())
    }

    async fn install_vz_runner(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let bin = self.selected_vz_runner_binary()?.clone();
        let dest = self.paths.vz_runner_path();
        let immutable_dest = self.immutable_binary_path(&bin.sha256, "guest-sandbox-vz");
        self.install_single_executable(
            client,
            &self.lock.runners.vz.reference,
            &bin,
            VZ_RUNNER_MEDIA_TYPE,
            &dest,
            &immutable_dest,
        )
        .await?;
        receipt.schema_version = RUNTIME_LOCK_SCHEMA_VERSION;
        receipt.entries.insert(
            "vz_runner".to_string(),
            record_receipt(
                &dest,
                &self.lock.runners.vz.reference,
                &bin.sha256,
                bin.size,
            )?,
        );
        Ok(())
    }

    async fn install_firecracker(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let fc = self.lock.firecracker_runner()?;
        let bin = self.selected_firecracker_binary()?.clone();
        let dest = self.paths.firecracker_path();
        let immutable_dest = self.immutable_binary_path(&bin.sha256, "firecracker");
        self.install_single_executable(
            client,
            &fc.reference,
            &bin,
            FIRECRACKER_MEDIA_TYPE,
            &dest,
            &immutable_dest,
        )
        .await?;
        receipt.schema_version = RUNTIME_LOCK_SCHEMA_VERSION;
        receipt.entries.insert(
            "firecracker".to_string(),
            record_receipt(&dest, &fc.reference, &bin.sha256, bin.size)?,
        );
        Ok(())
    }

    async fn install_openvmm(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let ov = self.lock.openvmm_runner()?;
        let bin = self.selected_openvmm_binary()?.clone();
        let staging = tempfile::Builder::new()
            .prefix(".tmp-openvmm-")
            .tempdir_in(&self.paths.runtime_dir)?;
        let zst_path = staging.path().join(&bin.file);
        download_pinned_file(
            client,
            &ov.reference,
            &bin.file,
            OPENVMM_MEDIA_TYPE,
            &bin.compressed_sha256,
            bin.compressed_size,
            &zst_path,
            MAX_KERNEL_OR_BINARY_BYTES,
        )
        .await?;

        let immutable_dest = self.immutable_binary_path(&bin.uncompressed_sha256, "openvmm.exe");
        decompress_zstd_blocking(
            zst_path,
            immutable_dest.clone(),
            bin.compressed_sha256.clone(),
            bin.uncompressed_size,
            bin.uncompressed_sha256.clone(),
            false,
            0o755,
        )
        .await?;

        receipt.schema_version = RUNTIME_LOCK_SCHEMA_VERSION;
        receipt.entries.insert(
            "openvmm".to_string(),
            record_receipt(
                &immutable_dest,
                &ov.reference,
                &bin.uncompressed_sha256,
                bin.uncompressed_size,
            )?,
        );
        Ok(())
    }

    async fn install_single_executable(
        &self,
        client: &OciClient,
        reference: &str,
        artifact: &PlainArtifact,
        media_type: &str,
        dest: &Path,
        immutable_dest: &Path,
    ) -> OciResult<()> {
        let staging = tempfile::Builder::new()
            .prefix(".tmp-bin-")
            .tempdir_in(&self.paths.runtime_dir)?;
        let tmp = staging.path().join(&artifact.file);
        download_pinned_file(
            client,
            reference,
            &artifact.file,
            media_type,
            &artifact.sha256,
            artifact.size,
            &tmp,
            MAX_KERNEL_OR_BINARY_BYTES,
        )
        .await?;
        persist_file_atomic(&tmp, immutable_dest, 0o755)?;
        persist_file_atomic(&tmp, dest, 0o755)
    }

    async fn install_node24(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let disk = &self
            .lock
            .default_image_for_arch(&self.target_arch)?
            .disk_zst;
        let staging = tempfile::Builder::new()
            .prefix(".tmp-node24-")
            .tempdir_in(&self.paths.images_dir)?;
        let zst_path = staging.path().join(&disk.file);
        download_pinned_file(
            client,
            &self.lock.default_image.reference,
            &disk.file,
            NODE24_DISK_MEDIA_TYPE,
            &disk.compressed_sha256,
            disk.compressed_size,
            &zst_path,
            MAX_COMPRESSED_ROOTFS_BYTES,
        )
        .await?;

        let dest = self.paths.default_image_path();
        decompress_zstd_blocking(
            zst_path,
            dest.clone(),
            disk.compressed_sha256.clone(),
            disk.expanded_size,
            disk.expanded_sha256.clone(),
            true,
            0o644,
        )
        .await?;
        validate_ext4_magic(&dest)?;

        receipt.schema_version = RUNTIME_LOCK_SCHEMA_VERSION;
        receipt.entries.insert(
            format!("default_image.{}", self.target_arch),
            record_receipt(
                &dest,
                &self.lock.default_image.reference,
                &disk.expanded_sha256,
                disk.expanded_size,
            )?,
        );
        Ok(())
    }
}

fn default_arch_name() -> &'static str {
    current_host_arch().unwrap_or(std::env::consts::ARCH)
}

fn default_target_name() -> String {
    current_host_target().map_or_else(
        |_| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        str::to_string,
    )
}

struct PullLockGuard(fs::File);

impl Drop for PullLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

async fn acquire_pull_lock_async(lock_file: &fs::File) -> OciResult<()> {
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::WouldBlock) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(fs::TryLockError::Error(err)) => return Err(OciError::Io(err)),
        }
    }
}

struct CancelJoinGuard {
    cancel: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for CancelJoinGuard {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

async fn decompress_zstd_blocking(
    archive: PathBuf,
    dest: PathBuf,
    expected_compressed_sha256: String,
    expected_expanded_size: u64,
    expected_expanded_sha256: String,
    sparse: bool,
    mode: u32,
) -> OciResult<()> {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancel);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = std::thread::Builder::new()
        .name("oci-zstd-unpack".to_string())
        .spawn(move || {
            let res = decompress_zstd_verified_cancellable(
                &archive,
                &dest,
                &expected_compressed_sha256,
                expected_expanded_size,
                &expected_expanded_sha256,
                sparse,
                mode,
                Some(&cancel_worker),
            );
            let _ = tx.send(res);
        })
        .map_err(|err| {
            OciError::Io(std::io::Error::other(format!("spawn unpack worker: {err}")))
        })?;

    let mut guard = CancelJoinGuard {
        cancel,
        handle: Some(handle),
    };
    let result = rx.await.map_err(|_| {
        OciError::Io(std::io::Error::other(
            "unpack worker terminated unexpectedly",
        ))
    })?;
    if let Some(handle) = guard.handle.take() {
        let _ = handle.join();
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn download_pinned_file(
    client: &OciClient,
    reference: &str,
    file: &str,
    oci_media_type: &str,
    expected_sha256: &str,
    expected_size: u64,
    dest: &Path,
    max_bytes: u64,
) -> OciResult<()> {
    match ArtifactReference::parse(reference)? {
        ArtifactReference::HttpsBaseUrl(base_url) => {
            let url = ArtifactReference::asset_url_for_base(&base_url, file)?;
            client
                .download_url_to_file(&url, expected_sha256, Some(expected_size), dest, max_bytes)
                .await?;
            Ok(())
        }
        ArtifactReference::OciDigest(img_ref) => {
            let manifest = fetch_single_manifest(client, &img_ref).await?;
            let layer =
                find_artifact_descriptor(&manifest, file, oci_media_type).ok_or_else(|| {
                    OciError::InvalidManifest(format!(
                        "OCI artifact {img_ref} missing layer {file}"
                    ))
                })?;
            verify_layer_digest(file, &layer.digest, expected_sha256)?;
            let len = client
                .download_blob_to_file(&img_ref, &layer.digest, dest, max_bytes)
                .await?;
            if len != expected_size {
                return Err(OciError::DigestMismatch(format!(
                    "downloaded {file} size {len} differed from lock {expected_size}"
                )));
            }
            Ok(())
        }
    }
}

async fn download_kernel_assets(
    client: &OciClient,
    reference: &str,
    kernel_arch: &KernelArchArtifacts,
    zst_path: &Path,
    initrd_tmp: &Path,
) -> OciResult<()> {
    match ArtifactReference::parse(reference)? {
        ArtifactReference::HttpsBaseUrl(base_url) => {
            let vmlinux_url =
                ArtifactReference::asset_url_for_base(&base_url, &kernel_arch.vmlinux_zst.file)?;
            client
                .download_url_to_file(
                    &vmlinux_url,
                    &kernel_arch.vmlinux_zst.compressed_sha256,
                    Some(kernel_arch.vmlinux_zst.compressed_size),
                    zst_path,
                    MAX_KERNEL_OR_BINARY_BYTES,
                )
                .await?;

            let initrd_url =
                ArtifactReference::asset_url_for_base(&base_url, &kernel_arch.initrd_gz.file)?;
            client
                .download_url_to_file(
                    &initrd_url,
                    &kernel_arch.initrd_gz.sha256,
                    Some(kernel_arch.initrd_gz.size),
                    initrd_tmp,
                    MAX_KERNEL_OR_BINARY_BYTES,
                )
                .await?;
        }
        ArtifactReference::OciDigest(img_ref) => {
            let manifest = fetch_single_manifest(client, &img_ref).await?;
            let vmlinux_desc = require_verified_layer(
                &manifest,
                &img_ref,
                &kernel_arch.vmlinux_zst.file,
                VMLINUX_MEDIA_TYPE,
                "kernel.vmlinux_zst",
                &kernel_arch.vmlinux_zst.compressed_sha256,
            )?;
            let initrd_layer = require_verified_layer(
                &manifest,
                &img_ref,
                &kernel_arch.initrd_gz.file,
                INITRD_MEDIA_TYPE,
                "kernel.initrd_gz",
                &kernel_arch.initrd_gz.sha256,
            )?;

            client
                .download_blob_to_file(
                    &img_ref,
                    &vmlinux_desc.digest,
                    zst_path,
                    MAX_KERNEL_OR_BINARY_BYTES,
                )
                .await?;

            let initrd_len = client
                .download_blob_to_file(
                    &img_ref,
                    &initrd_layer.digest,
                    initrd_tmp,
                    MAX_KERNEL_OR_BINARY_BYTES,
                )
                .await?;
            if initrd_len != kernel_arch.initrd_gz.size {
                return Err(OciError::DigestMismatch(format!(
                    "initrd size {initrd_len} differed from lock {}",
                    kernel_arch.initrd_gz.size
                )));
            }
        }
    }
    Ok(())
}

async fn fetch_single_manifest(
    client: &OciClient,
    img_ref: &ImageReference,
) -> OciResult<crate::OciImageManifest> {
    match client.fetch_manifest(img_ref).await? {
        FetchedManifest::Manifest { manifest, .. } => Ok(*manifest),
        FetchedManifest::Index { .. } => Err(OciError::InvalidManifest(format!(
            "expected single OCI artifact manifest for {img_ref}, got index"
        ))),
    }
}

fn require_verified_layer<'a>(
    manifest: &'a crate::OciImageManifest,
    img_ref: &ImageReference,
    file: &str,
    media_type: &str,
    label: &str,
    expected_hex: &str,
) -> OciResult<&'a crate::Descriptor> {
    let desc = find_artifact_descriptor(manifest, file, media_type).ok_or_else(|| {
        OciError::InvalidManifest(format!("kernel artifact {img_ref} missing {file}"))
    })?;
    verify_layer_digest(label, &desc.digest, expected_hex)?;
    Ok(desc)
}

fn verify_layer_digest(label: &str, layer_digest: &str, expected_hex: &str) -> OciResult<()> {
    let expected = format!("sha256:{}", expected_hex.to_ascii_lowercase());
    if !layer_digest.eq_ignore_ascii_case(&expected) {
        return Err(OciError::DigestMismatch(format!(
            "layer {label} digest {layer_digest} differed from runtime-lock.json {expected}"
        )));
    }
    Ok(())
}

fn persist_file_atomic(src: &Path, dest: &Path, mode: u32) -> OciResult<()> {
    reject_if_symlink(dest)?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| OciError::Io(std::io::Error::other("destination has no parent")))?;
    fs::create_dir_all(parent)?;

    let mut temp = tempfile::Builder::new()
        .prefix(".tmp-atomic-")
        .tempfile_in(parent)?;
    #[cfg(unix)]
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    let mut reader = open_regular_nofollow(src)?;
    std::io::copy(&mut reader, temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    temp.persist(dest).map_err(|err| OciError::Io(err.error))?;
    Ok(())
}

fn open_pull_lock(runtime_dir: &Path) -> OciResult<fs::File> {
    let path = runtime_dir.join(PULL_LOCK_FILENAME);
    #[cfg(windows)]
    {
        guest_sandbox_win32::open_or_create_lock_file_owner_only(&path).map_err(OciError::Io)
    }
    #[cfg(not(windows))]
    {
        reject_if_symlink(&path)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        Ok(opts.open(path)?)
    }
}

fn read_installed_lock(runtime_dir: &Path) -> InstalledLockState {
    let path = runtime_dir.join(INSTALLED_LOCK_FILENAME);
    let Ok(mut file) = open_regular_nofollow(&path) else {
        return InstalledLockState::default();
    };
    let mut raw = String::new();
    if std::io::Read::read_to_string(&mut file, &mut raw).is_err() {
        return InstalledLockState::default();
    }
    serde_json::from_str(&raw).unwrap_or_default()
}

fn write_installed_lock(runtime_dir: &Path, state: &InstalledLockState) -> OciResult<()> {
    let encoded = serde_json::to_vec_pretty(state)
        .map_err(|err| OciError::InvalidManifest(err.to_string()))?;
    atomic_write_bytes(&runtime_dir.join(INSTALLED_LOCK_FILENAME), &encoded, 0o600)
}

fn file_mtime_nanos(path: &Path) -> OciResult<u128> {
    let file = open_regular_nofollow(path)?;
    let meta = file.metadata()?;
    let modified = meta.modified().unwrap_or(UNIX_EPOCH);
    Ok(modified
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos())
}

fn record_receipt(
    path: &Path,
    reference: &str,
    expected_sha256: &str,
    expected_size: u64,
) -> OciResult<InstalledArtifactReceipt> {
    Ok(InstalledArtifactReceipt {
        reference: reference.to_string(),
        expected_sha256: expected_sha256.to_ascii_lowercase(),
        expected_size,
        mtime_nanos: file_mtime_nanos(path)?,
    })
}

fn classify_cached_artifact(
    path: &Path,
    reference: &str,
    expected_sha256: &str,
    expected_size: u64,
    is_ext4: bool,
    requires_executable: bool,
    receipt: Option<&InstalledArtifactReceipt>,
) -> ArtifactCacheState {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return ArtifactCacheState::Missing;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != expected_size {
        return ArtifactCacheState::StaleOrModified;
    }
    #[cfg(unix)]
    if requires_executable && (meta.permissions().mode() & 0o100 == 0) {
        return ArtifactCacheState::StaleOrModified;
    }
    #[cfg(not(unix))]
    let _ = requires_executable;
    if is_ext4 && validate_ext4_magic(path).is_err() {
        return ArtifactCacheState::StaleOrModified;
    }

    let expected_hex = expected_sha256.to_ascii_lowercase();
    if let Some(entry) = receipt {
        if entry.reference == reference
            && entry.expected_sha256 == expected_hex
            && entry.expected_size == expected_size
            && file_mtime_nanos(path).is_ok_and(|mtime| mtime == entry.mtime_nanos)
        {
            return ArtifactCacheState::Verified;
        }
    }

    // Without a matching mtime receipt (or for a pre-existing file up to a few hundred MiB),
    // verify the full SHA-256 hash on disk directly. For multi-GiB ext4 disks without a receipt,
    // verify hash too so upgrades or manual edits are caught cleanly.
    match sha256_file_hex(path) {
        Ok(actual) if actual == expected_hex => ArtifactCacheState::Verified,
        _ => ArtifactCacheState::StaleOrModified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::CredentialLookupOptions;
    use crate::runtime_lock::{
        CompressedBinaryArtifact, CompressedExt4Artifact, CompressedKernelArtifact,
        DefaultImageArchArtifacts, DefaultImageLockEntry, FirecrackerRunnerLockEntry,
        KernelArchArtifacts, KernelLockEntry, OpenvmmRunnerLockEntry, RunnerLockEntry,
        RunnersLockEntry,
    };
    use axum::{
        body::Body,
        extract::{Path as AxumPath, State},
        http::StatusCode,
        response::Response as AxumResponse,
        routing::get,
        Router,
    };
    use std::{
        collections::HashMap,
        io::Write,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    fn blob_sha256(bytes: &[u8]) -> String {
        crate::sparse::sha256_bytes(bytes)
    }

    #[derive(Clone)]
    struct MockOciArtifacts {
        manifests: HashMap<String, Vec<u8>>,
        blobs: HashMap<String, Vec<u8>>,
        requests: Arc<AtomicUsize>,
    }

    fn zstd_compress(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = zstd::Encoder::new(&mut out, 3).unwrap();
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap();
        out
    }

    #[allow(clippy::too_many_lines)]
    async fn start_mock_ghcr() -> (
        String,
        RuntimeLock,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let requests = Arc::new(AtomicUsize::new(0));
        let mut manifests = HashMap::new();
        let mut blobs = HashMap::new();

        let kernel_arm_raw = b"fake-vmlinux-arm64-kernel".to_vec();
        let kernel_arm_zst = zstd_compress(&kernel_arm_raw);
        let initrd_arm_gz = b"fake-initrd-arm64-cpio-gz".to_vec();

        let kernel_x86_raw = b"fake-vmlinux-x86_64-elf-kernel".to_vec();
        let kernel_x86_zst = zstd_compress(&kernel_x86_raw);
        let initrd_x86_gz = b"fake-initrd-x86_64-cpio-gz".to_vec();

        let vz_bin = b"fake-guest-sandbox-vz-binary".to_vec();
        let fc_x86_bin = b"fake-firecracker-linux-x86_64-binary".to_vec();
        let fc_arm_bin = b"fake-firecracker-linux-arm64-binary".to_vec();
        let openvmm_x86_raw = b"MZ-fake-openvmm-windows-x86_64-pe-binary".to_vec();
        let openvmm_x86_zst = zstd_compress(&openvmm_x86_raw);

        let mut ext4_arm_raw = vec![0_u8; 2 * 1024 * 1024];
        ext4_arm_raw[0x438] = 0x53;
        ext4_arm_raw[0x439] = 0xEF;
        ext4_arm_raw[1024 * 1024..1024 * 1024 + 10].copy_from_slice(b"node24-arm");
        let ext4_arm_zst = zstd_compress(&ext4_arm_raw);

        let mut ext4_x86_raw = vec![0_u8; 2 * 1024 * 1024];
        ext4_x86_raw[0x438] = 0x53;
        ext4_x86_raw[0x439] = 0xEF;
        ext4_x86_raw[1024 * 1024..1024 * 1024 + 10].copy_from_slice(b"node24-x86");
        let ext4_x86_zst = zstd_compress(&ext4_x86_raw);

        let mut insert_artifact = |repo: &str, files: Vec<(&str, &str, Vec<u8>)>| -> String {
            let mut layers = Vec::new();
            for (title, media_type, data) in files {
                let sha = blob_sha256(&data);
                let digest = format!("sha256:{sha}");
                layers.push(serde_json::json!({
                    "mediaType": media_type,
                    "digest": digest,
                    "size": data.len(),
                    "annotations": { "org.opencontainers.image.title": title }
                }));
                blobs.insert(digest, data);
            }
            let manifest_bytes = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "layers": layers
            }))
            .unwrap();
            let digest = format!("sha256:{}", blob_sha256(&manifest_bytes));
            manifests.insert(format!("{repo}:{digest}"), manifest_bytes);
            digest
        };

        let kernel_digest = insert_artifact(
            "vercel-labs/guest-sandbox/kernel",
            vec![
                (
                    "vmlinux-arm64.zst",
                    VMLINUX_MEDIA_TYPE,
                    kernel_arm_zst.clone(),
                ),
                (
                    "initrd-arm64.cpio.gz",
                    INITRD_MEDIA_TYPE,
                    initrd_arm_gz.clone(),
                ),
                (
                    "vmlinux-x86_64.zst",
                    VMLINUX_MEDIA_TYPE,
                    kernel_x86_zst.clone(),
                ),
                (
                    "initrd-x86_64.cpio.gz",
                    INITRD_MEDIA_TYPE,
                    initrd_x86_gz.clone(),
                ),
            ],
        );
        let vz_digest = insert_artifact(
            "vercel-labs/guest-sandbox/vz-runner",
            vec![(
                "guest-sandbox-vz-darwin-arm64",
                VZ_RUNNER_MEDIA_TYPE,
                vz_bin.clone(),
            )],
        );
        let fc_digest = insert_artifact(
            "vercel-labs/guest-sandbox/firecracker",
            vec![
                (
                    "firecracker-linux-x86_64",
                    FIRECRACKER_MEDIA_TYPE,
                    fc_x86_bin.clone(),
                ),
                (
                    "firecracker-linux-arm64",
                    FIRECRACKER_MEDIA_TYPE,
                    fc_arm_bin.clone(),
                ),
            ],
        );
        let openvmm_digest = insert_artifact(
            "vercel-labs/guest-sandbox/openvmm",
            vec![(
                "openvmm-windows-x86_64.exe.zst",
                OPENVMM_MEDIA_TYPE,
                openvmm_x86_zst.clone(),
            )],
        );
        let node24_digest = insert_artifact(
            "vercel-labs/guest-sandbox/runtime-node24",
            vec![
                (
                    "node24-arm64.ext4.zst",
                    NODE24_DISK_MEDIA_TYPE,
                    ext4_arm_zst.clone(),
                ),
                (
                    "node24-x86_64.ext4.zst",
                    NODE24_DISK_MEDIA_TYPE,
                    ext4_x86_zst.clone(),
                ),
            ],
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let state = MockOciArtifacts {
            manifests,
            blobs,
            requests: Arc::clone(&requests),
        };
        let app = Router::new()
            .route(
                "/v2/{org}/{sub}/{pkg}/manifests/{reference}",
                get(
                    |State(st): State<MockOciArtifacts>,
                     AxumPath((org, sub, pkg, reference)): AxumPath<(
                        String,
                        String,
                        String,
                        String,
                    )>| async move {
                        st.requests.fetch_add(1, Ordering::SeqCst);
                        let key = format!("{org}/{sub}/{pkg}:{reference}");
                        match st.manifests.get(&key) {
                            Some(bytes) => AxumResponse::builder()
                                .status(StatusCode::OK)
                                .header(
                                    "content-type",
                                    "application/vnd.oci.image.manifest.v1+json",
                                )
                                .body(Body::from(bytes.clone()))
                                .unwrap(),
                            None => AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap(),
                        }
                    },
                ),
            )
            .route(
                "/v2/{org}/{sub}/{pkg}/blobs/{digest}",
                get(
                    |State(st): State<MockOciArtifacts>,
                     AxumPath((_org, _sub, _pkg, digest)): AxumPath<(
                        String,
                        String,
                        String,
                        String,
                    )>| async move {
                        st.requests.fetch_add(1, Ordering::SeqCst);
                        match st.blobs.get(&digest) {
                            Some(bytes) => AxumResponse::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(bytes.clone()))
                                .unwrap(),
                            None => AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap(),
                        }
                    },
                ),
            )
            .with_state(state);

        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut kernel_arches = BTreeMap::new();
        kernel_arches.insert(
            "arm64".to_string(),
            KernelArchArtifacts {
                vmlinux_zst: CompressedKernelArtifact {
                    file: "vmlinux-arm64.zst".to_string(),
                    compressed_sha256: blob_sha256(&kernel_arm_zst),
                    compressed_size: kernel_arm_zst.len() as u64,
                    uncompressed_sha256: blob_sha256(&kernel_arm_raw),
                    uncompressed_size: kernel_arm_raw.len() as u64,
                },
                initrd_gz: PlainArtifact {
                    file: "initrd-arm64.cpio.gz".to_string(),
                    sha256: blob_sha256(&initrd_arm_gz),
                    size: initrd_arm_gz.len() as u64,
                },
            },
        );
        kernel_arches.insert(
            "x86_64".to_string(),
            KernelArchArtifacts {
                vmlinux_zst: CompressedKernelArtifact {
                    file: "vmlinux-x86_64.zst".to_string(),
                    compressed_sha256: blob_sha256(&kernel_x86_zst),
                    compressed_size: kernel_x86_zst.len() as u64,
                    uncompressed_sha256: blob_sha256(&kernel_x86_raw),
                    uncompressed_size: kernel_x86_raw.len() as u64,
                },
                initrd_gz: PlainArtifact {
                    file: "initrd-x86_64.cpio.gz".to_string(),
                    sha256: blob_sha256(&initrd_x86_gz),
                    size: initrd_x86_gz.len() as u64,
                },
            },
        );

        let mut vz_bins = BTreeMap::new();
        vz_bins.insert(
            "darwin-arm64".to_string(),
            PlainArtifact {
                file: "guest-sandbox-vz-darwin-arm64".to_string(),
                sha256: blob_sha256(&vz_bin),
                size: vz_bin.len() as u64,
            },
        );

        let mut fc_bins = BTreeMap::new();
        fc_bins.insert(
            "linux-x86_64".to_string(),
            PlainArtifact {
                file: "firecracker-linux-x86_64".to_string(),
                sha256: blob_sha256(&fc_x86_bin),
                size: fc_x86_bin.len() as u64,
            },
        );
        fc_bins.insert(
            "linux-arm64".to_string(),
            PlainArtifact {
                file: "firecracker-linux-arm64".to_string(),
                sha256: blob_sha256(&fc_arm_bin),
                size: fc_arm_bin.len() as u64,
            },
        );

        let mut openvmm_bins = BTreeMap::new();
        openvmm_bins.insert(
            "windows-x86_64".to_string(),
            CompressedBinaryArtifact {
                file: "openvmm-windows-x86_64.exe.zst".to_string(),
                compressed_sha256: blob_sha256(&openvmm_x86_zst),
                compressed_size: openvmm_x86_zst.len() as u64,
                uncompressed_sha256: blob_sha256(&openvmm_x86_raw),
                uncompressed_size: openvmm_x86_raw.len() as u64,
            },
        );

        let mut img_arches = BTreeMap::new();
        img_arches.insert(
            "arm64".to_string(),
            DefaultImageArchArtifacts {
                disk_zst: CompressedExt4Artifact {
                    file: "node24-arm64.ext4.zst".to_string(),
                    compressed_sha256: blob_sha256(&ext4_arm_zst),
                    compressed_size: ext4_arm_zst.len() as u64,
                    expanded_sha256: blob_sha256(&ext4_arm_raw),
                    expanded_size: ext4_arm_raw.len() as u64,
                },
            },
        );
        img_arches.insert(
            "x86_64".to_string(),
            DefaultImageArchArtifacts {
                disk_zst: CompressedExt4Artifact {
                    file: "node24-x86_64.ext4.zst".to_string(),
                    compressed_sha256: blob_sha256(&ext4_x86_zst),
                    compressed_size: ext4_x86_zst.len() as u64,
                    expanded_sha256: blob_sha256(&ext4_x86_raw),
                    expanded_size: ext4_x86_raw.len() as u64,
                },
            },
        );

        let lock = RuntimeLock {
            schema_version: RUNTIME_LOCK_SCHEMA_VERSION,
            kernel: KernelLockEntry {
                reference: format!("{addr}/vercel-labs/guest-sandbox/kernel@{kernel_digest}"),
                build_key: "kata-test".to_string(),
                arches: kernel_arches,
            },
            runners: RunnersLockEntry {
                vz: RunnerLockEntry {
                    reference: format!("{addr}/vercel-labs/guest-sandbox/vz-runner@{vz_digest}"),
                    protocol_version: 1,
                    build_key: "vz-v1-test".to_string(),
                    signing: "ad-hoc".to_string(),
                    binaries: vz_bins,
                },
                firecracker: Some(FirecrackerRunnerLockEntry {
                    reference: format!("{addr}/vercel-labs/guest-sandbox/firecracker@{fc_digest}"),
                    version: "v1.18.0".to_string(),
                    binaries: fc_bins,
                }),
                openvmm: Some(OpenvmmRunnerLockEntry {
                    reference: format!("{addr}/vercel-labs/guest-sandbox/openvmm@{openvmm_digest}"),
                    version: "v0.6.0".to_string(),
                    build_key: "openvmm-v0.6.0-test".to_string(),
                    binaries: openvmm_bins,
                }),
            },
            default_image: DefaultImageLockEntry {
                runtime: "node24".to_string(),
                reference: format!(
                    "{addr}/vercel-labs/guest-sandbox/runtime-node24@{node24_digest}"
                ),
                build_key: "node24-test".to_string(),
                arches: img_arches,
            },
        };
        (addr, lock, requests, handle)
    }

    fn test_client_config() -> OciClientConfig {
        OciClientConfig {
            allow_insecure_localhost: true,
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(PathBuf::from("/nonexistent-docker-cfg")),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            ..OciClientConfig::default()
        }
    }

    #[tokio::test]
    async fn runtime_installer_pulls_caches_repairs_and_honors_offline_on_darwin_arm64() {
        let (_addr, lock, requests, handle) = start_mock_ghcr().await;
        let dir = tempfile::tempdir().unwrap();
        let paths = RuntimeInstallPaths {
            runtime_dir: dir.path().join("runtime"),
            images_dir: dir.path().join("images"),
            default_image_filename: "default.ext4".to_string(),
        };
        let installer = RuntimeInstaller::new(lock, paths.clone(), test_client_config())
            .with_target("arm64", "darwin-arm64");
        let darwin_components = installer.default_components();
        assert_eq!(
            darwin_components,
            [
                RuntimeComponent::Kernel,
                RuntimeComponent::VzRunner,
                RuntimeComponent::Node24,
            ]
        );

        let offline_err = installer
            .ensure_components(darwin_components, true, false, None)
            .await
            .unwrap_err();
        assert!(matches!(offline_err, OciError::Offline(_)));
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        let first = installer
            .ensure_components(darwin_components, false, false, None)
            .await
            .unwrap();
        assert_eq!(first.pulled.len(), 3);
        assert!(first.cached.is_empty());
        let imm_vz = first
            .immutable_vz_runner_path
            .as_ref()
            .expect("darwin-arm64 immutable vz runner path");
        assert!(imm_vz.is_file());
        assert_eq!(
            fs::read(imm_vz).unwrap(),
            fs::read(&first.vz_runner_path).unwrap()
        );
        assert!(paths.kernel_path_for_arch("arm64").is_file());
        assert!(paths.initrd_path_for_arch("arm64").is_file());
        assert!(paths.vz_runner_path().is_file());
        validate_ext4_magic(&paths.default_image_path()).unwrap();

        #[cfg(unix)]
        {
            let mode = fs::metadata(paths.vz_runner_path())
                .unwrap()
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "runner must be executable");
        }

        let requests_after_first = requests.load(Ordering::SeqCst);
        let second = installer
            .ensure_components(darwin_components, true, false, None)
            .await
            .unwrap();
        assert!(second.pulled.is_empty());
        assert_eq!(second.cached.len(), 3);
        assert_eq!(requests.load(Ordering::SeqCst), requests_after_first);

        // Corrupt vz_runner -> offline fails, online repairs only vz_runner.
        fs::write(paths.vz_runner_path(), b"corrupt-runner").unwrap();
        assert!(matches!(
            installer
                .ensure_components(darwin_components, true, false, None)
                .await
                .unwrap_err(),
            OciError::Offline(_)
        ));
        let repaired = installer
            .ensure_components(darwin_components, false, false, None)
            .await
            .unwrap();
        assert_eq!(repaired.pulled, vec![RuntimeComponent::VzRunner]);
        assert_eq!(repaired.cached.len(), 2);

        #[cfg(unix)]
        {
            fs::set_permissions(paths.vz_runner_path(), fs::Permissions::from_mode(0o644)).unwrap();
            let statuses = installer.status().unwrap();
            let vz_status = statuses
                .iter()
                .find(|s| s.component == RuntimeComponent::VzRunner)
                .unwrap();
            assert_eq!(vz_status.state, ArtifactCacheState::StaleOrModified);

            let restored = installer
                .ensure_components(darwin_components, false, false, None)
                .await
                .unwrap();
            assert_eq!(restored.pulled, vec![RuntimeComponent::VzRunner]);
            let mode = fs::metadata(paths.vz_runner_path())
                .unwrap()
                .permissions()
                .mode();
            assert_ne!(mode & 0o100, 0, "reinstalled runner must be executable");
        }

        handle.abort();
    }

    #[tokio::test]
    async fn runtime_installer_selects_linux_x86_64_and_firecracker_layers() {
        let (_addr, lock, requests, handle) = start_mock_ghcr().await;
        let dir = tempfile::tempdir().unwrap();
        let paths = RuntimeInstallPaths {
            runtime_dir: dir.path().join("runtime"),
            images_dir: dir.path().join("images"),
            default_image_filename: "default.ext4".to_string(),
        };
        let installer = RuntimeInstaller::new(lock, paths.clone(), test_client_config())
            .with_target("x86_64", "linux-x86_64");
        let linux_components = installer.default_components();
        assert_eq!(
            linux_components,
            [
                RuntimeComponent::Kernel,
                RuntimeComponent::Firecracker,
                RuntimeComponent::Node24,
            ]
        );

        let report = installer
            .ensure_components(linux_components, false, false, None)
            .await
            .unwrap();
        assert_eq!(report.pulled, linux_components);
        assert!(report.cached.is_empty());
        assert_eq!(report.kernel_path, paths.kernel_path_for_arch("x86_64"));
        assert_eq!(report.initrd_path, paths.initrd_path_for_arch("x86_64"));
        assert_eq!(
            fs::read(&report.kernel_path).unwrap(),
            b"fake-vmlinux-x86_64-elf-kernel"
        );
        assert_eq!(
            fs::read(&report.initrd_path).unwrap(),
            b"fake-initrd-x86_64-cpio-gz"
        );
        let imm_fc = report
            .immutable_firecracker_path
            .as_ref()
            .expect("linux-x86_64 immutable firecracker path");
        assert!(imm_fc.is_file());
        assert_eq!(
            fs::read(&report.firecracker_path).unwrap(),
            b"fake-firecracker-linux-x86_64-binary"
        );
        assert_eq!(
            fs::read(imm_fc).unwrap(),
            fs::read(&report.firecracker_path).unwrap()
        );
        assert!(report.immutable_vz_runner_path.is_none());
        validate_ext4_magic(&paths.default_image_path()).unwrap();

        let statuses = installer.status().unwrap();
        assert_eq!(statuses.len(), 4);
        assert!(statuses
            .iter()
            .all(|s| s.state == ArtifactCacheState::Verified));
        assert!(statuses
            .iter()
            .any(|s| s.component == RuntimeComponent::Firecracker));

        let reqs_after_pull = requests.load(Ordering::SeqCst);
        let second = installer
            .ensure_components(linux_components, true, false, None)
            .await
            .unwrap();
        assert!(second.pulled.is_empty());
        assert_eq!(second.cached, linux_components);
        assert_eq!(requests.load(Ordering::SeqCst), reqs_after_pull);

        handle.abort();
    }

    #[tokio::test]
    async fn runtime_installer_selects_windows_x86_64_and_immutable_openvmm_only() {
        let (_addr, lock, requests, handle) = start_mock_ghcr().await;
        let dir = tempfile::tempdir().unwrap();
        let paths = RuntimeInstallPaths {
            runtime_dir: dir.path().join("runtime"),
            images_dir: dir.path().join("images"),
            default_image_filename: "default.ext4".to_string(),
        };
        let installer = RuntimeInstaller::new(lock.clone(), paths.clone(), test_client_config())
            .with_target("x86_64", "windows-x86_64");
        let windows_components = installer.default_components();
        assert_eq!(
            windows_components,
            [
                RuntimeComponent::Kernel,
                RuntimeComponent::Openvmm,
                RuntimeComponent::Node24,
            ]
        );

        let offline_err = installer
            .ensure_components(windows_components, true, false, None)
            .await
            .unwrap_err();
        assert!(matches!(offline_err, OciError::Offline(_)));
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        let report = installer
            .ensure_components(windows_components, false, false, None)
            .await
            .unwrap();
        assert_eq!(report.pulled, windows_components);
        assert!(report.cached.is_empty());
        assert_eq!(report.kernel_path, paths.kernel_path_for_arch("x86_64"));
        assert_eq!(report.initrd_path, paths.initrd_path_for_arch("x86_64"));
        assert!(report.immutable_vz_runner_path.is_none());
        assert!(report.immutable_firecracker_path.is_none());

        let imm_openvmm = report
            .immutable_openvmm_path
            .as_ref()
            .expect("windows-x86_64 immutable openvmm path");
        assert!(imm_openvmm.is_file());
        assert_eq!(
            fs::read(imm_openvmm).unwrap(),
            b"MZ-fake-openvmm-windows-x86_64-pe-binary"
        );
        // Windows intentionally omits a mutable `runtime_dir\openvmm.exe` alias.
        assert!(!paths.runtime_dir.join("openvmm.exe").exists());
        validate_ext4_magic(&paths.default_image_path()).unwrap();

        let statuses = installer.status().unwrap();
        assert_eq!(statuses.len(), 4);
        assert!(statuses
            .iter()
            .all(|s| s.state == ArtifactCacheState::Verified));
        let openvmm_status = statuses
            .iter()
            .find(|s| s.component == RuntimeComponent::Openvmm)
            .expect("openvmm status entry");
        assert_eq!(openvmm_status.path, *imm_openvmm);

        let reqs_after_pull = requests.load(Ordering::SeqCst);
        let second = installer
            .ensure_components(windows_components, true, false, None)
            .await
            .unwrap();
        assert!(second.pulled.is_empty());
        assert_eq!(second.cached, windows_components);
        assert_eq!(requests.load(Ordering::SeqCst), reqs_after_pull);

        // Corrupt immutable openvmm.exe -> offline fails, online repairs only Openvmm.
        fs::write(imm_openvmm, b"corrupt-openvmm").unwrap();
        assert!(matches!(
            installer
                .ensure_components(windows_components, true, false, None)
                .await
                .unwrap_err(),
            OciError::Offline(_)
        ));
        let repaired = installer
            .ensure_components(windows_components, false, false, None)
            .await
            .unwrap();
        assert_eq!(repaired.pulled, vec![RuntimeComponent::Openvmm]);
        assert_eq!(repaired.cached.len(), 2);
        assert_eq!(
            fs::read(imm_openvmm).unwrap(),
            b"MZ-fake-openvmm-windows-x86_64-pe-binary"
        );
        assert!(!paths.runtime_dir.join("openvmm.exe").exists());

        // `windows-arm64` is intentionally unpinned in Phase 1 and fails with PlatformNotFound.
        let arm64_installer = RuntimeInstaller::new(lock, paths, test_client_config())
            .with_target("arm64", "windows-arm64");
        assert!(matches!(
            arm64_installer.status(),
            Err(OciError::PlatformNotFound { .. })
        ));
        assert!(matches!(
            arm64_installer
                .ensure_components(&[RuntimeComponent::Openvmm], false, false, None)
                .await,
            Err(OciError::PlatformNotFound { .. })
        ));

        handle.abort();
    }

    #[allow(clippy::too_many_lines)]
    async fn start_mock_github_releases() -> (
        String,
        RuntimeLock,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        #[derive(Clone)]
        struct MockReleaseState {
            assets: HashMap<String, Vec<u8>>,
            requests: Arc<AtomicUsize>,
            auth_headers_seen: Arc<AtomicUsize>,
        }

        let requests = Arc::new(AtomicUsize::new(0));
        let auth_headers_seen = Arc::new(AtomicUsize::new(0));
        let mut assets = HashMap::new();

        let kernel_arm_raw = b"fake-release-vmlinux-arm64".to_vec();
        let kernel_arm_zst = zstd_compress(&kernel_arm_raw);
        let initrd_arm_gz = b"fake-release-initrd-arm64".to_vec();

        let kernel_x86_raw = b"fake-release-vmlinux-x86_64".to_vec();
        let kernel_x86_zst = zstd_compress(&kernel_x86_raw);
        let initrd_x86_gz = b"fake-release-initrd-x86_64".to_vec();

        let vz_bin = b"fake-release-guest-sandbox-vz".to_vec();
        let fc_x86_bin = b"fake-release-firecracker-x86_64".to_vec();
        let openvmm_x86_raw = b"MZ-fake-release-openvmm-x86_64".to_vec();
        let openvmm_x86_zst = zstd_compress(&openvmm_x86_raw);

        let mut ext4_arm_raw = vec![0_u8; 2 * 1024 * 1024];
        ext4_arm_raw[0x438] = 0x53;
        ext4_arm_raw[0x439] = 0xEF;
        ext4_arm_raw[1024 * 1024..1024 * 1024 + 14].copy_from_slice(b"release-arm-24");
        let ext4_arm_zst = zstd_compress(&ext4_arm_raw);

        let mut ext4_x86_raw = vec![0_u8; 2 * 1024 * 1024];
        ext4_x86_raw[0x438] = 0x53;
        ext4_x86_raw[0x439] = 0xEF;
        ext4_x86_raw[1024 * 1024..1024 * 1024 + 14].copy_from_slice(b"release-x86-24");
        let ext4_x86_zst = zstd_compress(&ext4_x86_raw);

        assets.insert(
            "runtime-kernel-test/vmlinux-arm64.zst".to_string(),
            kernel_arm_zst.clone(),
        );
        assets.insert(
            "runtime-kernel-test/initrd-arm64.cpio.gz".to_string(),
            initrd_arm_gz.clone(),
        );
        assets.insert(
            "runtime-kernel-test/vmlinux-x86_64.zst".to_string(),
            kernel_x86_zst.clone(),
        );
        assets.insert(
            "runtime-kernel-test/initrd-x86_64.cpio.gz".to_string(),
            initrd_x86_gz.clone(),
        );
        assets.insert(
            "runtime-vz-runner-test/guest-sandbox-vz-darwin-arm64".to_string(),
            vz_bin.clone(),
        );
        assets.insert(
            "runtime-firecracker-test/firecracker-linux-x86_64".to_string(),
            fc_x86_bin.clone(),
        );
        assets.insert(
            "runtime-openvmm-test/openvmm-windows-x86_64.exe.zst".to_string(),
            openvmm_x86_zst.clone(),
        );
        assets.insert(
            "runtime-node24-test/node24-arm64.ext4.zst".to_string(),
            ext4_arm_zst.clone(),
        );
        assets.insert(
            "runtime-node24-test/node24-x86_64.ext4.zst".to_string(),
            ext4_x86_zst.clone(),
        );

        let state = MockReleaseState {
            assets,
            requests: Arc::clone(&requests),
            auth_headers_seen: Arc::clone(&auth_headers_seen),
        };

        let app = Router::new()
            // Mirror GitHub Releases: /releases/download/<tag>/<file> -> 302 -> /cdn/<tag>/<file>
            .route(
                "/vercel-labs/guest-sandbox/releases/download/{tag}/{file}",
                get(
                    |State(st): State<MockReleaseState>,
                     headers: axum::http::HeaderMap,
                     AxumPath((tag, file)): AxumPath<(String, String)>| async move {
                        st.requests.fetch_add(1, Ordering::SeqCst);
                        if headers.contains_key(axum::http::header::AUTHORIZATION) {
                            st.auth_headers_seen.fetch_add(1, Ordering::SeqCst);
                        }
                        let key = format!("{tag}/{file}");
                        if !st.assets.contains_key(&key) {
                            return AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        }
                        AxumResponse::builder()
                            .status(StatusCode::FOUND)
                            .header(axum::http::header::LOCATION, format!("/cdn/{tag}/{file}"))
                            .body(Body::empty())
                            .unwrap()
                    },
                ),
            )
            .route(
                "/cdn/{tag}/{file}",
                get(
                    |State(st): State<MockReleaseState>,
                     headers: axum::http::HeaderMap,
                     AxumPath((tag, file)): AxumPath<(String, String)>| async move {
                        st.requests.fetch_add(1, Ordering::SeqCst);
                        if headers.contains_key(axum::http::header::AUTHORIZATION) {
                            st.auth_headers_seen.fetch_add(1, Ordering::SeqCst);
                        }
                        let key = format!("{tag}/{file}");
                        match st.assets.get(&key) {
                            Some(bytes) => AxumResponse::builder()
                                .status(StatusCode::OK)
                                .header("content-length", bytes.len().to_string())
                                .body(Body::from(bytes.clone()))
                                .unwrap(),
                            None => AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap(),
                        }
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}/vercel-labs/guest-sandbox/releases/download");
        let lock = RuntimeLock {
            schema_version: 2,
            kernel: KernelLockEntry {
                reference: format!("{base}/runtime-kernel-test"),
                build_key: "kata-test".to_string(),
                arches: BTreeMap::from([
                    (
                        "arm64".to_string(),
                        KernelArchArtifacts {
                            vmlinux_zst: CompressedKernelArtifact {
                                file: "vmlinux-arm64.zst".to_string(),
                                compressed_sha256: blob_sha256(&kernel_arm_zst),
                                compressed_size: kernel_arm_zst.len() as u64,
                                uncompressed_sha256: blob_sha256(&kernel_arm_raw),
                                uncompressed_size: kernel_arm_raw.len() as u64,
                            },
                            initrd_gz: PlainArtifact {
                                file: "initrd-arm64.cpio.gz".to_string(),
                                sha256: blob_sha256(&initrd_arm_gz),
                                size: initrd_arm_gz.len() as u64,
                            },
                        },
                    ),
                    (
                        "x86_64".to_string(),
                        KernelArchArtifacts {
                            vmlinux_zst: CompressedKernelArtifact {
                                file: "vmlinux-x86_64.zst".to_string(),
                                compressed_sha256: blob_sha256(&kernel_x86_zst),
                                compressed_size: kernel_x86_zst.len() as u64,
                                uncompressed_sha256: blob_sha256(&kernel_x86_raw),
                                uncompressed_size: kernel_x86_raw.len() as u64,
                            },
                            initrd_gz: PlainArtifact {
                                file: "initrd-x86_64.cpio.gz".to_string(),
                                sha256: blob_sha256(&initrd_x86_gz),
                                size: initrd_x86_gz.len() as u64,
                            },
                        },
                    ),
                ]),
            },
            runners: RunnersLockEntry {
                vz: RunnerLockEntry {
                    reference: format!("{base}/runtime-vz-runner-test"),
                    protocol_version: 1,
                    build_key: "vz-test".to_string(),
                    signing: "ad-hoc".to_string(),
                    binaries: BTreeMap::from([(
                        "darwin-arm64".to_string(),
                        PlainArtifact {
                            file: "guest-sandbox-vz-darwin-arm64".to_string(),
                            sha256: blob_sha256(&vz_bin),
                            size: vz_bin.len() as u64,
                        },
                    )]),
                },
                firecracker: Some(FirecrackerRunnerLockEntry {
                    reference: format!("{base}/runtime-firecracker-test"),
                    version: "v1.18.0".to_string(),
                    binaries: BTreeMap::from([(
                        "linux-x86_64".to_string(),
                        PlainArtifact {
                            file: "firecracker-linux-x86_64".to_string(),
                            sha256: blob_sha256(&fc_x86_bin),
                            size: fc_x86_bin.len() as u64,
                        },
                    )]),
                }),
                openvmm: Some(OpenvmmRunnerLockEntry {
                    reference: format!("{base}/runtime-openvmm-test"),
                    version: "v0.6.0".to_string(),
                    build_key: "openvmm-test".to_string(),
                    binaries: BTreeMap::from([(
                        "windows-x86_64".to_string(),
                        CompressedBinaryArtifact {
                            file: "openvmm-windows-x86_64.exe.zst".to_string(),
                            compressed_sha256: blob_sha256(&openvmm_x86_zst),
                            compressed_size: openvmm_x86_zst.len() as u64,
                            uncompressed_sha256: blob_sha256(&openvmm_x86_raw),
                            uncompressed_size: openvmm_x86_raw.len() as u64,
                        },
                    )]),
                }),
            },
            default_image: DefaultImageLockEntry {
                runtime: "node24".to_string(),
                reference: format!("{base}/runtime-node24-test"),
                build_key: "node24-test".to_string(),
                arches: BTreeMap::from([
                    (
                        "arm64".to_string(),
                        DefaultImageArchArtifacts {
                            disk_zst: CompressedExt4Artifact {
                                file: "node24-arm64.ext4.zst".to_string(),
                                compressed_sha256: blob_sha256(&ext4_arm_zst),
                                compressed_size: ext4_arm_zst.len() as u64,
                                expanded_sha256: blob_sha256(&ext4_arm_raw),
                                expanded_size: ext4_arm_raw.len() as u64,
                            },
                        },
                    ),
                    (
                        "x86_64".to_string(),
                        DefaultImageArchArtifacts {
                            disk_zst: CompressedExt4Artifact {
                                file: "node24-x86_64.ext4.zst".to_string(),
                                compressed_sha256: blob_sha256(&ext4_x86_zst),
                                compressed_size: ext4_x86_zst.len() as u64,
                                expanded_sha256: blob_sha256(&ext4_x86_raw),
                                expanded_size: ext4_x86_raw.len() as u64,
                            },
                        },
                    ),
                ]),
            },
        };
        lock.validate().expect("mock release lock must validate");
        (addr, lock, requests, auth_headers_seen, handle)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn runtime_installer_pulls_verifies_and_caches_https_release_assets() {
        let (_addr, lock, requests, auth_headers_seen, handle) = start_mock_github_releases().await;

        // 1. macOS arm64 (kernel + vz-runner + node24) via 302 redirect without credentials
        let mac_dir = tempfile::tempdir().unwrap();
        let mac_paths = RuntimeInstallPaths {
            runtime_dir: mac_dir.path().join("runtime"),
            images_dir: mac_dir.path().join("images"),
            default_image_filename: "default.ext4".to_string(),
        };
        let mac_installer =
            RuntimeInstaller::new(lock.clone(), mac_paths.clone(), test_client_config())
                .with_target("arm64", "darwin-arm64");
        let mac_components = mac_installer.default_components();
        let report = mac_installer
            .ensure_components(mac_components, false, false, None)
            .await
            .unwrap();
        assert_eq!(report.pulled, mac_components);
        assert!(report.cached.is_empty());
        assert_eq!(
            fs::read(&report.kernel_path).unwrap(),
            b"fake-release-vmlinux-arm64"
        );
        assert_eq!(
            fs::read(&report.initrd_path).unwrap(),
            b"fake-release-initrd-arm64"
        );
        assert_eq!(
            fs::read(&report.vz_runner_path).unwrap(),
            b"fake-release-guest-sandbox-vz"
        );
        validate_ext4_magic(&mac_paths.default_image_path()).unwrap();

        // Confirm immutable kernel cache key changes if only initrd changes.
        let mut modified_initrd_lock = lock.clone();
        modified_initrd_lock
            .kernel
            .arches
            .get_mut("arm64")
            .unwrap()
            .initrd_gz
            .sha256 = "f".repeat(64);
        let other_installer = RuntimeInstaller::new(
            modified_initrd_lock,
            mac_paths.clone(),
            test_client_config(),
        )
        .with_target("arm64", "darwin-arm64");
        let (other_imm_kernel, _) = other_installer
            .immutable_kernel_paths(other_installer.lock.kernel_for_arch("arm64").unwrap());
        assert_ne!(other_imm_kernel, report.immutable_kernel_path);

        // Offline reuse makes zero additional HTTP requests.
        let reqs_after_mac = requests.load(Ordering::SeqCst);
        let cached = mac_installer
            .ensure_components(mac_components, true, false, None)
            .await
            .unwrap();
        assert!(cached.pulled.is_empty());
        assert_eq!(cached.cached, mac_components);
        assert_eq!(requests.load(Ordering::SeqCst), reqs_after_mac);

        // 2. Linux x86_64 (firecracker) and Windows x86_64 (openvmm)
        let linux_dir = tempfile::tempdir().unwrap();
        let linux_installer = RuntimeInstaller::new(
            lock.clone(),
            RuntimeInstallPaths {
                runtime_dir: linux_dir.path().join("runtime"),
                images_dir: linux_dir.path().join("images"),
                default_image_filename: "default.ext4".to_string(),
            },
            test_client_config(),
        )
        .with_target("x86_64", "linux-x86_64");
        let linux_report = linux_installer
            .ensure_components(linux_installer.default_components(), false, false, None)
            .await
            .unwrap();
        assert_eq!(
            fs::read(&linux_report.firecracker_path).unwrap(),
            b"fake-release-firecracker-x86_64"
        );

        let win_dir = tempfile::tempdir().unwrap();
        let win_installer = RuntimeInstaller::new(
            lock.clone(),
            RuntimeInstallPaths {
                runtime_dir: win_dir.path().join("runtime"),
                images_dir: win_dir.path().join("images"),
                default_image_filename: "default.ext4".to_string(),
            },
            test_client_config(),
        )
        .with_target("x86_64", "windows-x86_64");
        let win_report = win_installer
            .ensure_components(win_installer.default_components(), false, false, None)
            .await
            .unwrap();
        assert_eq!(
            fs::read(win_report.immutable_openvmm_path.as_ref().unwrap()).unwrap(),
            b"MZ-fake-release-openvmm-x86_64"
        );

        // Anonymous downloads never transmit Authorization headers.
        assert_eq!(auth_headers_seen.load(Ordering::SeqCst), 0);

        // 3. Tampered hash in lockfile fails with DigestMismatch and leaves cache clean.
        let mut bad_hash_lock = lock.clone();
        bad_hash_lock
            .runners
            .vz
            .binaries
            .get_mut("darwin-arm64")
            .unwrap()
            .sha256 = "e".repeat(64);
        let bad_dir = tempfile::tempdir().unwrap();
        let bad_paths = RuntimeInstallPaths {
            runtime_dir: bad_dir.path().join("runtime"),
            images_dir: bad_dir.path().join("images"),
            default_image_filename: "default.ext4".to_string(),
        };
        let bad_installer =
            RuntimeInstaller::new(bad_hash_lock, bad_paths.clone(), test_client_config())
                .with_target("arm64", "darwin-arm64");
        assert!(matches!(
            bad_installer
                .ensure_components(&[RuntimeComponent::VzRunner], false, false, None)
                .await
                .unwrap_err(),
            OciError::DigestMismatch(_)
        ));
        assert!(!bad_paths.vz_runner_path().exists());

        // 4. Size mismatch fails fast with DigestMismatch.
        let mut bad_size_lock = lock;
        bad_size_lock
            .runners
            .vz
            .binaries
            .get_mut("darwin-arm64")
            .unwrap()
            .size += 1;
        let bad_size_installer =
            RuntimeInstaller::new(bad_size_lock, bad_paths.clone(), test_client_config())
                .with_target("arm64", "darwin-arm64");
        assert!(matches!(
            bad_size_installer
                .ensure_components(&[RuntimeComponent::VzRunner], false, false, None)
                .await
                .unwrap_err(),
            OciError::DigestMismatch(_)
        ));

        handle.abort();
    }
}
