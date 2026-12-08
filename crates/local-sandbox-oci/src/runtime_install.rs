//! Pinned GHCR runtime artifact installer and local cache verifier.

use crate::{
    client::{find_artifact_descriptor, FetchedManifest, OciClient, OciClientConfig},
    error::{OciError, OciResult},
    reference::ImageReference,
    runtime_lock::{PlainArtifact, RuntimeLock},
    sparse::{
        atomic_write_bytes, decompress_zstd_verified_cancellable, open_regular_nofollow,
        reject_if_symlink, sha256_file_hex, validate_ext4_magic,
    },
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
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
const VMLINUX_MEDIA_TYPE: &str = "application/vnd.vercel.local-sandbox.kernel.image.v1+zstd";
const INITRD_MEDIA_TYPE: &str = "application/vnd.vercel.local-sandbox.initrd.v1+gzip";
const VZ_RUNNER_MEDIA_TYPE: &str = "application/vnd.vercel.local-sandbox.vz-runner.binary.v1";
const NODE24_DISK_MEDIA_TYPE: &str =
    "application/vnd.vercel.local-sandbox.runtime-image.disk.v1+zstd";
const MAX_KERNEL_OR_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_COMPRESSED_ROOTFS_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Selectable runtime components managed by `runtime-lock.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeComponent {
    /// Guest Linux kernel (`vmlinux-arm64`) and initramfs (`initrd-arm64.cpio.gz`).
    Kernel,
    /// Native macOS `Virtualization.framework` Swift runner (`local-sandbox-vz`).
    VzRunner,
    /// Default prebuilt `node24` 30 GiB sparse ext4 root filesystem (`default.ext4`).
    Node24,
}

impl RuntimeComponent {
    /// All three runtime components in installation order.
    pub const ALL: [Self; 3] = [Self::Kernel, Self::VzRunner, Self::Node24];

    /// CLI/JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::VzRunner => "vz-runner",
            Self::Node24 => "node24",
        }
    }
}

/// Destination layout and policy flags for installing pinned runtime artifacts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeInstallPaths {
    /// Runtime binaries directory (e.g. `~/.cache/local-sandbox/runtime`).
    pub runtime_dir: PathBuf,
    /// Images directory (e.g. `~/.cache/local-sandbox/images`).
    pub images_dir: PathBuf,
    /// Filename of the default base disk image inside `images_dir` (e.g. `default.ext4`).
    pub default_image_filename: String,
}

impl RuntimeInstallPaths {
    /// Path to `vmlinux-arm64`.
    #[must_use]
    pub fn kernel_path(&self) -> PathBuf {
        self.runtime_dir.join("vmlinux-arm64")
    }

    /// Path to `initrd-arm64.cpio.gz`.
    #[must_use]
    pub fn initrd_path(&self) -> PathBuf {
        self.runtime_dir.join("initrd-arm64.cpio.gz")
    }

    /// Path to `local-sandbox-vz`.
    #[must_use]
    pub fn vz_runner_path(&self) -> PathBuf {
        self.runtime_dir.join("local-sandbox-vz")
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
    /// Target paths ensured.
    pub kernel_path: PathBuf,
    /// Immutable digest-keyed path to `vmlinux-arm64`.
    pub immutable_kernel_path: PathBuf,
    /// Target path to initrd.
    pub initrd_path: PathBuf,
    /// Immutable digest-keyed path to `initrd-arm64.cpio.gz`.
    pub immutable_initrd_path: PathBuf,
    /// Target path to `local-sandbox-vz`.
    pub vz_runner_path: PathBuf,
    /// Immutable digest-keyed path to `local-sandbox-vz`.
    pub immutable_vz_runner_path: PathBuf,
    /// Target path to `default.ext4`.
    pub default_image_path: PathBuf,
    /// Expected expanded SHA-256 hex digest of `default.ext4` from `runtime-lock.json`.
    pub default_image_expected_sha256: String,
}

/// Installs and verifies GHCR artifacts pinned in a [`RuntimeLock`].
#[derive(Debug)]
pub struct RuntimeInstaller {
    lock: RuntimeLock,
    paths: RuntimeInstallPaths,
    client_config: OciClientConfig,
}

impl RuntimeInstaller {
    /// Construct an installer backed by an explicit lockfile and target directories.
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
        }
    }

    /// Construct an installer using the compiled-in `runtime-lock.json`.
    pub fn with_embedded_lock(
        paths: RuntimeInstallPaths,
        client_config: OciClientConfig,
    ) -> OciResult<Self> {
        Ok(Self::new(RuntimeLock::embedded()?, paths, client_config))
    }

    /// Inspect cache status for all locked components without making network requests.
    pub fn status(&self) -> OciResult<Vec<RuntimeArtifactStatus>> {
        let receipt = read_installed_lock(&self.paths.runtime_dir);
        let runner_bin = self.selected_vz_runner_binary()?;

        let checks = [
            (
                RuntimeComponent::Kernel,
                self.paths.kernel_path(),
                self.lock.kernel.reference.clone(),
                self.lock.kernel.vmlinux_zst.uncompressed_sha256.clone(),
                self.lock.kernel.vmlinux_zst.uncompressed_size,
                false,
                false,
                "kernel.vmlinux",
            ),
            (
                RuntimeComponent::Kernel,
                self.paths.initrd_path(),
                self.lock.kernel.reference.clone(),
                self.lock.kernel.initrd_gz.sha256.clone(),
                self.lock.kernel.initrd_gz.size,
                false,
                false,
                "kernel.initrd",
            ),
            (
                RuntimeComponent::VzRunner,
                self.paths.vz_runner_path(),
                self.lock.vz_runner.reference.clone(),
                runner_bin.sha256.clone(),
                runner_bin.size,
                false,
                true,
                "vz_runner",
            ),
            (
                RuntimeComponent::Node24,
                self.paths.default_image_path(),
                self.lock.default_image.reference.clone(),
                self.lock.default_image.disk_zst.expanded_sha256.clone(),
                self.lock.default_image.disk_zst.expanded_size,
                true,
                false,
                "default_image",
            ),
        ];

        let mut statuses = Vec::with_capacity(checks.len());
        for (
            component,
            path,
            reference,
            expected_sha256,
            expected_size,
            is_ext4,
            requires_executable,
            key,
        ) in checks
        {
            let state = classify_cached_artifact(
                &path,
                &reference,
                &expected_sha256,
                expected_size,
                is_ext4,
                requires_executable,
                receipt.entries.get(key),
            );
            statuses.push(RuntimeArtifactStatus {
                component,
                path,
                reference,
                expected_sha256,
                expected_size,
                state,
            });
        }
        Ok(statuses)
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
                    RuntimeComponent::Kernel | RuntimeComponent::VzRunner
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
            return self.report(Vec::new(), cached);
        }

        if offline {
            let names: Vec<&str> = needed.iter().map(|c| c.as_str()).collect();
            return Err(OciError::Offline(format!(
                "missing or stale runtime artifacts ({}); run `local-sandbox runtime pull` while online",
                names.join(", ")
            )));
        }

        let client = OciClient::new(self.client_config.clone())?;
        let mut pulled = Vec::new();
        for component in needed {
            if let Some(cb) = progress {
                cb(&format!(
                    "Pulling pinned {} runtime artifact from GHCR",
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
                RuntimeComponent::Node24 => {
                    self.install_node24(&client, &mut receipt).await?;
                }
            }
            write_installed_lock(&self.paths.runtime_dir, &receipt)?;
            pulled.push(component);
        }

        self.report(pulled, cached)
    }

    fn report(
        &self,
        pulled: Vec<RuntimeComponent>,
        cached: Vec<RuntimeComponent>,
    ) -> OciResult<RuntimeInstallReport> {
        let vz_bin = self.selected_vz_runner_binary()?;
        let (immutable_kernel_path, immutable_initrd_path) = self.immutable_kernel_paths();
        Ok(RuntimeInstallReport {
            pulled,
            cached,
            kernel_path: self.paths.kernel_path(),
            immutable_kernel_path,
            initrd_path: self.paths.initrd_path(),
            immutable_initrd_path,
            vz_runner_path: self.paths.vz_runner_path(),
            immutable_vz_runner_path: self
                .immutable_binary_path(&vz_bin.sha256, "local-sandbox-vz"),
            default_image_path: self.paths.default_image_path(),
            default_image_expected_sha256: self.lock.default_image.disk_zst.expanded_sha256.clone(),
        })
    }

    fn immutable_binary_path(&self, sha256: &str, filename: &str) -> PathBuf {
        self.paths
            .runtime_dir
            .join("by-sha256")
            .join(sha256.to_ascii_lowercase())
            .join(filename)
    }

    fn immutable_kernel_paths(&self) -> (PathBuf, PathBuf) {
        let dir_key = self.lock.kernel.reference.split_once("@sha256:").map_or(
            self.lock.kernel.vmlinux_zst.uncompressed_sha256.as_str(),
            |(_, hex)| hex,
        );
        (
            self.immutable_binary_path(dir_key, "vmlinux-arm64"),
            self.immutable_binary_path(dir_key, "initrd-arm64.cpio.gz"),
        )
    }

    fn mirror_verified_artifacts_if_needed(
        &self,
        component: RuntimeComponent,
        receipt: &InstalledLockState,
    ) -> OciResult<()> {
        if component == RuntimeComponent::Kernel {
            let (immutable_kernel, immutable_initrd) = self.immutable_kernel_paths();
            let pairs = [
                (
                    self.paths.kernel_path(),
                    immutable_kernel,
                    &self.lock.kernel.vmlinux_zst.uncompressed_sha256,
                    self.lock.kernel.vmlinux_zst.uncompressed_size,
                    "kernel.vmlinux",
                ),
                (
                    self.paths.initrd_path(),
                    immutable_initrd,
                    &self.lock.kernel.initrd_gz.sha256,
                    self.lock.kernel.initrd_gz.size,
                    "kernel.initrd",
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
                    self.immutable_binary_path(&bin.sha256, "local-sandbox-vz"),
                    &self.lock.vz_runner.reference,
                    bin,
                    "vz_runner",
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
        self.lock
            .vz_runner
            .binaries
            .get("darwin-arm64")
            .ok_or_else(|| OciError::PlatformNotFound {
                reference: self.lock.vz_runner.reference.clone(),
                detail: "missing vz-runner binary for darwin-arm64".to_string(),
            })
    }

    fn is_component_valid(
        &self,
        component: RuntimeComponent,
        receipt: &InstalledLockState,
    ) -> OciResult<bool> {
        Ok(match component {
            RuntimeComponent::Kernel => {
                let (immutable_kernel, immutable_initrd) = self.immutable_kernel_paths();
                classify_cached_artifact(
                    &self.paths.kernel_path(),
                    &self.lock.kernel.reference,
                    &self.lock.kernel.vmlinux_zst.uncompressed_sha256,
                    self.lock.kernel.vmlinux_zst.uncompressed_size,
                    false,
                    false,
                    receipt.entries.get("kernel.vmlinux"),
                ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &immutable_kernel,
                        &self.lock.kernel.reference,
                        &self.lock.kernel.vmlinux_zst.uncompressed_sha256,
                        self.lock.kernel.vmlinux_zst.uncompressed_size,
                        false,
                        false,
                        None,
                    ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &self.paths.initrd_path(),
                        &self.lock.kernel.reference,
                        &self.lock.kernel.initrd_gz.sha256,
                        self.lock.kernel.initrd_gz.size,
                        false,
                        false,
                        receipt.entries.get("kernel.initrd"),
                    ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &immutable_initrd,
                        &self.lock.kernel.reference,
                        &self.lock.kernel.initrd_gz.sha256,
                        self.lock.kernel.initrd_gz.size,
                        false,
                        false,
                        None,
                    ) == ArtifactCacheState::Verified
            }
            RuntimeComponent::VzRunner => {
                let bin = self.selected_vz_runner_binary()?;
                let immutable = self.immutable_binary_path(&bin.sha256, "local-sandbox-vz");
                classify_cached_artifact(
                    &self.paths.vz_runner_path(),
                    &self.lock.vz_runner.reference,
                    &bin.sha256,
                    bin.size,
                    false,
                    true,
                    receipt.entries.get("vz_runner"),
                ) == ArtifactCacheState::Verified
                    && classify_cached_artifact(
                        &immutable,
                        &self.lock.vz_runner.reference,
                        &bin.sha256,
                        bin.size,
                        false,
                        true,
                        None,
                    ) == ArtifactCacheState::Verified
            }
            RuntimeComponent::Node24 => {
                classify_cached_artifact(
                    &self.paths.default_image_path(),
                    &self.lock.default_image.reference,
                    &self.lock.default_image.disk_zst.expanded_sha256,
                    self.lock.default_image.disk_zst.expanded_size,
                    true,
                    false,
                    receipt.entries.get("default_image"),
                ) == ArtifactCacheState::Verified
            }
        })
    }

    async fn install_kernel(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let img_ref = ImageReference::parse(&self.lock.kernel.reference)?;
        let manifest = fetch_single_manifest(client, &img_ref).await?;

        let vmlinux_desc = require_verified_layer(
            &manifest,
            &img_ref,
            &self.lock.kernel.vmlinux_zst.file,
            VMLINUX_MEDIA_TYPE,
            "kernel.vmlinux_zst",
            &self.lock.kernel.vmlinux_zst.compressed_sha256,
        )?;
        let initrd_layer = require_verified_layer(
            &manifest,
            &img_ref,
            &self.lock.kernel.initrd_gz.file,
            INITRD_MEDIA_TYPE,
            "kernel.initrd_gz",
            &self.lock.kernel.initrd_gz.sha256,
        )?;

        let staging = tempfile::Builder::new()
            .prefix(".tmp-kernel-")
            .tempdir_in(&self.paths.runtime_dir)?;
        let zst_path = staging.path().join(&self.lock.kernel.vmlinux_zst.file);
        client
            .download_blob_to_file(
                &img_ref,
                &vmlinux_desc.digest,
                &zst_path,
                MAX_KERNEL_OR_BINARY_BYTES,
            )
            .await?;

        let kernel_staged = staging.path().join("vmlinux-arm64");
        decompress_zstd_blocking(
            zst_path,
            kernel_staged.clone(),
            self.lock.kernel.vmlinux_zst.compressed_sha256.clone(),
            self.lock.kernel.vmlinux_zst.uncompressed_size,
            self.lock.kernel.vmlinux_zst.uncompressed_sha256.clone(),
            false,
            0o644,
        )
        .await?;

        let initrd_tmp = staging.path().join(&self.lock.kernel.initrd_gz.file);
        let initrd_len = client
            .download_blob_to_file(
                &img_ref,
                &initrd_layer.digest,
                &initrd_tmp,
                MAX_KERNEL_OR_BINARY_BYTES,
            )
            .await?;
        if initrd_len != self.lock.kernel.initrd_gz.size {
            return Err(OciError::DigestMismatch(format!(
                "initrd size {initrd_len} differed from lock {}",
                self.lock.kernel.initrd_gz.size
            )));
        }

        // Publish both files into an immutable digest-keyed pair before updating shared aliases
        // so concurrent pulls never expose a mismatched kernel/initrd pair.
        let (immutable_kernel_dest, immutable_initrd_dest) = self.immutable_kernel_paths();
        persist_file_atomic(&kernel_staged, &immutable_kernel_dest, 0o644)?;
        persist_file_atomic(&initrd_tmp, &immutable_initrd_dest, 0o644)?;

        let kernel_dest = self.paths.kernel_path();
        let initrd_dest = self.paths.initrd_path();
        persist_file_atomic(&kernel_staged, &kernel_dest, 0o644)?;
        persist_file_atomic(&initrd_tmp, &initrd_dest, 0o644)?;

        receipt.schema_version = 1;
        receipt.entries.insert(
            "kernel.vmlinux".to_string(),
            record_receipt(
                &kernel_dest,
                &self.lock.kernel.reference,
                &self.lock.kernel.vmlinux_zst.uncompressed_sha256,
                self.lock.kernel.vmlinux_zst.uncompressed_size,
            )?,
        );
        receipt.entries.insert(
            "kernel.initrd".to_string(),
            record_receipt(
                &initrd_dest,
                &self.lock.kernel.reference,
                &self.lock.kernel.initrd_gz.sha256,
                self.lock.kernel.initrd_gz.size,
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
        let immutable_dest = self.immutable_binary_path(&bin.sha256, "local-sandbox-vz");
        self.install_single_executable(
            client,
            &self.lock.vz_runner.reference,
            &bin,
            VZ_RUNNER_MEDIA_TYPE,
            &dest,
            &immutable_dest,
        )
        .await?;
        receipt.schema_version = 1;
        receipt.entries.insert(
            "vz_runner".to_string(),
            record_receipt(&dest, &self.lock.vz_runner.reference, &bin.sha256, bin.size)?,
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
        let img_ref = ImageReference::parse(reference)?;
        let manifest = fetch_single_manifest(client, &img_ref).await?;
        let layer =
            find_artifact_descriptor(&manifest, &artifact.file, media_type).ok_or_else(|| {
                OciError::InvalidManifest(format!(
                    "OCI artifact {img_ref} missing layer {}",
                    artifact.file
                ))
            })?;
        verify_layer_digest(&artifact.file, &layer.digest, &artifact.sha256)?;

        let staging = tempfile::Builder::new()
            .prefix(".tmp-bin-")
            .tempdir_in(&self.paths.runtime_dir)?;
        let tmp = staging.path().join(&artifact.file);
        let len = client
            .download_blob_to_file(&img_ref, &layer.digest, &tmp, MAX_KERNEL_OR_BINARY_BYTES)
            .await?;
        if len != artifact.size {
            return Err(OciError::DigestMismatch(format!(
                "downloaded {} size {len} differed from lock {}",
                artifact.file, artifact.size
            )));
        }
        persist_file_atomic(&tmp, immutable_dest, 0o755)?;
        persist_file_atomic(&tmp, dest, 0o755)
    }

    async fn install_node24(
        &self,
        client: &OciClient,
        receipt: &mut InstalledLockState,
    ) -> OciResult<()> {
        let img_ref = ImageReference::parse(&self.lock.default_image.reference)?;
        let manifest = fetch_single_manifest(client, &img_ref).await?;
        let disk = &self.lock.default_image.disk_zst;
        let layer = find_artifact_descriptor(&manifest, &disk.file, NODE24_DISK_MEDIA_TYPE)
            .ok_or_else(|| {
                OciError::InvalidManifest(format!(
                    "node24 runtime artifact {} missing {}",
                    img_ref, disk.file
                ))
            })?;
        verify_layer_digest(&disk.file, &layer.digest, &disk.compressed_sha256)?;

        let staging = tempfile::Builder::new()
            .prefix(".tmp-node24-")
            .tempdir_in(&self.paths.images_dir)?;
        let zst_path = staging.path().join(&disk.file);
        let len = client
            .download_blob_to_file(
                &img_ref,
                &layer.digest,
                &zst_path,
                MAX_COMPRESSED_ROOTFS_BYTES,
            )
            .await?;
        if len != disk.compressed_size {
            return Err(OciError::DigestMismatch(format!(
                "node24 compressed disk size {len} differed from lock {}",
                disk.compressed_size
            )));
        }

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

        receipt.schema_version = 1;
        receipt.entries.insert(
            "default_image".to_string(),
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

struct PullLockGuard(fs::File);

impl Drop for PullLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

async fn acquire_pull_lock_async(lock_file: &fs::File) -> OciResult<()> {
    let contended_kind = fs2::lock_contended_error().kind();
    loop {
        match lock_file.try_lock_exclusive() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == contended_kind => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => return Err(OciError::Io(err)),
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
    let mut reader = open_regular_nofollow(src)?;
    std::io::copy(&mut reader, temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    temp.persist(dest).map_err(|err| OciError::Io(err.error))?;
    Ok(())
}

fn open_pull_lock(runtime_dir: &Path) -> OciResult<fs::File> {
    let path = runtime_dir.join(PULL_LOCK_FILENAME);
    reject_if_symlink(&path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    Ok(opts.open(path)?)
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
        CompressedExt4Artifact, CompressedKernelArtifact, DefaultImageLockEntry, KernelLockEntry,
        RunnerLockEntry,
    };

    fn blob_sha256(bytes: &[u8]) -> String {
        crate::sparse::sha256_bytes(bytes)
    }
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

        let kernel_raw = b"fake-vmlinux-arm64-kernel".to_vec();
        let kernel_zst = zstd_compress(&kernel_raw);
        let initrd_gz = b"fake-initrd-cpio-gz".to_vec();
        let runner_bin = b"fake-local-sandbox-vz-binary".to_vec();

        let mut ext4_raw = vec![0_u8; 2 * 1024 * 1024];
        ext4_raw[0x438] = 0x53;
        ext4_raw[0x439] = 0xEF;
        ext4_raw[1024 * 1024..1024 * 1024 + 6].copy_from_slice(b"node24");
        let ext4_zst = zstd_compress(&ext4_raw);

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
            "vercel-labs/local-sandbox/kernel",
            vec![
                ("vmlinux-arm64.zst", VMLINUX_MEDIA_TYPE, kernel_zst.clone()),
                ("initrd-arm64.cpio.gz", INITRD_MEDIA_TYPE, initrd_gz.clone()),
            ],
        );
        let runner_digest = insert_artifact(
            "vercel-labs/local-sandbox/vz-runner",
            vec![(
                "local-sandbox-vz-darwin-arm64",
                VZ_RUNNER_MEDIA_TYPE,
                runner_bin.clone(),
            )],
        );
        let node24_digest = insert_artifact(
            "vercel-labs/local-sandbox/runtime-node24",
            vec![(
                "node24-arm64.ext4.zst",
                NODE24_DISK_MEDIA_TYPE,
                ext4_zst.clone(),
            )],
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

        let mut runner_bins = BTreeMap::new();
        runner_bins.insert(
            "darwin-arm64".to_string(),
            PlainArtifact {
                file: "local-sandbox-vz-darwin-arm64".to_string(),
                sha256: blob_sha256(&runner_bin),
                size: runner_bin.len() as u64,
            },
        );

        let lock = RuntimeLock {
            schema_version: 1,
            kernel: KernelLockEntry {
                reference: format!("{addr}/vercel-labs/local-sandbox/kernel@{kernel_digest}"),
                build_key: "kata-test".to_string(),
                vmlinux_zst: CompressedKernelArtifact {
                    file: "vmlinux-arm64.zst".to_string(),
                    compressed_sha256: blob_sha256(&kernel_zst),
                    compressed_size: kernel_zst.len() as u64,
                    uncompressed_sha256: blob_sha256(&kernel_raw),
                    uncompressed_size: kernel_raw.len() as u64,
                },
                initrd_gz: PlainArtifact {
                    file: "initrd-arm64.cpio.gz".to_string(),
                    sha256: blob_sha256(&initrd_gz),
                    size: initrd_gz.len() as u64,
                },
            },
            vz_runner: RunnerLockEntry {
                reference: format!("{addr}/vercel-labs/local-sandbox/vz-runner@{runner_digest}"),
                protocol_version: 1,
                build_key: "vz-v1-test".to_string(),
                signing: "ad-hoc".to_string(),
                binaries: runner_bins,
            },
            default_image: DefaultImageLockEntry {
                runtime: "node24".to_string(),
                reference: format!(
                    "{addr}/vercel-labs/local-sandbox/runtime-node24@{node24_digest}"
                ),
                build_key: "node24-test".to_string(),
                disk_zst: CompressedExt4Artifact {
                    file: "node24-arm64.ext4.zst".to_string(),
                    compressed_sha256: blob_sha256(&ext4_zst),
                    compressed_size: ext4_zst.len() as u64,
                    expanded_sha256: blob_sha256(&ext4_raw),
                    expanded_size: ext4_raw.len() as u64,
                },
            },
        };
        (addr, lock, requests, handle)
    }

    #[tokio::test]
    async fn runtime_installer_pulls_caches_repairs_and_honors_offline() {
        let (_addr, lock, requests, handle) = start_mock_ghcr().await;
        let dir = tempfile::tempdir().unwrap();
        let paths = RuntimeInstallPaths {
            runtime_dir: dir.path().join("runtime"),
            images_dir: dir.path().join("images"),
            default_image_filename: "default.ext4".to_string(),
        };
        let installer = RuntimeInstaller::new(
            lock,
            paths.clone(),
            OciClientConfig {
                allow_insecure_localhost: true,
                credentials: CredentialLookupOptions {
                    docker_config_dir: Some(PathBuf::from("/nonexistent-docker-cfg")),
                    allow_gh_cli_token: false,
                },
                ..OciClientConfig::default()
            },
        );

        let offline_err = installer
            .ensure_components(&RuntimeComponent::ALL, true, false, None)
            .await
            .unwrap_err();
        assert!(matches!(offline_err, OciError::Offline(_)));
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        let first = installer
            .ensure_components(&RuntimeComponent::ALL, false, false, None)
            .await
            .unwrap();
        assert_eq!(first.pulled.len(), 3);
        assert!(first.cached.is_empty());
        assert!(first.immutable_vz_runner_path.is_file());
        assert_eq!(
            fs::read(&first.immutable_vz_runner_path).unwrap(),
            fs::read(&first.vz_runner_path).unwrap()
        );
        assert!(paths.kernel_path().is_file());
        assert!(paths.initrd_path().is_file());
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
            .ensure_components(&RuntimeComponent::ALL, true, false, None)
            .await
            .unwrap();
        assert!(second.pulled.is_empty());
        assert_eq!(second.cached.len(), 3);
        assert_eq!(requests.load(Ordering::SeqCst), requests_after_first);

        // Corrupt vz_runner -> offline fails, online repairs only vz_runner.
        fs::write(paths.vz_runner_path(), b"corrupt-runner").unwrap();
        assert!(matches!(
            installer
                .ensure_components(&RuntimeComponent::ALL, true, false, None)
                .await
                .unwrap_err(),
            OciError::Offline(_)
        ));
        let repaired = installer
            .ensure_components(&RuntimeComponent::ALL, false, false, None)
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
                .ensure_components(&RuntimeComponent::ALL, false, false, None)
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
}
