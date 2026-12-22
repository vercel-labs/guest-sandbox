//! Digest-keyed OCI rootfs image cache and architecture-aware [`ImageResolver`].
//!
//! Arbitrary OCI image references are pulled via [`crate::OciClient`], unpacked into
//! sparse pure-ext4 rootfs disks via an injected [`UnpackVmRunner`], and cached under
//! `<images_dir>/oci/<digest_hex>/`.

use crate::{
    client::{OciClient, OciClientConfig, PlatformArch, ResolvedImageManifest},
    error::OciError,
    reference::ImageReference,
    sparse::{atomic_write_bytes, open_regular_nofollow, reject_if_symlink},
    unpack::{
        compute_unpack_disk_size_mib, LayerCompression, OciImageConfig, OciLayerInput,
        UnpackVmRequest, UnpackVmRunner,
    },
};
use guest_sandbox_core::{
    runtime::{ImageResolver, ResolvedSandboxImage},
    validate_file_path, SandboxArchitecture, SandboxError, SandboxResult,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const DEFAULT_ALIASES: [&str; 3] = ["vercel/sandbox/node:24", "node24", "default"];
const CANONICAL_DEFAULT_IMAGE: &str = "vercel/sandbox/node:24";
const CACHE_SCHEMA_VERSION: u32 = 1;
const MAX_IMAGE_LAYERS: usize = 128;
const MAX_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_TOTAL_COMPRESSED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const OCI_DIR_NAME: &str = "oci";
const LOCKS_DIR_NAME: &str = ".locks";
const STAGING_DIR_NAME: &str = ".staging";
const TAG_INDEX_FILENAME: &str = "tags.json";
const TAG_LOCK_FILENAME: &str = ".tags.lock";
const DISK_FILENAME: &str = "disk.ext4";
const METADATA_FILENAME: &str = "metadata.json";
const EXT4_SUPERBLOCK_MAGIC_OFFSET: u64 = 0x438;
const EXT4_SUPERBLOCK_MAGIC: [u8; 2] = [0x53, 0xEF];

/// Return `true` when `raw` matches one of the built-in default `node24` image aliases.
#[must_use]
pub fn is_default_image_alias(raw: &str) -> bool {
    DEFAULT_ALIASES.contains(&raw.trim())
}

/// Per-digest metadata persisted beside `disk.ext4`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedImageMetadata {
    /// Cache schema version.
    pub schema_version: u32,
    /// Platform image manifest digest (`sha256:<64hex>`).
    pub digest: String,
    /// Guest/userland architecture of the unpacked rootfs.
    pub architecture: SandboxArchitecture,
    /// Sanitized OCI `WORKDIR`, if present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<String>,
    /// Optional OCI `USER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// OCI `ENV` entries (`KEY=VALUE`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Virtual ext4 size in mebibytes.
    pub disk_size_mib: u64,
    /// Unix milliseconds when this image was unpacked into the cache.
    pub created_at_unix_ms: u64,
    /// First image reference that populated this digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

/// Summary of one cached OCI ext4 image returned by [`OciImageResolver::list_images`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedImageEntry {
    /// Platform manifest digest (`sha256:<64hex>`).
    pub digest: String,
    /// Canonical tag references currently pointing to this image.
    pub tags: Vec<String>,
    /// Guest/userland architecture (`Arm64` or `X86_64`).
    pub architecture: SandboxArchitecture,
    /// Inherited OCI `WORKDIR`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<String>,
    /// Path to `disk.ext4` on the host.
    pub disk_path: PathBuf,
    /// Apparent sparse file size in bytes.
    pub logical_bytes: u64,
    /// Allocated physical blocks on disk in bytes.
    pub physical_bytes: u64,
    /// Virtual ext4 size in mebibytes.
    pub disk_size_mib: u64,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
}

/// Summary returned by [`OciImageResolver::remove_image`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RemovedImageReport {
    /// Canonical tag entries removed from `tags.json`.
    pub removed_tags: Vec<String>,
    /// Digest directories deleted from the OCI cache (`sha256:<64hex>`).
    pub removed_digests: Vec<String>,
    /// Approximate physical disk space freed in bytes.
    pub freed_physical_bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct TagIndex {
    schema_version: u32,
    #[serde(default)]
    tags: BTreeMap<String, TagRecord>,
    #[serde(default)]
    indexes: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TagRecord {
    top_level_digest: String,
    #[serde(default)]
    platforms: BTreeMap<String, String>,
    updated_at_unix_ms: u64,
}

/// Process-wide cancellation flag tripped during graceful daemon shutdown so
/// in-flight OCI network downloads abort promptly instead of blocking `quiesce_mutations`
/// for tens of minutes (VULN-23341).
fn global_pull_shutdown_signal() -> &'static (AtomicBool, tokio::sync::Notify) {
    static SIGNAL: OnceLock<(AtomicBool, tokio::sync::Notify)> = OnceLock::new();
    SIGNAL.get_or_init(|| (AtomicBool::new(false), tokio::sync::Notify::new()))
}

/// Signal all in-flight OCI network pulls in this process to cancel promptly.
///
/// Called by `guest-sandbox-daemon` when graceful shutdown begins so stalled
/// registry downloads do not block mutation quiescence indefinitely.
pub fn cancel_inflight_oci_pulls() {
    let (flag, notify) = global_pull_shutdown_signal();
    flag.store(true, Ordering::SeqCst);
    notify.notify_waiters();
}

/// Clear the process-wide OCI pull shutdown flag (used when a new daemon instance
/// starts in the same process, such as in integration tests).
pub fn reset_inflight_oci_pull_cancellation() {
    let (flag, _) = global_pull_shutdown_signal();
    flag.store(false, Ordering::SeqCst);
}

async fn run_cancellable_with_deadline<T, F>(
    label: &str,
    deadline: Instant,
    fut: F,
) -> SandboxResult<T>
where
    F: std::future::Future<Output = SandboxResult<T>>,
{
    let (flag, notify) = global_pull_shutdown_signal();
    // Note: `global_pull_shutdown_signal` is process-scoped for daemon shutdown.
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if flag.load(Ordering::SeqCst) {
        return Err(SandboxError::conflict(format!(
            "image pull for {label} cancelled by daemon shutdown"
        )));
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(SandboxError::provider(format!(
            "image pull for {label} exceeded total pull deadline"
        )));
    };
    tokio::select! {
        biased;
        () = notified => Err(SandboxError::conflict(format!(
            "image pull for {label} cancelled by daemon shutdown"
        ))),
        res = tokio::time::timeout(remaining, fut) => match res {
            Ok(inner) => inner,
            Err(_) => Err(SandboxError::provider(format!(
                "image pull for {label} exceeded total pull deadline"
            ))),
        },
    }
}

/// Architecture-parameterized OCI image puller, unpacker, and disk cache backing
/// [`ImageResolver`] across macOS (`VzProvider`) and Linux (`LinuxProvider`).
#[derive(Clone)]
pub struct OciImageResolver {
    images_dir: PathBuf,
    base_image_path: PathBuf,
    native_architecture: SandboxArchitecture,
    supported_architectures: Vec<SandboxArchitecture>,
    offline: bool,
    oci_config: OciClientConfig,
    unpacker: Arc<dyn UnpackVmRunner>,
}

impl OciImageResolver {
    /// Build an architecture-aware resolver with an explicit [`UnpackVmRunner`].
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        images_dir: PathBuf,
        base_image_path: PathBuf,
        native_architecture: SandboxArchitecture,
        mut supported_architectures: Vec<SandboxArchitecture>,
        offline: bool,
        oci_config: OciClientConfig,
        unpacker: Arc<dyn UnpackVmRunner>,
    ) -> Self {
        if !supported_architectures.contains(&native_architecture) {
            supported_architectures.insert(0, native_architecture);
        }
        Self {
            images_dir,
            base_image_path,
            native_architecture,
            supported_architectures,
            offline,
            oci_config,
            unpacker,
        }
    }

    /// Override the microVM unpacker runner (for unit tests or custom transports).
    #[must_use]
    pub fn with_unpacker(mut self, unpacker: Arc<dyn UnpackVmRunner>) -> Self {
        self.unpacker = unpacker;
        self
    }

    /// Return the native guest architecture for this resolver.
    #[must_use]
    pub const fn native_architecture(&self) -> SandboxArchitecture {
        self.native_architecture
    }

    /// Return all guest architectures supported by this resolver.
    #[must_use]
    pub fn supported_architectures(&self) -> &[SandboxArchitecture] {
        &self.supported_architectures
    }

    /// Pull or reuse a cached OCI image and return its local ext4 disk path and metadata.
    pub async fn pull_image(
        &self,
        raw_ref: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        let trimmed = raw_ref.trim();
        if trimmed.is_empty() {
            return Err(SandboxError::invalid_request("image must not be empty"));
        }
        if let Some(resolved) = self.try_default_alias(trimmed, requested_architecture)? {
            return Ok(resolved);
        }
        if let Some(req) = requested_architecture {
            if !self.supports_architecture(req) {
                return Err(SandboxError::unsupported("architecture"));
            }
        }

        let reference = ImageReference::parse(trimmed)
            .map_err(|err| SandboxError::invalid_request(format!("invalid image ref: {err}")))?;

        if let Some(digest) = reference.digest() {
            return self
                .resolve_digest_reference(&reference, digest, requested_architecture)
                .await;
        }
        self.resolve_tag_reference(&reference, requested_architecture)
            .await
    }

    /// List all cached OCI images in `<images_dir>/oci/`.
    pub fn list_images(&self) -> SandboxResult<Vec<CachedImageEntry>> {
        let _lock = self.lock_tag_index()?;
        let index = self.read_tag_index()?;
        let oci_root = self.oci_root();
        if !oci_root.is_dir() {
            return Ok(Vec::new());
        }

        let mut tags_by_digest: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (tag, record) in &index.tags {
            for digest in record.platforms.values() {
                tags_by_digest
                    .entry(digest.clone())
                    .or_default()
                    .push(tag.clone());
            }
        }

        let mut entries = Vec::new();
        for dir_entry in fs::read_dir(&oci_root).map_err(|err| {
            SandboxError::provider(format!("read OCI cache {}: {err}", oci_root.display()))
        })? {
            let dir_entry = dir_entry
                .map_err(|err| SandboxError::provider(format!("read OCI cache entry: {err}")))?;
            let Some(hex) = dir_entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_sha256_hex(&hex) || !dir_entry.path().is_dir() {
                continue;
            }
            let digest = format!("sha256:{hex}");
            let Some(cached) = self.read_cached_digest(&digest)? else {
                continue;
            };
            let (logical_bytes, physical_bytes) = disk_size_stats(&cached.disk_path)?;
            entries.push(CachedImageEntry {
                digest: digest.clone(),
                tags: tags_by_digest.remove(&digest).unwrap_or_default(),
                architecture: cached.metadata.architecture,
                default_cwd: cached.metadata.default_cwd,
                disk_path: cached.disk_path,
                logical_bytes,
                physical_bytes,
                disk_size_mib: cached.metadata.disk_size_mib,
                created_at_unix_ms: cached.metadata.created_at_unix_ms,
            });
        }
        entries.sort_by(|a, b| a.digest.cmp(&b.digest));
        Ok(entries)
    }

    /// Remove a cached image by tag reference, `sha256:<hex>`, or unique hex digest prefix.
    pub fn remove_image(&self, target: &str) -> SandboxResult<RemovedImageReport> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(SandboxError::invalid_request(
                "image target must not be empty",
            ));
        }

        let _tags_lock = self.lock_tag_index()?;
        let mut index = self.read_tag_index()?;
        let mut report = RemovedImageReport::default();
        let mut candidate_digests = BTreeSet::new();

        if let Some(hex_target) = parse_digest_or_hex_prefix(trimmed) {
            let matched = self.match_digest_targets(&index, hex_target)?;
            if matched.is_empty() {
                return Err(SandboxError::invalid_request(format!(
                    "no cached image matching digest {trimmed}"
                )));
            }
            let mut explicit_targets = BTreeSet::new();
            for digest in &matched {
                explicit_targets.insert(digest.clone());
                candidate_digests.insert(digest.clone());
                if let Some(children) = index.indexes.remove(digest) {
                    candidate_digests.extend(children.into_values());
                }
            }
            self.prune_tags_referencing(&mut index, &explicit_targets, &mut report);
            prune_index_children(&mut index, &explicit_targets);
        } else {
            let parsed = ImageReference::parse(trimmed).map_err(|err| {
                SandboxError::invalid_request(format!("invalid image reference {trimmed}: {err}"))
            })?;
            let Some(tag_key) = parsed.canonical_tag_key() else {
                return Err(SandboxError::invalid_request(format!(
                    "malformed image target: {trimmed}"
                )));
            };
            let Some(removed) = index.tags.remove(&tag_key) else {
                return Err(SandboxError::invalid_request(format!(
                    "cached image tag not found: {tag_key}"
                )));
            };
            report.removed_tags.push(tag_key);
            candidate_digests.extend(removed.platforms.into_values());
            prune_index_if_unreferenced(&mut index, &removed.top_level_digest);
        }

        let referenced = collect_referenced_digests(&index);
        let mut delete_guards = Vec::new();
        let mut digests_to_delete = Vec::new();
        for digest in candidate_digests {
            if referenced.contains(&digest) {
                continue;
            }
            let hex = extract_sha256_hex(&digest)?;
            let Some(lease_guard) = self.try_lock_lease_exclusive(hex)? else {
                return Err(SandboxError::conflict(format!(
                    "cached image {digest} is currently in use; retry after sandbox creation completes"
                )));
            };
            let Some(digest_guard) = self.try_lock_digest_exclusive(hex)? else {
                return Err(SandboxError::conflict(format!(
                    "cached image {digest} is currently being updated; retry shortly"
                )));
            };
            delete_guards.push((lease_guard, digest_guard));
            digests_to_delete.push(digest);
        }

        self.write_tag_index(&index)?;

        for digest in digests_to_delete {
            let hex = extract_sha256_hex(&digest)?;
            let dir = self.digest_dir(hex);
            if dir.exists() {
                let (_, physical_bytes) =
                    disk_size_stats(&dir.join(DISK_FILENAME)).unwrap_or((0, 0));
                fs::remove_dir_all(&dir).map_err(|err| {
                    SandboxError::provider(format!("remove {}: {err}", dir.display()))
                })?;
                report.removed_digests.push(digest);
                report.freed_physical_bytes =
                    report.freed_physical_bytes.saturating_add(physical_bytes);
            }
        }
        drop(delete_guards);
        Ok(report)
    }

    /// Record a tag -> platform digest mapping in `tags.json` (used internally and by tests).
    #[doc(hidden)]
    pub fn record_tag_for_test(
        &self,
        tag_key: Option<&str>,
        top_level_digest: &str,
        platform_digest: &str,
        oci_arch: &str,
    ) -> SandboxResult<()> {
        self.record_pull_in_tag_index(tag_key, top_level_digest, platform_digest, oci_arch)
    }

    fn supports_architecture(&self, arch: SandboxArchitecture) -> bool {
        self.supported_architectures.contains(&arch)
    }

    fn fallback_architecture(&self) -> Option<SandboxArchitecture> {
        self.supported_architectures
            .iter()
            .copied()
            .find(|&arch| arch != self.native_architecture)
    }

    fn try_default_alias(
        &self,
        trimmed: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<Option<ResolvedSandboxImage>> {
        if !is_default_image_alias(trimmed) {
            return Ok(None);
        }
        if let Some(req) = requested_architecture {
            if req != self.native_architecture {
                return Err(SandboxError::unsupported("architecture"));
            }
        }
        validate_ext4_image_file(&self.base_image_path, true)?;
        Ok(Some(ResolvedSandboxImage {
            disk_path: self.base_image_path.clone(),
            architecture: self.native_architecture,
            image_ref: CANONICAL_DEFAULT_IMAGE.to_string(),
            default_cwd: None,
            disk_lease: None,
        }))
    }

    async fn resolve_digest_reference(
        &self,
        reference: &ImageReference,
        digest: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        let hex = extract_sha256_hex(digest)?;
        let lease = self.acquire_disk_lease_shared_async(hex).await?;
        if let Some(cached) = self.read_cached_digest(digest)? {
            self.ensure_arch_compatible(cached.metadata.architecture, requested_architecture)?;
            return Ok(cached.into_resolved(reference.to_string(), Some(lease)));
        }
        drop(lease);

        let index = {
            let _lock = self.lock_tag_index()?;
            self.read_tag_index()?
        };
        if let Some(platforms) = index.indexes.get(digest) {
            if let Some(resolved) = self
                .select_cached_platform(
                    platforms,
                    requested_architecture,
                    &reference.to_string(),
                    self.offline,
                )
                .await?
            {
                return Ok(resolved);
            }
        }

        if self.offline {
            return Err(SandboxError::provider(format!(
                "image {reference} is not cached and offline mode is enabled"
            )));
        }

        self.pull_and_cache(reference, None, requested_architecture)
            .await
    }

    async fn resolve_tag_reference(
        &self,
        reference: &ImageReference,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        let Some(tag_key) = reference.canonical_tag_key() else {
            return Err(SandboxError::invalid_request(format!(
                "missing tag on non-digest image reference {reference}"
            )));
        };
        let cached_record = {
            let _lock = self.lock_tag_index()?;
            self.read_tag_index()?.tags.get(&tag_key).cloned()
        };

        if self.offline {
            return self
                .resolve_cached_tag_only(&tag_key, cached_record.as_ref(), requested_architecture)
                .await?
                .ok_or_else(|| {
                    SandboxError::provider(format!(
                        "image {tag_key} is not cached for requested architecture and offline mode is enabled"
                    ))
                });
        }

        let pull_deadline = Instant::now() + self.oci_config.total_pull_timeout;
        let client =
            OciClient::new(self.oci_config.clone()).map_err(|err| map_oci_error(&tag_key, err))?;

        let head_res = run_cancellable_with_deadline(&tag_key, pull_deadline, async {
            Ok(client.head_manifest(reference).await)
        })
        .await?;

        match head_res {
            Ok(head) => {
                if let (Some(upstream_digest), Some(record)) =
                    (head.digest.as_deref(), cached_record.as_ref())
                {
                    if record
                        .top_level_digest
                        .eq_ignore_ascii_case(upstream_digest)
                    {
                        // Online unspecified-arch lookups only fast-hit the native architecture
                        // so an earlier non-native fallback pull never suppresses an upstream
                        // native manifest.
                        if let Some(hit) = self
                            .select_cached_platform(
                                &record.platforms,
                                requested_architecture,
                                &tag_key,
                                false,
                            )
                            .await?
                        {
                            return Ok(hit);
                        }
                    }
                }
            }
            Err(err) if err.is_offline_fallback_eligible() => {
                if let Some(hit) = self
                    .resolve_cached_tag_only(
                        &tag_key,
                        cached_record.as_ref(),
                        requested_architecture,
                    )
                    .await?
                {
                    tracing::warn!(
                        image = %tag_key,
                        error = %err,
                        "registry unreachable during HEAD check; serving cached image"
                    );
                    return Ok(hit);
                }
                return Err(map_oci_error(&tag_key, err));
            }
            Err(err) => return Err(map_oci_error(&tag_key, err)),
        }

        self.pull_and_cache(reference, Some(tag_key), requested_architecture)
            .await
    }

    async fn resolve_cached_tag_only(
        &self,
        tag_key: &str,
        record: Option<&TagRecord>,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<Option<ResolvedSandboxImage>> {
        let Some(record) = record else {
            return Ok(None);
        };
        self.select_cached_platform(
            &record.platforms,
            requested_architecture,
            tag_key,
            self.fallback_architecture().is_some(),
        )
        .await
    }

    async fn select_cached_platform(
        &self,
        platforms: &BTreeMap<String, String>,
        requested_architecture: Option<SandboxArchitecture>,
        image_ref: &str,
        allow_cached_fallback: bool,
    ) -> SandboxResult<Option<ResolvedSandboxImage>> {
        let mut candidates: Vec<&'static str> = Vec::with_capacity(2);
        if let Some(req) = requested_architecture {
            if !self.supports_architecture(req) {
                return Err(SandboxError::unsupported("architecture"));
            }
            candidates.push(sandbox_arch_to_oci(req));
        } else {
            candidates.push(sandbox_arch_to_oci(self.native_architecture));
            if allow_cached_fallback {
                if let Some(fallback) = self.fallback_architecture() {
                    candidates.push(sandbox_arch_to_oci(fallback));
                }
            }
        }
        for arch_key in candidates {
            if let Some(digest) = platforms.get(arch_key) {
                let hex = extract_sha256_hex(digest)?;
                let lease = self.acquire_disk_lease_shared_async(hex).await?;
                if let Some(cached) = self.read_cached_digest(digest)? {
                    self.ensure_arch_compatible(
                        cached.metadata.architecture,
                        requested_architecture,
                    )?;
                    return Ok(Some(
                        cached.into_resolved(image_ref.to_string(), Some(lease)),
                    ));
                }
            }
        }
        Ok(None)
    }

    async fn pull_and_cache(
        &self,
        reference: &ImageReference,
        tag_key: Option<String>,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        let label = tag_key.clone().unwrap_or_else(|| reference.to_string());
        let pull_deadline = Instant::now() + self.oci_config.total_pull_timeout;
        let client =
            OciClient::new(self.oci_config.clone()).map_err(|err| map_oci_error(&label, err))?;
        let (preferred_arch, allow_amd64_fallback) = match requested_architecture {
            Some(req) => {
                if !self.supports_architecture(req) {
                    return Err(SandboxError::unsupported("architecture"));
                }
                (sandbox_arch_to_platform(req), false)
            }
            None => (
                sandbox_arch_to_platform(self.native_architecture),
                self.native_architecture == SandboxArchitecture::Arm64
                    && self.supports_architecture(SandboxArchitecture::X86_64),
            ),
        };

        let resolved = run_cancellable_with_deadline(&label, pull_deadline, async {
            client
                .resolve_image_manifest(reference, preferred_arch, allow_amd64_fallback)
                .await
                .map_err(|err| map_oci_error(&label, err))
        })
        .await?;

        let selected_arch = match resolved.architecture {
            PlatformArch::Arm64 => SandboxArchitecture::Arm64,
            PlatformArch::Amd64 => SandboxArchitecture::X86_64,
        };
        self.ensure_arch_compatible(selected_arch, requested_architecture)?;

        let platform_hex = extract_sha256_hex(&resolved.platform_manifest_digest)?.to_string();
        // Hold shared disk lease BEFORE digest lock, across tag publication, and onto ResolvedSandboxImage
        // so concurrent `image rm` cannot delete the disk while pulling or before cloning.
        let disk_lease = self.acquire_disk_lease_shared_async(&platform_hex).await?;
        let (cached, disk_lease) = self
            .materialize_platform_image(
                &client,
                reference,
                &label,
                &resolved,
                &platform_hex,
                selected_arch,
                disk_lease,
                pull_deadline,
            )
            .await?;

        self.record_pull_in_tag_index(
            tag_key.as_deref(),
            &resolved.top_level_digest,
            &resolved.platform_manifest_digest,
            resolved.architecture.as_oci_arch(),
        )?;

        Ok(cached.into_resolved(label, Some(disk_lease)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn materialize_platform_image(
        &self,
        client: &OciClient,
        reference: &ImageReference,
        label: &str,
        resolved: &ResolvedImageManifest,
        platform_hex: &str,
        selected_arch: SandboxArchitecture,
        disk_lease: ImageLease,
        pull_deadline: Instant,
    ) -> SandboxResult<(CachedDisk, ImageLease)> {
        let digest_lock = self.lock_digest_async(platform_hex).await?;
        if let Some(existing) = self.read_cached_digest(&resolved.platform_manifest_digest)? {
            return Ok((existing, disk_lease));
        }

        if resolved.layers.is_empty() {
            return Err(SandboxError::provider(format!(
                "image {label} has zero filesystem layers"
            )));
        }
        if resolved.layers.len() > MAX_IMAGE_LAYERS {
            return Err(SandboxError::provider(format!(
                "image {label} has {} layers (limit {MAX_IMAGE_LAYERS})",
                resolved.layers.len()
            )));
        }

        let staging_root = self.oci_root().join(STAGING_DIR_NAME);
        reject_if_symlink_core(&self.images_dir)?;
        reject_if_symlink_core(&self.oci_root())?;
        fs::create_dir_all(&staging_root).map_err(|err| {
            SandboxError::provider(format!("create staging {}: {err}", staging_root.display()))
        })?;
        let staging = tempfile::Builder::new()
            .prefix(".pull-")
            .tempdir_in(&staging_root)
            .map_err(|err| SandboxError::provider(format!("create pull tempdir: {err}")))?;

        let mut layer_inputs = Vec::with_capacity(resolved.layers.len());
        let mut total_compressed_bytes = 0_u64;
        for (idx, layer) in resolved.layers.iter().enumerate() {
            let _ = extract_sha256_hex(&layer.digest)?;
            let layer_path = staging.path().join(format!("layer-{idx:04}.tar"));
            let bytes = run_cancellable_with_deadline(label, pull_deadline, async {
                client
                    .download_blob_to_file(reference, &layer.digest, &layer_path, MAX_LAYER_BYTES)
                    .await
                    .map_err(|err| map_oci_error(label, err))
            })
            .await?;
            total_compressed_bytes = total_compressed_bytes
                .checked_add(bytes)
                .filter(|total| *total <= MAX_TOTAL_COMPRESSED_BYTES)
                .ok_or_else(|| {
                    SandboxError::provider(format!(
                        "image {label} compressed size exceeds limit of {MAX_TOTAL_COMPRESSED_BYTES} bytes"
                    ))
                })?;
            layer_inputs.push(OciLayerInput {
                path: layer_path,
                compression: LayerCompression::Auto,
            });
        }

        let disk_size_mib = compute_unpack_disk_size_mib(total_compressed_bytes);
        let sanitized_cwd = sanitize_working_dir(resolved.oci_config.working_dir.as_deref());
        let staged_disk = staging.path().join(DISK_FILENAME);
        let oci_cfg = OciImageConfig {
            user: resolved.oci_config.user.clone(),
            working_dir: sanitized_cwd.clone(),
            env: resolved.oci_config.env.clone(),
        };

        let mut unpack_req = UnpackVmRequest::new(layer_inputs, staged_disk.clone());
        unpack_req.disk_size_mib = disk_size_mib;
        unpack_req.oci_config = Some(oci_cfg);

        // Move digest lock, disk lease, and staging dir into the blocking worker so cancellation
        // of the outer future cannot clean up inputs or unlock the digest while unpacking runs.
        let unpacker = Arc::clone(&self.unpacker);
        let (_digest_lock, _staging, disk_lease, unpack_outcome) =
            tokio::task::spawn_blocking(move || {
                let outcome = unpacker.unpack(unpack_req).map(|_| ());
                (digest_lock, staging, disk_lease, outcome)
            })
            .await
            .map_err(|err| SandboxError::provider(format!("unpack worker panicked: {err}")))?;
        unpack_outcome?;

        validate_ext4_image_file(&staged_disk, false)?;

        let metadata = CachedImageMetadata {
            schema_version: CACHE_SCHEMA_VERSION,
            digest: resolved.platform_manifest_digest.clone(),
            architecture: selected_arch,
            default_cwd: sanitized_cwd,
            user: resolved.oci_config.user.clone(),
            env: resolved.oci_config.env.clone(),
            disk_size_mib,
            created_at_unix_ms: now_unix_ms(),
            source_ref: Some(label.to_string()),
        };
        let cached = self.publish_cached_disk(platform_hex, &staged_disk, metadata)?;
        Ok((cached, disk_lease))
    }

    fn publish_cached_disk(
        &self,
        platform_hex: &str,
        staged_disk: &Path,
        metadata: CachedImageMetadata,
    ) -> SandboxResult<CachedDisk> {
        let digest_dir = self.digest_dir(platform_hex);
        reject_if_symlink_core(&digest_dir)?;
        fs::create_dir_all(&digest_dir).map_err(|err| {
            SandboxError::provider(format!("create {}: {err}", digest_dir.display()))
        })?;
        let dest_disk = digest_dir.join(DISK_FILENAME);
        let dest_meta = digest_dir.join(METADATA_FILENAME);
        reject_if_symlink_core(&dest_disk)?;
        reject_if_symlink_core(&dest_meta)?;

        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .map_err(|err| SandboxError::provider(format!("encode image metadata: {err}")))?;
        // Publish ext4 image before metadata.json so readers never observe metadata without disk.
        fs::rename(staged_disk, &dest_disk).map_err(|err| {
            SandboxError::provider(format!("publish {}: {err}", dest_disk.display()))
        })?;
        atomic_write_bytes(&dest_meta, &meta_bytes, 0o600).map_err(|err| {
            SandboxError::provider(format!("write {}: {err}", dest_meta.display()))
        })?;

        Ok(CachedDisk {
            disk_path: dest_disk,
            metadata,
        })
    }

    fn record_pull_in_tag_index(
        &self,
        tag_key: Option<&str>,
        top_level_digest: &str,
        platform_digest: &str,
        oci_arch: &str,
    ) -> SandboxResult<()> {
        let _lock = self.lock_tag_index()?;
        let mut index = self.read_tag_index()?;
        index.schema_version = CACHE_SCHEMA_VERSION;
        let now = now_unix_ms();

        if let Some(tag) = tag_key {
            match index.tags.get_mut(tag) {
                Some(existing)
                    if existing
                        .top_level_digest
                        .eq_ignore_ascii_case(top_level_digest) =>
                {
                    existing
                        .platforms
                        .insert(oci_arch.to_string(), platform_digest.to_string());
                    existing.updated_at_unix_ms = now;
                }
                _ => {
                    let mut platforms = BTreeMap::new();
                    platforms.insert(oci_arch.to_string(), platform_digest.to_string());
                    index.tags.insert(
                        tag.to_string(),
                        TagRecord {
                            top_level_digest: top_level_digest.to_string(),
                            platforms,
                            updated_at_unix_ms: now,
                        },
                    );
                }
            }
        }

        if !top_level_digest.eq_ignore_ascii_case(platform_digest) {
            index
                .indexes
                .entry(top_level_digest.to_string())
                .or_default()
                .insert(oci_arch.to_string(), platform_digest.to_string());
        }

        self.write_tag_index(&index)
    }

    fn ensure_arch_compatible(
        &self,
        actual: SandboxArchitecture,
        requested: Option<SandboxArchitecture>,
    ) -> SandboxResult<()> {
        if let Some(req) = requested {
            if actual != req {
                return Err(SandboxError::unsupported("architecture"));
            }
        }
        if !self.supports_architecture(actual) {
            return Err(SandboxError::unsupported("architecture"));
        }
        Ok(())
    }

    fn oci_root(&self) -> PathBuf {
        self.images_dir.join(OCI_DIR_NAME)
    }

    fn digest_dir(&self, digest_hex: &str) -> PathBuf {
        self.oci_root().join(digest_hex)
    }

    fn tag_index_path(&self) -> PathBuf {
        self.images_dir.join(TAG_INDEX_FILENAME)
    }

    fn lock_tag_index(&self) -> SandboxResult<FileLockGuard> {
        reject_if_symlink_core(&self.images_dir)?;
        fs::create_dir_all(&self.images_dir).map_err(|err| {
            SandboxError::provider(format!("create {}: {err}", self.images_dir.display()))
        })?;
        open_and_lock(&self.images_dir.join(TAG_LOCK_FILENAME))
    }

    fn ensure_locks_dir(&self) -> SandboxResult<PathBuf> {
        let locks_dir = self.oci_root().join(LOCKS_DIR_NAME);
        reject_if_symlink_core(&self.images_dir)?;
        reject_if_symlink_core(&self.oci_root())?;
        reject_if_symlink_core(&locks_dir)?;
        fs::create_dir_all(&locks_dir).map_err(|err| {
            SandboxError::provider(format!("create {}: {err}", locks_dir.display()))
        })?;
        Ok(locks_dir)
    }

    async fn lock_digest_async(&self, digest_hex: &str) -> SandboxResult<FileLockGuard> {
        let lock_path = self.ensure_locks_dir()?.join(format!("{digest_hex}.lock"));
        lock_file_exclusive_async(&lock_path).await
    }

    async fn acquire_disk_lease_shared_async(&self, digest_hex: &str) -> SandboxResult<ImageLease> {
        let lease_path = self.ensure_locks_dir()?.join(format!("{digest_hex}.lease"));
        let file = open_lock_file_raw(&lease_path)?;
        loop {
            match file.try_lock_shared() {
                Ok(()) => return Ok(Arc::new(FileLockGuard(file))),
                Err(fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(fs::TryLockError::Error(err)) => {
                    return Err(SandboxError::provider(format!(
                        "shared lock {}: {err}",
                        lease_path.display()
                    )));
                }
            }
        }
    }

    fn try_lock_lease_exclusive(&self, digest_hex: &str) -> SandboxResult<Option<FileLockGuard>> {
        let lease_path = self.ensure_locks_dir()?.join(format!("{digest_hex}.lease"));
        try_lock_file_exclusive(&lease_path)
    }

    fn try_lock_digest_exclusive(&self, digest_hex: &str) -> SandboxResult<Option<FileLockGuard>> {
        let lock_path = self.ensure_locks_dir()?.join(format!("{digest_hex}.lock"));
        try_lock_file_exclusive(&lock_path)
    }

    fn read_tag_index(&self) -> SandboxResult<TagIndex> {
        let path = self.tag_index_path();
        if !path.exists() {
            return Ok(TagIndex {
                schema_version: CACHE_SCHEMA_VERSION,
                ..TagIndex::default()
            });
        }
        let mut file = open_regular_nofollow(&path)
            .map_err(|err| SandboxError::provider(format!("open {}: {err}", path.display())))?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)
            .map_err(|err| SandboxError::provider(format!("read {}: {err}", path.display())))?;
        match serde_json::from_slice::<TagIndex>(&bytes) {
            Ok(parsed) => Ok(parsed),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "ignoring corrupt OCI tag index; rebuilding from empty state"
                );
                Ok(TagIndex {
                    schema_version: CACHE_SCHEMA_VERSION,
                    ..TagIndex::default()
                })
            }
        }
    }

    fn write_tag_index(&self, index: &TagIndex) -> SandboxResult<()> {
        let path = self.tag_index_path();
        reject_if_symlink_core(&path)?;
        let bytes = serde_json::to_vec_pretty(index)
            .map_err(|err| SandboxError::provider(format!("encode tags.json: {err}")))?;
        atomic_write_bytes(&path, &bytes, 0o644)
            .map_err(|err| SandboxError::provider(format!("write {}: {err}", path.display())))
    }

    fn read_cached_digest(&self, digest: &str) -> SandboxResult<Option<CachedDisk>> {
        let hex = extract_sha256_hex(digest)?;
        let dir = self.digest_dir(hex);
        let disk_path = dir.join(DISK_FILENAME);
        let meta_path = dir.join(METADATA_FILENAME);
        if !disk_path.is_file() || !meta_path.is_file() {
            return Ok(None);
        }
        reject_if_symlink_core(&disk_path)?;
        reject_if_symlink_core(&meta_path)?;
        let mut meta_file = open_regular_nofollow(&meta_path).map_err(|err| {
            SandboxError::provider(format!("open {}: {err}", meta_path.display()))
        })?;
        let mut meta_bytes = Vec::new();
        std::io::Read::read_to_end(&mut meta_file, &mut meta_bytes).map_err(|err| {
            SandboxError::provider(format!("read {}: {err}", meta_path.display()))
        })?;
        let Ok(metadata) = serde_json::from_slice::<CachedImageMetadata>(&meta_bytes) else {
            return Ok(None);
        };
        if !metadata.digest.eq_ignore_ascii_case(digest) {
            return Ok(None);
        }
        if validate_ext4_image_file(&disk_path, false).is_err() {
            return Ok(None);
        }
        Ok(Some(CachedDisk {
            disk_path,
            metadata,
        }))
    }

    fn match_digest_targets(
        &self,
        index: &TagIndex,
        hex_prefix: &str,
    ) -> SandboxResult<Vec<String>> {
        let mut candidates = BTreeSet::new();
        let oci_root = self.oci_root();
        if oci_root.is_dir() {
            for entry in fs::read_dir(&oci_root).map_err(|err| {
                SandboxError::provider(format!("read {}: {err}", oci_root.display()))
            })? {
                let entry = entry.map_err(|err| SandboxError::provider(err.to_string()))?;
                if let Some(name) = entry.file_name().to_str() {
                    if is_sha256_hex(name) && name.starts_with(hex_prefix) {
                        candidates.insert(format!("sha256:{name}"));
                    }
                }
            }
        }
        for key in index.indexes.keys() {
            if let Ok(hex) = extract_sha256_hex(key) {
                if hex.starts_with(hex_prefix) {
                    candidates.insert(key.clone());
                }
            }
        }
        if candidates.len() > 1 && hex_prefix.len() < 64 {
            return Err(SandboxError::invalid_request(format!(
                "digest prefix {hex_prefix} matches multiple cached images"
            )));
        }
        Ok(candidates.into_iter().collect())
    }

    fn prune_tags_referencing(
        &self,
        index: &mut TagIndex,
        removed_digests: &BTreeSet<String>,
        report: &mut RemovedImageReport,
    ) {
        let _ = self;
        let mut removed_tags = Vec::new();
        index.tags.retain(|tag, record| {
            record
                .platforms
                .retain(|_, digest| !removed_digests.contains(digest));
            let keep =
                !removed_digests.contains(&record.top_level_digest) && !record.platforms.is_empty();
            if !keep {
                removed_tags.push(tag.clone());
            }
            keep
        });
        report.removed_tags.extend(removed_tags);
    }
}

impl ImageResolver for OciImageResolver {
    fn resolve(
        &self,
        image: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        if tokio::runtime::Handle::try_current().is_ok() {
            let resolver = self.clone();
            let image_owned = image.to_string();
            let handle = std::thread::Builder::new()
                .name("oci-image-resolve".to_string())
                .spawn(move || {
                    run_resolve_on_current_thread(&resolver, &image_owned, requested_architecture)
                })
                .map_err(|err| {
                    SandboxError::provider(format!("spawn image resolver thread: {err}"))
                })?;
            return handle
                .join()
                .map_err(|_| SandboxError::provider("image resolver worker thread panicked"))?;
        }
        run_resolve_on_current_thread(self, image, requested_architecture)
    }
}

fn run_resolve_on_current_thread(
    resolver: &OciImageResolver,
    image: &str,
    requested_architecture: Option<SandboxArchitecture>,
) -> SandboxResult<ResolvedSandboxImage> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| SandboxError::provider(format!("create tokio runtime: {err}")))?;
    runtime.block_on(resolver.pull_image(image, requested_architecture))
}

const fn sandbox_arch_to_oci(arch: SandboxArchitecture) -> &'static str {
    match arch {
        SandboxArchitecture::Arm64 => "arm64",
        SandboxArchitecture::X86_64 => "amd64",
    }
}

const fn sandbox_arch_to_platform(arch: SandboxArchitecture) -> PlatformArch {
    match arch {
        SandboxArchitecture::Arm64 => PlatformArch::Arm64,
        SandboxArchitecture::X86_64 => PlatformArch::Amd64,
    }
}

fn validate_ext4_image_file(path: &Path, follow_symlinks: bool) -> SandboxResult<()> {
    let mut file = if follow_symlinks {
        File::open(path).map_err(|error| {
            SandboxError::invalid_request(format!(
                "cannot open disk image {}: {error}",
                path.display()
            ))
        })?
    } else {
        open_regular_nofollow(path).map_err(|error| {
            SandboxError::invalid_request(format!(
                "cannot open disk image {}: {error}",
                path.display()
            ))
        })?
    };
    let len = file
        .metadata()
        .map_err(|error| {
            SandboxError::invalid_request(format!(
                "cannot stat disk image {}: {error}",
                path.display()
            ))
        })?
        .len();
    if len < EXT4_SUPERBLOCK_MAGIC_OFFSET + 2 {
        return Err(SandboxError::invalid_request(format!(
            "disk image {} is smaller than ext4 superblock",
            path.display()
        )));
    }
    file.seek(SeekFrom::Start(EXT4_SUPERBLOCK_MAGIC_OFFSET))
        .map_err(|error| {
            SandboxError::invalid_request(format!(
                "cannot seek disk image {}: {error}",
                path.display()
            ))
        })?;
    let mut magic = [0_u8; 2];
    file.read_exact(&mut magic).map_err(|error| {
        SandboxError::invalid_request(format!(
            "cannot read ext4 superblock magic from {}: {error}",
            path.display()
        ))
    })?;
    if magic != EXT4_SUPERBLOCK_MAGIC {
        return Err(SandboxError::invalid_request(format!(
            "disk image {} does not carry ext4 superblock magic 0xEF53",
            path.display()
        )));
    }
    Ok(())
}

struct CachedDisk {
    disk_path: PathBuf,
    metadata: CachedImageMetadata,
}

type ImageLease = Arc<dyn std::any::Any + Send + Sync>;

impl CachedDisk {
    fn into_resolved(
        self,
        image_ref: String,
        disk_lease: Option<ImageLease>,
    ) -> ResolvedSandboxImage {
        ResolvedSandboxImage {
            disk_path: self.disk_path,
            architecture: self.metadata.architecture,
            image_ref,
            default_cwd: self.metadata.default_cwd,
            disk_lease,
        }
    }
}

struct FileLockGuard(File);

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn open_lock_file_raw(path: &Path) -> SandboxResult<File> {
    reject_if_symlink_core(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
        .map_err(|err| SandboxError::provider(format!("open lock {}: {err}", path.display())))
}

fn open_and_lock(path: &Path) -> SandboxResult<FileLockGuard> {
    let file = open_lock_file_raw(path)?;
    file.lock()
        .map_err(|err| SandboxError::provider(format!("lock {}: {err}", path.display())))?;
    Ok(FileLockGuard(file))
}

fn try_lock_file_exclusive(path: &Path) -> SandboxResult<Option<FileLockGuard>> {
    let file = open_lock_file_raw(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(FileLockGuard(file))),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(err)) => Err(SandboxError::provider(format!(
            "lock {}: {err}",
            path.display()
        ))),
    }
}

async fn lock_file_exclusive_async(path: &Path) -> SandboxResult<FileLockGuard> {
    let file = open_lock_file_raw(path)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(FileLockGuard(file)),
            Err(fs::TryLockError::WouldBlock) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(SandboxError::provider(format!(
                    "lock {}: {err}",
                    path.display()
                )));
            }
        }
    }
}

fn reject_if_symlink_core(path: &Path) -> SandboxResult<()> {
    reject_if_symlink(path)
        .map_err(|err| SandboxError::provider(format!("unsafe path {}: {err}", path.display())))
}

/// Sanitize OCI `WORKDIR` consistently with `guest-sandbox-guest-agent/src/oci_config.rs`.
#[must_use]
pub fn sanitize_working_dir(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return None;
    }
    if trimmed.chars().any(char::is_control) || validate_file_path(trimmed).is_err() {
        tracing::warn!(working_dir = trimmed, "ignoring unsafe OCI WORKDIR");
        return None;
    }
    Some(trimmed.to_string())
}

fn extract_sha256_hex(digest: &str) -> SandboxResult<&str> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(SandboxError::invalid_request(format!(
            "unsupported digest algorithm: {digest}"
        )));
    };
    if !is_sha256_hex(hex) {
        return Err(SandboxError::invalid_request(format!(
            "malformed sha256 digest: {digest}"
        )));
    }
    Ok(hex)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_digest_or_hex_prefix(raw: &str) -> Option<&str> {
    if let Some(hex) = raw.strip_prefix("sha256:") {
        return (hex.len() >= 4 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then_some(hex);
    }
    (raw.len() >= 12 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(raw)
}

fn collect_referenced_digests(index: &TagIndex) -> BTreeSet<String> {
    let mut referenced = BTreeSet::new();
    for record in index.tags.values() {
        referenced.insert(record.top_level_digest.clone());
        referenced.extend(record.platforms.values().cloned());
    }
    for (idx_digest, platforms) in &index.indexes {
        referenced.insert(idx_digest.clone());
        referenced.extend(platforms.values().cloned());
    }
    referenced
}

fn prune_index_children(index: &mut TagIndex, removed_digests: &BTreeSet<String>) {
    index.indexes.retain(|idx, platforms| {
        if removed_digests.contains(idx) {
            return false;
        }
        platforms.retain(|_, digest| !removed_digests.contains(digest));
        !platforms.is_empty()
    });
}

fn prune_index_if_unreferenced(index: &mut TagIndex, removed_top_digest: &str) {
    let still_referenced_by_tag = index.tags.values().any(|record| {
        record
            .top_level_digest
            .eq_ignore_ascii_case(removed_top_digest)
    });
    if !still_referenced_by_tag {
        index.indexes.remove(removed_top_digest);
    }
}

fn map_oci_error(image: &str, err: OciError) -> SandboxError {
    match err {
        OciError::InvalidReference(msg) => SandboxError::invalid_request(msg),
        OciError::PlatformNotFound { .. } => SandboxError::unsupported("architecture"),
        other => SandboxError::provider(format!("pull OCI image {image}: {other}")),
    }
}

fn disk_size_stats(path: &Path) -> SandboxResult<(u64, u64)> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| SandboxError::provider(format!("stat {}: {err}", path.display())))?;
    #[cfg(unix)]
    let physical = meta.blocks().saturating_mul(512);
    #[cfg(windows)]
    let physical = guest_sandbox_win32::allocated_size_for_path(path).unwrap_or(meta.len());
    #[cfg(not(any(unix, windows)))]
    let physical = meta.len();
    Ok((meta.len(), physical))
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::CredentialLookupOptions, sparse::sha256_bytes, unpack::UnpackOciReport};
    use axum::{
        body::Body,
        extract::Path as AxumPath,
        http::{header, StatusCode},
        response::Response,
        routing::{get, head},
        Router,
    };
    use serde_json::json;
    use std::{
        io::Write,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    type ManifestStore = Arc<std::sync::Mutex<BTreeMap<String, (String, Vec<u8>)>>>;
    type BlobStore = Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>>;

    struct FakeUnpackRunner {
        calls: Arc<AtomicUsize>,
    }

    impl UnpackVmRunner for FakeUnpackRunner {
        fn unpack(&self, request: UnpackVmRequest) -> SandboxResult<UnpackOciReport> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut img = vec![0_u8; 2048];
            img[0x438] = 0x53;
            img[0x439] = 0xEF;
            let mut f = File::create(&request.output_disk).unwrap();
            f.write_all(&img).unwrap();
            Ok(UnpackOciReport {
                output_disk: request.output_disk,
                disk_size_bytes: img.len() as u64,
                layers_applied: request.layers.len(),
                entries_extracted: 1,
                xattrs_seen: 0,
                elapsed_ms: 1,
                oci_config: request.oci_config,
            })
        }
    }

    #[derive(Clone)]
    struct MockRegistry {
        manifests: ManifestStore,
        blobs: BlobStore,
    }

    impl MockRegistry {
        fn new() -> Self {
            Self {
                manifests: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                blobs: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            }
        }

        fn insert_image(
            &self,
            repo: &str,
            tag: Option<&str>,
            arch: &str,
            working_dir: Option<&str>,
            layer_payload: &[u8],
        ) -> String {
            let layer_digest = format!("sha256:{}", sha256_bytes(layer_payload));
            self.blobs
                .lock()
                .unwrap()
                .insert(layer_digest.clone(), layer_payload.to_vec());

            let mut config_obj = json!({
                "architecture": arch,
                "os": "linux",
                "config": { "Env": ["PATH=/usr/bin:/bin"] }
            });
            if let Some(wd) = working_dir {
                config_obj["config"]["WorkingDir"] = json!(wd);
            }
            let config_bytes = serde_json::to_vec(&config_obj).unwrap();
            let config_digest = format!("sha256:{}", sha256_bytes(&config_bytes));
            self.blobs
                .lock()
                .unwrap()
                .insert(config_digest.clone(), config_bytes.clone());

            let manifest = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest,
                    "size": config_bytes.len(),
                },
                "layers": [{
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer_digest,
                    "size": layer_payload.len(),
                }]
            });
            let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
            let manifest_digest = format!("sha256:{}", sha256_bytes(&manifest_bytes));
            let mut manifests = self.manifests.lock().unwrap();
            manifests.insert(
                format!("{repo}:{manifest_digest}"),
                (
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                    manifest_bytes.clone(),
                ),
            );
            if let Some(tag) = tag {
                manifests.insert(
                    format!("{repo}:{tag}"),
                    (
                        "application/vnd.oci.image.manifest.v1+json".to_string(),
                        manifest_bytes,
                    ),
                );
            }
            manifest_digest
        }

        fn insert_multiarch_index(
            &self,
            repo: &str,
            tag: &str,
            arm64_digest: &str,
            amd64_digest: &str,
        ) -> String {
            let index = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": arm64_digest,
                        "size": 100,
                        "platform": { "architecture": "arm64", "os": "linux" }
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": amd64_digest,
                        "size": 100,
                        "platform": { "architecture": "amd64", "os": "linux" }
                    }
                ]
            });
            let bytes = serde_json::to_vec(&index).unwrap();
            let digest = format!("sha256:{}", sha256_bytes(&bytes));
            let mut manifests = self.manifests.lock().unwrap();
            manifests.insert(
                format!("{repo}:{digest}"),
                (
                    "application/vnd.oci.image.index.v1+json".to_string(),
                    bytes.clone(),
                ),
            );
            manifests.insert(
                format!("{repo}:{tag}"),
                ("application/vnd.oci.image.index.v1+json".to_string(), bytes),
            );
            digest
        }

        async fn start(self) -> String {
            async fn handle_head(
                axum::extract::State(state): axum::extract::State<MockRegistry>,
                AxumPath((repo, reference)): AxumPath<(String, String)>,
            ) -> Response {
                let manifests = state.manifests.lock().unwrap();
                let Some((ct, bytes)) = manifests.get(&format!("{repo}:{reference}")) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ct.as_str())
                    .header(
                        "docker-content-digest",
                        format!("sha256:{}", sha256_bytes(bytes)),
                    )
                    .body(Body::empty())
                    .unwrap()
            }

            async fn handle_get(
                axum::extract::State(state): axum::extract::State<MockRegistry>,
                AxumPath((repo, reference)): AxumPath<(String, String)>,
            ) -> Response {
                let manifests = state.manifests.lock().unwrap();
                let Some((ct, bytes)) = manifests.get(&format!("{repo}:{reference}")) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ct.as_str())
                    .header(
                        "docker-content-digest",
                        format!("sha256:{}", sha256_bytes(bytes)),
                    )
                    .body(Body::from(bytes.clone()))
                    .unwrap()
            }

            async fn handle_blob(
                axum::extract::State(state): axum::extract::State<MockRegistry>,
                AxumPath((_repo, digest)): AxumPath<(String, String)>,
            ) -> Response {
                let blobs = state.blobs.lock().unwrap();
                let Some(bytes) = blobs.get(&digest) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(bytes.clone()))
                    .unwrap()
            }

            let app = Router::new()
                .route(
                    "/v2/{repo}/manifests/{reference}",
                    head(handle_head).get(handle_get),
                )
                .route("/v2/{repo}/blobs/{digest}", get(handle_blob))
                .with_state(self);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            format!("{addr}")
        }
    }

    fn write_dummy_ext4(path: &Path) {
        let mut ext4 = vec![0_u8; 2048];
        ext4[0x438] = 0x53;
        ext4[0x439] = 0xEF;
        fs::write(path, &ext4).unwrap();
    }

    fn test_oci_config(dir: &Path) -> OciClientConfig {
        OciClientConfig {
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(dir.join("no-docker-config")),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            allow_insecure_localhost: true,
            ..OciClientConfig::default()
        }
    }

    #[tokio::test]
    async fn linux_x86_64_resolver_selects_amd64_natively_and_rejects_arm64() {
        let registry = MockRegistry::new();
        let arm_digest = registry.insert_image("app", None, "arm64", Some("/arm"), b"arm");
        let amd_digest = registry.insert_image("app", None, "amd64", Some("/amd"), b"amd");
        registry.insert_multiarch_index("app", "v1", &arm_digest, &amd_digest);
        registry.insert_image("armonly", Some("v1"), "arm64", Some("/arm"), b"arm-only");
        let host = registry.start().await;

        let dir = tempfile::tempdir().unwrap();
        let base_img = dir.path().join("default.ext4");
        write_dummy_ext4(&base_img);
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = OciImageResolver::new(
            dir.path().to_path_buf(),
            base_img.clone(),
            SandboxArchitecture::X86_64,
            vec![SandboxArchitecture::X86_64],
            false,
            test_oci_config(dir.path()),
            Arc::new(FakeUnpackRunner {
                calls: Arc::clone(&calls),
            }),
        );

        // Default node24 alias resolves natively as X86_64 and rejects Arm64.
        let def = resolver.pull_image("node24", None).await.unwrap();
        assert_eq!(def.architecture, SandboxArchitecture::X86_64);
        assert_eq!(def.disk_path, base_img);
        assert!(matches!(
            resolver
                .pull_image("node24", Some(SandboxArchitecture::Arm64))
                .await,
            Err(SandboxError::Unsupported { operation }) if operation == "architecture"
        ));

        // Multi-arch OCI tag resolves amd64 natively with unspecified arch.
        let pulled = resolver
            .pull_image(&format!("{host}/app:v1"), None)
            .await
            .unwrap();
        assert_eq!(pulled.architecture, SandboxArchitecture::X86_64);
        assert_eq!(pulled.default_cwd.as_deref(), Some("/amd"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Explicit Arm64 request or arm64-only image returns Unsupported("architecture").
        assert!(matches!(
            resolver
                .pull_image(&format!("{host}/app:v1"), Some(SandboxArchitecture::Arm64))
                .await,
            Err(SandboxError::Unsupported { operation }) if operation == "architecture"
        ));
        assert!(matches!(
            resolver.pull_image(&format!("{host}/armonly:v1"), None).await,
            Err(SandboxError::Unsupported { operation }) if operation == "architecture"
        ));
    }

    #[tokio::test]
    async fn linux_arm64_resolver_selects_arm64_natively_and_rejects_amd64() {
        let registry = MockRegistry::new();
        let arm_digest = registry.insert_image("app", None, "arm64", Some("/arm"), b"arm");
        let amd_digest = registry.insert_image("app", None, "amd64", Some("/amd"), b"amd");
        registry.insert_multiarch_index("app", "v1", &arm_digest, &amd_digest);
        registry.insert_image("amdonly", Some("v1"), "amd64", Some("/amd"), b"amd-only");
        let host = registry.start().await;

        let dir = tempfile::tempdir().unwrap();
        let base_img = dir.path().join("default.ext4");
        write_dummy_ext4(&base_img);
        let resolver = OciImageResolver::new(
            dir.path().to_path_buf(),
            base_img,
            SandboxArchitecture::Arm64,
            vec![SandboxArchitecture::Arm64],
            false,
            test_oci_config(dir.path()),
            Arc::new(FakeUnpackRunner {
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        );

        let pulled = resolver
            .pull_image(&format!("{host}/app:v1"), None)
            .await
            .unwrap();
        assert_eq!(pulled.architecture, SandboxArchitecture::Arm64);
        assert_eq!(pulled.default_cwd.as_deref(), Some("/arm"));

        assert!(matches!(
            resolver.pull_image(&format!("{host}/amdonly:v1"), None).await,
            Err(SandboxError::Unsupported { operation }) if operation == "architecture"
        ));
    }

    #[tokio::test]
    async fn pull_enforces_aggregate_total_pull_deadline() {
        use axum::{routing::get, Router};

        let app = Router::new().fallback(get(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            "slow"
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let base_img = dir.path().join("default.ext4");
        write_dummy_ext4(&base_img);
        let mut oci_cfg = test_oci_config(dir.path());
        oci_cfg.head_timeout = Duration::from_secs(10);
        oci_cfg.request_timeout = Duration::from_secs(30);
        oci_cfg.blob_timeout = Duration::from_secs(30);
        oci_cfg.total_pull_timeout = Duration::from_millis(120);

        let resolver = OciImageResolver::new(
            dir.path().to_path_buf(),
            base_img,
            SandboxArchitecture::Arm64,
            vec![SandboxArchitecture::Arm64],
            false,
            oci_cfg,
            Arc::new(FakeUnpackRunner {
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        );

        let started = Instant::now();
        let err = resolver
            .pull_image(&format!("{addr}/slow/app:v1"), None)
            .await
            .expect_err("stalled pull must hit total_pull_timeout");
        assert!(
            err.to_string().contains("total pull deadline"),
            "unexpected error: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "expected prompt total_pull_timeout enforcement, took {:?}",
            started.elapsed()
        );
        server.abort();
    }
}
