//! Digest-keyed OCI rootfs image cache and [`ImageResolver`] for `local-sandbox-vz`.
//!
//! Arbitrary OCI image references are pulled via [`local_sandbox_oci::OciClient`],
//! unpacked into sparse pure-ext4 rootfs disks inside an air-gapped microVM, and
//! cached under `<images_dir>/oci/<digest_hex>/`.

use crate::{
    config::validate_ext4_disk_image,
    unpack::{compute_unpack_disk_size_mib, unpack_oci_layers},
    LayerCompression, OciImageConfig, OciLayerInput, UnpackOciRequest, VzConfig,
};
use fs2::FileExt;
use local_sandbox_core::{
    runtime::{ImageResolver, ResolvedSandboxImage},
    validate_file_path, SandboxArchitecture, SandboxError, SandboxResult,
};
use local_sandbox_oci::{
    atomic_write_bytes, open_regular_nofollow, reject_if_symlink, ImageReference, OciClient,
    OciClientConfig, OciError, PlatformArch, ResolvedImageManifest,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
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

/// Callback executing the air-gapped OCI-to-ext4 microVM unpacker.
pub type OciUnpackFn = Arc<dyn Fn(UnpackOciRequest) -> SandboxResult<()> + Send + Sync>;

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

/// Summary of one cached OCI ext4 image returned by [`VzImageResolver::list_images`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedImageEntry {
    /// Platform manifest digest (`sha256:<64hex>`).
    pub digest: String,
    /// Canonical tag references currently pointing to this image.
    pub tags: Vec<String>,
    /// Guest/userland architecture (`Arm64` or `X86_64` via Rosetta).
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

/// Summary returned by [`VzImageResolver::remove_image`].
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

/// OCI image puller, unpacker, and disk cache backing [`ImageResolver`] for [`crate::VzProvider`].
#[derive(Clone)]
pub struct VzImageResolver {
    images_dir: PathBuf,
    base_image_path: PathBuf,
    vz_runner_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    offline: bool,
    allow_amd64_fallback: bool,
    oci_config: OciClientConfig,
    unpacker: OciUnpackFn,
}

impl VzImageResolver {
    /// Build a resolver from an existing [`VzConfig`].
    #[must_use]
    pub fn from_config(config: &VzConfig) -> Self {
        Self::new(
            config.images_dir.clone(),
            config.base_image_path.clone(),
            config.vz_runner_binary.clone(),
            config.kernel_path.clone(),
            config.initrd_path.clone(),
            config.offline,
            config.rosetta
                && config
                    .supported_architectures
                    .contains(&SandboxArchitecture::X86_64),
            OciClientConfig::default(),
        )
    }

    /// Build a resolver with explicit paths, offline policy, and OCI client settings.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        images_dir: PathBuf,
        base_image_path: PathBuf,
        vz_runner_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        offline: bool,
        allow_amd64_fallback: bool,
        oci_config: OciClientConfig,
    ) -> Self {
        Self {
            images_dir,
            base_image_path,
            vz_runner_binary,
            kernel_path,
            initrd_path,
            offline,
            allow_amd64_fallback,
            oci_config,
            unpacker: Arc::new(|req| unpack_oci_layers(req).map(|_| ())),
        }
    }

    /// Override the microVM unpacker function (for unit tests).
    #[must_use]
    pub fn with_unpacker(mut self, unpacker: OciUnpackFn) -> Self {
        self.unpacker = unpacker;
        self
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
        if requested_architecture == Some(SandboxArchitecture::X86_64) && !self.allow_amd64_fallback
        {
            return Err(SandboxError::unsupported("architecture"));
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

    fn try_default_alias(
        &self,
        trimmed: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<Option<ResolvedSandboxImage>> {
        if !is_default_image_alias(trimmed) {
            return Ok(None);
        }
        if requested_architecture == Some(SandboxArchitecture::X86_64) {
            return Err(SandboxError::unsupported("architecture"));
        }
        validate_ext4_disk_image(&self.base_image_path)?;
        Ok(Some(ResolvedSandboxImage {
            disk_path: self.base_image_path.clone(),
            architecture: SandboxArchitecture::Arm64,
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

        let client =
            OciClient::new(self.oci_config.clone()).map_err(|err| map_oci_error(&tag_key, err))?;

        match client.head_manifest(reference).await {
            Ok(head) => {
                if let (Some(upstream_digest), Some(record)) =
                    (head.digest.as_deref(), cached_record.as_ref())
                {
                    if record
                        .top_level_digest
                        .eq_ignore_ascii_case(upstream_digest)
                    {
                        // Online unspecified-arch lookups only fast-hit cached arm64 so an earlier
                        // `--arch amd64` pull never suppresses an upstream arm64 manifest.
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
            self.allow_amd64_fallback,
        )
        .await
    }

    async fn select_cached_platform(
        &self,
        platforms: &BTreeMap<String, String>,
        requested_architecture: Option<SandboxArchitecture>,
        image_ref: &str,
        allow_cached_amd64_fallback: bool,
    ) -> SandboxResult<Option<ResolvedSandboxImage>> {
        let candidates: &[&str] = match requested_architecture {
            Some(SandboxArchitecture::X86_64) => {
                if !self.allow_amd64_fallback {
                    return Err(SandboxError::unsupported("architecture"));
                }
                &["amd64"]
            }
            None if self.allow_amd64_fallback && allow_cached_amd64_fallback => &["arm64", "amd64"],
            Some(SandboxArchitecture::Arm64) | None => &["arm64"],
        };
        for arch_key in candidates {
            if let Some(digest) = platforms.get(*arch_key) {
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
        let client =
            OciClient::new(self.oci_config.clone()).map_err(|err| map_oci_error(&label, err))?;
        let (preferred_arch, allow_fallback) = match requested_architecture {
            Some(SandboxArchitecture::Arm64) => (PlatformArch::Arm64, false),
            Some(SandboxArchitecture::X86_64) => {
                if !self.allow_amd64_fallback {
                    return Err(SandboxError::unsupported("architecture"));
                }
                (PlatformArch::Amd64, false)
            }
            None => (PlatformArch::Arm64, self.allow_amd64_fallback),
        };

        let resolved = client
            .resolve_image_manifest(reference, preferred_arch, allow_fallback)
            .await
            .map_err(|err| map_oci_error(&label, err))?;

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
            let bytes = client
                .download_blob_to_file(reference, &layer.digest, &layer_path, MAX_LAYER_BYTES)
                .await
                .map_err(|err| map_oci_error(label, err))?;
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

        let mut unpack_req = UnpackOciRequest::new(
            self.vz_runner_binary.clone(),
            self.kernel_path.clone(),
            self.initrd_path.clone(),
            layer_inputs,
            staged_disk.clone(),
        );
        unpack_req.disk_size_mib = disk_size_mib;
        unpack_req.oci_config = Some(oci_cfg);

        // Move digest lock, disk lease, and staging dir into the blocking worker so cancellation
        // of the outer future cannot clean up inputs or unlock the digest while unpacking runs.
        let unpacker = Arc::clone(&self.unpacker);
        let (_digest_lock, _staging, disk_lease, unpack_outcome) =
            tokio::task::spawn_blocking(move || {
                let outcome = unpacker(unpack_req);
                (digest_lock, staging, disk_lease, outcome)
            })
            .await
            .map_err(|err| SandboxError::provider(format!("unpack worker panicked: {err}")))?;
        unpack_outcome?;

        validate_ext4_disk_image(&staged_disk)?;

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
        if actual == SandboxArchitecture::X86_64 && !self.allow_amd64_fallback {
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
        let contended_kind = fs2::lock_contended_error().kind();
        loop {
            match FileExt::try_lock_shared(&file) {
                Ok(()) => return Ok(Arc::new(FileLockGuard(file))),
                Err(err) if err.kind() == contended_kind => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(err) => {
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
        if validate_ext4_disk_image(&disk_path).is_err() {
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

impl ImageResolver for VzImageResolver {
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
    resolver: &VzImageResolver,
    image: &str,
    requested_architecture: Option<SandboxArchitecture>,
) -> SandboxResult<ResolvedSandboxImage> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| SandboxError::provider(format!("create tokio runtime: {err}")))?;
    runtime.block_on(resolver.pull_image(image, requested_architecture))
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
        let _ = FileExt::unlock(&self.0);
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
    FileExt::lock_exclusive(&file)
        .map_err(|err| SandboxError::provider(format!("lock {}: {err}", path.display())))?;
    Ok(FileLockGuard(file))
}

fn try_lock_file_exclusive(path: &Path) -> SandboxResult<Option<FileLockGuard>> {
    let file = open_lock_file_raw(path)?;
    let contended_kind = fs2::lock_contended_error().kind();
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(FileLockGuard(file))),
        Err(err) if err.kind() == contended_kind => Ok(None),
        Err(err) => Err(SandboxError::provider(format!(
            "lock {}: {err}",
            path.display()
        ))),
    }
}

async fn lock_file_exclusive_async(path: &Path) -> SandboxResult<FileLockGuard> {
    let file = open_lock_file_raw(path)?;
    let contended_kind = fs2::lock_contended_error().kind();
    loop {
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(FileLockGuard(file)),
            Err(err) if err.kind() == contended_kind => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => {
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

/// Sanitize OCI `WORKDIR` consistently with `local-sandbox-guest-agent/src/oci_config.rs`.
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
    #[cfg(not(unix))]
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
    use axum::{
        body::Body,
        extract::Path as AxumPath,
        http::{header, StatusCode},
        response::Response,
        routing::{get, head},
        Router,
    };
    use local_sandbox_oci::{sha256_bytes, CredentialLookupOptions};
    use serde_json::json;
    use std::{
        io::Write,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    type ManifestStore = Arc<std::sync::Mutex<BTreeMap<String, (String, Vec<u8>)>>>;
    type BlobStore = Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>>;

    #[derive(Clone)]
    struct MockRegistry {
        manifests: ManifestStore,
        blobs: BlobStore,
        head_calls: Arc<AtomicUsize>,
        get_calls: Arc<AtomicUsize>,
        auth_status: Arc<std::sync::Mutex<Option<StatusCode>>>,
    }

    impl MockRegistry {
        fn new() -> Self {
            Self {
                manifests: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                blobs: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                head_calls: Arc::new(AtomicUsize::new(0)),
                get_calls: Arc::new(AtomicUsize::new(0)),
                auth_status: Arc::new(std::sync::Mutex::new(None)),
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
                "config": {
                    "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"]
                }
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
                state.head_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(status) = *state.auth_status.lock().unwrap() {
                    return Response::builder()
                        .status(status)
                        .body(Body::empty())
                        .unwrap();
                }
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
                state.get_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(status) = *state.auth_status.lock().unwrap() {
                    return Response::builder()
                        .status(status)
                        .body(Body::empty())
                        .unwrap();
                }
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
                state.get_calls.fetch_add(1, Ordering::SeqCst);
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

    fn fake_unpacker(unpack_calls: Arc<AtomicUsize>) -> OciUnpackFn {
        Arc::new(move |req: UnpackOciRequest| {
            unpack_calls.fetch_add(1, Ordering::SeqCst);
            let mut img = vec![0_u8; 2048];
            img[0x438] = 0x53;
            img[0x439] = 0xEF;
            let mut f = File::create(&req.output_disk).unwrap();
            f.write_all(&img).unwrap();
            Ok(())
        })
    }

    fn test_resolver(
        images_dir: &Path,
        offline: bool,
        unpack_calls: Arc<AtomicUsize>,
    ) -> VzImageResolver {
        let oci_config = OciClientConfig {
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(images_dir.join("no-docker-config")),
                allow_gh_cli_token: false,
            },
            allow_insecure_localhost: true,
            ..OciClientConfig::default()
        };
        VzImageResolver::new(
            images_dir.to_path_buf(),
            images_dir.join("default.ext4"),
            images_dir.join("vz"),
            images_dir.join("kernel"),
            images_dir.join("initrd"),
            offline,
            true,
            oci_config,
        )
        .with_unpacker(fake_unpacker(unpack_calls))
    }

    #[test]
    fn default_aliases_use_base_image_with_zero_network() {
        let dir = tempfile::tempdir().unwrap();
        let mut ext4 = vec![0_u8; 2048];
        ext4[0x438] = 0x53;
        ext4[0x439] = 0xEF;
        fs::write(dir.path().join("default.ext4"), &ext4).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = test_resolver(dir.path(), true, calls.clone());
        for alias in DEFAULT_ALIASES {
            let image = resolver.resolve(alias, None).unwrap();
            assert_eq!(image.disk_path, dir.path().join("default.ext4"));
            assert_eq!(image.architecture, SandboxArchitecture::Arm64);
            assert_eq!(image.image_ref, CANONICAL_DEFAULT_IMAGE);
        }
        assert!(matches!(
            resolver.resolve("node24", Some(SandboxArchitecture::X86_64)),
            Err(SandboxError::Unsupported { operation }) if operation == "architecture"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn caches_multiarch_tags_hits_head_fails_closed_on_auth_and_removes() {
        let registry = MockRegistry::new();
        let arm_digest = registry.insert_image("app", None, "arm64", Some("/srv"), b"arm-layer");
        let amd_digest = registry.insert_image("app", None, "amd64", Some("/../bad"), b"amd-layer");
        registry.insert_multiarch_index("app", "v1", &arm_digest, &amd_digest);
        let host = registry.clone().start().await;

        let dir = tempfile::tempdir().unwrap();
        let unpacks = Arc::new(AtomicUsize::new(0));
        let resolver = test_resolver(dir.path(), false, unpacks.clone());
        let tag_ref = format!("{host}/app:v1");

        // 1. Pull arm64 default -> populates arm64 cache + preserves /srv WORKDIR.
        let r1 = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(r1.architecture, SandboxArchitecture::Arm64);
        assert_eq!(r1.default_cwd.as_deref(), Some("/srv"));
        assert_eq!(unpacks.load(Ordering::SeqCst), 1);

        // 2. Pull amd64 on same tag -> pulls amd64 without clobbering arm64; unsafe WORKDIR ignored.
        let r2 = resolver
            .pull_image(&tag_ref, Some(SandboxArchitecture::X86_64))
            .await
            .unwrap();
        assert_eq!(r2.architecture, SandboxArchitecture::X86_64);
        assert_eq!(r2.default_cwd, None);
        assert_eq!(unpacks.load(Ordering::SeqCst), 2);

        // 3. Re-pull arm64 -> single HEAD check, 0 extra GET/unpack calls.
        let gets_before = registry.get_calls.load(Ordering::SeqCst);
        let r3 = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(r3.disk_path, r1.disk_path);
        assert_eq!(registry.get_calls.load(Ordering::SeqCst), gets_before);
        assert_eq!(unpacks.load(Ordering::SeqCst), 2);

        // 4. Digest-pinned index pull -> zero network calls.
        let heads_before = registry.head_calls.load(Ordering::SeqCst);
        let pinned = resolver
            .pull_image(&format!("{host}/app@{arm_digest}"), None)
            .await
            .unwrap();
        assert_eq!(pinned.disk_path, r1.disk_path);
        assert_eq!(registry.head_calls.load(Ordering::SeqCst), heads_before);
        assert_eq!(registry.get_calls.load(Ordering::SeqCst), gets_before);

        // 5. Auth and 404 failures fail closed even when cached!
        for status in [StatusCode::UNAUTHORIZED, StatusCode::NOT_FOUND] {
            *registry.auth_status.lock().unwrap() = Some(status);
            assert!(resolver.pull_image(&tag_ref, None).await.is_err());
        }
        *registry.auth_status.lock().unwrap() = None;

        // 6. Upstream tag digest update triggers re-pull and unpack.
        let new_arm_digest =
            registry.insert_image("app", None, "arm64", Some("/app2"), b"arm-layer-v2");
        registry.insert_multiarch_index("app", "v1", &new_arm_digest, &amd_digest);
        let updated = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(updated.default_cwd.as_deref(), Some("/app2"));
        assert_eq!(unpacks.load(Ordering::SeqCst), 3);

        // 7. Offline mode serves cached tag.
        let offline_resolver = test_resolver(dir.path(), true, unpacks.clone());
        let off = offline_resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(off.disk_path, updated.disk_path);

        // 8. Network unreachable error while online falls back cleanly to cached tag.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_host = listener.local_addr().unwrap();
        drop(listener);
        let dead_ref = format!("{closed_host}/app:v1");
        // Seed dead_ref tag pointing to our existing updated disk so fallback has a valid target.
        resolver
            .record_pull_in_tag_index(Some(&dead_ref), &new_arm_digest, &new_arm_digest, "arm64")
            .unwrap();
        let net_fallback = resolver.pull_image(&dead_ref, None).await.unwrap();
        assert_eq!(net_fallback.disk_path, updated.disk_path);

        // 9. Holding a disk lease blocks remove_image with Conflict until released.
        drop((r1, r2, r3, pinned, updated, off, net_fallback));
        resolver.remove_image(&dead_ref).unwrap();
        let held = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert!(held.disk_lease.is_some());
        assert!(matches!(
            resolver.remove_image(&tag_ref),
            Err(SandboxError::Conflict { .. })
        ));
        drop(held);

        // 10. list_images & remove_image clean up tags and orphaned digests once unleased.
        let listed = resolver.list_images().unwrap();
        assert_eq!(listed.len(), 3);
        let removed = resolver.remove_image(&tag_ref).unwrap();
        assert_eq!(removed.removed_tags, vec![tag_ref]);
        assert_eq!(removed.removed_digests.len(), 1);
        assert_eq!(resolver.list_images().unwrap().len(), 2);
        for remaining in resolver.list_images().unwrap() {
            resolver.remove_image(&remaining.digest).unwrap();
        }
        assert!(resolver.list_images().unwrap().is_empty());
    }

    #[tokio::test]
    async fn online_unspecified_arch_prefers_arm64_even_after_amd64_pull() {
        let registry = MockRegistry::new();
        let arm_digest = registry.insert_image("app", None, "arm64", Some("/arm"), b"arm");
        let amd_digest = registry.insert_image("app", None, "amd64", Some("/amd"), b"amd");
        registry.insert_multiarch_index("app", "multi", &arm_digest, &amd_digest);
        let host = registry.start().await;

        let dir = tempfile::tempdir().unwrap();
        let unpacks = Arc::new(AtomicUsize::new(0));
        let resolver = test_resolver(dir.path(), false, unpacks.clone());
        let tag_ref = format!("{host}/app:multi");

        let x86 = resolver
            .pull_image(&tag_ref, Some(SandboxArchitecture::X86_64))
            .await
            .unwrap();
        assert_eq!(x86.architecture, SandboxArchitecture::X86_64);

        let default_pull = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(default_pull.architecture, SandboxArchitecture::Arm64);
        assert_eq!(default_pull.default_cwd.as_deref(), Some("/arm"));
        assert_eq!(unpacks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn sanitize_working_dir_rejects_terminal_control_sequences() {
        assert_eq!(sanitize_working_dir(Some("/srv")), Some("/srv".to_string()));
        assert_eq!(sanitize_working_dir(Some("/srv\x1b[31m")), None);
        assert_eq!(sanitize_working_dir(Some("/srv\x07")), None);
    }

    #[test]
    fn from_config_disables_amd64_when_rosetta_is_false() {
        let config = VzConfig {
            supported_architectures: vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64],
            rosetta: false,
            ..VzConfig::default()
        };
        let resolver = VzImageResolver::from_config(&config);
        assert!(!resolver.allow_amd64_fallback);
    }

    #[tokio::test]
    async fn removing_index_digest_preserves_shared_platform_disk_used_by_other_tag() {
        let registry = MockRegistry::new();
        let shared_arm = registry.insert_image("app", None, "arm64", Some("/shared"), b"shared");
        let amd_a = registry.insert_image("app", None, "amd64", Some("/a"), b"amd-a");
        let amd_b = registry.insert_image("app", None, "amd64", Some("/b"), b"amd-b");
        let idx_a = registry.insert_multiarch_index("app", "a", &shared_arm, &amd_a);
        let _idx_b = registry.insert_multiarch_index("app", "b", &shared_arm, &amd_b);
        let host = registry.start().await;

        let dir = tempfile::tempdir().unwrap();
        let resolver = test_resolver(dir.path(), false, Arc::new(AtomicUsize::new(0)));
        let res_a = resolver
            .pull_image(&format!("{host}/app:a"), None)
            .await
            .unwrap();
        let res_b = resolver
            .pull_image(&format!("{host}/app:b"), None)
            .await
            .unwrap();
        assert_eq!(res_a.disk_path, res_b.disk_path);
        drop((res_a, res_b));

        let removed = resolver.remove_image(&idx_a).unwrap();
        assert!(removed.removed_digests.is_empty());
        assert_eq!(removed.removed_tags, vec![format!("{host}/app:a")]);
        let remaining = resolver.list_images().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].tags, vec![format!("{host}/app:b")]);
        assert!(remaining[0].disk_path.is_file());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolves_via_sync_bridge_inside_tokio_runtime() {
        let registry = MockRegistry::new();
        registry.insert_image("app", Some("ok"), "arm64", Some("/app"), b"layer");
        let host = registry.start().await;
        let dir = tempfile::tempdir().unwrap();
        let resolver = test_resolver(dir.path(), false, Arc::new(AtomicUsize::new(0)));
        let image = resolver.resolve(&format!("{host}/app:ok"), None).unwrap();
        assert_eq!(image.default_cwd.as_deref(), Some("/app"));
    }
}
