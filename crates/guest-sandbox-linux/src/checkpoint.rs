//! Paired sparse `Diff` checkpoint manifest, validation, and `SEEK_DATA`
//! memory overlay helpers for Firecracker `persistent: "processes"` (RFC 0013).
//!
//! Checkpoint layout mirrors `guest-sandbox-vz`:
//! - `<sandbox_dir>/checkpoints/<uuid>/vm.state` (`0600`)
//! - `<sandbox_dir>/checkpoints/<uuid>/vm.mem` (`0600`, sparse)
//! - `<sandbox_dir>/checkpoints/<uuid>/disk.img` (`0400`, immutable clone)
//! - `<sandbox_dir>/vm-state.json` (`0600`, atomically committed version-1 manifest)
//! - `<sandbox_dir>/active-base.mem` (`0600`, sparse base memory held while a
//!   restored VM runs so `discard_saved_state` never invalidates future `Diff`
//!   overlays)

use crate::{config::validate_ext4_disk_image, firecracker::probe_firecracker_version};
use guest_sandbox_core::{
    runtime::{clone_image, validate_persisted_egress_ca_file, VmResources},
    SandboxArchitecture, SandboxError, SandboxId, SandboxResources, SandboxResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

/// Persisted checkpoint manifest filename inside each sandbox directory.
pub const VM_STATE_MANIFEST_FILE: &str = "vm-state.json";
/// Current schema version of [`VmStateManifest`].
pub const VM_STATE_MANIFEST_VERSION: u32 = 1;
/// Subdirectory holding immutable per-checkpoint directories (`checkpoints/<uuid>/`).
pub const CHECKPOINTS_DIR: &str = "checkpoints";
/// Firecracker serialized VM device/vCPU state file inside a checkpoint directory.
pub const CHECKPOINT_STATE_FILE: &str = "vm.state";
/// Standalone sparse guest memory image inside a checkpoint directory.
pub const CHECKPOINT_MEM_FILE: &str = "vm.mem";
/// Staging sparse `Diff` memory file emitted by Firecracker before overlay/rename.
pub(crate) const CHECKPOINT_DIFF_MEM_FILE: &str = "diff.mem";
/// Immutable (`0400`) cloned root ext4 disk image inside a checkpoint directory.
pub const CHECKPOINT_DISK_FILE: &str = "disk.img";
/// Sparse base memory file cloned from a checkpoint on restore and held for the
/// lifetime of the restored Firecracker process so `discard_saved_state` never
/// destroys the base needed for subsequent `Diff` overlays.
pub const ACTIVE_BASE_MEM_FILE: &str = "active-base.mem";

const HASH_BUFFER_BYTES: usize = 64 * 1024;
const OVERLAY_BUFFER_BYTES: usize = 256 * 1024;

/// Persisted manifest pairing a Firecracker `Diff` snapshot (`vm.state` + sparse
/// `vm.mem`) with its immutable disk clone and VM hardware/runtime parameters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmStateManifest {
    /// Manifest format version (must be [`VM_STATE_MANIFEST_VERSION`]).
    pub version: u32,
    /// Relative path to `vm.state` under `checkpoints/<uuid>/`.
    pub state_path: String,
    /// Relative path to sparse `vm.mem` under `checkpoints/<uuid>/`.
    pub mem_path: String,
    /// Relative path to immutable `0400` `disk.img` under `checkpoints/<uuid>/`.
    pub disk_path: String,
    /// Optional host path to the persisted per-sandbox egress CA keypair PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ca_path: Option<String>,
    /// Optional SHA-256 hex digest of the persisted egress CA keypair PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ca_sha256: Option<String>,
    /// Boot-time SHA-256 hex digest of the guest kernel (`vmlinux-<arch>`).
    pub kernel_sha256: String,
    /// Boot-time SHA-256 hex digest of the guest initrd (`initrd-<arch>.cpio.gz`).
    pub initrd_sha256: String,
    /// Guest Linux kernel command line used at initial boot.
    pub cmdline: String,
    /// Configured virtual CPU count.
    pub vcpus: u16,
    /// Configured guest RAM in mebibytes.
    pub memory_mib: u64,
    /// First-line version string reported by `firecracker --version` at boot time.
    pub firecracker_version: String,
    /// Guest CPU architecture.
    pub architecture: SandboxArchitecture,
}

/// Validated manifest paired with resolved, symlink-checked checkpoint file paths.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedManifest {
    pub(crate) manifest: VmStateManifest,
    pub(crate) state_path: PathBuf,
    pub(crate) mem_path: PathBuf,
    pub(crate) disk_path: PathBuf,
}

/// Compute the lowercase hex SHA-256 digest of a regular file.
pub(crate) fn file_sha256_hex(path: &Path) -> SandboxResult<String> {
    let mut file = File::open(path).map_err(|error| {
        SandboxError::provider(format!(
            "failed to open {} for SHA-256 verification: {error}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; HASH_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buf).map_err(|error| {
            SandboxError::provider(format!(
                "failed to read {} for SHA-256 verification: {error}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn create_private_dir_all(path: &Path) -> SandboxResult<()> {
    fs::create_dir_all(path).map_err(|error| {
        SandboxError::provider(format!(
            "failed to create directory {}: {error}",
            path.display()
        ))
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
        SandboxError::provider(format!(
            "failed to set 0700 permissions on {}: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Create a fresh `0700` checkpoint directory `<checkpoints_root>/<uuid>/`.
pub(crate) fn create_unique_checkpoint_dir(
    checkpoints_root: &Path,
) -> SandboxResult<(String, PathBuf)> {
    create_private_dir_all(checkpoints_root)?;
    let checkpoint_id = uuid::Uuid::new_v4().to_string();
    let checkpoint_dir = checkpoints_root.join(&checkpoint_id);
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&checkpoint_dir).map_err(|error| {
        SandboxError::provider(format!(
            "failed to create checkpoint directory {}: {error}",
            checkpoint_dir.display()
        ))
    })?;
    Ok((checkpoint_id, checkpoint_dir))
}

/// Atomically persist `manifest` to `<sandbox_dir>/vm-state.json` (`0600`).
pub(crate) fn write_manifest_atomic(
    sandbox_dir: &Path,
    manifest: &VmStateManifest,
) -> SandboxResult<PathBuf> {
    let payload = serde_json::to_vec_pretty(manifest).map_err(|error| {
        SandboxError::provider(format!("failed to serialize vm-state manifest: {error}"))
    })?;
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let tmp_path = sandbox_dir.join(format!(".vm-state-{nonce}.json.tmp"));
    let manifest_path = sandbox_dir.join(VM_STATE_MANIFEST_FILE);

    let write_result = (|| -> SandboxResult<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|error| {
                SandboxError::provider(format!(
                    "failed to create temporary vm-state manifest {}: {error}",
                    tmp_path.display()
                ))
            })?;
        file.write_all(&payload).map_err(|error| {
            SandboxError::provider(format!(
                "failed to write temporary vm-state manifest {}: {error}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|error| {
            SandboxError::provider(format!(
                "failed to sync temporary vm-state manifest {}: {error}",
                tmp_path.display()
            ))
        })?;
        drop(file);
        fs::rename(&tmp_path, &manifest_path).map_err(|error| {
            SandboxError::provider(format!(
                "failed to commit vm-state manifest {}: {error}",
                manifest_path.display()
            ))
        })?;
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    Ok(manifest_path)
}

/// Resolve a relative manifest path under `checkpoints/<uuid>/<file>`, rejecting
/// path traversal, symlinks on any path component, and non-regular final targets.
pub(crate) fn resolve_checkpoint_path(
    sandbox_dir: &Path,
    rel: &str,
    field: &str,
) -> SandboxResult<PathBuf> {
    if rel.is_empty() {
        return Err(SandboxError::provider(format!(
            "vm-state manifest {field} must not be empty"
        )));
    }
    let rel_path = Path::new(rel);
    let mut parts = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(segment) => parts.push(segment),
            _ => {
                return Err(SandboxError::provider(format!(
                    "vm-state manifest {field} contains invalid path component: {rel}"
                )));
            }
        }
    }
    if parts.len() < 3 || parts[0] != CHECKPOINTS_DIR {
        return Err(SandboxError::provider(format!(
            "vm-state manifest {field} must reside under {CHECKPOINTS_DIR}/<checkpoint>/<file>: {rel}"
        )));
    }

    let mut current = sandbox_dir.to_path_buf();
    for (idx, segment) in parts.iter().enumerate() {
        current.push(segment);
        let meta = fs::symlink_metadata(&current).map_err(|error| {
            SandboxError::provider(format!(
                "vm-state manifest {field} target {} is unavailable: {error}",
                current.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::provider(format!(
                "vm-state manifest {field} refuses symlink at {}",
                current.display()
            )));
        }
        let is_last = idx + 1 == parts.len();
        if is_last {
            if !meta.file_type().is_file() {
                return Err(SandboxError::provider(format!(
                    "vm-state manifest {field} target {} is not a regular file",
                    current.display()
                )));
            }
        } else if !meta.file_type().is_dir() {
            return Err(SandboxError::provider(format!(
                "vm-state manifest {field} parent {} is not a directory",
                current.display()
            )));
        }
    }
    Ok(current)
}

/// Inspect `<root_dir>/egress-ca-keypairs/<sandbox_id>.pem` when present, returning
/// `(path_string, sha256_hex)` for recording into `vm-state.json`.
pub(crate) fn resolve_egress_ca_metadata(
    sandbox_id: SandboxId,
    sandbox_dir: &Path,
) -> SandboxResult<Option<(String, String)>> {
    let Some(parent) = sandbox_dir.parent() else {
        return Ok(None);
    };
    let candidate = parent
        .join("egress-ca-keypairs")
        .join(format!("{sandbox_id}.pem"));
    let meta = match fs::symlink_metadata(&candidate) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(SandboxError::provider(format!(
                "failed inspecting egress CA keypair {}: {error}",
                candidate.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SandboxError::provider(format!(
            "egress CA keypair {} must be a regular file",
            candidate.display()
        )));
    }
    let sha256 = file_sha256_hex(&candidate)?;
    Ok(Some((candidate.display().to_string(), sha256)))
}

fn expected_egress_ca_path_for_sandbox_dir(sandbox_dir: &Path) -> Option<PathBuf> {
    let sandbox_name = sandbox_dir.file_name()?;
    let root = sandbox_dir.parent()?;
    Some(
        root.join("egress-ca-keypairs")
            .join(format!("{}.pem", sandbox_name.to_string_lossy())),
    )
}

fn validate_manifest_egress_ca(
    sandbox_dir: &Path,
    manifest: &VmStateManifest,
) -> SandboxResult<()> {
    if manifest.egress_ca_sha256.is_none() && manifest.egress_ca_path.is_none() {
        return Ok(());
    }
    let ca_path = expected_egress_ca_path_for_sandbox_dir(sandbox_dir).ok_or_else(|| {
        SandboxError::provider(format!(
            "cannot derive persisted egress CA keypair path for sandbox directory {}",
            sandbox_dir.display()
        ))
    })?;
    validate_persisted_egress_ca_file(&ca_path)?;
    if let Some(expected_ca_sha) = manifest.egress_ca_sha256.as_deref() {
        let current_ca_sha = file_sha256_hex(&ca_path)?;
        if current_ca_sha != expected_ca_sha {
            return Err(SandboxError::provider(format!(
                "cannot restore saved VM state: persisted egress CA keypair SHA-256 changed (saved {expected_ca_sha}, current {current_ca_sha})"
            )));
        }
    }
    Ok(())
}

/// Remove every entry inside `checkpoints_root` except `keep_id`.
pub(crate) fn prune_stale_checkpoints(checkpoints_root: &Path, keep_id: &str) {
    let Ok(entries) = fs::read_dir(checkpoints_root) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_str() == Some(keep_id) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Remove a regular file if present, refusing symlinks.
pub(crate) fn remove_regular_file_if_exists(path: &Path) -> SandboxResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SandboxError::invalid_request(format!(
                    "refusing to remove symlink at {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(SandboxError::invalid_request(format!(
                    "expected regular file at {}",
                    path.display()
                )));
            }
            fs::remove_file(path).map_err(|error| {
                SandboxError::provider(format!("failed removing {}: {error}", path.display()))
            })
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed inspecting {}: {error}",
            path.display()
        ))),
    }
}

/// Clone an immutable (`0400`) checkpoint disk image into a writable (`0600`)
/// staging copy, validate ext4, and atomically replace `live_disk`.
///
/// Leaves `checkpoint_disk` untouched so a failed restore can still be inspected
/// or retried without data loss.
pub(crate) fn prepare_restore_disk(checkpoint_disk: &Path, live_disk: &Path) -> SandboxResult<()> {
    let parent = live_disk.parent().ok_or_else(|| {
        SandboxError::provider(format!(
            "cannot determine parent directory for restore disk {}",
            live_disk.display()
        ))
    })?;
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let staging = parent.join(format!(".disk-restore-{nonce}.img"));

    let restore_result = (|| -> SandboxResult<()> {
        clone_image(checkpoint_disk, &staging)?;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o600)).map_err(|error| {
            SandboxError::provider(format!(
                "failed to set 0600 permissions on restored disk {}: {error}",
                staging.display()
            ))
        })?;
        validate_ext4_disk_image(&staging)?;
        fs::rename(&staging, live_disk).map_err(|error| {
            SandboxError::provider(format!(
                "failed to replace live disk {} from checkpoint clone: {error}",
                live_disk.display()
            ))
        })?;
        Ok(())
    })();

    if let Err(error) = restore_result {
        let _ = fs::remove_file(&staging);
        return Err(error);
    }
    Ok(())
}

/// Clone a sparse checkpoint `vm.mem` into `<sandbox_dir>/active-base.mem` (`0600`)
/// via `clone_image` (instant `FICLONE` on btrfs/XFS, sparse extent copy on ext4)
/// and atomically rename into place.
pub(crate) fn prepare_active_base_mem(
    checkpoint_mem: &Path,
    active_base_mem: &Path,
) -> SandboxResult<()> {
    let parent = active_base_mem.parent().ok_or_else(|| {
        SandboxError::provider(format!(
            "cannot determine parent directory for active base memory {}",
            active_base_mem.display()
        ))
    })?;
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let staging = parent.join(format!(".active-base-{nonce}.mem"));

    let result = (|| -> SandboxResult<()> {
        clone_image(checkpoint_mem, &staging)?;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o600)).map_err(|error| {
            SandboxError::provider(format!(
                "failed to set 0600 permissions on active base memory {}: {error}",
                staging.display()
            ))
        })?;
        fs::rename(&staging, active_base_mem).map_err(|error| {
            SandboxError::provider(format!(
                "failed to install active base memory {}: {error}",
                active_base_mem.display()
            ))
        })?;
        Ok(())
    })();

    if let Err(error) = result {
        let _ = fs::remove_file(&staging);
        return Err(error);
    }
    Ok(())
}

/// Overlay ONLY the allocated `SEEK_DATA` extents of `diff_path` onto
/// `target_mem_path` in place, leaving all sparse holes in `diff_path` untouched
/// in `target_mem_path` (so both previous base pages and unallocated holes stay
/// preserved and sparse).
///
/// Uses safe `rustix::fs::seek(SeekFrom::Data / SeekFrom::Hole)` + `FileExt`
/// `read_at`/`write_at` (`pread`/`pwrite`), treating `Errno::NXIO` at trailing
/// holes as clean EOF.
#[allow(clippy::too_many_lines)]
pub fn overlay_sparse_diff_extents(diff_path: &Path, target_mem_path: &Path) -> SandboxResult<()> {
    use rustix::fs::{seek, SeekFrom};
    use rustix::io::Errno;

    let diff_file = File::open(diff_path).map_err(|error| {
        SandboxError::provider(format!(
            "failed to open sparse diff memory {}: {error}",
            diff_path.display()
        ))
    })?;
    let target_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(target_mem_path)
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to open target checkpoint memory {}: {error}",
                target_mem_path.display()
            ))
        })?;

    let diff_len = diff_file
        .metadata()
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to stat sparse diff memory {}: {error}",
                diff_path.display()
            ))
        })?
        .len();
    let target_len = target_file
        .metadata()
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to stat target checkpoint memory {}: {error}",
                target_mem_path.display()
            ))
        })?
        .len();

    if i64::try_from(diff_len).is_err() {
        return Err(SandboxError::provider(format!(
            "diff memory length {diff_len} exceeds maximum seekable file size"
        )));
    }
    if diff_len > target_len {
        target_file.set_len(diff_len).map_err(|error| {
            SandboxError::provider(format!(
                "failed extending target memory {} to {diff_len} bytes: {error}",
                target_mem_path.display()
            ))
        })?;
    }

    if diff_len == 0 {
        return Ok(());
    }

    let mut scratch = vec![0_u8; OVERLAY_BUFFER_BYTES];
    let mut offset: u64 = 0;

    while offset < diff_len {
        let data_start = match seek(&diff_file, SeekFrom::Data(offset)) {
            Ok(pos) => pos,
            // Trailing hole from `offset` to EOF returns ENXIO -> clean completion.
            Err(Errno::NXIO) => break,
            Err(Errno::INVAL | Errno::OPNOTSUPP) => {
                return Err(SandboxError::provider(format!(
                    "filesystem hosting {} does not support SEEK_DATA sparse diff overlay",
                    diff_path.display()
                )));
            }
            Err(err) => {
                return Err(SandboxError::provider(format!(
                    "SEEK_DATA failed on {} at offset {offset}: {err}",
                    diff_path.display()
                )));
            }
        };
        if data_start >= diff_len {
            break;
        }
        let hole_start = match seek(&diff_file, SeekFrom::Hole(data_start)) {
            Ok(pos) => pos.min(diff_len),
            Err(Errno::NXIO) => diff_len,
            Err(err) => {
                return Err(SandboxError::provider(format!(
                    "SEEK_HOLE failed on {} at offset {data_start}: {err}",
                    diff_path.display()
                )));
            }
        };
        if hole_start <= data_start {
            break;
        }

        copy_extent_pread_pwrite(
            &diff_file,
            &target_file,
            data_start,
            hole_start - data_start,
            &mut scratch,
        )
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed overlaying diff extent [{data_start}..{hole_start}) from {} onto {}: {error}",
                diff_path.display(),
                target_mem_path.display()
            ))
        })?;
        offset = hole_start;
    }

    target_file.sync_data().map_err(|error| {
        SandboxError::provider(format!(
            "failed syncing overlaid checkpoint memory {}: {error}",
            target_mem_path.display()
        ))
    })?;
    Ok(())
}

fn copy_extent_pread_pwrite(
    src: &File,
    dst: &File,
    mut offset: u64,
    mut remaining: u64,
    scratch: &mut [u8],
) -> std::io::Result<()> {
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(scratch.len() as u64)).unwrap_or(scratch.len());
        let read = loop {
            match src.read_at(&mut scratch[..to_read], offset) {
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                other => break other?,
            }
        };
        if read == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF during sparse diff extent overlay",
            ));
        }
        let mut written = 0_usize;
        while written < read {
            let n = loop {
                match dst.write_at(&scratch[written..read], offset + written as u64) {
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    other => break other?,
                }
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "write_at wrote 0 bytes during sparse diff extent overlay",
                ));
            }
            written += n;
        }
        offset += read as u64;
        remaining = remaining.saturating_sub(read as u64);
    }
    Ok(())
}

/// Load and validate `<sandbox_dir>/vm-state.json` and every referenced checkpoint
/// artifact against the current Firecracker binary, kernel, initrd, architecture,
/// and persisted egress CA keypair.
#[allow(clippy::too_many_lines)]
pub(crate) fn load_and_validate_manifest(
    sandbox_dir: &Path,
    vmm_binary: &Path,
    kernel_path: &Path,
    initrd_path: &Path,
    expected_architecture: SandboxArchitecture,
) -> SandboxResult<ValidatedManifest> {
    let manifest_path = sandbox_dir.join(VM_STATE_MANIFEST_FILE);
    let meta = fs::symlink_metadata(&manifest_path).map_err(|error| {
        SandboxError::provider(format!(
            "saved VM state manifest is missing at {}: {error}",
            manifest_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SandboxError::provider(format!(
            "saved VM state manifest at {} must be a regular file",
            manifest_path.display()
        )));
    }
    let bytes = fs::read(&manifest_path).map_err(|error| {
        SandboxError::provider(format!(
            "failed to read saved VM state manifest {}: {error}",
            manifest_path.display()
        ))
    })?;
    let manifest: VmStateManifest = serde_json::from_slice(&bytes).map_err(|error| {
        SandboxError::provider(format!(
            "invalid saved VM state manifest {}: {error}",
            manifest_path.display()
        ))
    })?;

    if manifest.version != VM_STATE_MANIFEST_VERSION {
        return Err(SandboxError::provider(format!(
            "unsupported saved VM state manifest version {} (expected {VM_STATE_MANIFEST_VERSION})",
            manifest.version
        )));
    }
    if manifest.vcpus == 0 || manifest.memory_mib == 0 {
        return Err(SandboxError::provider(format!(
            "saved VM state manifest has invalid resources (vcpus={}, memory_mib={})",
            manifest.vcpus, manifest.memory_mib
        )));
    }
    VmResources::from_request(Some(SandboxResources {
        vcpus: Some(manifest.vcpus),
        memory_mib: Some(manifest.memory_mib),
        disk_mib: None,
    }))
    .map_err(|error| {
        SandboxError::provider(format!(
            "saved VM state manifest has out-of-range resources: {error}"
        ))
    })?;
    if manifest.architecture != expected_architecture {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: architecture mismatch (saved {:?}, host {:?})",
            manifest.architecture, expected_architecture
        )));
    }
    if manifest.firecracker_version.trim().is_empty() {
        return Err(SandboxError::provider(
            "saved VM state manifest is missing firecracker_version",
        ));
    }

    let state_path = resolve_checkpoint_path(sandbox_dir, &manifest.state_path, "state_path")?;
    let mem_path = resolve_checkpoint_path(sandbox_dir, &manifest.mem_path, "mem_path")?;
    let disk_path = resolve_checkpoint_path(sandbox_dir, &manifest.disk_path, "disk_path")?;
    validate_ext4_disk_image(&disk_path)?;

    if !vmm_binary.is_file() {
        return Err(SandboxError::provider(format!(
            "firecracker binary not found at {} (set GUEST_SANDBOX_VMM_BINARY or pass --vmm-binary)",
            vmm_binary.display()
        )));
    }
    let current_fc_version = probe_firecracker_version(vmm_binary)?;
    if current_fc_version != manifest.firecracker_version {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: Firecracker version changed (saved {}, current {current_fc_version})",
            manifest.firecracker_version
        )));
    }

    if !kernel_path.is_file() {
        return Err(SandboxError::provider(format!(
            "guest Linux kernel not found at {} (set GUEST_SANDBOX_KERNEL or pass --kernel)",
            kernel_path.display()
        )));
    }
    if !initrd_path.is_file() {
        return Err(SandboxError::provider(format!(
            "guest initrd not found at {} (set GUEST_SANDBOX_INITRD or pass --initrd)",
            initrd_path.display()
        )));
    }
    let current_kernel_sha = file_sha256_hex(kernel_path)?;
    if current_kernel_sha != manifest.kernel_sha256 {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: guest kernel SHA-256 changed (saved {}, current {current_kernel_sha})",
            manifest.kernel_sha256
        )));
    }
    let current_initrd_sha = file_sha256_hex(initrd_path)?;
    if current_initrd_sha != manifest.initrd_sha256 {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: guest initrd SHA-256 changed (saved {}, current {current_initrd_sha})",
            manifest.initrd_sha256
        )));
    }

    validate_manifest_egress_ca(sandbox_dir, &manifest)?;

    Ok(ValidatedManifest {
        manifest,
        state_path,
        mem_path,
        disk_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    fn write_ext4_stub(path: &Path, payload: &[u8]) {
        let mut buf = vec![0_u8; 4096];
        buf[0x438] = 0x53;
        buf[0x439] = 0xEF;
        let len = payload.len().min(64);
        buf[..len].copy_from_slice(&payload[..len]);
        fs::write(path, buf).unwrap();
    }

    fn write_fake_fc_version_binary(path: &Path, version_line: &str) {
        fs::write(path, format!("#!/bin/sh\necho '{version_line}'\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn generate_test_ca_pem(expired: bool) -> String {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2020, 1, 15);
        }
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        format!("{}\n{}", cert.pem(), key_pair.serialize_pem())
    }

    fn create_sparse_file(path: &Path, logical_len: u64, writes: &[(u64, &[u8])]) {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.set_len(logical_len).unwrap();
        for &(offset, bytes) in writes {
            file.write_all_at(bytes, offset).unwrap();
        }
        file.sync_all().unwrap();
    }

    #[test]
    fn overlay_sparse_diff_extents_preserves_holes_and_merges_only_dirty_extents() {
        let dir = tempfile::tempdir().unwrap();
        // Use 32 MiB strides (>16 MiB gaps) so BOTH Linux ext4/btrfs and macOS APFS
        // preserve every sparse hole.
        let mib: u64 = 1024 * 1024;
        let logical_len: u64 = 128 * mib;

        let base_mem = dir.path().join("base.mem");
        let diff_mem = dir.path().join("diff.mem");
        let target_mem = dir.path().join("target.mem");

        // Base has populated extents at 0 MiB, 32 MiB, and 96 MiB; everything else is sparse holes.
        let base_0 = vec![0xAA_u8; 4096];
        let base_32 = vec![0xBB_u8; 4096];
        let base_96 = vec![0xCC_u8; 4096];
        create_sparse_file(
            &base_mem,
            logical_len,
            &[(0, &base_0), (32 * mib, &base_32), (96 * mib, &base_96)],
        );

        // Diff overwrites 32 MiB with new data and dirties 64 MiB (previously a hole).
        // 0 MiB and 96 MiB are holes in diff -> must retain base's 0xAA and 0xCC!
        let diff_32 = vec![0xDD_u8; 4096];
        let diff_64 = vec![0xEE_u8; 4096];
        create_sparse_file(
            &diff_mem,
            logical_len,
            &[(32 * mib, &diff_32), (64 * mib, &diff_64)],
        );

        clone_image(&base_mem, &target_mem).unwrap();
        overlay_sparse_diff_extents(&diff_mem, &target_mem).unwrap();

        let target_meta = fs::metadata(&target_mem).unwrap();
        assert_eq!(target_meta.len(), logical_len);
        let allocated_bytes = target_meta.blocks() * 512;
        assert!(
            allocated_bytes < 4 * mib,
            "expected overlaid vm.mem to remain sparse (allocated={allocated_bytes}, logical={logical_len})"
        );

        let f = File::open(&target_mem).unwrap();
        let mut buf = vec![0_u8; 4096];

        // 0 MiB kept from base.
        f.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(buf, base_0);
        // 16 MiB still zero hole.
        f.read_exact_at(&mut buf, 16 * mib).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        // 32 MiB overwritten by diff.
        f.read_exact_at(&mut buf, 32 * mib).unwrap();
        assert_eq!(buf, diff_32);
        // 64 MiB populated from diff.
        f.read_exact_at(&mut buf, 64 * mib).unwrap();
        assert_eq!(buf, diff_64);
        // 96 MiB kept from base.
        f.read_exact_at(&mut buf, 96 * mib).unwrap();
        assert_eq!(buf, base_96);
        // 112 MiB trailing hole still zero.
        f.read_exact_at(&mut buf, 112 * mib).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn overlay_sparse_diff_extents_handles_all_hole_diff_and_eof_extent() {
        let dir = tempfile::tempdir().unwrap();
        let mib: u64 = 1024 * 1024;
        let logical_len: u64 = 64 * mib;

        let base_mem = dir.path().join("base.mem");
        let empty_diff = dir.path().join("empty-diff.mem");
        let eof_diff = dir.path().join("eof-diff.mem");
        let target_mem = dir.path().join("target.mem");

        let base_16 = vec![0x11_u8; 4096];
        create_sparse_file(&base_mem, logical_len, &[(16 * mib, &base_16)]);
        // Pure sparse hole diff (SEEK_DATA at 0 returns ENXIO).
        create_sparse_file(&empty_diff, logical_len, &[]);

        clone_image(&base_mem, &target_mem).unwrap();
        overlay_sparse_diff_extents(&empty_diff, &target_mem).unwrap();

        let f = File::open(&target_mem).unwrap();
        let mut buf = vec![0_u8; 4096];
        f.read_exact_at(&mut buf, 16 * mib).unwrap();
        assert_eq!(buf, base_16);

        // Diff with dirty page reaching exact EOF (no trailing hole).
        let eof_data = vec![0x99_u8; 4096];
        create_sparse_file(&eof_diff, logical_len, &[(logical_len - 4096, &eof_data)]);
        overlay_sparse_diff_extents(&eof_diff, &target_mem).unwrap();

        f.read_exact_at(&mut buf, 16 * mib).unwrap();
        assert_eq!(buf, base_16);
        f.read_exact_at(&mut buf, logical_len - 4096).unwrap();
        assert_eq!(buf, eof_data);
    }

    #[test]
    fn prepare_restore_disk_clones_readonly_checkpoint_without_mutating_it() {
        let dir = tempfile::tempdir().unwrap();
        let checkpoint_disk = dir.path().join("checkpoint.img");
        let live_disk = dir.path().join("disk.img");
        write_ext4_stub(&checkpoint_disk, b"fc-checkpoint-v1");
        fs::set_permissions(&checkpoint_disk, fs::Permissions::from_mode(0o400)).unwrap();
        write_ext4_stub(&live_disk, b"stale-live-disk");

        prepare_restore_disk(&checkpoint_disk, &live_disk).expect("restore disk clone");

        assert_eq!(&fs::read(&live_disk).unwrap()[..16], b"fc-checkpoint-v1");
        assert_eq!(
            fs::metadata(&live_disk).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&checkpoint_disk).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(
            &fs::read(&checkpoint_disk).unwrap()[..16],
            b"fc-checkpoint-v1"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn validate_manifest_checks_digests_versions_arch_resources_ca_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("sandboxes");
        let sandbox_id = SandboxId::new();
        let sandbox_dir = root_dir.join(sandbox_id.to_string());
        fs::create_dir_all(&sandbox_dir).unwrap();

        let ca_dir = root_dir.join("egress-ca-keypairs");
        fs::create_dir_all(&ca_dir).unwrap();
        let ca_file = ca_dir.join(format!("{sandbox_id}.pem"));
        let valid_ca = generate_test_ca_pem(false);
        fs::write(&ca_file, &valid_ca).unwrap();
        fs::set_permissions(&ca_file, fs::Permissions::from_mode(0o600)).unwrap();
        let ca_sha = file_sha256_hex(&ca_file).unwrap();

        let vmm = dir.path().join("firecracker");
        let kernel = dir.path().join("vmlinux-x86_64");
        let initrd = dir.path().join("initrd-x86_64.cpio.gz");
        write_fake_fc_version_binary(&vmm, "Firecracker v1.18.0");
        fs::write(&kernel, b"kernel-v1").unwrap();
        fs::write(&initrd, b"initrd-v1").unwrap();

        let checkpoints_root = sandbox_dir.join(CHECKPOINTS_DIR);
        let (ckpt_id, ckpt_dir) = create_unique_checkpoint_dir(&checkpoints_root).unwrap();
        let state_file = ckpt_dir.join(CHECKPOINT_STATE_FILE);
        let mem_file = ckpt_dir.join(CHECKPOINT_MEM_FILE);
        let disk_file = ckpt_dir.join(CHECKPOINT_DISK_FILE);
        fs::write(&state_file, b"vm-state-bytes").unwrap();
        fs::write(&mem_file, b"vm-mem-bytes").unwrap();
        write_ext4_stub(&disk_file, b"disk-bytes");
        fs::set_permissions(&disk_file, fs::Permissions::from_mode(0o400)).unwrap();

        let valid_manifest = VmStateManifest {
            version: VM_STATE_MANIFEST_VERSION,
            state_path: format!("{CHECKPOINTS_DIR}/{ckpt_id}/{CHECKPOINT_STATE_FILE}"),
            mem_path: format!("{CHECKPOINTS_DIR}/{ckpt_id}/{CHECKPOINT_MEM_FILE}"),
            disk_path: format!("{CHECKPOINTS_DIR}/{ckpt_id}/{CHECKPOINT_DISK_FILE}"),
            egress_ca_path: Some(ca_file.display().to_string()),
            egress_ca_sha256: Some(ca_sha),
            kernel_sha256: file_sha256_hex(&kernel).unwrap(),
            initrd_sha256: file_sha256_hex(&initrd).unwrap(),
            cmdline: "console=ttyS0".to_string(),
            vcpus: 2,
            memory_mib: 2048,
            firecracker_version: "Firecracker v1.18.0".to_string(),
            architecture: SandboxArchitecture::X86_64,
        };
        write_manifest_atomic(&sandbox_dir, &valid_manifest).unwrap();

        // Valid baseline passes.
        let validated = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .expect("valid manifest must validate");
        assert_eq!(validated.manifest, valid_manifest);

        // Wrong architecture rejected.
        let arch_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::Arm64,
        )
        .unwrap_err()
        .to_string();
        assert!(arch_err.contains("architecture mismatch"), "{arch_err}");

        // Mismatched Firecracker version rejected.
        write_fake_fc_version_binary(&vmm, "Firecracker v1.19.0");
        let fc_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(fc_err.contains("Firecracker version changed"), "{fc_err}");
        write_fake_fc_version_binary(&vmm, "Firecracker v1.18.0");

        // Mismatched kernel SHA-256 rejected.
        fs::write(&kernel, b"kernel-v2").unwrap();
        let kern_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(kern_err.contains("kernel SHA-256 changed"), "{kern_err}");
        fs::write(&kernel, b"kernel-v1").unwrap();

        // Mismatched initrd SHA-256 rejected.
        fs::write(&initrd, b"initrd-v2").unwrap();
        let initrd_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(
            initrd_err.contains("initrd SHA-256 changed"),
            "{initrd_err}"
        );
        fs::write(&initrd, b"initrd-v1").unwrap();

        // Mismatched or expired egress CA rejected.
        let other_ca = generate_test_ca_pem(false);
        fs::write(&ca_file, &other_ca).unwrap();
        let ca_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(
            ca_err.contains("egress CA keypair SHA-256 changed"),
            "{ca_err}"
        );
        let expired_ca = generate_test_ca_pem(true);
        fs::write(&ca_file, &expired_ca).unwrap();
        let exp_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(exp_err.contains("expired"), "{exp_err}");
        fs::write(&ca_file, &valid_ca).unwrap();

        // Invalid resources (vcpus=0, memory_mib=128) rejected.
        let mut bad_vcpus = valid_manifest.clone();
        bad_vcpus.vcpus = 0;
        write_manifest_atomic(&sandbox_dir, &bad_vcpus).unwrap();
        assert!(load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .is_err());

        let mut bad_mem = valid_manifest.clone();
        bad_mem.memory_mib = 128;
        write_manifest_atomic(&sandbox_dir, &bad_mem).unwrap();
        assert!(load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .is_err());

        // Path traversal rejected.
        let mut bad_path = valid_manifest.clone();
        bad_path.mem_path = "../outside.mem".to_string();
        write_manifest_atomic(&sandbox_dir, &bad_path).unwrap();
        let trav_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(trav_err.contains("invalid path component"), "{trav_err}");

        // Symlinked checkpoint file rejected.
        write_manifest_atomic(&sandbox_dir, &valid_manifest).unwrap();
        let outside_mem = dir.path().join("outside.mem");
        fs::write(&outside_mem, b"evil").unwrap();
        fs::remove_file(&mem_file).unwrap();
        symlink(&outside_mem, &mem_file).unwrap();
        let sym_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(sym_err.contains("refuses symlink"), "{sym_err}");
        fs::remove_file(&mem_file).unwrap();
        fs::write(&mem_file, b"vm-mem-bytes").unwrap();

        // Symlinked vm-state.json rejected.
        let manifest_path = sandbox_dir.join(VM_STATE_MANIFEST_FILE);
        let outside_manifest = dir.path().join("outside-manifest.json");
        fs::copy(&manifest_path, &outside_manifest).unwrap();
        fs::remove_file(&manifest_path).unwrap();
        symlink(&outside_manifest, &manifest_path).unwrap();
        let sym_manifest_err = load_and_validate_manifest(
            &sandbox_dir,
            &vmm,
            &kernel,
            &initrd,
            SandboxArchitecture::X86_64,
        )
        .unwrap_err()
        .to_string();
        assert!(
            sym_manifest_err.contains("must be a regular file"),
            "{sym_manifest_err}"
        );
    }
}
