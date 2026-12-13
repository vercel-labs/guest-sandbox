//! Shared VM checkpoint manifest, symlink-safe path resolution, SHA-256
//! verification, egress CA continuity, and disk-restore helpers.
//!
//! Used by both `guest-sandbox-vz` (Apple `Virtualization.framework` `.vzstate`)
//! and `guest-sandbox-linux` (Firecracker sparse `Diff` snapshots).

use crate::{
    runtime::{clone_image, validate_ext4_disk_image, validate_persisted_egress_ca_file},
    SandboxError, SandboxId, SandboxResult,
};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
};

/// Persisted checkpoint manifest filename inside each sandbox directory.
pub const VM_STATE_MANIFEST_FILE: &str = "vm-state.json";
/// Current schema version of persisted VM state manifests.
pub const VM_STATE_MANIFEST_VERSION: u32 = 1;
/// Subdirectory holding immutable per-checkpoint directories (`checkpoints/<uuid>/`).
pub const CHECKPOINTS_DIR: &str = "checkpoints";
/// Immutable (`0400`) cloned root ext4 disk image inside a checkpoint directory.
pub const CHECKPOINT_DISK_FILE: &str = "disk.img";

const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Compute the lowercase hex SHA-256 digest of a regular file.
pub fn file_sha256_hex(path: &Path) -> SandboxResult<String> {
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
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
            SandboxError::provider(format!(
                "failed to set 0700 permissions on {}: {error}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

/// Create a fresh `0700` checkpoint directory `<checkpoints_root>/<uuid>/`.
pub fn create_unique_checkpoint_dir(checkpoints_root: &Path) -> SandboxResult<(String, PathBuf)> {
    create_private_dir_all(checkpoints_root)?;
    let checkpoint_id = uuid::Uuid::new_v4().to_string();
    let checkpoint_dir = checkpoints_root.join(&checkpoint_id);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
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
pub fn write_manifest_atomic<T: Serialize>(
    sandbox_dir: &Path,
    manifest: &T,
) -> SandboxResult<PathBuf> {
    let payload = serde_json::to_vec_pretty(manifest).map_err(|error| {
        SandboxError::provider(format!("failed to serialize vm-state manifest: {error}"))
    })?;
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let tmp_path = sandbox_dir.join(format!(".vm-state-{nonce}.json.tmp"));
    let manifest_path = sandbox_dir.join(VM_STATE_MANIFEST_FILE);

    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);

    let write_result = (|| -> SandboxResult<()> {
        let mut file = options.open(&tmp_path).map_err(|error| {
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

/// Read and deserialize `<sandbox_dir>/vm-state.json`, refusing symlinks and
/// non-regular files.
pub fn read_manifest<T: DeserializeOwned>(sandbox_dir: &Path) -> SandboxResult<T> {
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
    serde_json::from_slice(&bytes).map_err(|error| {
        SandboxError::provider(format!(
            "invalid saved VM state manifest {}: {error}",
            manifest_path.display()
        ))
    })
}

/// Resolve a relative manifest path under `checkpoints/<uuid>/<file>`, rejecting
/// path traversal, symlinks on any path component, and non-regular final targets.
pub fn resolve_checkpoint_path(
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
pub fn resolve_egress_ca_metadata(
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

/// Verify that the persisted per-sandbox egress CA keypair still exists, is valid
/// and non-expired, and matches the SHA-256 digest recorded in `vm-state.json`.
pub fn validate_manifest_egress_ca(
    sandbox_dir: &Path,
    egress_ca_path: Option<&str>,
    egress_ca_sha256: Option<&str>,
) -> SandboxResult<()> {
    if egress_ca_sha256.is_none() && egress_ca_path.is_none() {
        return Ok(());
    }
    let ca_path = expected_egress_ca_path_for_sandbox_dir(sandbox_dir).ok_or_else(|| {
        SandboxError::provider(format!(
            "cannot derive persisted egress CA keypair path for sandbox directory {}",
            sandbox_dir.display()
        ))
    })?;
    validate_persisted_egress_ca_file(&ca_path)?;
    if let Some(expected_ca_sha) = egress_ca_sha256 {
        let current_ca_sha = file_sha256_hex(&ca_path)?;
        if current_ca_sha != expected_ca_sha {
            return Err(SandboxError::provider(format!(
                "cannot restore saved VM state: persisted egress CA keypair SHA-256 changed (saved {expected_ca_sha}, current {current_ca_sha})"
            )));
        }
    }
    Ok(())
}

/// Verify that the host kernel and initrd files exist and match the boot-time
/// SHA-256 digests recorded in `vm-state.json`.
pub fn validate_kernel_and_initrd_digests(
    kernel_path: &Path,
    expected_kernel_sha256: &str,
    initrd_path: &Path,
    expected_initrd_sha256: &str,
) -> SandboxResult<()> {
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
    if current_kernel_sha != expected_kernel_sha256 {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: guest kernel SHA-256 changed (saved {expected_kernel_sha256}, current {current_kernel_sha})"
        )));
    }
    let current_initrd_sha = file_sha256_hex(initrd_path)?;
    if current_initrd_sha != expected_initrd_sha256 {
        return Err(SandboxError::provider(format!(
            "cannot restore saved VM state: guest initrd SHA-256 changed (saved {expected_initrd_sha256}, current {current_initrd_sha})"
        )));
    }
    Ok(())
}

/// Remove every entry inside `checkpoints_root` except `keep_id`.
pub fn prune_stale_checkpoints(checkpoints_root: &Path, keep_id: &str) {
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

/// Remove `<sandbox_dir>/vm-state.json` and `<sandbox_dir>/checkpoints/` if present.
pub fn discard_checkpoint_artifacts(sandbox_dir: &Path) -> SandboxResult<()> {
    let manifest_path = sandbox_dir.join(VM_STATE_MANIFEST_FILE);
    match fs::remove_file(&manifest_path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(SandboxError::provider(format!(
                "failed to remove saved VM state manifest {}: {error}",
                manifest_path.display()
            )));
        }
    }
    let checkpoints_root = sandbox_dir.join(CHECKPOINTS_DIR);
    match fs::remove_dir_all(&checkpoints_root) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(SandboxError::provider(format!(
                "failed to remove saved VM checkpoints {}: {error}",
                checkpoints_root.display()
            )));
        }
    }
    Ok(())
}

/// Remove a regular file if present, refusing symlinks and non-regular files.
pub fn remove_regular_file_if_exists(path: &Path) -> SandboxResult<()> {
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
/// Leaves `checkpoint_disk` completely untouched so a failed restore can still be
/// inspected or retried without data loss.
pub fn prepare_restore_disk(checkpoint_disk: &Path, live_disk: &Path) -> SandboxResult<()> {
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
        #[cfg(unix)]
        {
            fs::set_permissions(&staging, fs::Permissions::from_mode(0o600)).map_err(|error| {
                SandboxError::provider(format!(
                    "failed to set 0600 permissions on restored disk {}: {error}",
                    staging.display()
                ))
            })?;
        }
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
