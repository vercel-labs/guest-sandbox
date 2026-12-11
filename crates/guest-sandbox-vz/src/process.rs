//! Native macOS `Virtualization.framework` process spawner (`guest-sandbox-vz`).

#[cfg(target_os = "macos")]
use crate::runner::{VzVmConfig, VZ_RUNNER_NET_FD};
use crate::{
    config::validate_ext4_disk_image,
    runner::{VzRunnerSession, VzShareSpec},
};
#[cfg(target_os = "macos")]
use guest_sandbox_core::runtime::{NetworkAttachment, VmResources};
#[cfg(target_os = "macos")]
use guest_sandbox_core::SandboxArchitecture;
use guest_sandbox_core::{
    runtime::{
        clone_image, validate_persisted_egress_ca_file, DiskBootMode, ProcessHandle,
        ProcessSpawner, ProcessSpec, RunningProcess, DISK_IMAGE_FILE,
    },
    SandboxError, SandboxId, SandboxResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "macos")]
use std::sync::Arc;
use std::{
    any::Any,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    time::Duration,
};

const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;
const VM_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const VM_STATE_MANIFEST_FILE: &str = "vm-state.json";
const VM_STATE_MANIFEST_VERSION: u32 = 1;
const CHECKPOINTS_DIR: &str = "checkpoints";
const CHECKPOINT_STATE_FILE: &str = "state.vzstate";
const CHECKPOINT_DISK_FILE: &str = "disk.img";
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Persisted manifest pairing an Apple `Virtualization.framework` `.vzstate`
/// checkpoint with its immutable APFS disk clone and VM hardware parameters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct VmStateManifest {
    pub(crate) version: u32,
    pub(crate) vzstate_path: String,
    pub(crate) disk_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) egress_ca_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) egress_ca_sha256: Option<String>,
    pub(crate) kernel_sha256: String,
    pub(crate) initrd_sha256: String,
    pub(crate) machine_id_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mac_address: Option<String>,
    pub(crate) cmdline: String,
    pub(crate) vcpus: u16,
    pub(crate) memory_mib: u64,
    pub(crate) rosetta: bool,
    pub(crate) console_attached: bool,
    #[serde(default)]
    pub(crate) shares: Vec<VzShareSpec>,
}

/// Validated manifest paired with resolved, symlink-checked checkpoint file paths.
#[derive(Clone, Debug)]
struct ValidatedManifest {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    manifest: VmStateManifest,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    state_path: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    disk_path: PathBuf,
}

/// Per-VM configuration and identity captured at start/restore time so
/// `pause_and_save_and_stop` can emit a self-contained `vm-state.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VmLaunchMetadata {
    pub(crate) kernel_sha256: Option<String>,
    pub(crate) initrd_sha256: Option<String>,
    pub(crate) machine_id_b64: String,
    pub(crate) mac_address: Option<String>,
    pub(crate) rosetta_attached: bool,
    pub(crate) save_restore_supported: bool,
    pub(crate) vcpus: u16,
    pub(crate) memory_mib: u64,
    pub(crate) cmdline: String,
    pub(crate) console_attached: bool,
    pub(crate) shares: Vec<VzShareSpec>,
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

fn create_unique_checkpoint_dir(checkpoints_root: &Path) -> SandboxResult<(String, PathBuf)> {
    create_private_dir_all(checkpoints_root)?;
    let checkpoint_id = uuid::Uuid::new_v4().to_string();
    let checkpoint_dir = checkpoints_root.join(&checkpoint_id);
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

fn write_manifest_atomic(sandbox_dir: &Path, manifest: &VmStateManifest) -> SandboxResult<PathBuf> {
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

fn resolve_checkpoint_path(sandbox_dir: &Path, rel: &str, field: &str) -> SandboxResult<PathBuf> {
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

fn resolve_egress_ca_metadata(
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

fn expected_egress_ca_path_for_sandbox_dir(sandbox_dir: &Path) -> Option<PathBuf> {
    let sandbox_name = sandbox_dir.file_name()?;
    let root = sandbox_dir.parent()?;
    Some(
        root.join("egress-ca-keypairs")
            .join(format!("{}.pem", sandbox_name.to_string_lossy())),
    )
}

fn prune_stale_checkpoints(checkpoints_root: &Path, keep_id: &str) {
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

/// Clone an immutable (`0400`) checkpoint disk image into a writable (`0600`)
/// staging copy, validate ext4, and atomically replace `live_disk`.
///
/// Leaves `checkpoint_disk` completely untouched so a failed restore can still be
/// inspected or retried without data loss.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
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

/// Choose a fresh, per-launch unique Unix domain socket path for host-to-guest
/// vsock bridging that stays safely below macOS's 104-byte `SUN_LEN` limit.
///
/// Because `guest-sandbox-vz` (`VsockBridge`) refuses to overwrite or unlink any
/// pre-existing path, every VM launch uses a unique nonce suffix so retries,
/// resumes, or concurrent sandboxes never collide and the host never unlinks a
/// path before launch.
///
/// Prefers `<sandbox_dir>/vsock-<nonce>.sock` when short enough so the socket
/// stays inside the sandbox-private directory, falling back to a short scoped
/// path under `std::env::temp_dir()` (or `/tmp` if `TMPDIR` itself is deep).
#[must_use]
pub(crate) fn unique_vsock_path(sandbox_dir: &Path, sandbox_id: SandboxId) -> PathBuf {
    let launch_nonce = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let private_candidate = sandbox_dir.join(format!("vsock-{launch_nonce}.sock"));
    if private_candidate.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return private_candidate;
    }
    let simple = sandbox_id.as_uuid().simple().to_string();
    let short_sbx = &simple[..12];
    let temp_candidate = std::env::temp_dir().join(format!("lsb-{short_sbx}-{launch_nonce}.sock"));
    if temp_candidate.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return temp_candidate;
    }
    PathBuf::from(format!("/tmp/lsb-{short_sbx}-{launch_nonce}.sock"))
}

fn remove_vsock_socket(path: Option<&Path>) {
    if let Some(path) = path {
        let _ = std::fs::remove_file(path);
    }
}

/// Build the Linux kernel command line for normal sandbox boot.
///
/// Kata Linux 6.18.62 stalls boot if `console=hvc0` is present without an
/// attached virtio serial port (`console_log`), so `console=hvc0` is emitted
/// strictly when `attach_console` is `true`.
#[must_use]
pub(crate) fn build_kernel_cmdline(
    sandbox_id: SandboxId,
    rosetta: bool,
    attach_console: bool,
) -> String {
    let simple = sandbox_id.as_uuid().simple().to_string();
    let short_id = &simple[..12];
    let mut parts = Vec::with_capacity(3);
    if attach_console {
        parts.push("console=hvc0".to_string());
    }
    parts.push(format!("guest_sandbox.hostname=sbx-{short_id}"));
    if !rosetta {
        parts.push("guest_sandbox.rosetta=0".to_string());
    }
    parts.join(" ")
}

/// Prepare the pure-OCI ext4 root disk for `mode` (with zero UEFI/EFI state).
///
/// - `DiskBootMode::CloneFromBase`: validates that `source_image` is a pure ext4
///   filesystem, refuses to overwrite an existing `disk_img`, and clones it via
///   APFS copy-on-write (`clone_image`).
/// - `DiskBootMode::ExistingDisk`: verifies `disk_img` exists and is a valid
///   ext4 filesystem without cloning.
/// - `DiskBootMode::RestoreFromState`: must be prepared via
///   [`prepare_restore_disk`] from the validated `vm-state.json` checkpoint.
pub(crate) fn prepare_boot_disk(
    mode: DiskBootMode,
    source_image: &Path,
    disk_img: &Path,
) -> SandboxResult<()> {
    match mode {
        DiskBootMode::CloneFromBase => {
            if !matches!(disk_img.try_exists(), Ok(false)) {
                return Err(SandboxError::provider(format!(
                    "refusing to clone over existing disk image at {}",
                    disk_img.display()
                )));
            }
            validate_ext4_disk_image(source_image)?;
            clone_image(source_image, disk_img)
        }
        DiskBootMode::ExistingDisk => {
            if !disk_img.is_file() {
                return Err(SandboxError::provider(format!(
                    "existing disk image is missing at {}",
                    disk_img.display()
                )));
            }
            validate_ext4_disk_image(disk_img)
        }
        DiskBootMode::RestoreFromState => Err(SandboxError::provider(
            "restore boot mode requires preparing disk from a validated vm-state checkpoint",
        )),
    }
}

/// Live `guest-sandbox-vz` process implementing [`RunningProcess`].
#[derive(Debug)]
pub(crate) struct VzProcess {
    sandbox_id: SandboxId,
    token: String,
    pid: Option<u32>,
    agent_socket_path: Option<PathBuf>,
    metadata: VmLaunchMetadata,
    session: VzRunnerSession,
}

impl VzProcess {
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn new(
        sandbox_id: SandboxId,
        agent_socket_path: Option<PathBuf>,
        metadata: VmLaunchMetadata,
        session: VzRunnerSession,
    ) -> Self {
        let pid = session.pid();
        Self {
            sandbox_id,
            token: format!("vz:{pid}"),
            pid: Some(pid),
            agent_socket_path,
            metadata,
            session,
        }
    }

    /// Access the underlying `guest-sandbox-vz` control session.
    #[allow(dead_code)]
    pub(crate) const fn session(&self) -> &VzRunnerSession {
        &self.session
    }
}

impl RunningProcess for VzProcess {
    fn sandbox_id(&self) -> SandboxId {
        self.sandbox_id
    }

    fn token(&self) -> &str {
        &self.token
    }

    fn runtime_pid(&self) -> Option<u32> {
        self.pid
    }

    fn agent_socket_path(&self) -> Option<&Path> {
        self.agent_socket_path.as_deref()
    }

    fn diagnostics(&self) -> String {
        format!(
            "sandbox_id={} token={} {}",
            self.sandbox_id,
            self.token,
            self.session.diagnostics_summary()
        )
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Native macOS `Virtualization.framework` process spawner backed by `guest-sandbox-vz`.
#[allow(clippy::struct_excessive_bools)]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) struct VzProcessSpawner {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    vz_runner_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    rosetta: bool,
    save_restore_supported: bool,
    save_restore_with_rosetta_supported: bool,
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
impl VzProcessSpawner {
    pub(crate) const fn new(
        vz_runner_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        rosetta: bool,
        save_restore_supported: bool,
        save_restore_with_rosetta_supported: bool,
    ) -> Self {
        Self {
            vz_runner_binary,
            kernel_path,
            initrd_path,
            rosetta,
            save_restore_supported,
            save_restore_with_rosetta_supported,
        }
    }

    fn load_and_validate_manifest(&self, sandbox_dir: &Path) -> SandboxResult<ValidatedManifest> {
        if !self.save_restore_supported {
            return Err(SandboxError::unsupported("persistent_processes"));
        }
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
        if manifest.machine_id_b64.trim().is_empty() {
            return Err(SandboxError::provider(
                "saved VM state manifest is missing machine_id_b64",
            ));
        }
        if manifest.vcpus == 0 || manifest.memory_mib == 0 {
            return Err(SandboxError::provider(format!(
                "saved VM state manifest has invalid resources (vcpus={}, memory_mib={})",
                manifest.vcpus, manifest.memory_mib
            )));
        }
        if !manifest.shares.is_empty() {
            return Err(SandboxError::unsupported(
                "persistent_processes_with_shares",
            ));
        }
        if manifest.rosetta && (!self.rosetta || !self.save_restore_with_rosetta_supported) {
            return Err(SandboxError::unsupported("persistent_processes"));
        }

        let state_path =
            resolve_checkpoint_path(sandbox_dir, &manifest.vzstate_path, "vzstate_path")?;
        let disk_path = resolve_checkpoint_path(sandbox_dir, &manifest.disk_path, "disk_path")?;
        validate_ext4_disk_image(&disk_path)?;

        if !self.kernel_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest Linux kernel not found at {} (set GUEST_SANDBOX_KERNEL or pass --kernel)",
                self.kernel_path.display()
            )));
        }
        if !self.initrd_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest initrd not found at {} (set GUEST_SANDBOX_INITRD or pass --initrd)",
                self.initrd_path.display()
            )));
        }
        let current_kernel_sha = file_sha256_hex(&self.kernel_path)?;
        if current_kernel_sha != manifest.kernel_sha256 {
            return Err(SandboxError::provider(format!(
                "cannot restore saved VM state: guest kernel SHA-256 changed (saved {}, current {})",
                manifest.kernel_sha256, current_kernel_sha
            )));
        }
        let current_initrd_sha = file_sha256_hex(&self.initrd_path)?;
        if current_initrd_sha != manifest.initrd_sha256 {
            return Err(SandboxError::provider(format!(
                "cannot restore saved VM state: guest initrd SHA-256 changed (saved {}, current {})",
                manifest.initrd_sha256, current_initrd_sha
            )));
        }

        validate_manifest_egress_ca(sandbox_dir, &manifest)?;

        Ok(ValidatedManifest {
            manifest,
            state_path,
            disk_path,
        })
    }

    #[cfg(target_os = "macos")]
    fn resolve_rosetta_for_start(&self, spec: &ProcessSpec) -> SandboxResult<bool> {
        if !spec.persist_processes {
            return Ok(self.rosetta);
        }
        if !self.save_restore_supported {
            return Err(SandboxError::unsupported("persistent_processes"));
        }
        if spec.architecture == SandboxArchitecture::X86_64 {
            if self.rosetta && self.save_restore_with_rosetta_supported {
                return Ok(true);
            }
            return Err(SandboxError::unsupported("persistent_processes"));
        }
        Ok(self.rosetta && self.save_restore_with_rosetta_supported)
    }

    #[cfg(target_os = "macos")]
    fn start_from_saved_state(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        let vmdir = spec.disk_path.clone();
        let validated = self.load_and_validate_manifest(&vmdir)?;
        let manifest = validated.manifest;

        let vm_net_fd = match &spec.network_attachment {
            NetworkAttachment::SocketPair => spec.take_vm_net_fd()?.ok_or_else(|| {
                SandboxError::provider(
                    "guest-sandbox-vz requires an inherited socketpair fd from the network backend",
                )
            })?,
            other @ (NetworkAttachment::Custom(_) | NetworkAttachment::VsockFrames { .. }) => {
                return Err(SandboxError::unsupported(format!(
                    "guest-sandbox-vz requires socketpair networking, got {other:?}"
                )));
            }
        };

        let disk_img = vmdir.join(DISK_IMAGE_FILE);
        prepare_restore_disk(&validated.disk_path, &disk_img)?;

        let vsock_sock = unique_vsock_path(&vmdir, spec.sandbox_id);
        let console_log = manifest.console_attached.then(|| vmdir.join("console.log"));
        let runner_log = vmdir.join("vz-runner.log");

        let session =
            VzRunnerSession::spawn(&self.vz_runner_binary, Some(vm_net_fd), Some(&runner_log))?;

        let vm_config = VzVmConfig {
            kernel: self.kernel_path.clone(),
            initrd: Some(self.initrd_path.clone()),
            cmdline: Some(manifest.cmdline.clone()),
            disk: disk_img,
            vcpus: manifest.vcpus,
            memory_mib: manifest.memory_mib,
            machine_id_b64: Some(manifest.machine_id_b64.clone()),
            mac: manifest.mac_address.clone(),
            net_fd: Some(VZ_RUNNER_NET_FD),
            vsock_socket: Some(vsock_sock.clone()),
            console_log,
            rosetta: manifest.rosetta,
            shares: manifest.shares.clone(),
        };

        let restore_result = match session.restore_and_resume(&validated.state_path, &vm_config) {
            Ok(result) => result,
            Err(error) => {
                let _ = session.stop(Duration::from_secs(2));
                remove_vsock_socket(Some(&vsock_sock));
                return Err(error);
            }
        };

        let metadata = VmLaunchMetadata {
            kernel_sha256: Some(manifest.kernel_sha256),
            initrd_sha256: Some(manifest.initrd_sha256),
            machine_id_b64: restore_result.machine_id_b64,
            mac_address: restore_result.mac,
            rosetta_attached: restore_result.rosetta_attached,
            save_restore_supported: true,
            vcpus: manifest.vcpus,
            memory_mib: manifest.memory_mib,
            cmdline: manifest.cmdline,
            console_attached: manifest.console_attached,
            shares: manifest.shares,
        };

        Ok(ProcessHandle::new(Arc::new(VzProcess::new(
            spec.sandbox_id,
            Some(vsock_sock),
            metadata,
            session,
        ))))
    }
}

impl ProcessSpawner for VzProcessSpawner {
    #[cfg(target_os = "macos")]
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        if spec.disk_boot_mode == DiskBootMode::RestoreFromState {
            return self.start_from_saved_state(spec);
        }

        let resources = VmResources::from_request(spec.resources)?;
        let use_rosetta = self.resolve_rosetta_for_start(spec)?;

        if !self.kernel_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest Linux kernel not found at {} (set GUEST_SANDBOX_KERNEL or pass --kernel)",
                self.kernel_path.display()
            )));
        }
        if !self.initrd_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest initrd not found at {} (set GUEST_SANDBOX_INITRD or pass --initrd)",
                self.initrd_path.display()
            )));
        }

        let (boot_kernel_sha256, boot_initrd_sha256) = if spec.persist_processes {
            (
                Some(file_sha256_hex(&self.kernel_path)?),
                Some(file_sha256_hex(&self.initrd_path)?),
            )
        } else {
            (None, None)
        };

        let vmdir = spec.disk_path.clone();
        let disk_img = vmdir.join(DISK_IMAGE_FILE);
        prepare_boot_disk(spec.disk_boot_mode, &spec.source_image_path, &disk_img)?;

        let vm_net_fd = match &spec.network_attachment {
            NetworkAttachment::SocketPair => spec.take_vm_net_fd()?.ok_or_else(|| {
                SandboxError::provider(
                    "guest-sandbox-vz requires an inherited socketpair fd from the network backend",
                )
            })?,
            other @ (NetworkAttachment::Custom(_) | NetworkAttachment::VsockFrames { .. }) => {
                return Err(SandboxError::unsupported(format!(
                    "guest-sandbox-vz requires socketpair networking, got {other:?}"
                )));
            }
        };

        let vsock_sock = unique_vsock_path(&vmdir, spec.sandbox_id);
        let console_log = Some(vmdir.join("console.log"));
        let runner_log = vmdir.join("vz-runner.log");

        let session =
            VzRunnerSession::spawn(&self.vz_runner_binary, Some(vm_net_fd), Some(&runner_log))?;

        let cmdline = build_kernel_cmdline(spec.sandbox_id, use_rosetta, console_log.is_some());
        let vm_config = VzVmConfig {
            kernel: self.kernel_path.clone(),
            initrd: Some(self.initrd_path.clone()),
            cmdline: Some(cmdline.clone()),
            disk: disk_img,
            vcpus: resources.vcpus,
            memory_mib: resources.memory_mib,
            machine_id_b64: None,
            mac: None,
            net_fd: Some(VZ_RUNNER_NET_FD),
            vsock_socket: Some(vsock_sock.clone()),
            console_log: console_log.clone(),
            rosetta: use_rosetta,
            shares: Vec::new(),
        };

        let start_result = match session.start(&vm_config) {
            Ok(result) => result,
            Err(error) => {
                let _ = session.stop(Duration::from_secs(2));
                remove_vsock_socket(Some(&vsock_sock));
                return Err(error);
            }
        };

        if spec.persist_processes && !start_result.save_restore_supported {
            let _ = session.stop(Duration::from_secs(2));
            remove_vsock_socket(Some(&vsock_sock));
            return Err(SandboxError::unsupported("persistent_processes"));
        }

        let metadata = VmLaunchMetadata {
            kernel_sha256: boot_kernel_sha256,
            initrd_sha256: boot_initrd_sha256,
            machine_id_b64: start_result.machine_id_b64,
            mac_address: start_result.mac,
            rosetta_attached: start_result.rosetta_attached,
            save_restore_supported: start_result.save_restore_supported,
            vcpus: resources.vcpus,
            memory_mib: resources.memory_mib,
            cmdline,
            console_attached: console_log.is_some(),
            shares: Vec::new(),
        };

        Ok(ProcessHandle::new(Arc::new(VzProcess::new(
            spec.sandbox_id,
            Some(vsock_sock),
            metadata,
            session,
        ))))
    }

    #[cfg(not(target_os = "macos"))]
    fn start(&self, _spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        Err(SandboxError::provider(
            "guest-sandbox-vz is only supported on macOS",
        ))
    }

    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()> {
        let Some(process) = handle.downcast_ref::<VzProcess>() else {
            return Err(SandboxError::provider(
                "unexpected process handle type for guest-sandbox-vz",
            ));
        };
        let result = process.session.stop(VM_STOP_TIMEOUT);
        remove_vsock_socket(process.agent_socket_path.as_deref());
        result
    }

    fn has_saved_state(&self, sandbox_dir: &Path) -> bool {
        sandbox_dir.join(VM_STATE_MANIFEST_FILE).is_file()
    }

    fn validate_restore(&self, sandbox_dir: &Path) -> SandboxResult<()> {
        self.load_and_validate_manifest(sandbox_dir).map(|_| ())
    }

    fn pause_and_save_and_stop(
        &self,
        handle: &ProcessHandle,
        sandbox_dir: &Path,
    ) -> SandboxResult<PathBuf> {
        let Some(process) = handle.downcast_ref::<VzProcess>() else {
            return Err(SandboxError::provider(
                "unexpected process handle type for guest-sandbox-vz",
            ));
        };
        if !self.save_restore_supported || !process.metadata.save_restore_supported {
            return Err(SandboxError::unsupported("persistent_processes"));
        }

        // Use the boot-time kernel/initrd digests recorded before the VM started
        // so replacing kernel/initrd on disk while the guest runs cannot poison
        // the saved manifest with mismatched hashes.
        let kernel_sha256 =
            process.metadata.kernel_sha256.clone().ok_or_else(|| {
                SandboxError::provider("missing boot-time kernel SHA-256 metadata")
            })?;
        let initrd_sha256 =
            process.metadata.initrd_sha256.clone().ok_or_else(|| {
                SandboxError::provider("missing boot-time initrd SHA-256 metadata")
            })?;
        let egress_ca = resolve_egress_ca_metadata(process.sandbox_id, sandbox_dir)?;

        let checkpoints_root = sandbox_dir.join(CHECKPOINTS_DIR);
        let (checkpoint_id, checkpoint_dir) = create_unique_checkpoint_dir(&checkpoints_root)?;
        let state_path = checkpoint_dir.join(CHECKPOINT_STATE_FILE);
        let snapshot_disk_path = checkpoint_dir.join(CHECKPOINT_DISK_FILE);

        if let Err(error) = process
            .session
            .pause_and_save(&state_path, Some(&snapshot_disk_path))
        {
            let _ = fs::remove_dir_all(&checkpoint_dir);
            let _ = process.session.resume();
            return Err(error);
        }

        let (egress_ca_path, egress_ca_sha256) = match egress_ca {
            Some((path, sha256)) => (Some(path), Some(sha256)),
            None => (None, None),
        };
        let manifest = VmStateManifest {
            version: VM_STATE_MANIFEST_VERSION,
            vzstate_path: format!("{CHECKPOINTS_DIR}/{checkpoint_id}/{CHECKPOINT_STATE_FILE}"),
            disk_path: format!("{CHECKPOINTS_DIR}/{checkpoint_id}/{CHECKPOINT_DISK_FILE}"),
            egress_ca_path,
            egress_ca_sha256,
            kernel_sha256,
            initrd_sha256,
            machine_id_b64: process.metadata.machine_id_b64.clone(),
            mac_address: process.metadata.mac_address.clone(),
            cmdline: process.metadata.cmdline.clone(),
            vcpus: process.metadata.vcpus,
            memory_mib: process.metadata.memory_mib,
            rosetta: process.metadata.rosetta_attached,
            console_attached: process.metadata.console_attached,
            shares: process.metadata.shares.clone(),
        };

        let manifest_path = match write_manifest_atomic(sandbox_dir, &manifest) {
            Ok(path) => path,
            Err(error) => {
                let _ = fs::remove_dir_all(&checkpoint_dir);
                let _ = process.session.resume();
                return Err(error);
            }
        };

        let stop_result = process.session.stop(VM_STOP_TIMEOUT);
        remove_vsock_socket(process.agent_socket_path.as_deref());
        prune_stale_checkpoints(&checkpoints_root, &checkpoint_id);
        stop_result?;

        Ok(manifest_path)
    }

    fn discard_saved_state(&self, sandbox_dir: &Path) -> SandboxResult<()> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_ext4_stub(path: &Path, payload: &[u8]) {
        let mut buf = vec![0_u8; 4096];
        buf[0x438] = 0x53;
        buf[0x439] = 0xEF;
        let len = payload.len().min(64);
        buf[..len].copy_from_slice(&payload[..len]);
        fs::write(path, buf).unwrap();
    }

    #[test]
    fn kernel_cmdline_only_emits_console_hvc0_when_console_attached() {
        let id = SandboxId::new();
        let simple = id.as_uuid().simple().to_string();
        let expected_host = format!("guest_sandbox.hostname=sbx-{}", &simple[..12]);

        let with_console_and_rosetta = build_kernel_cmdline(id, true, true);
        assert!(with_console_and_rosetta.contains("console=hvc0"));
        assert!(with_console_and_rosetta.contains(&expected_host));
        assert!(!with_console_and_rosetta.contains("guest_sandbox.rosetta=0"));

        let without_console = build_kernel_cmdline(id, true, false);
        assert!(!without_console.contains("console=hvc0"));
        assert!(without_console.contains(&expected_host));

        let without_rosetta = build_kernel_cmdline(id, false, true);
        assert!(without_rosetta.contains("console=hvc0"));
        assert!(without_rosetta.contains(&expected_host));
        assert!(without_rosetta.contains("guest_sandbox.rosetta=0"));
    }

    #[test]
    fn vsock_path_is_unique_per_launch_and_respects_unix_sun_len_cap() {
        let id = SandboxId::new();
        let short_dir = PathBuf::from("/tmp/sbx-short");
        let first = unique_vsock_path(&short_dir, id);
        let second = unique_vsock_path(&short_dir, id);
        assert_ne!(first, second);
        assert!(first.starts_with(&short_dir));
        assert!(first.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES);
        assert!(second.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES);

        let deep_dir = PathBuf::from(format!("/tmp/{}/sandbox", "a".repeat(90)));
        let deep_a = unique_vsock_path(&deep_dir, id);
        let deep_b = unique_vsock_path(&deep_dir, id);
        assert_ne!(deep_a, deep_b);
        assert!(deep_a.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES);
        assert!(deep_b.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES);
    }

    #[test]
    fn prepare_boot_disk_clones_valid_ext4_without_efi_vars() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.ext4");
        let disk = dir.path().join(DISK_IMAGE_FILE);
        write_ext4_stub(&base, b"base-ext4");

        prepare_boot_disk(DiskBootMode::CloneFromBase, &base, &disk).unwrap();
        assert!(disk.is_file());
        assert!(!dir.path().join("efi-vars").exists());
        assert_eq!(&fs::read(&disk).unwrap()[..9], b"base-ext4");

        // Refuses to overwrite existing disk.
        let err = prepare_boot_disk(DiskBootMode::CloneFromBase, &base, &disk).unwrap_err();
        assert!(err.to_string().contains("refusing to clone over existing"));
    }

    #[test]
    fn prepare_boot_disk_rejects_legacy_uefi_gpt_base_image() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("legacy-base.img");
        let disk = dir.path().join(DISK_IMAGE_FILE);
        let mut gpt = vec![0_u8; 4096];
        gpt[0x1FE] = 0x55;
        gpt[0x1FF] = 0xAA;
        gpt[0x200..0x208].copy_from_slice(b"EFI PART");
        fs::write(&base, gpt).unwrap();

        let err = prepare_boot_disk(DiskBootMode::CloneFromBase, &base, &disk)
            .unwrap_err()
            .to_string();
        assert!(err.contains("GPT/UEFI"), "{err}");
        assert!(!disk.exists());
    }

    #[test]
    fn prepare_boot_disk_existing_mode_verifies_ext4_without_cloning() {
        let dir = tempfile::tempdir().unwrap();
        let missing_source = dir.path().join("missing.ext4");
        let disk = dir.path().join(DISK_IMAGE_FILE);
        write_ext4_stub(&disk, b"existing-ext4");

        prepare_boot_disk(DiskBootMode::ExistingDisk, &missing_source, &disk).unwrap();
        assert_eq!(&fs::read(&disk).unwrap()[..13], b"existing-ext4");

        let missing_disk = dir.path().join("no-disk.img");
        assert!(
            prepare_boot_disk(DiskBootMode::ExistingDisk, &missing_source, &missing_disk).is_err()
        );
    }

    #[cfg(unix)]
    fn sample_metadata(save_restore_supported: bool) -> VmLaunchMetadata {
        VmLaunchMetadata {
            kernel_sha256: Some(
                "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            ),
            initrd_sha256: Some(
                "0000000000000000000000000000000000000000000000000000000000000002".to_string(),
            ),
            machine_id_b64: "bWFjaGluZS1pZA==".to_string(),
            mac_address: Some("52:54:00:12:34:56".to_string()),
            rosetta_attached: false,
            save_restore_supported,
            vcpus: 2,
            memory_mib: 2048,
            cmdline: "console=hvc0 guest_sandbox.hostname=sbx-1234567890ab".to_string(),
            console_attached: true,
            shares: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn vz_process_stop_removes_vsock_socket_and_is_idempotent() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-vz");
        fs::write(
            &script,
            "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"op\":\"stop\"'*) printf '{\"id\":1,\"ok\":true,\"data\":{}}\\n'; exit 0 ;;\n  esac\ndone\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let vsock = dir.path().join("vsock.sock");
        fs::write(&vsock, b"").unwrap();
        let session = VzRunnerSession::spawn(&script, None, None).unwrap();
        let handle = ProcessHandle::new(Arc::new(VzProcess::new(
            SandboxId::new(),
            Some(vsock.clone()),
            sample_metadata(true),
            session,
        )));

        let spawner = VzProcessSpawner::new(
            script,
            dir.path().join("kernel"),
            dir.path().join("initrd"),
            true,
            true,
            false,
        );
        spawner.stop(&handle).expect("first stop");
        assert!(!vsock.exists());
        spawner.stop(&handle).expect("repeated stop");
        assert!(handle.diagnostics().contains("state=exited"));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_restore_disk_clones_readonly_checkpoint_to_writable_live_disk() {
        let dir = tempfile::tempdir().unwrap();
        let checkpoint_disk = dir.path().join("checkpoint.img");
        let live_disk = dir.path().join(DISK_IMAGE_FILE);
        write_ext4_stub(&checkpoint_disk, b"checkpoint-ext4");
        fs::set_permissions(&checkpoint_disk, fs::Permissions::from_mode(0o400)).unwrap();
        write_ext4_stub(&live_disk, b"stale-live-ext4");

        prepare_restore_disk(&checkpoint_disk, &live_disk).expect("restore disk clone");

        assert_eq!(&fs::read(&live_disk).unwrap()[..15], b"checkpoint-ext4");
        let live_mode = fs::metadata(&live_disk).unwrap().permissions().mode() & 0o777;
        assert_eq!(live_mode, 0o600);
        // Immutable checkpoint remains read-only and intact.
        let checkpoint_mode = fs::metadata(&checkpoint_disk).unwrap().permissions().mode() & 0o777;
        assert_eq!(checkpoint_mode, 0o400);
        assert_eq!(
            &fs::read(&checkpoint_disk).unwrap()[..15],
            b"checkpoint-ext4"
        );
    }

    #[cfg(unix)]
    #[test]
    fn failed_pause_and_save_cleans_checkpoint_and_resumes_vm() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("vmlinux-arm64");
        let initrd = dir.path().join("initrd-arm64.cpio.gz");
        fs::write(&kernel, b"fake-kernel").unwrap();
        fs::write(&initrd, b"fake-initrd").unwrap();

        let ops_log = dir.path().join("ops.log");
        let script = dir.path().join("fake-vz-fail-save");
        let py_script = r"#!/usr/bin/env python3
import json, sys
log = open(__LOG__, 'a')
for line in sys.stdin:
    req = json.loads(line)
    op = req['op']
    log.write(op + '\n')
    log.flush()
    if op == 'pause_and_save':
        print(json.dumps({'id': req['id'], 'ok': False, 'error_code': 'vz_error', 'error': 'simulated save failure'}), flush=True)
    elif op == 'resume':
        print(json.dumps({'id': req['id'], 'ok': True, 'data': {}}), flush=True)
    elif op == 'stop':
        print(json.dumps({'id': req['id'], 'ok': True, 'data': {}}), flush=True)
        break
"
        .replace("__LOG__", &serde_json::to_string(&ops_log).unwrap());
        fs::write(&script, py_script).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let sandbox_dir = dir.path().join("sandbox-1");
        fs::create_dir_all(&sandbox_dir).unwrap();
        let session = VzRunnerSession::spawn(&script, None, None).unwrap();
        let handle = ProcessHandle::new(Arc::new(VzProcess::new(
            SandboxId::new(),
            None,
            sample_metadata(true),
            session,
        )));

        let spawner = VzProcessSpawner::new(script, kernel, initrd, true, true, false);
        let err = spawner
            .pause_and_save_and_stop(&handle, &sandbox_dir)
            .unwrap_err();
        assert!(err.to_string().contains("simulated save failure"), "{err}");
        assert!(!spawner.has_saved_state(&sandbox_dir));
        let checkpoints_entries: Vec<_> = fs::read_dir(sandbox_dir.join(CHECKPOINTS_DIR))
            .unwrap()
            .collect();
        assert!(checkpoints_entries.is_empty());

        spawner.stop(&handle).unwrap();
        let ops = fs::read_to_string(&ops_log).unwrap();
        assert_eq!(
            ops.lines().collect::<Vec<_>>(),
            vec!["pause_and_save", "resume", "stop"]
        );
    }

    #[cfg(target_os = "macos")]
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

    #[cfg(target_os = "macos")]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn start_save_validate_restore_second_save_and_discard_roundtrip() {
        use std::os::unix::net::UnixDatagram;
        use std::sync::Mutex;

        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("sandboxes");
        let sandbox_id = SandboxId::new();
        let sandbox_dir = root_dir.join(sandbox_id.to_string());
        fs::create_dir_all(&sandbox_dir).unwrap();
        let ca_dir = root_dir.join("egress-ca-keypairs");
        fs::create_dir_all(&ca_dir).unwrap();
        let ca_file = ca_dir.join(format!("{sandbox_id}.pem"));
        let valid_ca_pem = generate_test_ca_pem(false);
        fs::write(&ca_file, &valid_ca_pem).unwrap();

        let kernel = dir.path().join("vmlinux-arm64");
        let initrd = dir.path().join("initrd-arm64.cpio.gz");
        let base_img = dir.path().join("base.ext4");
        fs::write(&kernel, b"kernel-v1").unwrap();
        fs::write(&initrd, b"initrd-v1").unwrap();
        let expected_kernel_v1_sha = file_sha256_hex(&kernel).unwrap();
        write_ext4_stub(&base_img, b"base-v1");

        let req_log = dir.path().join("requests.jsonl");
        let script = dir.path().join("fake-vz-roundtrip");
        let py_script = r"#!/usr/bin/env python3
import json, os, shutil, sys
log = open(__LOG__, 'a')
disk_path = None
for line in sys.stdin:
    req = json.loads(line)
    log.write(json.dumps(req) + '\n')
    log.flush()
    op = req['op']
    if op == 'start':
        disk_path = req['disk']
        print(json.dumps({'id': req['id'], 'ok': True, 'data': {
            'pid': os.getpid(),
            'machine_id_b64': 'bWFjaGluZS1pZC12MQ==',
            'mac': '52:54:00:aa:bb:cc',
            'rosetta_attached': bool(req.get('rosetta', False)),
            'save_restore_supported': True,
        }}), flush=True)
    elif op == 'pause_and_save':
        with open(req['state_path'], 'wb') as f:
            f.write(b'fake-vzstate')
        os.chmod(req['state_path'], 0o600)
        snap = req.get('snapshot_disk_path')
        if snap:
            shutil.copyfile(disk_path, snap)
            os.chmod(snap, 0o400)
        print(json.dumps({'id': req['id'], 'ok': True, 'data': {
            'state_path': req['state_path'],
            'snapshot_disk_path': snap,
        }}), flush=True)
    elif op == 'restore_and_resume':
        disk_path = req['disk']
        print(json.dumps({'id': req['id'], 'ok': True, 'data': {
            'pid': os.getpid(),
            'machine_id_b64': req['machine_id_b64'],
            'mac': req.get('mac'),
            'rosetta_attached': bool(req.get('rosetta', False)),
        }}), flush=True)
    elif op == 'stop':
        print(json.dumps({'id': req['id'], 'ok': True, 'data': {}}), flush=True)
        break
"
        .replace("__LOG__", &serde_json::to_string(&req_log).unwrap());
        fs::write(&script, py_script).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let make_fd = || {
            let (a, _b) = UnixDatagram::pair().unwrap();
            Arc::new(Mutex::new(Some(std::os::fd::OwnedFd::from(a))))
        };

        // Host supports save/restore without Rosetta, so arm64 omits Rosetta and x86_64 fails closed.
        let spawner = VzProcessSpawner::new(
            script.clone(),
            kernel.clone(),
            initrd.clone(),
            true,
            true,
            false,
        );

        let x86_spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::X86_64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_img.clone(),
            disk_boot_mode: DiskBootMode::CloneFromBase,
            persist_processes: true,
            resources: None,
            network_attachment: NetworkAttachment::SocketPair,
            vm_net_fd: Some(make_fd()),
        };
        let x86_err = spawner.start(&x86_spec).unwrap_err();
        assert_eq!(
            x86_err.code(),
            guest_sandbox_core::SandboxErrorCode::Unsupported
        );

        // 1. Fresh start for arm64 with persist_processes = true.
        let start_spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::Arm64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_img.clone(),
            disk_boot_mode: DiskBootMode::CloneFromBase,
            persist_processes: true,
            resources: None,
            network_attachment: NetworkAttachment::SocketPair,
            vm_net_fd: Some(make_fd()),
        };
        let handle = spawner.start(&start_spec).expect("initial start");
        assert!(!spawner.has_saved_state(&sandbox_dir));

        // Mutate the kernel file while the VM is running to prove save records
        // the boot-time digest (not the stop-time file on disk).
        fs::write(&kernel, b"kernel-v2").unwrap();

        // 2. First pause_and_save_and_stop.
        let manifest_path = spawner
            .pause_and_save_and_stop(&handle, &sandbox_dir)
            .expect("first save");
        assert!(spawner.has_saved_state(&sandbox_dir));
        let manifest_mode = fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(manifest_mode, 0o600);
        let manifest: VmStateManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        assert_eq!(manifest.version, 1);
        assert_eq!(manifest.kernel_sha256, expected_kernel_v1_sha);
        assert_eq!(manifest.machine_id_b64, "bWFjaGluZS1pZC12MQ==");
        assert_eq!(manifest.mac_address.as_deref(), Some("52:54:00:aa:bb:cc"));
        assert!(!manifest.rosetta);
        assert_eq!(
            manifest.egress_ca_path.as_deref(),
            Some(ca_file.to_string_lossy().as_ref())
        );
        assert!(manifest.egress_ca_sha256.is_some());

        // 3. Because kernel was replaced while the VM ran, restore must reject
        // it without discarding saved state.
        let mismatch = spawner.validate_restore(&sandbox_dir).unwrap_err();
        assert!(
            mismatch.to_string().contains("kernel SHA-256 changed"),
            "{mismatch}"
        );
        assert!(spawner.has_saved_state(&sandbox_dir));
        fs::write(&kernel, b"kernel-v1").unwrap();
        spawner
            .validate_restore(&sandbox_dir)
            .expect("manifest validates against matching kernel/initrd and CA");

        // 3b. Missing, tampered, or expired egress CA keypair fails closed.
        fs::remove_file(&ca_file).unwrap();
        let missing_ca = spawner.validate_restore(&sandbox_dir).unwrap_err();
        assert!(
            missing_ca.to_string().contains("egress CA keypair"),
            "{missing_ca}"
        );
        let other_ca_pem = generate_test_ca_pem(false);
        fs::write(&ca_file, &other_ca_pem).unwrap();
        let wrong_ca = spawner.validate_restore(&sandbox_dir).unwrap_err();
        assert!(
            wrong_ca
                .to_string()
                .contains("egress CA keypair SHA-256 changed"),
            "{wrong_ca}"
        );
        let expired_ca_pem = generate_test_ca_pem(true);
        fs::write(&ca_file, &expired_ca_pem).unwrap();
        let expired_ca = spawner.validate_restore(&sandbox_dir).unwrap_err();
        assert!(expired_ca.to_string().contains("expired"), "{expired_ca}");
        fs::write(&ca_file, &valid_ca_pem).unwrap();
        spawner
            .validate_restore(&sandbox_dir)
            .expect("restored valid CA passes validation");

        // 4. Path traversal in manifest is rejected.
        let mut bad_manifest = manifest.clone();
        bad_manifest.vzstate_path = "../outside.vzstate".to_string();
        write_manifest_atomic(&sandbox_dir, &bad_manifest).unwrap();
        let traversal = spawner.validate_restore(&sandbox_dir).unwrap_err();
        assert!(
            traversal.to_string().contains("invalid path component"),
            "{traversal}"
        );
        write_manifest_atomic(&sandbox_dir, &manifest).unwrap();

        // 5. Restore from saved state.
        let restore_spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::Arm64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_img,
            disk_boot_mode: DiskBootMode::RestoreFromState,
            persist_processes: true,
            resources: None,
            network_attachment: NetworkAttachment::SocketPair,
            vm_net_fd: Some(make_fd()),
        };
        let restored = spawner.start(&restore_spec).expect("restore start");

        // 6. Second save/stop cycle succeeds and prunes the first checkpoint dir.
        let first_checkpoint_dir = manifest.vzstate_path.split('/').nth(1).unwrap().to_string();
        spawner
            .pause_and_save_and_stop(&restored, &sandbox_dir)
            .expect("second save");
        let second_manifest: VmStateManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        let second_checkpoint_dir = second_manifest
            .vzstate_path
            .split('/')
            .nth(1)
            .unwrap()
            .to_string();
        assert_ne!(first_checkpoint_dir, second_checkpoint_dir);
        assert!(!sandbox_dir
            .join(CHECKPOINTS_DIR)
            .join(&first_checkpoint_dir)
            .exists());
        assert!(sandbox_dir
            .join(CHECKPOINTS_DIR)
            .join(&second_checkpoint_dir)
            .exists());

        // Verify recorded runner RPC payloads.
        let logged: Vec<serde_json::Value> = fs::read_to_string(&req_log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let restore_req = logged
            .iter()
            .find(|v| v["op"] == "restore_and_resume")
            .expect("restore_and_resume logged");
        assert_eq!(restore_req["machine_id_b64"], "bWFjaGluZS1pZC12MQ==");
        assert_eq!(restore_req["mac"], "52:54:00:aa:bb:cc");
        assert_eq!(restore_req["rosetta"], false);

        // 7. Discard removes manifest and checkpoints cleanly.
        spawner.discard_saved_state(&sandbox_dir).unwrap();
        assert!(!spawner.has_saved_state(&sandbox_dir));
        assert!(!sandbox_dir.join(CHECKPOINTS_DIR).exists());
    }
}
