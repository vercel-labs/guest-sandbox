//! Air-gapped microVM OCI-to-ext4 unpacker engine (RFC 0011).
//!
//! Boots a zero-NIC `guest-sandbox-vz` instance in initramfs unpacker mode
//! (`guest_sandbox.mode=unpack`) with the requested OCI tar layers mounted
//! read-only over virtio-fs (`tag = "oci-layers"`). Inside the initramfs, PID 1
//! runs a bundled static `mke2fs`, mounts `/dev/vda` via the Linux kernel `ext4`
//! driver, extracts every layer with faithful ownership, permissions, xattrs,
//! hardlinks, and OCI whiteouts, writes `/etc/guest-sandbox/oci-config.json`,
//! emits `GUEST_SANDBOX_UNPACK_RESULT=<json>`, syncs, unmounts, and powers off.

use crate::{
    config::validate_ext4_disk_image,
    runner::{VzRunnerSession, VzShareSpec, VzVmConfig},
};
use guest_sandbox_core::{SandboxError, SandboxResult};
pub use guest_sandbox_oci::{
    compute_unpack_disk_size_mib, LayerCompression, OciImageConfig, OciLayerInput, UnpackOciReport,
    UnpackVmRequest, UnpackVmRunner, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL,
    DEFAULT_UNPACK_MEMORY_MIB, DEFAULT_UNPACK_TIMEOUT, DEFAULT_UNPACK_VCPUS,
    MAX_AUTO_UNPACK_DISK_SIZE_MIB,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const UNPACK_PLAN_FILENAME: &str = "unpack-plan.json";
const UNPACK_LAYERS_SHARE_TAG: &str = "oci-layers";
const UNPACK_RESULT_CONSOLE_PREFIX: &str = "GUEST_SANDBOX_UNPACK_RESULT=";
const MIN_UNPACK_DISK_SIZE_MIB: u64 = 16;
/// Upper bound on console log reads (exceeds `guest-sandbox-vz`'s 4 MiB `BoundedConsoleLog` cap).
const MAX_CONSOLE_LOG_READ_BYTES: u64 = 5 * 1024 * 1024;

/// Request to materialize ordered OCI tar layers into a pure ext4 disk image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnpackOciRequest {
    /// Path to the `guest-sandbox-vz` Swift runner binary.
    pub vz_runner_binary: PathBuf,
    /// Path to the guest Linux kernel (`vmlinux-arm64`).
    pub kernel_path: PathBuf,
    /// Path to the guest initramfs containing `guest-sandbox-guest-agent` and `mke2fs`.
    pub initrd_path: PathBuf,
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

impl UnpackOciRequest {
    /// Create a request with sensible defaults for disk size, label, resources, and timeout.
    #[must_use]
    pub fn new(
        vz_runner_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        layers: Vec<OciLayerInput>,
        output_disk: PathBuf,
    ) -> Self {
        Self {
            vz_runner_binary,
            kernel_path,
            initrd_path,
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

    /// Construct a VZ-specific request from a hypervisor-agnostic [`UnpackVmRequest`].
    #[must_use]
    pub fn from_vm_request(
        vz_runner_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        request: UnpackVmRequest,
    ) -> Self {
        Self {
            vz_runner_binary,
            kernel_path,
            initrd_path,
            layers: request.layers,
            oci_config: request.oci_config,
            output_disk: request.output_disk,
            disk_size_mib: request.disk_size_mib,
            label: request.label,
            vcpus: request.vcpus,
            memory_mib: request.memory_mib,
            timeout: request.timeout,
        }
    }
}

/// `Virtualization.framework` [`UnpackVmRunner`] backed by `guest-sandbox-vz` + virtio-fs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VzUnpackVmRunner {
    vz_runner_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
}

impl VzUnpackVmRunner {
    /// Create a VZ unpacker runner bound to the specified runner binary, kernel, and initrd.
    #[must_use]
    pub const fn new(
        vz_runner_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
    ) -> Self {
        Self {
            vz_runner_binary,
            kernel_path,
            initrd_path,
        }
    }
}

impl UnpackVmRunner for VzUnpackVmRunner {
    fn unpack(&self, request: UnpackVmRequest) -> SandboxResult<UnpackOciReport> {
        unpack_oci_layers(UnpackOciRequest::from_vm_request(
            self.vz_runner_binary.clone(),
            self.kernel_path.clone(),
            self.initrd_path.clone(),
            request,
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PlanLayerEntry {
    path: String,
    compression: LayerCompression,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct UnpackPlanManifest {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    layers: Vec<PlanLayerEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oci_config: Option<OciImageConfig>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
struct GuestUnpackResult {
    schema_version: u32,
    status: String,
    layers_applied: usize,
    entries_extracted: u64,
    xattrs_seen: u64,
    #[serde(default)]
    error: Option<String>,
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Unpack ordered OCI tar layers into a pure ext4 filesystem image inside an
/// air-gapped (zero-NIC) `guest-sandbox-vz` microVM.
pub fn unpack_oci_layers(request: UnpackOciRequest) -> SandboxResult<UnpackOciReport> {
    validate_unpack_request(&request)?;

    let started = Instant::now();
    let output_parent = request
        .output_disk
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(output_parent).map_err(|error| {
        SandboxError::provider(format!(
            "failed to create output directory {}: {error}",
            output_parent.display()
        ))
    })?;

    let (_staging, staging_dir, layers_dir) = prepare_unpack_staging_dir(output_parent)?;

    let plan = stage_layers_and_plan(&request, &layers_dir)?;
    let plan_bytes = serde_json::to_vec_pretty(&plan).map_err(|error| {
        SandboxError::provider(format!("failed to serialize unpack-plan.json: {error}"))
    })?;
    fs::write(layers_dir.join(UNPACK_PLAN_FILENAME), plan_bytes).map_err(|error| {
        SandboxError::provider(format!("failed to write {UNPACK_PLAN_FILENAME}: {error}"))
    })?;

    let output_name = request
        .output_disk
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.ext4");
    let temp_disk_path = output_parent.join(format!(
        ".{output_name}.tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mut temp_disk_guard = TempFileGuard::new(temp_disk_path.clone());

    let disk_size_bytes = request
        .disk_size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| SandboxError::invalid_request("disk_size_mib overflow"))?;
    let mut disk_opts = OpenOptions::new();
    disk_opts.write(true).create_new(true);
    #[cfg(unix)]
    disk_opts.mode(0o600);
    let disk_file = disk_opts.open(&temp_disk_path).map_err(|error| {
        SandboxError::provider(format!(
            "failed to create sparse ext4 temp file {}: {error}",
            temp_disk_path.display()
        ))
    })?;
    disk_file.set_len(disk_size_bytes).map_err(|error| {
        SandboxError::provider(format!(
            "failed to size sparse ext4 temp file {}: {error}",
            temp_disk_path.display()
        ))
    })?;
    drop(disk_file);

    let console_log = staging_dir.join("unpack-console.log");
    let runner_log = staging_dir.join("unpack-runner.log");
    let guest_result = run_airgapped_unpack_vm(
        &request,
        &layers_dir,
        &temp_disk_path,
        &console_log,
        &runner_log,
    )?;

    validate_ext4_disk_image(&temp_disk_path).map_err(|error| {
        let console_text = read_bounded_console_log(&console_log, MAX_CONSOLE_LOG_READ_BYTES);
        SandboxError::provider(format!(
            "OCI unpacker produced an invalid ext4 disk: {error}\n{}",
            format_console_tail(&console_text)
        ))
    })?;

    ensure_safe_output_disk_target(&request.output_disk)?;
    fs::rename(&temp_disk_path, &request.output_disk).map_err(|error| {
        SandboxError::provider(format!(
            "failed to atomically move unpacked ext4 image {} -> {}: {error}",
            temp_disk_path.display(),
            request.output_disk.display()
        ))
    })?;
    temp_disk_guard.disarm();

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(UnpackOciReport {
        output_disk: request.output_disk,
        disk_size_bytes,
        layers_applied: guest_result.layers_applied,
        entries_extracted: guest_result.entries_extracted,
        xattrs_seen: guest_result.xattrs_seen,
        elapsed_ms,
        oci_config: request.oci_config,
    })
}

fn prepare_unpack_staging_dir(
    output_parent: &Path,
) -> SandboxResult<(tempfile::TempDir, PathBuf, PathBuf)> {
    // Stage layers beside output_disk rather than in $TMPDIR (/var/folders/... on macOS):
    // keeps hard-links on the same volume and avoids macOS /var -> /private/var symlink
    // mismatches with VirtioFS canonical path checks.
    let staging = tempfile::Builder::new()
        .prefix(".guest-sandbox-oci-unpack-")
        .tempdir_in(output_parent)
        .map_err(|error| {
            SandboxError::provider(format!("failed to create unpack staging dir: {error}"))
        })?;
    let staging_dir = fs::canonicalize(staging.path()).map_err(|error| {
        SandboxError::provider(format!(
            "failed to canonicalize unpack staging dir {}: {error}",
            staging.path().display()
        ))
    })?;
    let layers_dir = staging_dir.join("layers");
    fs::create_dir(&layers_dir).map_err(|error| {
        SandboxError::provider(format!(
            "failed to create staged layers dir {}: {error}",
            layers_dir.display()
        ))
    })?;
    Ok((staging, staging_dir, layers_dir))
}

fn run_airgapped_unpack_vm(
    request: &UnpackOciRequest,
    layers_dir: &Path,
    temp_disk_path: &Path,
    console_log: &Path,
    runner_log: &Path,
) -> SandboxResult<GuestUnpackResult> {
    #[cfg(unix)]
    let session = VzRunnerSession::spawn(&request.vz_runner_binary, None, Some(runner_log))?;
    #[cfg(not(unix))]
    let session = VzRunnerSession::spawn(&request.vz_runner_binary, Some(runner_log))?;

    let start_result = session.start(&VzVmConfig {
        kernel: request.kernel_path.clone(),
        initrd: Some(request.initrd_path.clone()),
        cmdline: Some("console=hvc0 guest_sandbox.mode=unpack".to_string()),
        disk: temp_disk_path.to_path_buf(),
        vcpus: request.vcpus,
        memory_mib: request.memory_mib,
        machine_id_b64: None,
        mac: None,
        net_fd: None,
        vsock_socket: None,
        console_log: Some(console_log.to_path_buf()),
        rosetta: false,
        shares: vec![VzShareSpec {
            tag: UNPACK_LAYERS_SHARE_TAG.to_string(),
            host_path: layers_dir.to_path_buf(),
            read_only: true,
        }],
    })?;

    if start_result.mac.is_some() {
        let _ = session.stop(Duration::from_secs(2));
        return Err(SandboxError::provider(
            "air-gapped OCI unpacker VM unexpectedly attached a network interface",
        ));
    }

    let stopped = match session.wait_for_guest_stopped(request.timeout) {
        Ok(event) => event,
        Err(error) => {
            let _ = session.stop(Duration::from_secs(2));
            return Err(append_console_tail(&error, console_log));
        }
    };
    let _ = session.close_and_wait(Duration::from_secs(3));

    let console_text = read_bounded_console_log(console_log, MAX_CONSOLE_LOG_READ_BYTES);
    if stopped.reason != "poweroff" {
        return Err(SandboxError::provider(format!(
            "OCI unpacker VM stopped abnormally (reason={}, error={:?})\n{}",
            stopped.reason,
            stopped.error,
            format_console_tail(&console_text)
        )));
    }

    let guest_result =
        parse_unpack_console_result(&console_text, request.layers.len()).map_err(|detail| {
            SandboxError::provider(format!(
                "OCI unpacker failed: {detail}\n{}",
                format_console_tail(&console_text)
            ))
        })?;

    if guest_result.status != "ok" {
        return Err(SandboxError::provider(format!(
            "OCI unpacker guest reported error: {}\n{}",
            guest_result
                .error
                .as_deref()
                .unwrap_or("unspecified unpacker failure"),
            format_console_tail(&console_text)
        )));
    }

    Ok(guest_result)
}

fn validate_unpack_request(request: &UnpackOciRequest) -> SandboxResult<()> {
    if request.layers.is_empty() {
        return Err(SandboxError::invalid_request(
            "at least one OCI layer tarball is required",
        ));
    }
    if request.disk_size_mib < MIN_UNPACK_DISK_SIZE_MIB {
        return Err(SandboxError::invalid_request(format!(
            "disk_size_mib must be at least {MIN_UNPACK_DISK_SIZE_MIB}, got {}",
            request.disk_size_mib
        )));
    }
    if request.vcpus == 0 {
        return Err(SandboxError::invalid_request("vcpus must be >= 1"));
    }
    if request.memory_mib < 128 {
        return Err(SandboxError::invalid_request(
            "unpacker memory_mib must be at least 128",
        ));
    }
    if let Some(ref label) = request.label {
        if !is_valid_ext4_label(label) {
            return Err(SandboxError::invalid_request(format!(
                "invalid ext4 volume label {label:?} (must be 1..=16 ASCII alphanumeric/._- chars)"
            )));
        }
    }
    for layer in &request.layers {
        if !layer.path.is_file() {
            return Err(SandboxError::invalid_request(format!(
                "OCI layer file does not exist or is not a regular file: {}",
                layer.path.display()
            )));
        }
    }
    ensure_safe_output_disk_target(&request.output_disk)?;
    Ok(())
}

fn ensure_safe_output_disk_target(path: &Path) -> SandboxResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SandboxError::invalid_request(format!(
            "refusing to overwrite symlink at output_disk {}",
            path.display()
        ))),
        Ok(meta) if meta.is_dir() => Err(SandboxError::invalid_request(format!(
            "output_disk must be a file path, not a directory: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed inspecting output_disk {}: {error}",
            path.display()
        ))),
    }
}

fn read_bounded_console_log(path: &Path, max_bytes: u64) -> String {
    let Ok(file) = File::open(path) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn is_valid_ext4_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 16
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn stage_layers_and_plan(
    request: &UnpackOciRequest,
    layers_dir: &Path,
) -> SandboxResult<UnpackPlanManifest> {
    let mut entries = Vec::with_capacity(request.layers.len());
    for (idx, layer) in request.layers.iter().enumerate() {
        let staged_name = safe_staged_layer_filename(idx, &layer.path);
        let staged_path = layers_dir.join(&staged_name);
        if fs::hard_link(&layer.path, &staged_path).is_err() {
            fs::copy(&layer.path, &staged_path).map_err(|error| {
                SandboxError::provider(format!(
                    "failed to stage layer {} -> {}: {error}",
                    layer.path.display(),
                    staged_path.display()
                ))
            })?;
        }
        entries.push(PlanLayerEntry {
            path: staged_name,
            compression: layer.compression,
        });
    }
    Ok(UnpackPlanManifest {
        schema_version: 1,
        label: request.label.clone(),
        layers: entries,
        oci_config: request.oci_config.clone(),
    })
}

fn safe_staged_layer_filename(index: usize, path: &Path) -> String {
    let raw_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("layer.tar");
    let sanitized: String = raw_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    let suffix = if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "layer.tar".to_string()
    } else {
        sanitized
    };
    format!("{index:04}-{suffix}")
}

const CONSOLE_TRUNCATION_MARKER: &str = "[guest-sandbox-vz: console_log truncated at ";

fn parse_unpack_console_result(
    console_text: &str,
    expected_layers: usize,
) -> Result<GuestUnpackResult, String> {
    // Reject truncated console logs so an attacker-authored layer cannot pad the 4 MiB
    // BoundedConsoleLog prefix to suppress the genuine trailing error marker while leaving
    // an earlier forged marker behind (VULN-23345).
    if console_text.contains(CONSOLE_TRUNCATION_MARKER) {
        return Err(
            "guest console log was truncated before poweroff; refusing untrusted unpack result"
                .to_string(),
        );
    }

    // Require an exact single marker line starting at column 0 (no prefix spoofing via
    // warnings) and reject duplicate markers (which would indicate forged marker injection).
    let mut matched: Option<&str> = None;
    for line in console_text.lines() {
        let trimmed = line.trim();
        if let Some(rhs) = trimmed.strip_prefix(UNPACK_RESULT_CONSOLE_PREFIX) {
            if matched.is_some() {
                return Err(format!(
                    "multiple `{UNPACK_RESULT_CONSOLE_PREFIX}` markers in guest console log"
                ));
            }
            matched = Some(rhs.trim());
        }
    }
    let json_tail = matched.ok_or_else(|| {
        format!("missing `{UNPACK_RESULT_CONSOLE_PREFIX}<json>` marker in guest console log")
    })?;
    let parsed: GuestUnpackResult = serde_json::from_str(json_tail)
        .map_err(|error| format!("invalid unpack result JSON `{json_tail}`: {error}"))?;
    if parsed.schema_version != 1 {
        return Err(format!(
            "unsupported unpack result schema_version {} (expected 1)",
            parsed.schema_version
        ));
    }
    if parsed.status == "ok" && parsed.layers_applied != expected_layers {
        return Err(format!(
            "unpack result reported layers_applied={} but expected {expected_layers}",
            parsed.layers_applied
        ));
    }
    Ok(parsed)
}

fn format_console_tail(console_text: &str) -> String {
    let lines: Vec<&str> = console_text.lines().collect();
    let start = lines.len().saturating_sub(40);
    let tail = guest_sandbox_core::runtime::escape_console_text(&lines[start..].join("\n"));
    if tail.is_empty() {
        "guest console log was empty".to_string()
    } else {
        format!("--- guest console tail ---\n{tail}")
    }
}

fn append_console_tail(error: &SandboxError, console_log: &Path) -> SandboxError {
    let console_text = read_bounded_console_log(console_log, MAX_CONSOLE_LOG_READ_BYTES);
    SandboxError::provider(format!("{error}\n{}", format_console_tail(&console_text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_error_unpack_console_markers() {
        let log = "\
[    0.05] Linux version 6.18.62\r\n\
[    0.20] formatting /dev/vda\r\n\
GUEST_SANDBOX_UNPACK_RESULT={\"schema_version\":1,\"status\":\"ok\",\"layers_applied\":2,\"entries_extracted\":412,\"xattrs_seen\":3}\r\n\
[    0.45] reboot: Power down\r\n";
        let res = parse_unpack_console_result(log, 2).unwrap();
        assert_eq!(res.status, "ok");
        assert_eq!(res.layers_applied, 2);
        assert_eq!(res.entries_extracted, 412);
        assert_eq!(res.xattrs_seen, 3);
        assert_eq!(res.error, None);

        let err_log = "GUEST_SANDBOX_UNPACK_RESULT={\"schema_version\":1,\"status\":\"error\",\"layers_applied\":0,\"entries_extracted\":0,\"xattrs_seen\":0,\"error\":\"mke2fs failed\"}";
        let err_res = parse_unpack_console_result(err_log, 2).unwrap();
        assert_eq!(err_res.status, "error");
        assert_eq!(err_res.error.as_deref(), Some("mke2fs failed"));

        assert!(parse_unpack_console_result("no marker here", 1).is_err());

        // Truncated console logs, duplicate markers, prefix-embedded markers, and mismatched
        // layer counts must all fail closed (VULN-23345).
        let truncated =
            format!("{log}\n[guest-sandbox-vz: console_log truncated at 4194304 bytes]\n");
        assert!(parse_unpack_console_result(&truncated, 2).is_err());
        let duplicate = format!("{log}\n{err_log}\n");
        assert!(parse_unpack_console_result(&duplicate, 2).is_err());
        let embedded = "guest-sandbox-unpacker: warning: GUEST_SANDBOX_UNPACK_RESULT={\"schema_version\":1,\"status\":\"ok\",\"layers_applied\":1,\"entries_extracted\":1,\"xattrs_seen\":0}\n";
        assert!(parse_unpack_console_result(embedded, 1).is_err());
        assert!(parse_unpack_console_result(log, 3).is_err());
    }

    #[test]
    fn stages_layers_and_writes_schema_v1_plan() {
        let dir = tempfile::tempdir().unwrap();
        let layer_a = dir.path().join("base layer!.tar.gz");
        let layer_b = dir.path().join("app.tar.zst");
        fs::write(&layer_a, b"layer-a").unwrap();
        fs::write(&layer_b, b"layer-b").unwrap();

        let mut req = UnpackOciRequest::new(
            dir.path().join("vz"),
            dir.path().join("kernel"),
            dir.path().join("initrd"),
            vec![
                OciLayerInput {
                    path: layer_a,
                    compression: LayerCompression::Gzip,
                },
                OciLayerInput::auto(layer_b),
            ],
            dir.path().join("out.ext4"),
        );
        req.oci_config = Some(OciImageConfig {
            user: Some("1000:1000".to_string()),
            working_dir: Some("/app".to_string()),
            env: vec!["FOO=bar".to_string()],
        });

        let stage_dir = dir.path().join("staged");
        fs::create_dir(&stage_dir).unwrap();
        let plan = stage_layers_and_plan(&req, &stage_dir).unwrap();
        assert_eq!(plan.schema_version, 1);
        assert_eq!(plan.label.as_deref(), Some(DEFAULT_UNPACK_LABEL));
        assert_eq!(plan.layers.len(), 2);
        assert_eq!(plan.layers[0].path, "0000-base_layer_.tar.gz");
        assert_eq!(plan.layers[0].compression, LayerCompression::Gzip);
        assert_eq!(plan.layers[1].path, "0001-app.tar.zst");
        assert_eq!(plan.layers[1].compression, LayerCompression::Auto);
        assert_eq!(
            fs::read(stage_dir.join(&plan.layers[0].path)).unwrap(),
            b"layer-a"
        );
        assert_eq!(
            fs::read(stage_dir.join(&plan.layers[1].path)).unwrap(),
            b"layer-b"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unpack_oci_layers_runs_airgapped_runner_and_atomically_publishes_ext4() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("alpine.tar.gz");
        fs::write(&layer, b"fake-tar-bytes").unwrap();
        let kernel = dir.path().join("vmlinux-arm64");
        let initrd = dir.path().join("initrd-arm64.cpio.gz");
        fs::write(&kernel, b"kernel").unwrap();
        fs::write(&initrd, b"initrd").unwrap();
        let output_disk = dir.path().join("out/alpine.ext4");

        // Fake air-gapped runner that verifies unpack-plan.json exists, writes a valid ext4
        // superblock magic to the target disk, emits GUEST_SANDBOX_UNPACK_RESULT, and powers off.
        let fake_runner = dir.path().join("fake-vz");
        fs::write(
            &fake_runner,
            r#"#!/usr/bin/env python3
import json, os, sys

for raw in sys.stdin:
    req = json.loads(raw)
    if req["op"] == "start":
        assert req.get("net_fd") is None, "unpacker must be air-gapped"
        assert req.get("rosetta") is False
        assert "guest_sandbox.mode=unpack" in req["cmdline"]
        assert len(req["shares"]) == 1
        share = req["shares"][0]
        assert share["tag"] == "oci-layers" and share["read_only"] is True
        plan_path = os.path.join(share["host_path"], "unpack-plan.json")
        with open(plan_path) as f:
            plan = json.load(f)
        assert plan["schema_version"] == 1
        assert len(plan["layers"]) == 1
        assert os.path.isfile(os.path.join(share["host_path"], plan["layers"][0]["path"]))
        with open(req["disk"], "r+b") as df:
            df.seek(0x438)
            df.write(b"\x53\xef")
        with open(req["console_log"], "w") as cf:
            cf.write('GUEST_SANDBOX_UNPACK_RESULT={"schema_version":1,"status":"ok","layers_applied":1,"entries_extracted":42,"xattrs_seen":1}\n')
        print(json.dumps({"id": req["id"], "ok": True, "data": {"pid": os.getpid(), "machine_id_b64": "AAAA", "mac": None, "rosetta_attached": False, "save_restore_supported": False}}), flush=True)
        print(json.dumps({"event": "guest_stopped", "reason": "poweroff", "error": None}), flush=True)
"#,
        )
        .unwrap();
        fs::set_permissions(&fake_runner, fs::Permissions::from_mode(0o755)).unwrap();

        let mut req = UnpackOciRequest::new(
            fake_runner,
            kernel,
            initrd,
            vec![OciLayerInput::auto(layer)],
            output_disk.clone(),
        );
        req.disk_size_mib = 32;
        req.oci_config = Some(OciImageConfig {
            user: None,
            working_dir: Some("/vercel/sandbox".to_string()),
            env: vec!["TEST=1".to_string()],
        });

        let report = unpack_oci_layers(req).unwrap();
        assert_eq!(report.output_disk, output_disk);
        assert_eq!(report.disk_size_bytes, 32 * 1024 * 1024);
        assert_eq!(report.layers_applied, 1);
        assert_eq!(report.entries_extracted, 42);
        assert_eq!(report.xattrs_seen, 1);
        validate_ext4_disk_image(&output_disk).expect("published image must be valid ext4");
        assert_eq!(
            fs::metadata(&output_disk).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn bounded_console_log_reader_caps_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("console.log");
        fs::write(&log, "a".repeat(1024)).unwrap();
        let text = read_bounded_console_log(&log, 128);
        assert_eq!(text.len(), 128);
    }

    #[cfg(unix)]
    #[test]
    fn unpack_request_rejects_symlink_output_disk() {
        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("layer.tar");
        fs::write(&layer, b"tar").unwrap();
        let target = dir.path().join("real-target.ext4");
        fs::write(&target, b"preserve-me").unwrap();
        let link = dir.path().join("output-link.ext4");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let req = UnpackOciRequest::new(
            dir.path().join("vz"),
            dir.path().join("kernel"),
            dir.path().join("initrd"),
            vec![OciLayerInput::auto(layer)],
            link,
        );
        let err = unpack_oci_layers(req).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read(&target).unwrap(), b"preserve-me");
    }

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

    #[test]
    fn format_console_tail_escapes_terminal_control_sequences() {
        let raw = "boot ok\r\n\x1b]52;c;dGVzdA==\x07\x1b[2Jspoofed\nnext\tline";
        let formatted = format_console_tail(raw);
        assert!(!formatted.contains('\x1b'), "{formatted:?}");
        assert!(!formatted.contains('\x07'), "{formatted:?}");
        assert!(!formatted.contains('\r'), "{formatted:?}");
        assert!(formatted.contains("boot ok\n"), "{formatted:?}");
        assert!(formatted.contains("next\tline"), "{formatted:?}");
    }
}
