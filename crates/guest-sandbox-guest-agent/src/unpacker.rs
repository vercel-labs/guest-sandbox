//! Air-gapped initramfs OCI-to-ext4 unpacker (`guest_sandbox.mode=unpack`).
//!
//! ## `unpack-plan.json` Contract
//!
//! In unpacker mode, the host mounts a read-only virtio-fs share (default tag
//! `oci-layers`) at `/mnt/layers` containing ordered OCI layer tarballs and a
//! JSON manifest (default `/mnt/layers/unpack-plan.json`):
//!
//! ```json
//! {
//!   "schema_version": 1,
//!   "label": "guest-sandbox",
//!   "layers": [
//!     { "path": "00-base.tar.gz", "compression": "gzip" },
//!     "01-app.tar.zst"
//!   ],
//!   "oci_config": {
//!     "user": "1000:1000",
//!     "working_dir": "/app",
//!     "env": ["PATH=/usr/local/bin:/usr/bin:/bin"]
//!   },
//!   "result_path": "/etc/guest-sandbox/unpack-result.json"
//! }
//! ```
//!
//! - `schema_version`: Must be `1`.
//! - `label`: Optional ext4 volume label (max 16 safe ASCII chars).
//! - `layers`: Ordered list of layer tarballs relative to `/mnt/layers` (no `..`
//!   or absolute paths). Each element is either a filename string or an object
//!   `{ "path": "...", "compression": "auto" | "none" | "gzip" | "zstd" }`.
//!   `"auto"` (the default) inspects magic bytes before falling back to
//!   filename extension.
//! - `oci_config`: Optional runtime defaults persisted to
//!   `<target>/etc/guest-sandbox/oci-config.json`.
//! - `result_path`: Optional path inside the unpacked ext4 rootfs (default
//!   `/etc/guest-sandbox/unpack-result.json`) where an [`UnpackResult`] JSON
//!   marker is written before unmount.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::oci_config::OciRuntimeConfig;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

/// Path to the bundled static `mke2fs` binary inside the initramfs.
pub const INITRAMFS_MKE2FS_PATH: &str = "/bin/mke2fs";
/// Default result marker path inside the unpacked ext4 root filesystem.
pub const DEFAULT_RESULT_PATH: &str = "/etc/guest-sandbox/unpack-result.json";
/// OCI config destination path inside the unpacked ext4 root filesystem.
pub const TARGET_OCI_CONFIG_REL_PATH: &str = "etc/guest-sandbox/oci-config.json";
/// Machine-parseable console prefix emitted before poweroff in unpacker mode.
pub const UNPACK_RESULT_CONSOLE_PREFIX: &str = "GUEST_SANDBOX_UNPACK_RESULT=";

const MAX_SYMLINK_DEPTH: usize = 40;
const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";
const PAX_XATTR_PREFIX: &str = "SCHILY.xattr.";
const MAX_UNPACK_PLAN_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum uncompressed bytes decoded from a single OCI layer pass (`16 GiB`, VULN-23347).
const MAX_DECODED_LAYER_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum total extracted regular-file bytes across all layers in one unpack (`32 GiB`, VULN-23347).
const MAX_TOTAL_EXTRACTED_FILE_BYTES: u64 = 32 * 1024 * 1024 * 1024;
/// Maximum total tar entries processed across all layers in one unpack (VULN-23347).
const MAX_TOTAL_UNPACK_ENTRIES: u64 = 500_000;
/// Maximum deferred directory metadata entries held in memory for one layer (VULN-23347).
const MAX_DEFERRED_DIRS_PER_LAYER: usize = 100_000;
/// Maximum PAX extended attributes (`SCHILY.xattr.*`) per tar entry (VULN-23347).
const MAX_XATTRS_PER_ENTRY: usize = 64;
/// Maximum byte length of one PAX xattr name (`VULN-23345` / `VULN-23347`).
const MAX_XATTR_NAME_BYTES: usize = 255;
/// Maximum byte length of one PAX xattr value (`64 KiB`, VULN-23347).
const MAX_XATTR_VALUE_BYTES: usize = 64 * 1024;
/// Maximum aggregate PAX xattr bytes retained per entry (`256 KiB`, VULN-23347).
const MAX_XATTR_BYTES_PER_ENTRY: usize = 256 * 1024;
/// Maximum aggregate PAX xattr bytes retained across all deferred directories (`16 MiB`, VULN-23347).
const MAX_DEFERRED_XATTR_BYTES: usize = 16 * 1024 * 1024;
/// Maximum character length of a diagnostic token printed to stderr or embedded in RPC errors (`VULN-23345`).
const MAX_DIAGNOSTIC_FIELD_CHARS: usize = 256;
/// Maximum byte length of `UnpackResult::error` so structured vsock error frames never exceed `MAX_RPC_LINE_BYTES`.
const MAX_REPORT_ERROR_BYTES: usize = 4 * 1024;
const VSOCK_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const VSOCK_PLAN_RCV_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const VSOCK_LAYER_RCV_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(1);
const VSOCK_REPORT_RCV_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const VSOCK_SND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Compression codec for an OCI layer tarball.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerCompression {
    /// Detect compression from file magic bytes (gzip/zstd), else uncompressed tar.
    #[default]
    Auto,
    /// Uncompressed tar stream.
    None,
    /// Gzip-compressed tar stream.
    Gzip,
    /// Zstd-compressed tar stream.
    Zstd,
}

/// One layer entry inside [`UnpackPlan`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LayerSpec {
    /// Relative filename with automatic compression detection.
    Path(String),
    /// Explicit path and compression codec.
    Detailed {
        /// Relative filename inside the mounted `oci-layers` share.
        path: String,
        /// Optional compression codec (defaults to `auto`).
        #[serde(default)]
        compression: LayerCompression,
    },
}

impl LayerSpec {
    /// Return the relative path string for this layer.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Path(path) | Self::Detailed { path, .. } => path,
        }
    }

    /// Return the configured compression mode.
    #[must_use]
    pub fn compression(&self) -> LayerCompression {
        match self {
            Self::Path(_) => LayerCompression::Auto,
            Self::Detailed { compression, .. } => *compression,
        }
    }
}

/// JSON manifest (`unpack-plan.json`) consumed by initramfs unpacker mode.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnpackPlan {
    /// Plan format version (must be `1`).
    pub schema_version: u32,
    /// Optional ext4 volume label (at most 16 ASCII characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Ordered OCI layer tarballs to apply from base to top.
    pub layers: Vec<LayerSpec>,
    /// Optional OCI runtime config written to `/etc/guest-sandbox/oci-config.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciRuntimeConfig>,
    /// Optional path inside the unpacked rootfs for the completion marker JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_path: Option<String>,
}

/// Structured result written to `result_path` and echoed on the console.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnpackResult {
    /// Result schema version (`1`).
    pub schema_version: u32,
    /// `"ok"` or `"error"`.
    pub status: String,
    /// Number of OCI layers applied.
    pub layers_applied: usize,
    /// Total tar entries applied (files, dirs, links, whiteouts, etc.).
    pub entries_extracted: u64,
    /// Number of PAX `SCHILY.xattr.*` attributes observed/applied.
    pub xattrs_seen: u64,
    /// Error detail when `status == "error"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Statistics accumulated while applying one or more OCI tar layers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnpackStats {
    /// Number of layers applied.
    pub layers_applied: usize,
    /// Number of tar entries processed.
    pub entries_extracted: u64,
    /// Number of PAX `SCHILY.xattr.*` attributes encountered.
    pub xattrs_seen: u64,
}

struct DeferredDirMeta {
    rel_path: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
    mtime: Option<i64>,
    xattrs: Vec<(String, Vec<u8>)>,
}

/// Parse and validate an `unpack-plan.json` manifest.
pub fn parse_unpack_plan(json: &str) -> Result<UnpackPlan> {
    let plan: UnpackPlan =
        serde_json::from_str(json).context("failed to parse unpack-plan.json")?;
    validate_unpack_plan(&plan)?;
    Ok(plan)
}

/// Validate an [`UnpackPlan`] loaded from either virtio-fs or vsock.
pub fn validate_unpack_plan(plan: &UnpackPlan) -> Result<()> {
    if plan.schema_version != 1 {
        bail!(
            "unsupported unpack-plan.json schema_version {} (expected 1)",
            plan.schema_version
        );
    }
    if let Some(ref label) = plan.label {
        if !is_valid_ext4_label(label) {
            bail!("invalid ext4 volume label in unpack-plan.json: {label:?}");
        }
    }
    for layer in &plan.layers {
        let rel = sanitize_tar_rel_path(Path::new(layer.path())).with_context(|| {
            format!("invalid layer path in unpack-plan.json: {:?}", layer.path())
        })?;
        if rel.as_os_str().is_empty() {
            bail!("empty layer path in unpack-plan.json");
        }
        if Path::new(layer.path()).is_absolute() {
            bail!(
                "layer path in unpack-plan.json must be relative: {:?}",
                layer.path()
            );
        }
    }
    if let Some(ref result_path) = plan.result_path {
        let rel = sanitize_tar_rel_path(Path::new(result_path))
            .with_context(|| format!("invalid result_path: {result_path:?}"))?;
        if rel.as_os_str().is_empty() {
            bail!("result_path must not be root");
        }
    }
    Ok(())
}

fn is_valid_ext4_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 16
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Format `device` as ext4 via `/bin/mke2fs`, mount at `target_dir`, apply all
/// layers in `plan_filename` from `layers_dir`, write metadata markers, sync,
/// and unmount cleanly.
#[cfg(target_os = "linux")]
pub fn run_unpacker(
    device: &str,
    layers_dir: &Path,
    plan_filename: &str,
    target_dir: &Path,
) -> Result<UnpackResult> {
    let plan_path = layers_dir.join(plan_filename);
    let plan_raw = fs::read_to_string(&plan_path)
        .with_context(|| format!("failed to read unpack plan {}", plan_path.display()))?;
    let plan = parse_unpack_plan(&plan_raw)?;

    format_mount_and_unpack(device, &plan, target_dir, |root| {
        apply_plan_to_dir(&plan, layers_dir, root)
    })
}

/// Format `device` as ext4 via `/bin/mke2fs`, mount at `target_dir`, pull the
/// unpack plan and two-pass OCI layer streams over `(VMADDR_CID_HOST, vsock_port)`,
/// write metadata markers, and run `sync()` + `umount()` + `sync()` strictly
/// before returning `Ok(result)`.
#[cfg(target_os = "linux")]
pub fn run_unpacker_vsock(
    device: &str,
    vsock_port: u32,
    target_dir: &Path,
) -> Result<UnpackResult> {
    let mut plan_stream =
        connect_unpack_vsock(vsock_port, VSOCK_PLAN_RCV_TIMEOUT, VSOCK_SND_TIMEOUT)
            .context("failed connecting to host unpacker vsock for get_plan")?;
    let plan = fetch_unpack_plan_from_stream(&mut plan_stream)?;
    drop(plan_stream);

    format_mount_and_unpack(device, &plan, target_dir, |root| {
        apply_plan_with_stream_opener(&plan, root, |index| {
            open_vsock_layer_stream(vsock_port, index)
        })
    })
}

/// Report the final [`UnpackResult`] (success or structured error) over a fresh
/// short-lived `(VMADDR_CID_HOST, vsock_port)` connection, waiting briefly for
/// a host ack or EOF before returning.
#[cfg(target_os = "linux")]
pub fn report_unpack_result_vsock(vsock_port: u32, result: &UnpackResult) -> Result<()> {
    let mut stream = connect_unpack_vsock(vsock_port, VSOCK_REPORT_RCV_TIMEOUT, VSOCK_SND_TIMEOUT)
        .context("failed connecting to host unpacker vsock for report_result")?;
    send_report_result_on_stream(&mut stream, result)
}

#[cfg(target_os = "linux")]
fn format_mount_and_unpack<F>(
    device: &str,
    plan: &UnpackPlan,
    target_dir: &Path,
    apply_fn: F,
) -> Result<UnpackResult>
where
    F: FnOnce(&Path) -> Result<UnpackResult>,
{
    if !Path::new(INITRAMFS_MKE2FS_PATH).is_file() {
        bail!(
            "missing required formatter binary {INITRAMFS_MKE2FS_PATH} in initramfs; \
             rebuild initrd with --mke2fs"
        );
    }

    let mut cmd = std::process::Command::new(INITRAMFS_MKE2FS_PATH);
    cmd.args(["-t", "ext4", "-F", "-q"]);
    if let Some(ref label) = plan.label {
        cmd.args(["-L", label]);
    }
    cmd.arg(device);
    let status = cmd
        .status()
        .with_context(|| format!("failed to execute {INITRAMFS_MKE2FS_PATH}"))?;
    if !status.success() {
        bail!("{INITRAMFS_MKE2FS_PATH} exited with {status}");
    }

    fs::create_dir_all(target_dir)
        .with_context(|| format!("failed to create {}", target_dir.display()))?;
    mount_ext4(device, target_dir)?;

    let unpack_outcome = apply_fn(target_dir);

    unsafe {
        libc::sync();
    }
    let umount_res = umount_target(target_dir);
    unsafe {
        libc::sync();
    }

    let result = unpack_outcome?;
    umount_res?;
    Ok(result)
}

#[derive(Debug, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum VsockUnpackRequest<'a> {
    GetPlan,
    ReadLayer { index: usize },
    ReportResult { result: &'a UnpackResult },
}

fn encode_vsock_unpack_request(req: &VsockUnpackRequest<'_>) -> Result<Vec<u8>> {
    let mut encoded = serde_json::to_vec(req).context("failed serializing vsock unpack request")?;
    encoded.push(b'\n');
    Ok(encoded)
}

fn fetch_unpack_plan_from_stream<S: Read + Write>(stream: &mut S) -> Result<UnpackPlan> {
    let req = encode_vsock_unpack_request(&VsockUnpackRequest::GetPlan)?;
    stream
        .write_all(&req)
        .context("failed writing get_plan request")?;
    stream.flush().context("failed flushing get_plan request")?;

    let mut buf = Vec::new();
    stream
        .take(MAX_UNPACK_PLAN_BYTES)
        .read_to_end(&mut buf)
        .context("failed reading unpack plan from vsock get_plan")?;
    if buf.is_empty() {
        anyhow::bail!("empty response from vsock get_plan");
    }
    let plan: UnpackPlan =
        serde_json::from_slice(&buf).context("failed parsing unpack plan from vsock get_plan")?;
    validate_unpack_plan(&plan)?;
    Ok(plan)
}

fn send_read_layer_request<W: Write>(writer: &mut W, index: usize) -> Result<()> {
    let req = encode_vsock_unpack_request(&VsockUnpackRequest::ReadLayer { index })?;
    writer
        .write_all(&req)
        .with_context(|| format!("failed writing read_layer request for layer {index}"))?;
    writer
        .flush()
        .with_context(|| format!("failed flushing read_layer request for layer {index}"))?;
    Ok(())
}

fn send_report_result_on_stream<S: Read + Write>(
    stream: &mut S,
    result: &UnpackResult,
) -> Result<()> {
    let req = encode_vsock_unpack_request(&VsockUnpackRequest::ReportResult { result })?;
    stream
        .write_all(&req)
        .context("failed writing report_result request")?;
    stream
        .flush()
        .context("failed flushing report_result request")?;

    // Wait briefly for host ack line or EOF (bounded by SO_RCVTIMEO on vsock).
    let mut ack_buf = [0_u8; 256];
    let mut total_read = 0_usize;
    while total_read < ack_buf.len() {
        match stream.read(&mut ack_buf[total_read..]) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &ack_buf[total_read..total_read + n];
                total_read += n;
                if slice.contains(&b'\n') {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                return Err(err).context("failed reading report_result acknowledgement");
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn connect_unpack_vsock(
    port: u32,
    rcv_timeout: std::time::Duration,
    snd_timeout: std::time::Duration,
) -> Result<File> {
    let deadline = std::time::Instant::now() + VSOCK_CONNECT_TIMEOUT;
    let fd = loop {
        match crate::vsock_raw::connect_vsock(crate::vsock_raw::VMADDR_CID_HOST, port) {
            Ok(fd) => break fd,
            Err(err) => {
                if std::time::Instant::now() >= deadline {
                    return Err(err).with_context(|| {
                        format!(
                            "timed out connecting to host vsock ({}, {port})",
                            crate::vsock_raw::VMADDR_CID_HOST
                        )
                    });
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    };
    set_socket_timeout(&fd, libc::SO_RCVTIMEO, rcv_timeout)?;
    set_socket_timeout(&fd, libc::SO_SNDTIMEO, snd_timeout)?;
    Ok(File::from(fd))
}

#[cfg(target_os = "linux")]
fn set_socket_timeout(
    fd: &OwnedFd,
    optname: libc::c_int,
    timeout: std::time::Duration,
) -> io::Result<()> {
    #[allow(clippy::cast_possible_wrap, clippy::cast_possible_truncation)]
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: i64::from(timeout.subsec_micros()) as _,
    };
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>())
        .expect("timeval size must fit socklen_t");
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            optname,
            (&raw const tv).cast::<libc::c_void>(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_vsock_layer_stream(vsock_port: u32, index: usize) -> Result<File> {
    let mut stream = connect_unpack_vsock(vsock_port, VSOCK_LAYER_RCV_TIMEOUT, VSOCK_SND_TIMEOUT)
        .with_context(|| {
        format!("failed connecting to host unpacker vsock for layer {index}")
    })?;
    send_read_layer_request(&mut stream, index)?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn mount_ext4(device: &str, target: &Path) -> Result<()> {
    let src = CString::new(device).context("invalid device path")?;
    let dst = CString::new(target.as_os_str().as_bytes()).context("invalid target path")?;
    let fstype = CString::new("ext4").unwrap();
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOATIME,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("mount({device}, {}, ext4) failed", target.display()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn umount_target(target: &Path) -> Result<()> {
    let dst = CString::new(target.as_os_str().as_bytes()).context("invalid target path")?;
    let rc = unsafe { libc::umount2(dst.as_ptr(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("umount2({}) failed", target.display()));
    }
    Ok(())
}

/// Cumulative resource budgets enforced across all layers of one unpack run (VULN-23347).
struct UnpackBudget {
    max_entries: u64,
    max_file_bytes: u64,
    entries_seen: u64,
    file_bytes_written: u64,
}

impl Default for UnpackBudget {
    fn default() -> Self {
        Self {
            max_entries: MAX_TOTAL_UNPACK_ENTRIES,
            max_file_bytes: MAX_TOTAL_EXTRACTED_FILE_BYTES,
            entries_seen: 0,
            file_bytes_written: 0,
        }
    }
}

impl UnpackBudget {
    fn record_entry(&mut self) -> Result<()> {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if self.entries_seen > self.max_entries {
            bail!(
                "OCI unpack entry count exceeded budget of {} entries",
                self.max_entries
            );
        }
        Ok(())
    }

    fn record_file_bytes(&mut self, bytes: u64) -> Result<()> {
        self.file_bytes_written = self.file_bytes_written.saturating_add(bytes);
        if self.file_bytes_written > self.max_file_bytes {
            bail!(
                "OCI unpack extracted file bytes exceeded budget of {} bytes",
                self.max_file_bytes
            );
        }
        Ok(())
    }
}

/// Reader adapter that enforces a hard upper bound on decoded bytes produced by a
/// decompression stream so gzip/zstd decompression bombs fail fast (VULN-23347).
struct BoundedDecodedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> BoundedDecodedReader<R> {
    const fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for BoundedDecodedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_read = usize::try_from(self.remaining.saturating_add(1)).unwrap_or(usize::MAX);
        let cap = buf.len().min(max_read);
        let n = self.inner.read(&mut buf[..cap])?;
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        if n_u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "OCI layer decoded byte stream exceeded maximum unpack budget",
            ));
        }
        self.remaining -= n_u64;
        Ok(n)
    }
}

/// Sanitize and truncate untrusted tar path/xattr text before logging to the guest
/// serial console so crafted layer filenames or xattr names cannot inject newlines
/// (`GUEST_SANDBOX_UNPACK_RESULT=...`) or pad the console log (VULN-23345).
pub(crate) fn sanitize_console_diagnostic(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Truncate an error message to fit cleanly within structured vsock RPC error limits.
pub(crate) fn bound_report_error(raw: &str) -> String {
    sanitize_console_diagnostic(raw, MAX_REPORT_ERROR_BYTES)
}

/// Apply all layers, optional `oci_config`, and completion marker from `plan`
/// into an already-mounted (or temporary test) `target_root` directory.
pub fn apply_plan_to_dir(
    plan: &UnpackPlan,
    layers_dir: &Path,
    target_root: &Path,
) -> Result<UnpackResult> {
    let mut stats = UnpackStats::default();
    let mut budget = UnpackBudget::default();
    for layer in &plan.layers {
        let layer_path = layers_dir.join(layer.path());
        let layer_stats = apply_layer_file_with_budget(
            &layer_path,
            layer.compression(),
            target_root,
            &mut budget,
        )
        .with_context(|| format!("failed to unpack layer {}", layer_path.display()))?;
        stats.layers_applied += 1;
        stats.entries_extracted += layer_stats.entries_extracted;
        stats.xattrs_seen += layer_stats.xattrs_seen;
    }

    finalize_unpacked_root(plan, target_root, &stats)
}

/// Apply all layers in `plan` into `target_root` by opening a fresh compressed
/// stream twice per layer (Pass 1 whiteouts, Pass 2 entry extraction), then
/// write `oci_config` and the completion marker.
pub fn apply_plan_with_stream_opener<R, F>(
    plan: &UnpackPlan,
    target_root: &Path,
    mut open_layer_stream: F,
) -> Result<UnpackResult>
where
    R: Read,
    F: FnMut(usize) -> Result<R>,
{
    let mut stats = UnpackStats::default();
    let mut budget = UnpackBudget::default();
    for (index, layer) in plan.layers.iter().enumerate() {
        let layer_path = Path::new(layer.path());
        let compression = layer.compression();

        let pass1_stream = open_layer_stream(index).with_context(|| {
            format!("failed opening layer {index} ({}) for pass 1", layer.path())
        })?;
        let whiteouts =
            run_with_stream_layer_reader(pass1_stream, layer_path, compression, |reader| {
                apply_layer_whiteouts(reader, target_root, &mut budget)
            })
            .with_context(|| {
                format!(
                    "failed applying whiteouts for layer {index} ({})",
                    layer.path()
                )
            })?;

        let pass2_stream = open_layer_stream(index).with_context(|| {
            format!("failed opening layer {index} ({}) for pass 2", layer.path())
        })?;
        let layer_stats =
            run_with_stream_layer_reader(pass2_stream, layer_path, compression, |reader| {
                extract_layer_entries(reader, target_root, &mut budget)
            })
            .with_context(|| {
                format!(
                    "failed extracting entries for layer {index} ({})",
                    layer.path()
                )
            })?;

        stats.layers_applied += 1;
        stats.entries_extracted += layer_stats.entries_extracted + whiteouts;
        stats.xattrs_seen += layer_stats.xattrs_seen;
    }

    finalize_unpacked_root(plan, target_root, &stats)
}

fn finalize_unpacked_root(
    plan: &UnpackPlan,
    target_root: &Path,
    stats: &UnpackStats,
) -> Result<UnpackResult> {
    if let Some(ref oci_config) = plan.oci_config {
        write_json_inside_root(
            target_root,
            Path::new(TARGET_OCI_CONFIG_REL_PATH),
            oci_config,
        )?;
    }

    let result = UnpackResult {
        schema_version: 1,
        status: "ok".to_string(),
        layers_applied: stats.layers_applied,
        entries_extracted: stats.entries_extracted,
        xattrs_seen: stats.xattrs_seen,
        error: None,
    };

    let result_rel = sanitize_tar_rel_path(Path::new(
        plan.result_path.as_deref().unwrap_or(DEFAULT_RESULT_PATH),
    ))?;
    write_json_inside_root(target_root, &result_rel, &result)?;

    Ok(result)
}

/// Apply a single OCI layer file using two-pass extraction per the OCI Image
/// Spec: Pass 1 applies all whiteouts (`.wh..wh..opq` and `.wh.<name>`) against
/// lower-layer contents, and Pass 2 extracts all non-whiteout entries.
pub fn apply_layer_file(
    layer_path: &Path,
    compression: LayerCompression,
    target_root: &Path,
) -> Result<UnpackStats> {
    let mut budget = UnpackBudget::default();
    apply_layer_file_with_budget(layer_path, compression, target_root, &mut budget)
}

fn apply_layer_file_with_budget(
    layer_path: &Path,
    compression: LayerCompression,
    target_root: &Path,
    budget: &mut UnpackBudget,
) -> Result<UnpackStats> {
    let mut probe = File::open(layer_path)
        .with_context(|| format!("failed to open layer {}", layer_path.display()))?;
    let codec = detect_compression(&mut probe, layer_path, compression)?;
    drop(probe);

    let whiteouts = run_with_layer_reader(layer_path, codec, |reader| {
        apply_layer_whiteouts(reader, target_root, budget)
    })?;
    let mut stats = run_with_layer_reader(layer_path, codec, |reader| {
        extract_layer_entries(reader, target_root, budget)
    })?;
    stats.entries_extracted += whiteouts;
    Ok(stats)
}

fn run_with_layer_reader<T, F>(layer_path: &Path, codec: LayerCompression, mut op: F) -> Result<T>
where
    F: FnMut(&mut dyn Read) -> Result<T>,
{
    let file = File::open(layer_path)
        .with_context(|| format!("failed to open layer {}", layer_path.display()))?;
    run_with_decoded_reader(file, codec, &mut op)
}

fn run_with_decoded_reader<R, T, F>(raw_reader: R, codec: LayerCompression, mut op: F) -> Result<T>
where
    R: Read,
    F: FnMut(&mut dyn Read) -> Result<T>,
{
    let reader = BufReader::new(raw_reader);
    match codec {
        LayerCompression::None | LayerCompression::Auto => {
            let mut r = BoundedDecodedReader::new(reader, MAX_DECODED_LAYER_BYTES);
            op(&mut r)
        }
        LayerCompression::Gzip => {
            let decoder = flate2::read::GzDecoder::new(reader);
            let mut bounded = BoundedDecodedReader::new(decoder, MAX_DECODED_LAYER_BYTES);
            op(&mut bounded)
        }
        LayerCompression::Zstd => {
            let decoder = zstd::stream::read::Decoder::new(reader)
                .context("failed to initialize zstd layer decoder")?;
            let mut bounded = BoundedDecodedReader::new(decoder, MAX_DECODED_LAYER_BYTES);
            op(&mut bounded)
        }
    }
}

/// Peek up to 4 leading magic bytes from a non-seekable reader (handling short
/// reads and `EINTR`), detect compression, and chain the peeked bytes back in
/// front of `stream` before decoding.
fn peek_magic_prefix<R: Read>(reader: &mut R) -> io::Result<([u8; 4], usize)> {
    let mut magic = [0_u8; 4];
    let mut filled = 0_usize;
    while filled < magic.len() {
        match reader.read(&mut magic[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok((magic, filled))
}

fn run_with_stream_layer_reader<R, T, F>(
    mut stream: R,
    layer_path: &Path,
    requested: LayerCompression,
    mut op: F,
) -> Result<T>
where
    R: Read,
    F: FnMut(&mut dyn Read) -> Result<T>,
{
    let (magic, filled) = peek_magic_prefix(&mut stream)
        .context("failed peeking compression magic from layer stream")?;
    let codec = detect_compression_from_magic(&magic[..filled], layer_path, requested);
    let chained = io::Cursor::new(magic[..filled].to_vec()).chain(stream);
    run_with_decoded_reader(chained, codec, &mut op)
}

/// Two-pass OCI tar extraction from an in-memory uncompressed tar buffer.
#[cfg(test)]
pub fn extract_oci_tar_layer_bytes(tar_bytes: &[u8], target_root: &Path) -> Result<UnpackStats> {
    let mut budget = UnpackBudget::default();
    let whiteouts = apply_layer_whiteouts(tar_bytes, target_root, &mut budget)?;
    let mut stats = extract_layer_entries(tar_bytes, target_root, &mut budget)?;
    stats.entries_extracted += whiteouts;
    Ok(stats)
}

/// Detect the effective compression codec from leading magic bytes, falling
/// back to the layer filename extension when `requested` is [`LayerCompression::Auto`].
#[must_use]
pub fn detect_compression_from_magic(
    magic: &[u8],
    path: &Path,
    requested: LayerCompression,
) -> LayerCompression {
    if requested != LayerCompression::Auto {
        return requested;
    }

    if magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return LayerCompression::Gzip;
    }
    if magic.len() >= 4 && magic[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        return LayerCompression::Zstd;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("gz") || ext.eq_ignore_ascii_case("tgz") {
            return LayerCompression::Gzip;
        }
        if ext.eq_ignore_ascii_case("zst") || ext.eq_ignore_ascii_case("tzst") {
            return LayerCompression::Zstd;
        }
    }
    LayerCompression::None
}

fn detect_compression(
    file: &mut File,
    path: &Path,
    requested: LayerCompression,
) -> Result<LayerCompression> {
    use std::io::{Seek, SeekFrom};

    if requested != LayerCompression::Auto {
        return Ok(requested);
    }

    let (magic, n) = peek_magic_prefix(file)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(detect_compression_from_magic(&magic[..n], path, requested))
}

/// Pass 1 of OCI layer extraction: apply all `.wh..wh..opq` and `.wh.<name>`
/// whiteouts exclusively against lower-layer filesystem state before any
/// upper-layer entries are materialized.
fn apply_layer_whiteouts<R: Read>(
    reader: R,
    target_root: &Path,
    budget: &mut UnpackBudget,
) -> Result<u64> {
    let mut archive = tar::Archive::new(reader);
    let mut whiteouts_applied = 0_u64;

    for entry_res in archive.entries().context("failed reading tar entries")? {
        let entry = entry_res.context("failed reading tar entry")?;
        let raw_path = entry
            .path()
            .context("failed reading tar entry path")?
            .into_owned();
        let rel_path = sanitize_tar_rel_path(&raw_path)
            .with_context(|| format!("unsafe tar entry path: {}", raw_path.display()))?;

        let Some(file_name) = rel_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name == OPAQUE_WHITEOUT {
            budget.record_entry()?;
            let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
            let resolved_parent = resolve_parent_within_root(target_root, parent_rel)?;
            apply_opaque_whiteout(target_root, &resolved_parent)?;
            whiteouts_applied += 1;
        } else if let Some(victim_name) = file_name.strip_prefix(WHITEOUT_PREFIX) {
            budget.record_entry()?;
            if victim_name.is_empty() || victim_name == "." || victim_name == ".." {
                bail!("invalid OCI whiteout entry: {}", rel_path.display());
            }
            let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
            let resolved_parent = resolve_parent_within_root(target_root, parent_rel)?;
            let victim_rel = resolved_parent.join(victim_name);
            remove_path_if_exists(&target_root.join(&victim_rel))?;
            whiteouts_applied += 1;
        }
    }

    Ok(whiteouts_applied)
}

/// Pass 2 of OCI layer extraction: materialize all non-whiteout entries and
/// apply deferred directory metadata bottom-up via `openat(O_DIRECTORY|O_NOFOLLOW)`.
fn extract_layer_entries<R: Read>(
    reader: R,
    target_root: &Path,
    budget: &mut UnpackBudget,
) -> Result<UnpackStats> {
    let mut archive = tar::Archive::new(reader);
    let mut stats = UnpackStats::default();
    let mut deferred_dirs: Vec<DeferredDirMeta> = Vec::new();
    let mut deferred_xattr_bytes: usize = 0;

    for entry_res in archive.entries().context("failed reading tar entries")? {
        let mut entry = entry_res.context("failed reading tar entry")?;
        extract_single_entry(
            &mut entry,
            target_root,
            &mut stats,
            &mut deferred_dirs,
            &mut deferred_xattr_bytes,
            budget,
        )?;
    }

    // Apply directory ownership, permissions, xattrs, and mtimes bottom-up via
    // symlink-safe `openat(O_DIRECTORY | O_NOFOLLOW)` FD chains.
    deferred_dirs.sort_by_key(|d| std::cmp::Reverse(d.rel_path.components().count()));
    for dir in deferred_dirs {
        apply_deferred_dir_meta(target_root, &dir)?;
    }

    Ok(stats)
}

struct EntryMeta {
    entry_type: tar::EntryType,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
    dev_major: Option<u32>,
    dev_minor: Option<u32>,
    link_name: Option<PathBuf>,
    xattrs: Vec<(String, Vec<u8>)>,
}

fn read_entry_meta<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<EntryMeta> {
    let entry_type = entry.header().entry_type();
    let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
    let uid = u32::try_from(entry.header().uid().unwrap_or(0)).unwrap_or(0);
    let gid = u32::try_from(entry.header().gid().unwrap_or(0)).unwrap_or(0);
    let mtime = entry
        .header()
        .mtime()
        .ok()
        .and_then(|t| i64::try_from(t).ok());
    let dev_major = entry.header().device_major().ok().flatten();
    let dev_minor = entry.header().device_minor().ok().flatten();
    let link_name = entry
        .link_name()
        .ok()
        .flatten()
        .map(std::borrow::Cow::into_owned);
    let xattrs = extract_pax_xattrs(entry)?;
    Ok(EntryMeta {
        entry_type,
        mode,
        uid,
        gid,
        mtime,
        dev_major,
        dev_minor,
        link_name,
        xattrs,
    })
}

fn apply_non_dir_meta(path: &Path, meta: &EntryMeta, chmod: bool) -> Result<()> {
    // Strict Linux order: chown -> chmod -> xattrs -> mtime so setuid/setgid
    // and security.capability are never stripped by chown.
    apply_ownership(path, meta.uid, meta.gid);
    if chmod {
        apply_mode(path, meta.mode)?;
    }
    apply_xattrs(path, &meta.xattrs);
    if let Some(sec) = meta.mtime {
        apply_mtime(path, sec);
    }
    Ok(())
}

fn is_whiteout_path(rel_path: &Path) -> bool {
    rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == OPAQUE_WHITEOUT || name.starts_with(WHITEOUT_PREFIX))
}

fn invalidate_deferred_dirs(deferred_dirs: &mut Vec<DeferredDirMeta>, removed_rel: &Path) {
    if removed_rel.as_os_str().is_empty() {
        return;
    }
    deferred_dirs.retain(|d| !(d.rel_path == removed_rel || d.rel_path.starts_with(removed_rel)));
}

fn push_deferred_dir(
    deferred_dirs: &mut Vec<DeferredDirMeta>,
    deferred_xattr_bytes: &mut usize,
    dir: DeferredDirMeta,
) -> Result<()> {
    if deferred_dirs.len() >= MAX_DEFERRED_DIRS_PER_LAYER {
        bail!("OCI layer exceeded deferred directory budget of {MAX_DEFERRED_DIRS_PER_LAYER}");
    }
    let dir_xattr_bytes: usize = dir
        .xattrs
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .sum();
    let next_bytes = deferred_xattr_bytes.saturating_add(dir_xattr_bytes);
    if next_bytes > MAX_DEFERRED_XATTR_BYTES {
        bail!("OCI layer exceeded deferred directory xattr memory budget of {MAX_DEFERRED_XATTR_BYTES} bytes");
    }
    *deferred_xattr_bytes = next_bytes;
    deferred_dirs.push(dir);
    Ok(())
}

fn extract_single_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    target_root: &Path,
    stats: &mut UnpackStats,
    deferred_dirs: &mut Vec<DeferredDirMeta>,
    deferred_xattr_bytes: &mut usize,
    budget: &mut UnpackBudget,
) -> Result<()> {
    let raw_path = entry
        .path()
        .context("failed reading tar entry path")?
        .into_owned();
    let rel_path = sanitize_tar_rel_path(&raw_path)
        .with_context(|| format!("unsafe tar entry path: {}", raw_path.display()))?;

    if is_whiteout_path(&rel_path) {
        return Ok(());
    }

    budget.record_entry()?;
    let meta = read_entry_meta(entry)?;
    stats.xattrs_seen += u64::try_from(meta.xattrs.len()).unwrap_or(0);

    if rel_path.as_os_str().is_empty() {
        if meta.entry_type.is_dir() {
            push_deferred_dir(
                deferred_dirs,
                deferred_xattr_bytes,
                DeferredDirMeta {
                    rel_path: PathBuf::new(),
                    uid: meta.uid,
                    gid: meta.gid,
                    mode: meta.mode,
                    mtime: meta.mtime,
                    xattrs: meta.xattrs,
                },
            )?;
        }
        stats.entries_extracted += 1;
        return Ok(());
    }

    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let final_name = rel_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("tar entry missing filename: {}", rel_path.display()))?;
    let resolved_parent_rel = resolve_parent_within_root(target_root, parent_rel)?;
    let dest_rel = resolved_parent_rel.join(final_name);
    let dest_abs = target_root.join(&dest_rel);

    ensure_parent_dirs(target_root, &resolved_parent_rel)?;

    materialize_entry(
        entry,
        target_root,
        &rel_path,
        &dest_rel,
        &dest_abs,
        meta,
        deferred_dirs,
        deferred_xattr_bytes,
        budget,
    )?;
    stats.entries_extracted += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    target_root: &Path,
    rel_path: &Path,
    dest_rel: &Path,
    dest_abs: &Path,
    meta: EntryMeta,
    deferred_dirs: &mut Vec<DeferredDirMeta>,
    deferred_xattr_bytes: &mut usize,
    budget: &mut UnpackBudget,
) -> Result<()> {
    match meta.entry_type {
        tar::EntryType::Directory => {
            prepare_directory_dest(dest_abs)?;
            push_deferred_dir(
                deferred_dirs,
                deferred_xattr_bytes,
                DeferredDirMeta {
                    rel_path: dest_rel.to_path_buf(),
                    uid: meta.uid,
                    gid: meta.gid,
                    mode: meta.mode,
                    mtime: meta.mtime,
                    xattrs: meta.xattrs,
                },
            )?;
        }
        tar::EntryType::Regular | tar::EntryType::Continuous => {
            invalidate_deferred_dirs(deferred_dirs, dest_rel);
            remove_path_if_exists(dest_abs)?;
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest_abs)
                .with_context(|| format!("failed to create {}", dest_abs.display()))?;
            let remaining_file_bytes = budget
                .max_file_bytes
                .saturating_sub(budget.file_bytes_written);
            let mut limited = BoundedDecodedReader::new(entry, remaining_file_bytes);
            let written = io::copy(&mut limited, &mut out)
                .with_context(|| format!("failed to write {}", dest_abs.display()))?;
            budget.record_file_bytes(written)?;
            drop(out);
            apply_non_dir_meta(dest_abs, &meta, true)?;
        }
        tar::EntryType::Symlink => {
            let target = meta.link_name.as_deref().ok_or_else(|| {
                anyhow::anyhow!("symlink entry missing target: {}", rel_path.display())
            })?;
            invalidate_deferred_dirs(deferred_dirs, dest_rel);
            remove_path_if_exists(dest_abs)?;
            std::os::unix::fs::symlink(target, dest_abs).with_context(|| {
                format!(
                    "failed to symlink {} -> {}",
                    dest_abs.display(),
                    target.display()
                )
            })?;
            apply_non_dir_meta(dest_abs, &meta, false)?;
        }
        tar::EntryType::Link => {
            let target_raw = meta.link_name.as_deref().ok_or_else(|| {
                anyhow::anyhow!("hardlink entry missing target: {}", rel_path.display())
            })?;
            let target_rel = sanitize_tar_rel_path(target_raw)
                .with_context(|| format!("unsafe hardlink target: {}", target_raw.display()))?;
            if target_rel.as_os_str().is_empty() {
                bail!("hardlink target must not be root");
            }
            let target_parent_rel = target_rel.parent().unwrap_or_else(|| Path::new(""));
            let target_name = target_rel
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("hardlink target missing filename"))?;
            let resolved_target_parent =
                resolve_parent_within_root(target_root, target_parent_rel)?;
            let resolved_target_abs = target_root.join(resolved_target_parent).join(target_name);
            invalidate_deferred_dirs(deferred_dirs, dest_rel);
            remove_path_if_exists(dest_abs)?;
            fs::hard_link(&resolved_target_abs, dest_abs).with_context(|| {
                format!(
                    "failed to hardlink {} -> {}",
                    dest_abs.display(),
                    resolved_target_abs.display()
                )
            })?;
        }
        tar::EntryType::Fifo => {
            invalidate_deferred_dirs(deferred_dirs, dest_rel);
            remove_path_if_exists(dest_abs)?;
            create_fifo(dest_abs, meta.mode & 0o777)?;
            apply_non_dir_meta(dest_abs, &meta, true)?;
        }
        tar::EntryType::Char | tar::EntryType::Block => {
            invalidate_deferred_dirs(deferred_dirs, dest_rel);
            remove_path_if_exists(dest_abs)?;
            if let (Some(major), Some(minor)) = (meta.dev_major, meta.dev_minor) {
                if create_device_node(
                    dest_abs,
                    meta.entry_type == tar::EntryType::Block,
                    meta.mode & 0o777,
                    major,
                    minor,
                )? {
                    apply_non_dir_meta(dest_abs, &meta, true)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Open a directory relative to `target_root` by walking each component with
/// `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
///
/// Returns `Ok(None)` if any component is missing, no longer a directory, or a
/// symlink (so deferred metadata updates can NEVER follow a symlink outside
/// `target_root`).
fn open_dir_chain_no_follow(target_root: &Path, rel_path: &Path) -> io::Result<Option<OwnedFd>> {
    let c_root = CString::new(target_root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in target_root"))?;
    let root_raw = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for comp in rel_path.components() {
        let Component::Normal(seg) = comp else {
            return Ok(None);
        };
        let c_seg = CString::new(seg.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in dir component"))?;
        let next_raw = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) {
                return Ok(None);
            }
            return Err(err);
        }
        cur = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    Ok(Some(cur))
}

fn apply_deferred_dir_meta(target_root: &Path, dir: &DeferredDirMeta) -> Result<()> {
    let Some(dir_fd) = open_dir_chain_no_follow(target_root, &dir.rel_path).with_context(|| {
        format!(
            "failed opening deferred directory {}",
            dir.rel_path.display()
        )
    })?
    else {
        return Ok(());
    };

    apply_ownership_fd(&dir_fd, dir.uid, dir.gid);
    apply_mode_fd(&dir_fd, dir.mode)
        .with_context(|| format!("fchmod {} failed", dir.rel_path.display()))?;
    apply_xattrs_fd(&dir_fd, &dir.xattrs);
    if let Some(sec) = dir.mtime {
        apply_mtime_fd(&dir_fd, sec);
    }
    Ok(())
}

fn extract_pax_xattrs<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut xattrs = Vec::new();
    let mut total_bytes = 0_usize;
    if let Some(extensions) = entry
        .pax_extensions()
        .context("failed reading PAX extensions")?
    {
        for ext_res in extensions {
            let ext = ext_res.context("failed reading PAX extension item")?;
            if let Ok(key) = ext.key() {
                if let Some(attr_name) = key.strip_prefix(PAX_XATTR_PREFIX) {
                    if !attr_name.is_empty() && !attr_name.contains('\0') {
                        if xattrs.len() >= MAX_XATTRS_PER_ENTRY {
                            bail!(
                                "tar entry exceeded PAX xattr count budget of {MAX_XATTRS_PER_ENTRY}"
                            );
                        }
                        if attr_name.len() > MAX_XATTR_NAME_BYTES {
                            bail!(
                                "tar entry PAX xattr name exceeded limit of {MAX_XATTR_NAME_BYTES} bytes"
                            );
                        }
                        let val = ext.value_bytes();
                        if val.len() > MAX_XATTR_VALUE_BYTES {
                            bail!(
                                "tar entry PAX xattr value exceeded limit of {MAX_XATTR_VALUE_BYTES} bytes"
                            );
                        }
                        total_bytes = total_bytes
                            .saturating_add(attr_name.len())
                            .saturating_add(val.len());
                        if total_bytes > MAX_XATTR_BYTES_PER_ENTRY {
                            bail!(
                                "tar entry exceeded aggregate PAX xattr budget of {MAX_XATTR_BYTES_PER_ENTRY} bytes"
                            );
                        }
                        xattrs.push((attr_name.to_string(), val.to_vec()));
                    }
                }
            }
        }
    }
    Ok(xattrs)
}

/// Strip leading `/` and `.` segments from a tar path while rejecting any `..`,
/// Windows prefix, or NUL byte.
pub fn sanitize_tar_rel_path(raw: &Path) -> Result<PathBuf> {
    if raw.as_os_str().as_bytes().contains(&0) {
        bail!("path contains NUL byte");
    }
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir => bail!("path contains parent traversal '..'"),
            Component::Prefix(_) => bail!("path contains unsupported prefix"),
        }
    }
    Ok(clean)
}

/// Lexically resolve `rel_dir` inside `target_root`, following any intermediate
/// symlinks strictly within `target_root` (supporting usrmerge `/bin -> usr/bin`
/// while rejecting any symlink attempting to escape `target_root`).
fn resolve_parent_within_root(target_root: &Path, rel_dir: &Path) -> Result<PathBuf> {
    let mut queue: std::collections::VecDeque<std::ffi::OsString> = rel_dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            _ => None,
        })
        .collect();

    let mut current = PathBuf::new();
    let mut hops = 0_usize;

    while let Some(part) = queue.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            if !current.pop() {
                bail!(
                    "symlink traversal escapes target root while resolving {}",
                    rel_dir.display()
                );
            }
            continue;
        }

        let candidate_rel = current.join(&part);
        let candidate_abs = target_root.join(&candidate_rel);
        match fs::symlink_metadata(&candidate_abs) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_DEPTH {
                    bail!(
                        "symlink loop exceeded depth {MAX_SYMLINK_DEPTH} resolving {}",
                        rel_dir.display()
                    );
                }
                let link_target = fs::read_link(&candidate_abs).with_context(|| {
                    format!("failed reading symlink {}", candidate_abs.display())
                })?;
                if link_target.is_absolute() {
                    current.clear();
                }
                let mut prepended = Vec::new();
                for comp in link_target.components() {
                    match comp {
                        Component::RootDir | Component::CurDir => {}
                        Component::Normal(seg) => prepended.push(seg.to_os_string()),
                        Component::ParentDir => prepended.push(std::ffi::OsString::from("..")),
                        Component::Prefix(_) => bail!("unsupported symlink target prefix"),
                    }
                }
                for seg in prepended.into_iter().rev() {
                    queue.push_front(seg);
                }
            }
            Ok(_) | Err(_) => {
                current = candidate_rel;
            }
        }
    }

    Ok(current)
}

fn ensure_parent_dirs(target_root: &Path, resolved_parent_rel: &Path) -> Result<()> {
    let mut cur = target_root.to_path_buf();
    for comp in resolved_parent_rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    remove_path_if_exists(&cur)?;
                    fs::create_dir(&cur)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

fn prepare_directory_dest(dest_abs: &Path) -> Result<()> {
    match fs::symlink_metadata(dest_abs) {
        Ok(meta) if meta.is_dir() => {
            // Ensure owner-writable while unpacking children; final mode is applied bottom-up.
            let current = meta.mode() & 0o7777;
            if current & 0o700 != 0o700 {
                let _ = fs::set_permissions(dest_abs, fs::Permissions::from_mode(current | 0o700));
            }
            Ok(())
        }
        Ok(_) => {
            remove_path_if_exists(dest_abs)?;
            fs::create_dir(dest_abs)?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(dest_abs)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn apply_opaque_whiteout(target_root: &Path, resolved_dir_rel: &Path) -> Result<()> {
    let dir_abs = target_root.join(resolved_dir_rel);
    let Ok(entries) = fs::read_dir(&dir_abs) else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry?;
        remove_path_if_exists(&entry.path())?;
    }
    Ok(())
}

fn remove_path_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            // Ensure directories are writable before recursive removal.
            make_tree_writable(path);
            fs::remove_dir_all(path)
                .with_context(|| format!("failed removing directory {}", path.display()))?;
        }
        Ok(_) => {
            fs::remove_file(path).with_context(|| format!("failed removing {}", path.display()))?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn make_tree_writable(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(meta.mode() | 0o700));
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    make_tree_writable(&entry.path());
                }
            }
        }
    }
}

fn apply_ownership(path: &Path, uid: u32, gid: u32) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            eprintln!(
                "guest-sandbox-unpacker: warning: lchown failed for {}: {err}",
                path.display()
            );
        }
    }
}

fn apply_ownership_fd(fd: &OwnedFd, uid: u32, gid: u32) {
    let rc = unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            eprintln!("guest-sandbox-unpacker: warning: fchown failed: {err}");
        }
    }
}

fn apply_mode(path: &Path, mode: u32) -> Result<()> {
    let target_mode = mode & 0o7777;
    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(target_mode)) {
        // Non-root test runs may fail to set setuid/setgid on some filesystems.
        if err.raw_os_error() == Some(libc::EPERM) && target_mode > 0o777 {
            fs::set_permissions(path, fs::Permissions::from_mode(target_mode & 0o777))
                .with_context(|| format!("chmod {} failed", path.display()))?;
        } else {
            return Err(err).with_context(|| format!("chmod {} failed", path.display()));
        }
    }
    Ok(())
}

fn apply_mode_fd(fd: &OwnedFd, mode: u32) -> io::Result<()> {
    let target_mode = mode & 0o7777;
    #[allow(clippy::cast_possible_truncation)]
    let raw_mode = target_mode as libc::mode_t;
    if unsafe { libc::fchmod(fd.as_raw_fd(), raw_mode) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) && target_mode > 0o777 {
            #[allow(clippy::cast_possible_truncation)]
            let plain_mode = (target_mode & 0o777) as libc::mode_t;
            if unsafe { libc::fchmod(fd.as_raw_fd(), plain_mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            return Err(err);
        }
    }
    Ok(())
}

fn apply_mtime(path: &Path, unix_sec: i64) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    #[allow(clippy::cast_possible_truncation)]
    let times = [
        libc::timespec {
            tv_sec: unix_sec as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: unix_sec as _,
            tv_nsec: 0,
        },
    ];
    let _ = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
}

fn apply_mtime_fd(fd: &OwnedFd, unix_sec: i64) {
    #[allow(clippy::cast_possible_truncation)]
    let times = [
        libc::timespec {
            tv_sec: unix_sec as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: unix_sec as _,
            tv_nsec: 0,
        },
    ];
    let _ = unsafe { libc::futimens(fd.as_raw_fd(), times.as_ptr()) };
}

#[cfg(target_os = "linux")]
fn apply_xattrs(path: &Path, xattrs: &[(String, Vec<u8>)]) {
    if xattrs.is_empty() {
        return;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    for (name, value) in xattrs {
        let Ok(c_name) = CString::new(name.as_bytes()) else {
            continue;
        };
        let rc = unsafe {
            libc::lsetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast::<libc::c_void>(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EPERM)) {
                eprintln!(
                    "guest-sandbox-unpacker: warning: lsetxattr {} ({}): {err}",
                    sanitize_console_diagnostic(
                        &path.display().to_string(),
                        MAX_DIAGNOSTIC_FIELD_CHARS
                    ),
                    sanitize_console_diagnostic(name, MAX_DIAGNOSTIC_FIELD_CHARS),
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_xattrs(_path: &Path, _xattrs: &[(String, Vec<u8>)]) {}

#[cfg(target_os = "linux")]
fn apply_xattrs_fd(fd: &OwnedFd, xattrs: &[(String, Vec<u8>)]) {
    if xattrs.is_empty() {
        return;
    }
    for (name, value) in xattrs {
        let Ok(c_name) = CString::new(name.as_bytes()) else {
            continue;
        };
        let rc = unsafe {
            libc::fsetxattr(
                fd.as_raw_fd(),
                c_name.as_ptr(),
                value.as_ptr().cast::<libc::c_void>(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EPERM)) {
                eprintln!(
                    "guest-sandbox-unpacker: warning: fsetxattr ({}): {err}",
                    sanitize_console_diagnostic(name, MAX_DIAGNOSTIC_FIELD_CHARS),
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_xattrs_fd(_fd: &OwnedFd, _xattrs: &[(String, Vec<u8>)]) {}

fn create_fifo(path: &Path, mode: u32) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).context("invalid FIFO path")?;
    #[allow(clippy::cast_possible_truncation)]
    let raw_mode = mode as libc::mode_t;
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), raw_mode) };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("mkfifo({}) failed", path.display()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_device_node(
    path: &Path,
    is_block: bool,
    mode: u32,
    major: u32,
    minor: u32,
) -> Result<bool> {
    let c_path = CString::new(path.as_os_str().as_bytes()).context("invalid device path")?;
    let file_type = if is_block {
        libc::S_IFBLK
    } else {
        libc::S_IFCHR
    };
    let dev = libc::makedev(major, minor);
    let rc = unsafe { libc::mknod(c_path.as_ptr(), file_type | (mode & 0o777), dev) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            eprintln!(
                "guest-sandbox-unpacker: warning: skipping device node {} (EPERM)",
                sanitize_console_diagnostic(
                    &path.display().to_string(),
                    MAX_DIAGNOSTIC_FIELD_CHARS
                ),
            );
            return Ok(false);
        }
        return Err(err).with_context(|| format!("mknod({}) failed", path.display()));
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn create_device_node(
    _path: &Path,
    _is_block: bool,
    _mode: u32,
    _major: u32,
    _minor: u32,
) -> Result<bool> {
    Ok(false)
}

/// Write JSON metadata inside `target_root` without following ANY symlink on
/// parent or final components, and unlinking any existing non-directory entry
/// first so neither symlinks nor pre-existing hardlinks from an OCI layer can
/// redirect or alias the write.
fn write_json_inside_root<T: Serialize>(
    target_root: &Path,
    rel_path: &Path,
    value: &T,
) -> Result<()> {
    let clean_rel = sanitize_tar_rel_path(rel_path)?;
    let parent_rel = clean_rel.parent().unwrap_or_else(|| Path::new(""));
    let file_name = clean_rel
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("missing filename in {}", rel_path.display()))?;

    let parent_fd =
        open_or_create_dir_chain_no_follow(target_root, parent_rel).with_context(|| {
            format!(
                "refusing to write through unsafe parent for {}",
                clean_rel.display()
            )
        })?;

    let c_name = CString::new(file_name.as_bytes()).context("invalid metadata filename")?;
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            &raw mut stat_buf,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 {
        if (stat_buf.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            bail!("refusing to overwrite directory at {}", clean_rel.display());
        }
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!("failed unlinking existing entry {}", clean_rel.display())
            });
        }
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(err).with_context(|| format!("fstatat({}) failed", clean_rel.display()));
        }
    }

    let raw_fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644_u32,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed creating {}", clean_rel.display()));
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut file = File::from(owned_fd);
    let payload = serde_json::to_vec_pretty(value)?;
    file.write_all(&payload)
        .with_context(|| format!("failed writing {}", clean_rel.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    Ok(())
}

/// Walk `parent_rel` strictly inside `target_root`, creating missing real
/// directories via `mkdirat` and opening each step with `O_DIRECTORY | O_NOFOLLOW`
/// so a symlink planted at any ancestor fails closed.
fn open_or_create_dir_chain_no_follow(target_root: &Path, parent_rel: &Path) -> Result<OwnedFd> {
    let c_root =
        CString::new(target_root.as_os_str().as_bytes()).context("invalid target_root path")?;
    let root_raw = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed opening target root {}", target_root.display()));
    }
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for comp in parent_rel.components() {
        let Component::Normal(seg) = comp else {
            bail!("unsafe parent component in {}", parent_rel.display());
        };
        let c_seg = CString::new(seg.as_bytes()).context("invalid directory segment")?;
        let mut next_raw = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                if unsafe { libc::mkdirat(cur.as_raw_fd(), c_seg.as_ptr(), 0o755) } != 0 {
                    let mk_err = io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(mk_err).with_context(|| {
                            format!("mkdirat({:?}) failed", seg.to_string_lossy())
                        });
                    }
                }
                next_raw = unsafe {
                    libc::openat(
                        cur.as_raw_fd(),
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
            } else {
                return Err(err).with_context(|| {
                    format!(
                        "parent component {:?} is not a real directory (symlink or non-dir rejected)",
                        seg.to_string_lossy()
                    )
                });
            }
        }
        if next_raw < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("openat({:?}) failed", seg.to_string_lossy()));
        }
        cur = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_bytes_with<F: FnOnce(&mut tar::Builder<Vec<u8>>)>(build: F) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        build(&mut builder);
        builder.into_inner().unwrap()
    }

    fn append_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn append_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(mode);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder.append_data(&mut header, path, io::empty()).unwrap();
    }

    fn append_symlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_mtime(1_700_000_000);
        builder.append_link(&mut header, path, target).unwrap();
    }

    fn append_hardlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_mtime(1_700_000_000);
        builder.append_link(&mut header, path, target).unwrap();
    }

    #[test]
    fn unpacks_layered_oci_whiteouts_hardlinks_usrmerge_and_xattrs() {
        let target = tempfile::tempdir().unwrap();
        let layers_dir = tempfile::tempdir().unwrap();

        // Layer 0: base files, usrmerge symlink, directory to become opaque, file to delete,
        // hardlink, FIFO, and PAX SCHILY.xattr.
        let base_tar = tar_bytes_with(|b| {
            append_dir(b, "usr/bin", 0o755);
            append_symlink(b, "bin", "usr/bin");
            append_dir(b, "etc/conf.d", 0o755);
            append_file(b, "etc/conf.d/old1.conf", b"old1", 0o644);
            append_file(b, "etc/conf.d/old2.conf", b"old2", 0o644);
            append_file(b, "etc/delete-me.txt", b"bye", 0o644);
            append_file(b, "usr/bin/tool", b"v1", 0o755);
            append_hardlink(b, "usr/bin/tool-hardlink", "usr/bin/tool");

            // PAX extended header carrying SCHILY.xattr.user.test
            b.append_pax_extensions([("SCHILY.xattr.user.test", b"xattr-val".as_slice())])
                .unwrap();
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_size(4);
            pax_hdr.set_mode(0o755);
            pax_hdr.set_mtime(1_700_000_123);
            pax_hdr.set_cksum();
            b.append_data(&mut pax_hdr, "usr/bin/ping", &b"ping"[..])
                .unwrap();

            let mut fifo_hdr = tar::Header::new_gnu();
            fifo_hdr.set_entry_type(tar::EntryType::Fifo);
            fifo_hdr.set_size(0);
            fifo_hdr.set_mode(0o644);
            fifo_hdr.set_cksum();
            b.append_data(&mut fifo_hdr, "run/pipe", io::empty())
                .unwrap();
        });

        // Compress layer0 as gzip without extension (verifies magic detection).
        let base_tar_path = layers_dir.path().join("sha256-base");
        {
            let mut enc = flate2::write::GzEncoder::new(
                File::create(&base_tar_path).unwrap(),
                flate2::Compression::default(),
            );
            enc.write_all(&base_tar).unwrap();
            enc.finish().unwrap();
        }

        // Layer 1: whiteout delete-me.txt, opaque whiteout on etc/conf.d + new file,
        // write through usrmerge bin/ symlink, and overwrite tool without mutating hardlink.
        let top_tar = tar_bytes_with(|b| {
            append_file(b, "etc/.wh.delete-me.txt", b"", 0o644);
            append_file(b, "etc/conf.d/.wh..wh..opq", b"", 0o644);
            append_file(b, "etc/conf.d/new.conf", b"new", 0o644);
            append_file(b, "bin/through-usrmerge", b"ok", 0o755);
            append_file(b, "usr/bin/tool", b"v2", 0o755);
        });

        // Compress layer1 as zstd.
        let top_tar_path = layers_dir.path().join("01-top.tar.zst");
        {
            let mut enc =
                zstd::stream::write::Encoder::new(File::create(&top_tar_path).unwrap(), 1).unwrap();
            enc.write_all(&top_tar).unwrap();
            enc.finish().unwrap();
        }

        let plan_json = r#"{
            "schema_version": 1,
            "label": "test-rootfs",
            "layers": [
                "sha256-base",
                { "path": "01-top.tar.zst", "compression": "zstd" }
            ],
            "oci_config": {
                "user": "1000:1000",
                "working_dir": "/app",
                "env": ["APP=1"]
            }
        }"#;
        let plan = parse_unpack_plan(plan_json).unwrap();
        let res = apply_plan_to_dir(&plan, layers_dir.path(), target.path()).unwrap();
        assert_eq!(res.status, "ok");
        assert_eq!(res.layers_applied, 2);
        assert!(res.entries_extracted >= 10);
        assert_eq!(res.xattrs_seen, 1);

        // Verify whiteouts.
        assert!(!target.path().join("etc/delete-me.txt").exists());
        assert!(!target.path().join("etc/conf.d/old1.conf").exists());
        assert!(!target.path().join("etc/conf.d/old2.conf").exists());
        assert_eq!(
            fs::read(target.path().join("etc/conf.d/new.conf")).unwrap(),
            b"new"
        );
        // Whiteout markers themselves must not be materialized.
        assert!(!target.path().join("etc/.wh.delete-me.txt").exists());
        assert!(!target.path().join("etc/conf.d/.wh..wh..opq").exists());

        // Verify usrmerge resolution landed inside target_root/usr/bin.
        assert_eq!(
            fs::read(target.path().join("usr/bin/through-usrmerge")).unwrap(),
            b"ok"
        );
        // Verify hardlink was preserved as v1 while overwritten file became v2.
        assert_eq!(fs::read(target.path().join("usr/bin/tool")).unwrap(), b"v2");
        assert_eq!(
            fs::read(target.path().join("usr/bin/tool-hardlink")).unwrap(),
            b"v1"
        );
        // Verify FIFO exists.
        assert!(fs::symlink_metadata(target.path().join("run/pipe")).is_ok());

        // Verify OCI config & unpack result markers were written.
        let saved_oci: OciRuntimeConfig = serde_json::from_str(
            &fs::read_to_string(target.path().join(TARGET_OCI_CONFIG_REL_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(saved_oci.working_dir.as_deref(), Some("/app"));
        assert!(target
            .path()
            .join("etc/guest-sandbox/unpack-result.json")
            .is_file());
    }

    #[test]
    fn opaque_whiteout_applies_to_lower_layer_even_when_listed_after_upper_entries() {
        let target = tempfile::tempdir().unwrap();

        let lower = tar_bytes_with(|b| {
            append_dir(b, "d/sub", 0o755);
            append_file(b, "d/sub/old", b"old-content", 0o644);
            append_file(b, "d/other", b"other-content", 0o644);
        });
        extract_oci_tar_layer_bytes(&lower, target.path()).unwrap();

        // Upper layer lists `d/sub/new` BEFORE `d/.wh..wh..opq`.
        let upper = tar_bytes_with(|b| {
            append_dir(b, "d/sub", 0o755);
            append_file(b, "d/sub/new", b"new-content", 0o644);
            append_file(b, "d/.wh..wh..opq", b"", 0o644);
        });
        extract_oci_tar_layer_bytes(&upper, target.path()).unwrap();

        assert!(!target.path().join("d/sub/old").exists());
        assert!(!target.path().join("d/other").exists());
        assert_eq!(
            fs::read(target.path().join("d/sub/new")).unwrap(),
            b"new-content"
        );
    }

    #[test]
    fn file_whiteout_applies_to_lower_layer_even_when_listed_after_upper_entries() {
        let target = tempfile::tempdir().unwrap();

        let lower = tar_bytes_with(|b| {
            append_dir(b, "d/sub", 0o755);
            append_file(b, "d/sub/old", b"old-content", 0o644);
        });
        extract_oci_tar_layer_bytes(&lower, target.path()).unwrap();

        // Upper layer lists `d/sub/new` BEFORE `.wh.d`.
        let upper = tar_bytes_with(|b| {
            append_dir(b, "d/sub", 0o755);
            append_file(b, "d/sub/new", b"new-content", 0o644);
            append_file(b, ".wh.d", b"", 0o644);
        });
        extract_oci_tar_layer_bytes(&upper, target.path()).unwrap();

        assert!(!target.path().join("d/sub/old").exists());
        assert_eq!(
            fs::read(target.path().join("d/sub/new")).unwrap(),
            b"new-content"
        );
    }

    #[test]
    fn deferred_dir_metadata_cannot_escape_when_ancestor_is_replaced_by_symlink() {
        let target = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_sentinel = outside.path().join("mke2fs");
        fs::create_dir(&outside_sentinel).unwrap();
        fs::set_permissions(&outside_sentinel, fs::Permissions::from_mode(0o700)).unwrap();

        // Layer creates dir `a/mke2fs` with mode 0o777, then replaces `a` with
        // a symlink pointing to `outside`. Deferred metadata for `a/mke2fs`
        // must be invalidated and never follow `a` outside `target_root`.
        let evil_tar = tar_bytes_with(|b| {
            append_dir(b, "a", 0o755);
            append_dir(b, "a/mke2fs", 0o777);
            append_symlink(b, "a", outside.path().to_str().unwrap());
        });
        extract_oci_tar_layer_bytes(&evil_tar, target.path()).unwrap();

        let outside_mode = fs::symlink_metadata(&outside_sentinel).unwrap().mode() & 0o777;
        assert_eq!(
            outside_mode, 0o700,
            "deferred directory metadata must not escape through replaced symlink ancestor"
        );
    }

    #[test]
    fn metadata_json_writes_cannot_be_redirected_via_symlink_or_hardlink() {
        let target = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let layers_dir = tempfile::tempdir().unwrap();

        let outside_file = outside.path().join("secret.txt");
        fs::write(&outside_file, b"untouched").unwrap();

        // Layer plants:
        // 1) a symlink at etc/guest-sandbox/oci-config.json -> outside_file
        // 2) a hardlink at etc/guest-sandbox/unpack-result.json -> keep.txt
        let layer_bytes = tar_bytes_with(|b| {
            append_dir(b, "etc/guest-sandbox", 0o755);
            append_file(b, "keep.txt", b"original-keep", 0o644);
            append_symlink(
                b,
                "etc/guest-sandbox/oci-config.json",
                outside_file.to_str().unwrap(),
            );
            append_hardlink(b, "etc/guest-sandbox/unpack-result.json", "keep.txt");
        });
        let layer_path = layers_dir.path().join("layer.tar");
        fs::write(&layer_path, &layer_bytes).unwrap();

        let plan = parse_unpack_plan(
            r#"{
                "schema_version": 1,
                "layers": ["layer.tar"],
                "oci_config": { "working_dir": "/safe" }
            }"#,
        )
        .unwrap();
        apply_plan_to_dir(&plan, layers_dir.path(), target.path()).unwrap();

        // Outside file must remain untouched and oci-config.json must now be a real file.
        assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");
        let oci_meta =
            fs::symlink_metadata(target.path().join(TARGET_OCI_CONFIG_REL_PATH)).unwrap();
        assert!(oci_meta.file_type().is_file());
        assert!(!oci_meta.file_type().is_symlink());

        // Hardlink alias `keep.txt` must remain untouched because unpack-result.json was unlinked first.
        assert_eq!(
            fs::read(target.path().join("keep.txt")).unwrap(),
            b"original-keep"
        );

        // Symlinked ancestor directory (`etc/guest-sandbox -> outside`) must fail closed.
        let target2 = tempfile::tempdir().unwrap();
        let evil_parent_layer = tar_bytes_with(|b| {
            append_dir(b, "etc", 0o755);
            append_symlink(b, "etc/guest-sandbox", outside.path().to_str().unwrap());
        });
        let evil_path = layers_dir.path().join("evil-parent.tar");
        fs::write(&evil_path, &evil_parent_layer).unwrap();
        let evil_plan = parse_unpack_plan(
            r#"{
                "schema_version": 1,
                "layers": ["evil-parent.tar"],
                "oci_config": { "working_dir": "/evil" }
            }"#,
        )
        .unwrap();
        assert!(apply_plan_to_dir(&evil_plan, layers_dir.path(), target2.path()).is_err());
        assert!(!outside.path().join("oci-config.json").exists());
    }

    #[test]
    fn rejects_symlink_escaping_target_root() {
        let target = tempfile::tempdir().unwrap();
        let tar_bytes = tar_bytes_with(|b| {
            append_symlink(b, "escape", "../../../tmp");
            append_file(b, "escape/pwned", b"nope", 0o644);
        });
        let err = extract_oci_tar_layer_bytes(&tar_bytes, target.path()).unwrap_err();
        assert!(
            err.to_string().contains("escapes target root"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn rejects_parent_traversal_in_tar_path_and_plan() {
        assert!(sanitize_tar_rel_path(Path::new("../etc/passwd")).is_err());
        assert!(sanitize_tar_rel_path(Path::new("a/../../b")).is_err());
        assert_eq!(
            sanitize_tar_rel_path(Path::new("/usr/./bin/node")).unwrap(),
            PathBuf::from("usr/bin/node")
        );
        assert!(
            parse_unpack_plan(r#"{"schema_version": 1, "layers": ["../escape.tar"]}"#).is_err()
        );
    }

    #[test]
    fn encodes_vsock_unpack_rpc_requests_as_newline_json() {
        let get_plan = encode_vsock_unpack_request(&VsockUnpackRequest::GetPlan).unwrap();
        assert_eq!(
            get_plan,
            br#"{"op":"get_plan"}"#.iter().copied().chain([b'\n']).collect::<Vec<_>>()
        );

        let read_layer =
            encode_vsock_unpack_request(&VsockUnpackRequest::ReadLayer { index: 3 }).unwrap();
        assert_eq!(
            String::from_utf8(read_layer).unwrap(),
            "{\"op\":\"read_layer\",\"index\":3}\n"
        );

        let result = UnpackResult {
            schema_version: 1,
            status: "ok".to_string(),
            layers_applied: 2,
            entries_extracted: 42,
            xattrs_seen: 1,
            error: None,
        };
        let report =
            encode_vsock_unpack_request(&VsockUnpackRequest::ReportResult { result: &result })
                .unwrap();
        let report_str = String::from_utf8(report).unwrap();
        assert!(report_str.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(report_str.trim()).unwrap();
        assert_eq!(parsed["op"], "report_result");
        assert_eq!(parsed["result"]["status"], "ok");
        assert_eq!(parsed["result"]["layers_applied"], 2);
        assert_eq!(parsed["result"]["entries_extracted"], 42);
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap();
        out
    }

    fn zstd_bytes(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = zstd::stream::write::Encoder::new(&mut out, 1).unwrap();
        enc.write_all(raw).unwrap();
        enc.finish().unwrap();
        out
    }

    #[test]
    fn detects_compression_from_magic_and_extension_with_chunked_peek() {
        struct OneByteReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }

        // Magic detection takes precedence in Auto mode; explicit overrides Auto.
        assert_eq!(
            detect_compression_from_magic(
                &[0x1f, 0x8b, 0x08, 0x00],
                Path::new("blob"),
                LayerCompression::Auto
            ),
            LayerCompression::Gzip
        );
        assert_eq!(
            detect_compression_from_magic(
                &[0x28, 0xb5, 0x2f, 0xfd],
                Path::new("blob"),
                LayerCompression::Auto
            ),
            LayerCompression::Zstd
        );
        assert_eq!(
            detect_compression_from_magic(
                b"ustar",
                Path::new("layer.tar.gz"),
                LayerCompression::Auto
            ),
            LayerCompression::Gzip
        );
        assert_eq!(
            detect_compression_from_magic(
                b"ustar",
                Path::new("layer.tar.zst"),
                LayerCompression::Auto
            ),
            LayerCompression::Zstd
        );
        assert_eq!(
            detect_compression_from_magic(b"ustar", Path::new("layer.tar"), LayerCompression::Auto),
            LayerCompression::None
        );
        assert_eq!(
            detect_compression_from_magic(&[0x1f, 0x8b], Path::new("blob"), LayerCompression::None),
            LayerCompression::None
        );

        let mut short = OneByteReader {
            data: b"hi",
            pos: 0,
        };
        let (magic, filled) = peek_magic_prefix(&mut short).unwrap();
        assert_eq!(filled, 2);
        assert_eq!(&magic[..filled], b"hi");

        let raw_tar = tar_bytes_with(|b| append_file(b, "hello.txt", b"world", 0o644));
        let gz_bytes = gzip_bytes(&raw_tar);
        let zst_bytes = zstd_bytes(&raw_tar);

        for (blob, name, mode) in [
            (raw_tar.as_slice(), "layer-raw", LayerCompression::Auto),
            (
                gz_bytes.as_slice(),
                "layer-gz-no-ext",
                LayerCompression::Auto,
            ),
            (
                zst_bytes.as_slice(),
                "layer-zst-no-ext",
                LayerCompression::Auto,
            ),
            (gz_bytes.as_slice(), "explicit.bin", LayerCompression::Gzip),
            (zst_bytes.as_slice(), "explicit.bin", LayerCompression::Zstd),
            (raw_tar.as_slice(), "explicit.bin", LayerCompression::None),
        ] {
            let target = tempfile::tempdir().unwrap();
            let reader = OneByteReader { data: blob, pos: 0 };
            let mut budget = UnpackBudget::default();
            run_with_stream_layer_reader(reader, Path::new(name), mode, |r| {
                extract_layer_entries(r, target.path(), &mut budget)
            })
            .unwrap();
            assert_eq!(
                fs::read(target.path().join("hello.txt")).unwrap(),
                b"world",
                "failed decoding {name} ({mode:?})"
            );
        }
    }

    #[test]
    fn vsock_plan_fetch_validates_identically_to_file_plan() {
        use std::os::unix::net::UnixStream;

        // 1. Valid single-line JSON without host closing write half immediately.
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let server_thread = std::thread::spawn(move || {
            let mut line = String::new();
            let mut reader = BufReader::new(&server);
            std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
            assert_eq!(line, "{\"op\":\"get_plan\"}\n");
            server
                .write_all(
                    b"{\"schema_version\":1,\"label\":\"fc-test\",\"layers\":[\"00-base.tar.gz\"]}\n",
                )
                .unwrap();
            server.flush().unwrap();
            // Hold `server` open briefly to prove client doesn't block waiting for EOF.
            std::thread::sleep(std::time::Duration::from_millis(50));
        });
        let plan = fetch_unpack_plan_from_stream(&mut client).unwrap();
        assert_eq!(plan.schema_version, 1);
        assert_eq!(plan.label.as_deref(), Some("fc-test"));
        assert_eq!(plan.layers.len(), 1);
        server_thread.join().unwrap();

        // 2. Invalid plans must be rejected identically to parse_unpack_plan.
        for bad_json in [
            r#"{"schema_version":2,"layers":["a.tar"]}"#,
            r#"{"schema_version":1,"label":"bad label!","layers":["a.tar"]}"#,
            r#"{"schema_version":1,"layers":["../escape.tar"]}"#,
            r#"{"schema_version":1,"layers":["/abs/layer.tar"]}"#,
            r#"{"schema_version":1,"layers":["a.tar"],"result_path":"/"}"#,
            "",
        ] {
            let (mut c, mut s) = UnixStream::pair().unwrap();
            let payload = bad_json.as_bytes().to_vec();
            let t = std::thread::spawn(move || {
                let mut line = String::new();
                let mut reader = BufReader::new(&s);
                let _ = std::io::BufRead::read_line(&mut reader, &mut line);
                let _ = s.write_all(&payload);
                let _ = s.shutdown(std::net::Shutdown::Write);
            });
            assert!(
                fetch_unpack_plan_from_stream(&mut c).is_err(),
                "expected error for bad plan {bad_json:?}"
            );
            t.join().unwrap();
        }
    }

    #[test]
    fn vsock_two_pass_streaming_unpack_and_result_reporting_end_to_end() {
        use std::{
            io::BufRead,
            os::unix::net::{UnixListener, UnixStream},
            sync::{Arc, Mutex},
        };

        let layer0_gz = gzip_bytes(&tar_bytes_with(|b| {
            append_dir(b, "etc/d", 0o755);
            append_file(b, "etc/d/old.txt", b"old", 0o644);
            append_file(b, "etc/remove.txt", b"bye", 0o644);
        }));
        let layer1_zst = zstd_bytes(&tar_bytes_with(|b| {
            append_dir(b, "etc/d", 0o755);
            append_file(b, "etc/d/new.txt", b"new", 0o644);
            append_file(b, "etc/d/.wh..wh..opq", b"", 0o644);
            append_file(b, "etc/.wh.remove.txt", b"", 0o644);
        }));
        let layer2_tar = tar_bytes_with(|b| append_file(b, "etc/final.txt", b"done", 0o644));

        let layers = Arc::new(vec![layer0_gz, layer1_zst, layer2_tar]);
        let pass_counts = Arc::new(Mutex::new(vec![0_usize; 3]));
        let reported = Arc::new(Mutex::new(None::<UnpackResult>));

        let sock_dir = tempfile::tempdir().unwrap();
        let sock_path = sock_dir.path().join("unpack.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv_layers = Arc::clone(&layers);
        let srv_counts = Arc::clone(&pass_counts);
        let srv_reported = Arc::clone(&reported);
        let server = std::thread::spawn(move || {
            for _ in 0..8 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                match req["op"].as_str().unwrap() {
                    "get_plan" => {
                        let plan_json = concat!(
                            r#"{"schema_version":1,"label":"vsock-test","layers":["sha256-layer0",{"path":"sha256-layer1","compression":"auto"},{"path":"02-final.tar","compression":"none"}],"oci_config":{"working_dir":"/workspace"}}"#,
                            "\n"
                        );
                        stream.write_all(plan_json.as_bytes()).unwrap();
                    }
                    "read_layer" => {
                        let idx = usize::try_from(req["index"].as_u64().unwrap()).unwrap();
                        srv_counts.lock().unwrap()[idx] += 1;
                        stream.write_all(&srv_layers[idx]).unwrap();
                    }
                    "report_result" => {
                        let res: UnpackResult =
                            serde_json::from_value(req["result"].clone()).unwrap();
                        *srv_reported.lock().unwrap() = Some(res);
                        stream.write_all(b"{\"ok\":true}\n").unwrap();
                    }
                    other => panic!("unexpected op {other:?}"),
                }
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let target = tempfile::tempdir().unwrap();
        let mut plan_conn = UnixStream::connect(&sock_path).unwrap();
        let plan = fetch_unpack_plan_from_stream(&mut plan_conn).unwrap();
        drop(plan_conn);

        let result = apply_plan_with_stream_opener(&plan, target.path(), |index| {
            let mut conn = UnixStream::connect(&sock_path)?;
            send_read_layer_request(&mut conn, index)?;
            Ok(conn)
        })
        .unwrap();

        let mut report_conn = UnixStream::connect(&sock_path).unwrap();
        send_report_result_on_stream(&mut report_conn, &result).unwrap();
        drop(report_conn);

        server.join().unwrap();

        assert_eq!(*pass_counts.lock().unwrap(), vec![2, 2, 2]);
        assert_eq!(reported.lock().unwrap().as_ref(), Some(&result));
        assert_eq!(result.status, "ok");
        assert_eq!(result.layers_applied, 3);
        assert!(!target.path().join("etc/d/old.txt").exists());
        assert!(!target.path().join("etc/remove.txt").exists());
        assert_eq!(
            fs::read(target.path().join("etc/d/new.txt")).unwrap(),
            b"new"
        );
        assert_eq!(
            fs::read(target.path().join("etc/final.txt")).unwrap(),
            b"done"
        );
        assert!(target.path().join(TARGET_OCI_CONFIG_REL_PATH).is_file());
        assert!(target
            .path()
            .join("etc/guest-sandbox/unpack-result.json")
            .is_file());
    }

    #[test]
    fn bounded_decoded_reader_and_diagnostics_enforce_limits() {
        let data = vec![b'a'; 1024];
        let mut reader = BoundedDecodedReader::new(io::Cursor::new(&data), 512);
        let mut out = Vec::new();
        let err = reader.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let exact = vec![b'b'; 512];
        let mut exact_reader = BoundedDecodedReader::new(io::Cursor::new(&exact), 512);
        let mut out2 = Vec::new();
        assert_eq!(exact_reader.read_to_end(&mut out2).unwrap(), 512);

        let injected = "bad\nGUEST_SANDBOX_UNPACK_RESULT={\"status\":\"ok\"}\r\x1b[31m";
        let sanitized = sanitize_console_diagnostic(injected, 32);
        assert!(!sanitized.contains('\n'), "{sanitized:?}");
        assert!(!sanitized.contains('\r'), "{sanitized:?}");
        assert!(!sanitized.contains('\x1b'), "{sanitized:?}");
        assert!(sanitized.ends_with("..."), "{sanitized:?}");
    }

    #[test]
    fn unpack_budget_rejects_excessive_entries_and_file_bytes() {
        let mut budget = UnpackBudget {
            max_entries: 2,
            max_file_bytes: 16,
            entries_seen: 0,
            file_bytes_written: 0,
        };
        budget.record_entry().unwrap();
        budget.record_entry().unwrap();
        assert!(budget.record_entry().is_err());

        budget.record_file_bytes(10).unwrap();
        budget.record_file_bytes(6).unwrap();
        assert!(budget.record_file_bytes(1).is_err());
    }
}
