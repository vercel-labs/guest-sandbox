//! Linux KVM Firecracker provider configuration, RFC 0011/0013 cache layout
//! helpers, ext4 validation, and host readiness diagnostics (`/dev/kvm` and
//! `FICLONE` reflink probing).

use local_sandbox_core::{
    runtime::RuntimeConfig, SandboxArchitecture, SandboxError, SandboxResult,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

const DEFAULT_RUNTIME: &str = "default";
const NODE24_RUNTIME: &str = "node24";

/// Environment variable selecting the Linux Firecracker VMM binary.
pub const ENV_VMM_BINARY: &str = "LOCAL_SANDBOX_VMM_BINARY";
/// Environment variable selecting the guest Linux kernel (`vmlinux-<arch>`).
pub const ENV_KERNEL: &str = "LOCAL_SANDBOX_KERNEL";
/// Environment variable selecting the guest initramfs (`initrd-<arch>.cpio.gz`).
pub const ENV_INITRD: &str = "LOCAL_SANDBOX_INITRD";
/// Environment variable selecting the base pure-OCI ext4 disk image.
pub const ENV_BASE_IMAGE: &str = "LOCAL_SANDBOX_BASE_IMAGE";
/// Environment variable overriding the per-sandbox runtime state directory.
pub const ENV_ROOT_DIR: &str = "LOCAL_SANDBOX_ROOT_DIR";
/// Host loopback address for daemon-owned services exposed through the
/// network stack's explicit port allow-list.
pub const HOST_SERVICE_BIND_IP: &str = "127.0.0.1";

/// Default Firecracker binary filename under `~/.cache/local-sandbox/runtime/`.
pub const DEFAULT_VMM_BINARY_FILENAME: &str = "firecracker";
/// Default pure-OCI ext4 base image filename under `~/.cache/local-sandbox/images/`.
pub const DEFAULT_BASE_IMAGE_FILENAME: &str = "default.ext4";
/// Canonical Linux KVM character device path.
pub const DEFAULT_KVM_DEVICE_PATH: &str = "/dev/kvm";

const EXT4_PROBE_LEN: usize = 2048;
const EXT4_MAGIC_OFFSET: usize = 0x438;
const EXT4_MAGIC_LE: [u8; 2] = [0x53, 0xEF];
const MBR_SIGNATURE_OFFSET: usize = 0x1FE;
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const GPT_HEADER_OFFSET: usize = 0x200;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";

/// Return the native guest [`SandboxArchitecture`] matching the host CPU.
#[must_use]
pub const fn host_native_architecture() -> SandboxArchitecture {
    #[cfg(target_arch = "aarch64")]
    {
        SandboxArchitecture::Arm64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        SandboxArchitecture::X86_64
    }
}

/// Default guest Linux kernel filename for `architecture`.
#[must_use]
pub const fn default_kernel_filename_for_arch(architecture: SandboxArchitecture) -> &'static str {
    match architecture {
        SandboxArchitecture::Arm64 => "vmlinux-arm64",
        SandboxArchitecture::X86_64 => "vmlinux-x86_64",
    }
}

/// Default guest initramfs filename for `architecture`.
#[must_use]
pub const fn default_initrd_filename_for_arch(architecture: SandboxArchitecture) -> &'static str {
    match architecture {
        SandboxArchitecture::Arm64 => "initrd-arm64.cpio.gz",
        SandboxArchitecture::X86_64 => "initrd-x86_64.cpio.gz",
    }
}

/// Default guest Linux kernel filename for the current host CPU architecture.
#[must_use]
pub const fn default_kernel_filename() -> &'static str {
    default_kernel_filename_for_arch(host_native_architecture())
}

/// Default guest initramfs filename for the current host CPU architecture.
#[must_use]
pub const fn default_initrd_filename() -> &'static str {
    default_initrd_filename_for_arch(host_native_architecture())
}

/// Configuration for the rootless Linux KVM Firecracker provider.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxConfig {
    /// Directory used for per-sandbox disk state and snapshots.
    pub root_dir: PathBuf,
    /// Apply deny-all before attaching a guest to its network backend.
    pub initial_deny_all: bool,
    /// Install per-instance broker trust before guest admission and bound grants to its lifetime.
    pub credential_broker: bool,
    /// Enforce command execution deadlines in a version-2+ guest agent.
    pub command_deadlines: bool,
    /// Architectures this provider accepts (native host architecture only on Linux).
    pub supported_architectures: Vec<SandboxArchitecture>,
    /// Runtime profile names this provider accepts.
    pub supported_runtimes: Vec<String>,
    /// Runtime profile used when a create request omits `runtime`.
    pub default_runtime: String,
    /// Host used when constructing local route URLs.
    pub route_host: String,
    /// Path to the Firecracker static VMM binary (`firecracker`).
    pub vmm_binary: PathBuf,
    /// Path to the uncompressed guest Linux kernel image (`vmlinux-<arch>`).
    pub kernel_path: PathBuf,
    /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`).
    pub initrd_path: PathBuf,
    /// Base pure-OCI ext4 disk image cloned per VM.
    pub base_image_path: PathBuf,
    /// Directory storing cached OCI ext4 rootfs images and tag index.
    pub images_dir: PathBuf,
    /// Disable network pulls when resolving OCI images (cache-only).
    pub offline: bool,
    /// Daemon-owned host TCP ports retained under restrictive policy.
    pub host_service_tcp_ports: Vec<u16>,
}

impl LinuxConfig {
    /// Translate this Linux Firecracker configuration into the backend-agnostic [`RuntimeConfig`].
    #[must_use]
    pub fn to_runtime_config(&self) -> RuntimeConfig {
        let base_image_architecture = self
            .supported_architectures
            .first()
            .copied()
            .unwrap_or_else(host_native_architecture);
        RuntimeConfig {
            provider_name: "kvm-firecracker".to_string(),
            root_dir: self.root_dir.clone(),
            default_root_dir: default_sandboxes_dir(),
            initial_deny_all: self.initial_deny_all,
            credential_broker: self.credential_broker,
            command_deadlines: self.command_deadlines,
            supported_architectures: self.supported_architectures.clone(),
            supported_runtimes: self.supported_runtimes.clone(),
            default_runtime: self.default_runtime.clone(),
            route_host: self.route_host.clone(),
            base_image_path: self.base_image_path.clone(),
            base_image_architecture,
            process_persistence: true,
            supports_service_registration: true,
            network_backend_name: "smoltcp".to_string(),
        }
    }
}

impl Default for LinuxConfig {
    fn default() -> Self {
        Self {
            root_dir: configured_root_dir(),
            initial_deny_all: false,
            credential_broker: false,
            command_deadlines: false,
            supported_architectures: vec![host_native_architecture()],
            supported_runtimes: vec![DEFAULT_RUNTIME.to_string(), NODE24_RUNTIME.to_string()],
            default_runtime: DEFAULT_RUNTIME.to_string(),
            route_host: "127.0.0.1".to_string(),
            vmm_binary: configured_vmm_binary_path(),
            kernel_path: configured_kernel_path(),
            initrd_path: configured_initrd_path(),
            base_image_path: configured_base_image_path(),
            images_dir: default_images_dir(),
            offline: false,
            host_service_tcp_ports: Vec::new(),
        }
    }
}

/// Root cache directory under `$HOME/.cache/local-sandbox`.
#[must_use]
pub fn default_cache_root_dir() -> PathBuf {
    match env::var_os("HOME").filter(|home| !home.is_empty()) {
        Some(home) => PathBuf::from(home).join(".cache/local-sandbox"),
        None => PathBuf::from(".cache/local-sandbox"),
    }
}

/// Directory storing digest-pinned VM runtime artifacts (`vmlinux-<arch>`,
/// `initrd-<arch>.cpio.gz`, `firecracker`).
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    default_cache_root_dir().join("runtime")
}

/// Directory storing digest-keyed pure OCI ext4 base images.
#[must_use]
pub fn default_images_dir() -> PathBuf {
    default_cache_root_dir().join("images")
}

/// Directory storing per-sandbox cloned disks, metadata, and snapshots.
#[must_use]
pub fn default_sandboxes_dir() -> PathBuf {
    default_cache_root_dir().join("sandboxes")
}

/// Default Firecracker binary path inside [`default_runtime_dir`].
#[must_use]
pub fn default_vmm_binary_path() -> PathBuf {
    default_runtime_dir().join(DEFAULT_VMM_BINARY_FILENAME)
}

/// Default guest Linux kernel path inside [`default_runtime_dir`].
#[must_use]
pub fn default_kernel_path() -> PathBuf {
    default_runtime_dir().join(default_kernel_filename())
}

/// Default guest initramfs path inside [`default_runtime_dir`].
#[must_use]
pub fn default_initrd_path() -> PathBuf {
    default_runtime_dir().join(default_initrd_filename())
}

/// Default pure-OCI ext4 base image path inside [`default_images_dir`].
#[must_use]
pub fn default_base_image_path() -> PathBuf {
    default_images_dir().join(DEFAULT_BASE_IMAGE_FILENAME)
}

fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn configured_root_dir() -> PathBuf {
    nonempty_env_path(ENV_ROOT_DIR).unwrap_or_else(default_sandboxes_dir)
}

fn configured_vmm_binary_path() -> PathBuf {
    nonempty_env_path(ENV_VMM_BINARY).unwrap_or_else(default_vmm_binary_path)
}

fn configured_kernel_path() -> PathBuf {
    nonempty_env_path(ENV_KERNEL).unwrap_or_else(default_kernel_path)
}

fn configured_initrd_path() -> PathBuf {
    nonempty_env_path(ENV_INITRD).unwrap_or_else(default_initrd_path)
}

fn configured_base_image_path() -> PathBuf {
    nonempty_env_path(ENV_BASE_IMAGE).unwrap_or_else(default_base_image_path)
}

/// Validate that `path` is a raw ext4 filesystem image (not a GPT/MBR partitioned
/// disk image or corrupt file).
///
/// Inspects the first 2 KiB for the ext2/3/4 superblock magic (`0xEF53` LE at
/// offset `0x438`).
pub fn validate_ext4_disk_image(path: &Path) -> SandboxResult<()> {
    let mut file = File::open(path).map_err(|error| {
        SandboxError::invalid_request(format!(
            "cannot open disk image {}: {error}",
            path.display()
        ))
    })?;
    let mut header = [0_u8; EXT4_PROBE_LEN];
    let mut total_read = 0_usize;
    while total_read < header.len() {
        let count = file.read(&mut header[total_read..]).map_err(|error| {
            SandboxError::invalid_request(format!(
                "cannot read disk image header from {}: {error}",
                path.display()
            ))
        })?;
        if count == 0 {
            break;
        }
        total_read += count;
    }

    if total_read >= EXT4_MAGIC_OFFSET + EXT4_MAGIC_LE.len()
        && header[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2] == EXT4_MAGIC_LE
    {
        return Ok(());
    }

    let has_gpt = total_read >= GPT_HEADER_OFFSET + GPT_SIGNATURE.len()
        && &header[GPT_HEADER_OFFSET..GPT_HEADER_OFFSET + GPT_SIGNATURE.len()] == GPT_SIGNATURE;
    let has_mbr = total_read >= MBR_SIGNATURE_OFFSET + MBR_SIGNATURE.len()
        && header[MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2] == MBR_SIGNATURE;

    if has_gpt || has_mbr {
        let kind = if has_gpt {
            "GPT/UEFI partitioned"
        } else {
            "MBR partitioned"
        };
        return Err(SandboxError::invalid_request(format!(
            "disk image {} appears to be a {kind} image rather than a pure OCI ext4 filesystem. \
             Direct kernel boot mounts /dev/vda directly as ext4 without partitions or UEFI. \
             Build a pure ext4 rootfs image with `local-sandbox image unpack`.",
            path.display()
        )));
    }

    Err(SandboxError::invalid_request(format!(
        "disk image {} is not a valid ext4 filesystem (missing ext4 superblock magic 0xEF53 at \
         offset 0x438; read {total_read} bytes). Build one with `local-sandbox image unpack`.",
        path.display()
    )))
}

/// Readiness status of `/dev/kvm` on the host.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum KvmStatus {
    /// `/dev/kvm` exists and is readable and writable by the current user.
    Ready,
    /// `/dev/kvm` exists, but the current user lacks read/write access (typically missing `kvm` group).
    PermissionDenied {
        /// Human-readable explanation of the permission failure.
        detail: String,
        /// Actionable remediation commands and notes.
        remediation: Vec<String>,
    },
    /// `/dev/kvm` is absent (hardware or nested virtualization is disabled or KVM modules are not loaded).
    DeviceMissing {
        /// Human-readable explanation of why `/dev/kvm` was not found.
        detail: String,
        /// Actionable remediation steps (including `.wslconfig` guidance when applicable).
        remediation: Vec<String>,
    },
    /// KVM is unavailable on this host OS or probing failed with an unexpected error.
    Unavailable {
        /// Human-readable detail.
        detail: String,
        /// Actionable remediation hints, if any.
        remediation: Vec<String>,
    },
}

/// Informational copy-on-write reflink (`FICLONE`) status on the sandbox data directory.
///
/// Lack of `FICLONE` (for example on `ext4`) is informational rather than an error:
/// `clone_image` automatically falls back to `SEEK_DATA`/`SEEK_HOLE` sparse extent copying.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ReflinkStatus {
    /// The filesystem hosting `data_dir` supports instant copy-on-write `FICLONE` reflinks (e.g. btrfs, XFS).
    Supported,
    /// The filesystem does not support `FICLONE` (e.g. `ext4`); sparse extent copying will be used.
    UnsupportedFallback {
        /// Informational explanation.
        detail: String,
    },
    /// Reflink capability could not be probed (for example on a non-Linux OS or unwritable directory).
    Unavailable {
        /// Informational explanation.
        detail: String,
    },
}

/// Structured host readiness report for Linux KVM Firecracker sandboxes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LinuxDoctorReport {
    /// Operating system reported by `std::env::consts::OS`.
    pub os: String,
    /// Host CPU architecture (`x86_64` or `arm64`).
    pub arch: String,
    /// Inspected KVM device path (normally `/dev/kvm`).
    pub kvm_device: PathBuf,
    /// `/dev/kvm` existence and `R_OK | W_OK` access check result.
    pub kvm_status: KvmStatus,
    /// Data directory probed for copy-on-write `FICLONE` reflink support.
    pub data_dir: PathBuf,
    /// Informational `FICLONE` reflink capability on `data_dir`.
    pub reflink_status: ReflinkStatus,
    /// Whether the host kernel identifies as Windows Subsystem for Linux (WSL2).
    pub is_wsl: bool,
    /// Optional WSL2 warning when `data_dir` resides on a Windows-mounted
    /// filesystem (e.g. `/mnt/c`, `9p`/`drvfs`), where sparse disk images and
    /// Unix sockets suffer severe overhead or fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_windows_fs_warning: Option<String>,
}

impl LinuxDoctorReport {
    /// Returns `true` when the host satisfies all hard prerequisites for booting
    /// Firecracker microVMs (namely read/write access to `/dev/kvm`).
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.kvm_status, KvmStatus::Ready)
    }

    /// Return actionable remediation steps when [`Self::is_ready`] is `false`.
    #[must_use]
    pub fn remediation(&self) -> &[String] {
        match &self.kvm_status {
            KvmStatus::Ready => &[],
            KvmStatus::PermissionDenied { remediation, .. }
            | KvmStatus::DeviceMissing { remediation, .. }
            | KvmStatus::Unavailable { remediation, .. } => remediation,
        }
    }

    /// Format a clear error describing why this Linux host cannot launch Firecracker microVMs.
    #[must_use]
    pub fn readiness_error_message(&self) -> String {
        match &self.kvm_status {
            KvmStatus::Ready => "Linux KVM host is ready".to_string(),
            KvmStatus::PermissionDenied {
                detail,
                remediation,
            }
            | KvmStatus::DeviceMissing {
                detail,
                remediation,
            }
            | KvmStatus::Unavailable {
                detail,
                remediation,
            } => {
                if remediation.is_empty() {
                    detail.clone()
                } else {
                    format!("{detail}\nRemediation:\n  - {}", remediation.join("\n  - "))
                }
            }
        }
    }
}

/// Probe Linux host readiness for Firecracker microVMs:
///
/// - Checks `/dev/kvm` existence and `R_OK | W_OK` permissions, distinguishing missing
///   `kvm` group membership from `/dev/kvm` absence / disabled nested virtualization
///   (with actionable remediation including `sudo usermod -aG kvm "$USER"` and `.wslconfig`).
/// - Probes `FICLONE` reflink support on `data_dir` as an informational status (never an
///   error on `ext4`, where `clone_image` uses `SEEK_DATA`/`SEEK_HOLE` sparse copying).
#[must_use]
pub fn check_linux_host_readiness(data_dir: &Path) -> LinuxDoctorReport {
    let kvm_device = PathBuf::from(DEFAULT_KVM_DEVICE_PATH);
    let is_wsl = detect_wsl_host();
    let arch = match host_native_architecture() {
        SandboxArchitecture::Arm64 => "arm64",
        SandboxArchitecture::X86_64 => "x86_64",
    };

    #[cfg(target_os = "linux")]
    let (kvm_status, reflink_status) = (
        probe_kvm_device(&kvm_device, is_wsl),
        probe_ficlone_support(data_dir),
    );

    #[cfg(not(target_os = "linux"))]
    let (kvm_status, reflink_status) = (
        KvmStatus::Unavailable {
            detail: format!(
                "Linux KVM Firecracker provider requires a Linux host (current OS: {})",
                std::env::consts::OS
            ),
            remediation: vec![
                "Run on a Linux host with /dev/kvm, or use the native Virtualization.framework provider on Apple Silicon macOS.".to_string(),
            ],
        },
        ReflinkStatus::Unavailable {
            detail: format!(
                "FICLONE probing is only performed on Linux (current OS: {})",
                std::env::consts::OS
            ),
        },
    );

    let wsl_windows_fs_warning = detect_wsl_windows_fs_warning(data_dir, is_wsl);

    LinuxDoctorReport {
        os: std::env::consts::OS.to_string(),
        arch: arch.to_string(),
        kvm_device,
        kvm_status,
        data_dir: data_dir.to_path_buf(),
        reflink_status,
        is_wsl,
        wsl_windows_fs_warning,
    }
}

/// Returns `true` when `path` appears to live under a WSL2 Windows drive mount
/// such as `/mnt/c` or `/mnt/d/...`.
#[must_use]
pub fn is_wsl_windows_mount_path(path: &Path) -> bool {
    let mut components = path.components();
    let Some(std::path::Component::RootDir) = components.next() else {
        return false;
    };
    let Some(std::path::Component::Normal(mnt)) = components.next() else {
        return false;
    };
    if mnt != "mnt" {
        return false;
    }
    let Some(std::path::Component::Normal(drive)) = components.next() else {
        return false;
    };
    let Some(drive_str) = drive.to_str() else {
        return false;
    };
    drive_str.len() == 1 && drive_str.as_bytes()[0].is_ascii_alphabetic()
}

/// Build an actionable WSL2 storage warning if `data_dir` is on a Windows-mounted
/// filesystem (`/mnt/<drive>` or `9p`/`drvfs`).
#[must_use]
pub fn detect_wsl_windows_fs_warning(data_dir: &Path, is_wsl: bool) -> Option<String> {
    if !is_wsl {
        return None;
    }
    let resolved = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let is_windows_mount = is_wsl_windows_mount_path(&resolved)
        || is_wsl_windows_mount_path(data_dir)
        || path_is_wsl_drvfs_or_9p(&resolved);
    if is_windows_mount {
        Some(format!(
            "WSL2 data directory {} is on a Windows-mounted filesystem (9p/drvfs); sparse ext4 images and Unix domain sockets perform poorly or fail there—move sandbox storage to the native WSL2 Linux ext4 filesystem (for example `$HOME/.cache/local-sandbox/sandboxes`).",
            data_dir.display()
        ))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn path_is_wsl_drvfs_or_9p(path: &Path) -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return false;
    };
    mount_fstype_for_path(&mounts, path).is_some_and(|fs| fs == "9p" || fs == "drvfs")
}

#[cfg(not(target_os = "linux"))]
const fn path_is_wsl_drvfs_or_9p(_path: &Path) -> bool {
    false
}

/// Match the longest mountpoint in `/proc/mounts` covering `path` and return its fstype.
#[cfg(any(target_os = "linux", test))]
fn mount_fstype_for_path<'a>(proc_mounts: &'a str, path: &Path) -> Option<&'a str> {
    let mut best_len = 0_usize;
    let mut best_fs = None;
    for line in proc_mounts.lines() {
        let mut fields = line.split_whitespace();
        let Some(_source) = fields.next() else {
            continue;
        };
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        let mp = Path::new(mount_point);
        if path.starts_with(mp) && mount_point.len() >= best_len {
            best_len = mount_point.len();
            best_fs = Some(fstype);
        }
    }
    best_fs
}

/// Detect WSL2 from a Linux kernel release or `/proc/version` string.
#[must_use]
pub fn is_wsl_kernel_string(release: &str) -> bool {
    let lower = release.to_ascii_lowercase();
    lower.contains("microsoft") || lower.contains("wsl")
}

fn detect_wsl_host() -> bool {
    #[cfg(target_os = "linux")]
    {
        for path in ["/proc/sys/kernel/osrelease", "/proc/version"] {
            if let Ok(content) = std::fs::read_to_string(path) {
                if is_wsl_kernel_string(&content) {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Outcome of probing `/dev/kvm` existence and `R_OK | W_OK` permissions.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KvmProbeOutcome {
    Ready,
    NotFound,
    PermissionDenied,
    OtherError,
}

/// Classify a `/dev/kvm` probe outcome into a structured [`KvmStatus`] with
/// concrete remediation steps.
#[cfg(any(target_os = "linux", test))]
#[must_use]
pub(crate) fn classify_kvm_probe(
    device: &Path,
    outcome: KvmProbeOutcome,
    detail: Option<String>,
    is_wsl: bool,
) -> KvmStatus {
    match outcome {
        KvmProbeOutcome::Ready => KvmStatus::Ready,
        KvmProbeOutcome::PermissionDenied => {
            let mut remediation = vec![
                "Add your user to the `kvm` group: `sudo usermod -aG kvm \"$USER\"`, then start a new login shell (or run `newgrp kvm`).".to_string(),
                format!(
                    "Verify permissions on {} (`ls -l {}`) and ensure udev grants read/write access to group `kvm`.",
                    device.display(),
                    device.display()
                ),
            ];
            if is_wsl {
                remediation.push(
                    "On WSL2, ensure `/etc/wsl.conf` or udev grants group `kvm` access to `/dev/kvm` after adding your user to `kvm`.".to_string(),
                );
            }
            KvmStatus::PermissionDenied {
                detail: detail.unwrap_or_else(|| {
                    format!(
                        "{} exists but is not readable/writable by the current user (missing `kvm` group membership or ACL)",
                        device.display()
                    )
                }),
                remediation,
            }
        }
        KvmProbeOutcome::NotFound => {
            let mut remediation = Vec::new();
            if is_wsl {
                remediation.push(
                    "Windows 11 WSL2 (x86_64): enable nested virtualization by adding `[wsl2]\\nnestedVirtualization=true` to `%UserProfile%\\.wslconfig`, then run `wsl --shutdown` from PowerShell and restart WSL2.".to_string(),
                );
                remediation.push(
                    "Keep sandbox data on the WSL2 Linux ext4 filesystem (e.g., `$HOME/.cache/local-sandbox`) rather than `/mnt/c`.".to_string(),
                );
            } else {
                remediation.push(
                    "Enable hardware virtualization (Intel VT-x / AMD-V / ARMv8 virtualization extensions) in BIOS/UEFI or enable nested virtualization on your VM host.".to_string(),
                );
                remediation.push(
                    "Load the KVM kernel modules (`sudo modprobe kvm` and `kvm_intel` or `kvm_amd`).".to_string(),
                );
                remediation.push(
                    "If running under Windows 11 WSL2 (x86_64), set `[wsl2]\\nnestedVirtualization=true` in `%UserProfile%\\.wslconfig` and run `wsl --shutdown`.".to_string(),
                );
            }
            KvmStatus::DeviceMissing {
                detail: detail.unwrap_or_else(|| {
                    format!(
                        "{} does not exist (KVM or nested virtualization is disabled)",
                        device.display()
                    )
                }),
                remediation,
            }
        }
        KvmProbeOutcome::OtherError => KvmStatus::Unavailable {
            detail: detail.unwrap_or_else(|| {
                format!("failed probing {} for KVM availability", device.display())
            }),
            remediation: vec![format!(
                "Inspect {} and kernel logs (`dmesg | grep -i kvm`) to verify KVM support.",
                device.display()
            )],
        },
    }
}

#[cfg(target_os = "linux")]
fn probe_kvm_device(device: &Path, is_wsl: bool) -> KvmStatus {
    use rustix::fs::{access, Access};
    use std::io::ErrorKind;

    match std::fs::metadata(device) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return classify_kvm_probe(device, KvmProbeOutcome::NotFound, None, is_wsl);
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return classify_kvm_probe(
                device,
                KvmProbeOutcome::PermissionDenied,
                Some(format!("cannot stat {}: {err}", device.display())),
                is_wsl,
            );
        }
        Err(err) => {
            return classify_kvm_probe(
                device,
                KvmProbeOutcome::OtherError,
                Some(format!("failed to inspect {}: {err}", device.display())),
                is_wsl,
            );
        }
    }

    match access(device, Access::READ_OK | Access::WRITE_OK) {
        Ok(()) => classify_kvm_probe(device, KvmProbeOutcome::Ready, None, is_wsl),
        Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
            classify_kvm_probe(device, KvmProbeOutcome::PermissionDenied, None, is_wsl)
        }
        Err(rustix::io::Errno::NOENT) => {
            classify_kvm_probe(device, KvmProbeOutcome::NotFound, None, is_wsl)
        }
        Err(err) => classify_kvm_probe(
            device,
            KvmProbeOutcome::OtherError,
            Some(format!(
                "access({}, R_OK|W_OK) failed: {err}",
                device.display()
            )),
            is_wsl,
        ),
    }
}

#[cfg(target_os = "linux")]
fn probe_ficlone_support(data_dir: &Path) -> ReflinkStatus {
    use std::io::Write;

    let Some(probe_dir) = nearest_existing_dir(data_dir) else {
        return ReflinkStatus::Unavailable {
            detail: format!(
                "cannot find an existing directory ancestor for {} to probe FICLONE",
                data_dir.display()
            ),
        };
    };

    let Ok(mut src) = tempfile::Builder::new()
        .prefix(".lsb-ficlone-src-")
        .tempfile_in(&probe_dir)
    else {
        return ReflinkStatus::Unavailable {
            detail: format!(
                "could not create temporary probe file in {} (directory may be read-only)",
                probe_dir.display()
            ),
        };
    };
    if src.write_all(&[0xA5_u8; 4096]).is_err() || src.flush().is_err() {
        return ReflinkStatus::Unavailable {
            detail: format!(
                "failed writing FICLONE probe data in {}",
                probe_dir.display()
            ),
        };
    }

    let Ok(dst) = tempfile::Builder::new()
        .prefix(".lsb-ficlone-dst-")
        .tempfile_in(&probe_dir)
    else {
        return ReflinkStatus::Unavailable {
            detail: format!(
                "could not create destination probe file in {}",
                probe_dir.display()
            ),
        };
    };

    match rustix::fs::ioctl_ficlone(dst.as_file(), src.as_file()) {
        Ok(()) => ReflinkStatus::Supported,
        Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::INVAL | rustix::io::Errno::XDEV) => {
            ReflinkStatus::UnsupportedFallback {
                detail: format!(
                    "filesystem at {} does not support FICLONE reflinks (normal on ext4); \
                     disk cloning will use sparse SEEK_DATA/SEEK_HOLE extent copying",
                    probe_dir.display()
                ),
            }
        }
        Err(err) => ReflinkStatus::Unavailable {
            detail: format!(
                "FICLONE probe in {} returned unexpected errno: {err}",
                probe_dir.display()
            ),
        },
    }
}

#[cfg(target_os = "linux")]
fn nearest_existing_dir(path: &Path) -> Option<PathBuf> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.is_dir() {
            return Some(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, ffi::OsString, fs, sync::Mutex};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: impl AsRef<OsStr>) -> Self {
            let previous = env::var_os(key);
            env::set_var(key, value);
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = env::var_os(key);
            env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var(self.key, value),
                None => env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn default_config_uses_rfc0013_cache_layout_and_runtime_contract() {
        let _lock = ENV_LOCK.lock().expect("env lock poisoned");
        let _home = EnvVarGuard::set("HOME", "/tmp/local-sandbox-linux-home");
        let _root = EnvVarGuard::remove(ENV_ROOT_DIR);
        let _vmm = EnvVarGuard::remove(ENV_VMM_BINARY);
        let _kernel = EnvVarGuard::remove(ENV_KERNEL);
        let _initrd = EnvVarGuard::remove(ENV_INITRD);
        let _base = EnvVarGuard::remove(ENV_BASE_IMAGE);

        let config = LinuxConfig::default();
        assert_eq!(
            config.root_dir,
            PathBuf::from("/tmp/local-sandbox-linux-home/.cache/local-sandbox/sandboxes")
        );
        assert_eq!(
            config.vmm_binary,
            PathBuf::from("/tmp/local-sandbox-linux-home/.cache/local-sandbox/runtime/firecracker")
        );
        assert_eq!(
            config.kernel_path,
            default_runtime_dir().join(default_kernel_filename())
        );
        assert_eq!(
            config.initrd_path,
            default_runtime_dir().join(default_initrd_filename())
        );
        assert_eq!(
            config.base_image_path,
            PathBuf::from("/tmp/local-sandbox-linux-home/.cache/local-sandbox/images/default.ext4")
        );
        assert_eq!(
            config.supported_architectures,
            vec![host_native_architecture()]
        );

        let runtime = config.to_runtime_config();
        assert_eq!(runtime.provider_name, "kvm-firecracker");
        assert_eq!(runtime.network_backend_name, "smoltcp");
        assert!(runtime.supports_service_registration);
        assert!(runtime.process_persistence);
    }

    #[test]
    fn env_overrides_configure_linux_paths() {
        let _lock = ENV_LOCK.lock().expect("env lock poisoned");
        let _vmm = EnvVarGuard::set(ENV_VMM_BINARY, "/opt/fc/firecracker");
        let _kernel = EnvVarGuard::set(ENV_KERNEL, "/opt/fc/vmlinux-x86_64");
        let _initrd = EnvVarGuard::set(ENV_INITRD, "/opt/fc/initrd-x86_64.cpio.gz");
        let _base = EnvVarGuard::set(ENV_BASE_IMAGE, "/opt/fc/node24.ext4");
        let _root = EnvVarGuard::set(ENV_ROOT_DIR, "/opt/fc/sandboxes");

        let config = LinuxConfig::default();
        assert_eq!(config.vmm_binary, PathBuf::from("/opt/fc/firecracker"));
        assert_eq!(config.kernel_path, PathBuf::from("/opt/fc/vmlinux-x86_64"));
        assert_eq!(
            config.initrd_path,
            PathBuf::from("/opt/fc/initrd-x86_64.cpio.gz")
        );
        assert_eq!(config.base_image_path, PathBuf::from("/opt/fc/node24.ext4"));
        assert_eq!(config.root_dir, PathBuf::from("/opt/fc/sandboxes"));
    }

    #[test]
    fn arch_filenames_match_runtime_lock_v2() {
        assert_eq!(
            default_kernel_filename_for_arch(SandboxArchitecture::X86_64),
            "vmlinux-x86_64"
        );
        assert_eq!(
            default_kernel_filename_for_arch(SandboxArchitecture::Arm64),
            "vmlinux-arm64"
        );
        assert_eq!(
            default_initrd_filename_for_arch(SandboxArchitecture::X86_64),
            "initrd-x86_64.cpio.gz"
        );
        assert_eq!(
            default_initrd_filename_for_arch(SandboxArchitecture::Arm64),
            "initrd-arm64.cpio.gz"
        );
    }

    #[test]
    fn kvm_classification_distinguishes_group_permissions_missing_device_and_wsl() {
        let dev = Path::new("/dev/kvm");

        assert_eq!(
            classify_kvm_probe(dev, KvmProbeOutcome::Ready, None, false),
            KvmStatus::Ready
        );
        assert!(matches!(
            classify_kvm_probe(dev, KvmProbeOutcome::OtherError, None, false),
            KvmStatus::Unavailable { .. }
        ));

        let perm = classify_kvm_probe(dev, KvmProbeOutcome::PermissionDenied, None, false);
        match perm {
            KvmStatus::PermissionDenied { remediation, .. } => {
                assert!(remediation
                    .iter()
                    .any(|r| r.contains("sudo usermod -aG kvm \"$USER\"")));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }

        let missing = classify_kvm_probe(dev, KvmProbeOutcome::NotFound, None, false);
        match missing {
            KvmStatus::DeviceMissing { remediation, .. } => {
                assert!(remediation.iter().any(|r| r.contains(".wslconfig")));
                assert!(remediation.iter().any(|r| r.contains("modprobe kvm")));
            }
            other => panic!("expected DeviceMissing, got {other:?}"),
        }

        let wsl_missing = classify_kvm_probe(dev, KvmProbeOutcome::NotFound, None, true);
        match wsl_missing {
            KvmStatus::DeviceMissing { remediation, .. } => {
                assert!(remediation
                    .iter()
                    .any(|r| r.contains("nestedVirtualization=true")));
                assert!(remediation.iter().any(|r| r.contains("/mnt/c")));
            }
            other => panic!("expected DeviceMissing, got {other:?}"),
        }

        assert!(is_wsl_kernel_string("6.6.36.3-microsoft-standard-WSL2"));
        assert!(!is_wsl_kernel_string("6.18.62-211.fc44.x86_64"));
    }

    #[test]
    fn detects_wsl_windows_mounts_and_proc_mounts_drvfs() {
        assert!(is_wsl_windows_mount_path(Path::new("/mnt/c")));
        assert!(is_wsl_windows_mount_path(Path::new(
            "/mnt/c/Users/dev/sandboxes"
        )));
        assert!(is_wsl_windows_mount_path(Path::new("/mnt/D/work")));
        assert!(!is_wsl_windows_mount_path(Path::new("/mnt/wslg/runtime")));
        assert!(!is_wsl_windows_mount_path(Path::new(
            "/home/dev/.cache/local-sandbox/sandboxes"
        )));

        let warning = detect_wsl_windows_fs_warning(Path::new("/mnt/c/Users/dev/sandboxes"), true);
        assert!(
            warning
                .as_deref()
                .is_some_and(|msg| msg.contains("9p/drvfs") && msg.contains("ext4")),
            "expected WSL2 9p/drvfs warning, got {warning:?}"
        );
        assert!(
            detect_wsl_windows_fs_warning(Path::new("/mnt/c/Users/dev/sandboxes"), false).is_none(),
            "non-WSL hosts must not emit WSL2 Windows mount warning"
        );
        assert!(
            detect_wsl_windows_fs_warning(Path::new("/home/dev/.cache/local-sandbox"), true)
                .is_none()
        );

        let sample_mounts = "\
/dev/sdd / ext4 rw,relatime 0 0
C:\\134 /mnt/c 9p rw,dirsync,noatime,aname=drvfs 0 0
drvfs /data/win drvfs rw,noatime 0 0
";
        assert_eq!(
            mount_fstype_for_path(sample_mounts, Path::new("/home/dev/sandboxes")),
            Some("ext4")
        );
        assert_eq!(
            mount_fstype_for_path(sample_mounts, Path::new("/mnt/c/Users/dev")),
            Some("9p")
        );
        assert_eq!(
            mount_fstype_for_path(sample_mounts, Path::new("/data/win/work")),
            Some("drvfs")
        );
    }

    #[test]
    fn validate_ext4_accepts_ext4_and_rejects_gpt_mbr_and_garbage() {
        let dir = tempfile::tempdir().unwrap();

        let ext4_path = dir.path().join("valid.ext4");
        let mut ext4_buf = vec![0_u8; 4096];
        ext4_buf[EXT4_MAGIC_OFFSET] = 0x53;
        ext4_buf[EXT4_MAGIC_OFFSET + 1] = 0xEF;
        fs::write(&ext4_path, &ext4_buf).unwrap();
        validate_ext4_disk_image(&ext4_path).expect("valid ext4 image should pass");

        let gpt_path = dir.path().join("legacy-gpt.img");
        let mut gpt_buf = vec![0_u8; 4096];
        gpt_buf[MBR_SIGNATURE_OFFSET] = 0x55;
        gpt_buf[MBR_SIGNATURE_OFFSET + 1] = 0xAA;
        gpt_buf[GPT_HEADER_OFFSET..GPT_HEADER_OFFSET + 8].copy_from_slice(GPT_SIGNATURE);
        fs::write(&gpt_path, &gpt_buf).unwrap();
        let gpt_err = validate_ext4_disk_image(&gpt_path).unwrap_err().to_string();
        assert!(gpt_err.contains("GPT/UEFI"), "{gpt_err}");

        let garbage_path = dir.path().join("garbage.img");
        fs::write(&garbage_path, b"not a filesystem").unwrap();
        let garbage_err = validate_ext4_disk_image(&garbage_path)
            .unwrap_err()
            .to_string();
        assert!(garbage_err.contains("0xEF53"), "{garbage_err}");
    }
}
