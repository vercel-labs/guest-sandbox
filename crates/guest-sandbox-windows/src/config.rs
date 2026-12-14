//! Native Windows Hypervisor Platform (`OpenVMM`) provider configuration,
//! cache layout helpers, short socket-directory selection, and host readiness
//! diagnostics (RFC 0014).

pub use guest_sandbox_core::runtime::{
    default_base_image_path, default_cache_root_dir, default_images_dir, default_initrd_filename,
    default_initrd_path, default_kernel_filename, default_kernel_path, default_runtime_dir,
    default_sandboxes_dir, host_native_architecture, validate_ext4_disk_image,
    DEFAULT_BASE_IMAGE_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL, ENV_ROOT_DIR,
    ENV_VMM_BINARY,
};
use guest_sandbox_core::{runtime::RuntimeConfig, SandboxArchitecture};
use serde::{Deserialize, Serialize};
use std::{
    env,
    path::{Path, PathBuf},
};

const DEFAULT_RUNTIME: &str = "default";
const NODE24_RUNTIME: &str = "node24";

/// Maximum UTF-8 byte length of the `%LOCALAPPDATA%\lsb` base directory before
/// falling back to `%TEMP%\lsb` so `SOCKADDR_UN.sun_path` stays well under
/// Winsock's 107-byte limit (`<base>\<12hex>\v_1025`).
const MAX_LOCALAPPDATA_SOCKET_ROOT_BYTES: usize = 55;

/// Host loopback address for daemon-owned services exposed through the
/// network stack's explicit port allow-list.
pub const HOST_SERVICE_BIND_IP: &str = "127.0.0.1";

/// Default `OpenVMM` binary filename inside immutable `by-sha256/<sha>/` cache
/// entries or beside the daemon executable.
pub const DEFAULT_VMM_BINARY_FILENAME: &str = "openvmm.exe";

/// Elevated command users run once to enable Windows Hypervisor Platform
/// (works on Windows 11 Home and Pro without requiring full Hyper-V).
pub const ENABLE_WHP_DISM_COMMAND: &str =
    "dism /online /enable-feature /featurename:HypervisorPlatform /all";

/// Informational recommendation for users wanting peak sparse ext4 disk throughput
/// on Windows 11 without adding Windows Defender folder exclusions.
pub const DEV_DRIVE_RECOMMENDATION: &str = "For peak disk I/O throughput, point GUEST_SANDBOX_ROOT_DIR at a Windows 11 Dev Drive (ReFS with asynchronous Defender performance mode).";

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

/// Select a short per-user root directory for ephemeral Windows `AF_UNIX` vsock
/// sockets (`<base>\<12hex>\v`, `<base>\<12hex>\v_1025`, `<base>\<12hex>\v_1026`).
///
/// Prefers `%LOCALAPPDATA%\lsb` when its UTF-8 length is `<= 55` bytes, falling
/// back to `%TEMP%\lsb` for long Windows usernames so `SOCKADDR_UN.sun_path`
/// never exceeds Winsock's 107-byte limit.
#[must_use]
pub fn default_short_socket_root_dir() -> PathBuf {
    select_short_socket_root_dir(
        env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .as_deref(),
        &env::temp_dir(),
    )
}

pub(crate) fn select_short_socket_root_dir(
    local_app_data: Option<&Path>,
    temp_dir: &Path,
) -> PathBuf {
    if let Some(base) = local_app_data {
        let candidate = base.join("lsb");
        if candidate.to_string_lossy().len() <= MAX_LOCALAPPDATA_SOCKET_ROOT_BYTES {
            return candidate;
        }
    }
    temp_dir.join("lsb")
}

/// Configuration for the native Windows Hypervisor Platform (`OpenVMM`) provider.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsConfig {
    /// Directory used for per-sandbox disk state and snapshots.
    pub root_dir: PathBuf,
    /// Apply deny-all before attaching a guest to its network backend.
    pub initial_deny_all: bool,
    /// Install per-instance broker trust before guest admission and bound grants to its lifetime.
    pub credential_broker: bool,
    /// Enforce command execution deadlines in a version-2+ guest agent.
    pub command_deadlines: bool,
    /// Architectures this provider accepts (currently native `x86_64` on Windows).
    pub supported_architectures: Vec<SandboxArchitecture>,
    /// Runtime profile names this provider accepts.
    pub supported_runtimes: Vec<String>,
    /// Runtime profile used when a create request omits `runtime`.
    pub default_runtime: String,
    /// Host used when constructing local route URLs.
    pub route_host: String,
    /// Path to the `OpenVMM` VMM binary (`openvmm.exe`, typically immutable `by-sha256/<sha>/openvmm.exe`).
    pub vmm_binary: PathBuf,
    /// Path to the uncompressed guest Linux kernel image (`vmlinux-<arch>`).
    pub kernel_path: PathBuf,
    /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`).
    pub initrd_path: PathBuf,
    /// Base pure-OCI ext4 disk image cloned per VM.
    pub base_image_path: PathBuf,
    /// Directory storing cached OCI ext4 rootfs images and tag index.
    pub images_dir: PathBuf,
    /// Short decoupled base directory for ephemeral Windows `AF_UNIX` vsock sockets.
    pub socket_root_dir: PathBuf,
    /// Disable network pulls when resolving OCI images (cache-only).
    pub offline: bool,
    /// Daemon-owned host TCP ports retained under restrictive policy.
    pub host_service_tcp_ports: Vec<u16>,
}

impl WindowsConfig {
    /// Translate this Windows `OpenVMM` configuration into the backend-agnostic [`RuntimeConfig`].
    #[must_use]
    pub fn to_runtime_config(&self) -> RuntimeConfig {
        let base_image_architecture = self
            .supported_architectures
            .first()
            .copied()
            .unwrap_or_else(host_native_architecture);
        RuntimeConfig {
            provider_name: "whp-openvmm".to_string(),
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
            // RFC 0014 Phase 1 ships `persistent: true` (disk persistence) matching
            // production `@vercel/sandbox`; `persistent: "processes"` is deferred.
            process_persistence: false,
            supports_host_mounts: false,
            supports_service_registration: true,
            network_backend_name: "smoltcp".to_string(),
        }
    }
}

impl Default for WindowsConfig {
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
            socket_root_dir: default_short_socket_root_dir(),
            offline: false,
            host_service_tcp_ports: Vec::new(),
        }
    }
}

/// Default `OpenVMM` binary fallback path inside [`default_runtime_dir`].
///
/// Production Windows runtime installs resolve immutable `by-sha256/<sha>/openvmm.exe`
/// paths through `guest-sandbox-oci` rather than a mutable alias.
#[must_use]
pub fn default_vmm_binary_path() -> PathBuf {
    default_runtime_dir().join(DEFAULT_VMM_BINARY_FILENAME)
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

/// Readiness status of Windows Hypervisor Platform (`WinHvPlatform.dll`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WhpStatus {
    /// Unprivileged `WHvCreatePartition` + `WHvDeletePartition` succeeded (`S_OK`).
    Ready,
    /// `Windows Hypervisor Platform` optional feature is not enabled or `WinHvPlatform.dll` is absent.
    FeatureDisabled {
        /// Human-readable diagnostic detail.
        detail: String,
        /// Actionable remediation commands and notes.
        remediation: Vec<String>,
    },
    /// Hardware virtualization (Intel VT-x / AMD-V) appears disabled in firmware or nested VM config.
    HardwareVirtualizationDisabled {
        /// Human-readable diagnostic detail.
        detail: String,
        /// Actionable remediation steps.
        remediation: Vec<String>,
    },
    /// This Windows CPU architecture is not yet supported in Phase 1 (e.g. `windows-arm64`).
    UnsupportedArchitecture {
        /// Human-readable diagnostic detail.
        detail: String,
        /// Actionable remediation notes.
        remediation: Vec<String>,
    },
    /// WHP is unavailable on this host OS or probing failed with an unexpected error.
    Unavailable {
        /// Human-readable detail.
        detail: String,
        /// Actionable remediation hints, if any.
        remediation: Vec<String>,
    },
}

/// Informational sparse-file storage status on the sandbox data directory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SparseStorageStatus {
    /// The volume hosting `data_dir` supports NTFS/ReFS sparse files (`FILE_SUPPORTS_SPARSE_FILES`).
    Supported {
        /// Filesystem name reported by Windows (e.g. `NTFS` or `ReFS`).
        filesystem: String,
    },
    /// The volume does not advertise `FILE_SUPPORTS_SPARSE_FILES` (e.g. FAT32/exFAT); 30 GiB disks will materialize dense.
    Unsupported {
        /// Filesystem name reported by Windows.
        filesystem: String,
        /// Human-readable warning.
        detail: String,
    },
    /// Storage capability could not be probed (e.g. non-Windows host or inaccessible path).
    Unavailable {
        /// Informational explanation.
        detail: String,
    },
}

/// Structured host readiness report for Windows WHP `OpenVMM` sandboxes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsDoctorReport {
    /// Operating system reported by `std::env::consts::OS`.
    pub os: String,
    /// Host CPU architecture (`x86_64` or `arm64`).
    pub arch: String,
    /// Ground-truth unprivileged WHP partition probe result.
    pub whp_status: WhpStatus,
    /// Data directory probed for NTFS/ReFS sparse file support.
    pub data_dir: PathBuf,
    /// Informational sparse storage capability on `data_dir`.
    pub storage_status: SparseStorageStatus,
    /// Optional Windows 11 Dev Drive performance tip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_drive_tip: Option<String>,
}

impl WindowsDoctorReport {
    /// Returns `true` when the host satisfies all hard prerequisites for booting
    /// `OpenVMM` microVMs on Windows Hypervisor Platform.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.whp_status, WhpStatus::Ready)
    }

    /// Return actionable remediation steps when [`Self::is_ready`] is `false`.
    #[must_use]
    pub fn remediation(&self) -> &[String] {
        match &self.whp_status {
            WhpStatus::Ready => &[],
            WhpStatus::FeatureDisabled { remediation, .. }
            | WhpStatus::HardwareVirtualizationDisabled { remediation, .. }
            | WhpStatus::UnsupportedArchitecture { remediation, .. }
            | WhpStatus::Unavailable { remediation, .. } => remediation,
        }
    }

    /// Format a clear error describing why this Windows host cannot launch `OpenVMM` microVMs.
    #[must_use]
    pub fn readiness_error_message(&self) -> String {
        match &self.whp_status {
            WhpStatus::Ready => "Windows Hypervisor Platform host is ready".to_string(),
            WhpStatus::FeatureDisabled {
                detail,
                remediation,
            }
            | WhpStatus::HardwareVirtualizationDisabled {
                detail,
                remediation,
            }
            | WhpStatus::UnsupportedArchitecture {
                detail,
                remediation,
            }
            | WhpStatus::Unavailable {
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

/// Probe Windows host readiness for `OpenVMM` microVMs on WHP.
///
/// On Windows `x86_64`, performs the ground-truth unprivileged `WHvCreatePartition`
/// and `WHvDeletePartition` check against `WinHvPlatform.dll`, consulting
/// `WHvGetCapability` and `PF_VIRT_FIRMWARE_ENABLED` only for diagnostics on failure.
#[must_use]
pub fn check_windows_host_readiness(data_dir: &Path) -> WindowsDoctorReport {
    let arch = match host_native_architecture() {
        SandboxArchitecture::Arm64 => "arm64",
        SandboxArchitecture::X86_64 => "x86_64",
    };

    #[cfg(target_os = "windows")]
    let (whp_status, storage_status) = (
        crate::whp::probe_whp_readiness(),
        crate::whp::probe_sparse_storage(data_dir),
    );

    #[cfg(not(target_os = "windows"))]
    let (whp_status, storage_status) = (
        WhpStatus::Unavailable {
            detail: format!(
                "Windows WHP OpenVMM provider requires a Windows host (current OS: {})",
                std::env::consts::OS
            ),
            remediation: vec![
                "Run on a Windows 11 x86_64 host with Windows Hypervisor Platform enabled."
                    .to_string(),
            ],
        },
        SparseStorageStatus::Unavailable {
            detail: format!(
                "NTFS/ReFS sparse storage probing is only performed on Windows (current OS: {})",
                std::env::consts::OS
            ),
        },
    );

    let dev_drive_tip = match &storage_status {
        SparseStorageStatus::Supported { filesystem }
            if filesystem.eq_ignore_ascii_case("ReFS") =>
        {
            None
        }
        _ if cfg!(target_os = "windows") => Some(DEV_DRIVE_RECOMMENDATION.to_string()),
        _ => None,
    };

    WindowsDoctorReport {
        os: std::env::consts::OS.to_string(),
        arch: arch.to_string(),
        whp_status,
        data_dir: data_dir.to_path_buf(),
        storage_status,
        dev_drive_tip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_config_translates_to_whp_openvmm_without_process_persistence() {
        let cfg = WindowsConfig::default();
        let rt = cfg.to_runtime_config();
        assert_eq!(rt.provider_name, "whp-openvmm");
        assert_eq!(rt.network_backend_name, "smoltcp");
        assert!(!rt.process_persistence);
        assert!(rt.supports_service_registration);
    }

    #[test]
    fn short_socket_root_prefers_localappdata_when_short_and_falls_back_to_temp() {
        let short_base = Path::new(r"C:\Users\alice\AppData\Local");
        let temp_base = Path::new(r"C:\Temp");
        let short = select_short_socket_root_dir(Some(short_base), temp_base);
        assert_eq!(short, short_base.join("lsb"));

        let long_local =
            Path::new(r"C:\Users\extremely-long-enterprise-username-here\AppData\Local");
        let fallback = select_short_socket_root_dir(Some(long_local), temp_base);
        assert_eq!(fallback, temp_base.join("lsb"));
    }

    #[test]
    fn readiness_report_formats_remediation_cleanly() {
        let report = WindowsDoctorReport {
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            whp_status: WhpStatus::FeatureDisabled {
                detail: "WinHvPlatform.dll is not installed".to_string(),
                remediation: vec![format!("Enable WHP: {ENABLE_WHP_DISM_COMMAND}")],
            },
            data_dir: PathBuf::from(r"C:\Users\alice\.cache\guest-sandbox\sandboxes"),
            storage_status: SparseStorageStatus::Supported {
                filesystem: "NTFS".to_string(),
            },
            dev_drive_tip: Some(DEV_DRIVE_RECOMMENDATION.to_string()),
        };
        assert!(!report.is_ready());
        assert_eq!(report.remediation().len(), 1);
        assert!(report
            .readiness_error_message()
            .contains(ENABLE_WHP_DISM_COMMAND));
    }
}
