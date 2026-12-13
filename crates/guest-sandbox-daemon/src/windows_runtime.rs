//! Resolution, auto-pull, and host readiness verification for Windows WHP
//! `OpenVMM` runtime artifacts (`openvmm.exe`, `vmlinux-<arch>`,
//! `initrd-<arch>.cpio.gz`, and default `node24` rootfs) (RFC 0014).

use crate::runtime_prep::{
    daemon_sibling_dir, default_install_paths, nonempty_env_path, resolve_kernel_and_initrd,
    RuntimePrepSpec,
};
pub(crate) use crate::runtime_prep::{ensure_daemon_runtime_and_image, DaemonRuntimePrep};
use anyhow::{bail, Context};
use guest_sandbox_core::runtime::canonicalize_normalized;
use guest_sandbox_oci::{OciClientConfig, RuntimeComponent, RuntimeInstaller};
use guest_sandbox_windows::{
    check_windows_host_readiness, default_initrd_filename, default_kernel_filename,
    default_runtime_dir, probe_openvmm_version, WindowsDoctorReport, DEFAULT_VMM_BINARY_FILENAME,
    ENV_VMM_BINARY,
};
use std::path::{Path, PathBuf};

fn windows_runtime_spec() -> RuntimePrepSpec {
    RuntimePrepSpec {
        binary_label: "vmm_binary",
        binary_cli_flag: "--vmm-binary",
        binary_env_var: ENV_VMM_BINARY,
        binary_filename: DEFAULT_VMM_BINARY_FILENAME,
        binary_component: RuntimeComponent::Openvmm,
        kernel_filename: default_kernel_filename(),
        initrd_filename: default_initrd_filename(),
        canonicalize_non_explicit: true,
        platform_missing_hint: Some("or run on a supported windows-x86_64 host."),
    }
}

/// Resolved and validated Windows WHP runtime artifacts used by
/// [`guest_sandbox_windows::WindowsProvider`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsRuntimeArtifacts {
    /// Path to the validated `OpenVMM` binary (immutable `by-sha256/<sha>/openvmm.exe` when cached).
    pub vmm_binary: PathBuf,
    /// Acquisition source (`explicit`, `bundled_sibling`, or `runtime_cache`).
    pub vmm_binary_source: String,
    /// Version line reported by `openvmm.exe --version`.
    pub openvmm_version: String,
    /// Path to the guest Linux kernel image (`vmlinux-<arch>`).
    pub kernel: PathBuf,
    /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`).
    pub initrd: PathBuf,
    /// Host WHP and NTFS/ReFS sparse storage diagnostics.
    pub doctor_report: WindowsDoctorReport,
}

/// Resolve and verify `openvmm.exe`, `vmlinux-<arch>`, `initrd-<arch>.cpio.gz`,
/// and Windows WHP host readiness.
pub fn prepare_windows_runtime(
    explicit_vmm_binary: Option<PathBuf>,
    explicit_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
    data_dir: &Path,
) -> anyhow::Result<WindowsRuntimeArtifacts> {
    prepare_windows_runtime_with_cached_paths(
        explicit_vmm_binary,
        None,
        explicit_kernel,
        None,
        explicit_initrd,
        None,
        data_dir,
    )
}

/// Variant of [`prepare_windows_runtime`] that accepts immutable digest-keyed
/// runtime-cache paths so concurrent pulls cannot contend with running Windows
/// executable locks or mutate VM boot inputs.
#[allow(clippy::too_many_arguments)]
pub fn prepare_windows_runtime_with_cached_paths(
    explicit_vmm_binary: Option<PathBuf>,
    cached_vmm_binary: Option<PathBuf>,
    explicit_kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
    data_dir: &Path,
) -> anyhow::Result<WindowsRuntimeArtifacts> {
    let doctor_report = check_windows_host_readiness(data_dir);
    #[cfg(target_os = "windows")]
    if !doctor_report.is_ready() {
        bail!(
            "windows_whp_not_ready: {}",
            doctor_report.readiness_error_message()
        );
    }

    let spec = windows_runtime_spec();
    let sibling_dir = daemon_sibling_dir()?;
    let cache_dir = default_runtime_dir();

    let (vmm_binary, vmm_binary_source) =
        resolve_openvmm_binary(explicit_vmm_binary, cached_vmm_binary, &sibling_dir)?;
    let openvmm_version = probe_openvmm_version(&vmm_binary)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "openvmm_probe: failed validating OpenVMM binary at {}",
                vmm_binary.display()
            )
        })?;

    let resolved = resolve_kernel_and_initrd(
        &spec,
        explicit_kernel,
        cached_kernel,
        explicit_initrd,
        cached_initrd,
        &sibling_dir,
        &cache_dir,
    )?;

    Ok(WindowsRuntimeArtifacts {
        vmm_binary,
        vmm_binary_source,
        openvmm_version,
        kernel: resolved.kernel,
        initrd: resolved.initrd,
        doctor_report,
    })
}

/// Ensure missing or outdated pinned Windows runtime artifacts are installed
/// (auto-pulling from GHCR unless `offline` is set), and resolve the effective
/// base ext4 disk path plus immutable digest-keyed runtime binary paths.
pub async fn ensure_windows_daemon_runtime_and_image(
    explicit_image: Option<&Path>,
    explicit_vmm_binary: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    offline: bool,
) -> anyhow::Result<DaemonRuntimePrep> {
    let spec = windows_runtime_spec();
    ensure_daemon_runtime_and_image(
        &spec,
        explicit_image,
        explicit_vmm_binary,
        explicit_kernel,
        explicit_initrd,
        offline,
    )
    .await
}

/// Resolve `openvmm.exe` without ever looking up a mutable `runtime_dir\openvmm.exe` alias.
fn resolve_openvmm_binary(
    explicit: Option<PathBuf>,
    cached: Option<PathBuf>,
    sibling_dir: &Path,
) -> anyhow::Result<(PathBuf, String)> {
    if let Some(path) = explicit {
        if !path.is_file() {
            bail!(
                "vmm_binary_not_found: explicit --vmm-binary path does not exist or is not a file: {}",
                path.display()
            );
        }
        return Ok((
            canonicalize_normalized(&path).context("canonicalize explicit --vmm-binary")?,
            "explicit".to_string(),
        ));
    }
    if let Some(path) = nonempty_env_path(ENV_VMM_BINARY) {
        if !path.is_file() {
            bail!(
                "vmm_binary_not_found: {ENV_VMM_BINARY} does not exist or is not a file: {}",
                path.display()
            );
        }
        return Ok((
            canonicalize_normalized(&path)
                .with_context(|| format!("canonicalize {ENV_VMM_BINARY}"))?,
            "explicit".to_string(),
        ));
    }
    let sibling = sibling_dir.join(DEFAULT_VMM_BINARY_FILENAME);
    if sibling.is_file() {
        return Ok((
            canonicalize_normalized(&sibling).context("canonicalize sibling openvmm.exe")?,
            "bundled_sibling".to_string(),
        ));
    }
    if let Some(immutable) = cached {
        if immutable.is_file() {
            return Ok((
                canonicalize_normalized(&immutable).context("canonicalize cached openvmm.exe")?,
                "runtime_cache".to_string(),
            ));
        }
    }
    // Fallback lookup against the embedded lockfile's immutable `by-sha256/<sha>/openvmm.exe`.
    if let Ok(installer) =
        RuntimeInstaller::with_embedded_lock(default_install_paths(), OciClientConfig::default())
    {
        if let Ok(statuses) = installer.status() {
            if let Some(status) = statuses
                .into_iter()
                .find(|s| s.component == RuntimeComponent::Openvmm && s.path.is_file())
            {
                return Ok((
                    canonicalize_normalized(&status.path)
                        .context("canonicalize immutable openvmm.exe")?,
                    "runtime_cache".to_string(),
                ));
            }
        }
    }
    bail!(
        "vmm_binary_not_found: openvmm.exe was not found via --vmm-binary, {ENV_VMM_BINARY}, \
         sibling directory '{}', or immutable runtime cache; run `guest-sandbox runtime pull`",
        sibling_dir.display()
    );
}
