//! Resolution, auto-pull, and host readiness verification for Windows WHP
//! `OpenVMM` runtime artifacts (`openvmm.exe`, `vmlinux-<arch>`,
//! `initrd-<arch>.cpio.gz`, and default `node24` rootfs) (RFC 0014).

use anyhow::{bail, Context};
use guest_sandbox_core::runtime::canonicalize_normalized;
use guest_sandbox_oci::{
    OciClientConfig, OciError, RuntimeComponent, RuntimeInstallPaths, RuntimeInstaller,
};
use guest_sandbox_windows::{
    check_windows_host_readiness, default_base_image_path, default_images_dir,
    default_initrd_filename, default_kernel_filename, default_runtime_dir, probe_openvmm_version,
    WindowsDoctorReport, DEFAULT_BASE_IMAGE_FILENAME, DEFAULT_VMM_BINARY_FILENAME, ENV_BASE_IMAGE,
    ENV_INITRD, ENV_KERNEL, ENV_VMM_BINARY,
};
use std::path::{Path, PathBuf};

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

/// Result of ensuring Windows daemon runtime artifacts before VM/network startup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsDaemonRuntimePrep {
    /// Canonical ext4 rootfs image path for this daemon instance.
    pub image_path: PathBuf,
    /// Immutable digest-keyed `openvmm.exe` binary path when using runtime cache.
    pub cached_vmm_binary: Option<PathBuf>,
    /// Immutable digest-keyed `vmlinux-<arch>` path when using runtime cache.
    pub cached_kernel: Option<PathBuf>,
    /// Immutable digest-keyed `initrd-<arch>.cpio.gz` path when using runtime cache.
    pub cached_initrd: Option<PathBuf>,
    /// Expected expanded SHA-256 hex digest for the auto-pulled default `node24` image.
    pub expected_image_sha256: Option<String>,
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

    let (kernel, _) = resolve_with_cached(
        "kernel",
        "--kernel",
        ENV_KERNEL,
        default_kernel_filename(),
        explicit_kernel,
        cached_kernel,
        &sibling_dir,
        &cache_dir,
    )?;
    let (initrd, _) = resolve_with_cached(
        "initrd",
        "--initrd",
        ENV_INITRD,
        default_initrd_filename(),
        explicit_initrd,
        cached_initrd,
        &sibling_dir,
        &cache_dir,
    )?;

    Ok(WindowsRuntimeArtifacts {
        vmm_binary,
        vmm_binary_source,
        openvmm_version,
        kernel,
        initrd,
        doctor_report,
    })
}

/// Return default Windows runtime installation paths.
#[must_use]
pub fn default_windows_install_paths() -> RuntimeInstallPaths {
    RuntimeInstallPaths {
        runtime_dir: default_runtime_dir(),
        images_dir: default_images_dir(),
        default_image_filename: DEFAULT_BASE_IMAGE_FILENAME.to_string(),
    }
}

/// Determine which pinned GHCR runtime components are not overridden by CLI flags,
/// environment variables, or sibling files beside the executable.
#[must_use]
pub fn unoverridden_windows_runtime_components(
    explicit_image: Option<&Path>,
    explicit_vmm_binary: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    sibling_dir: &Path,
) -> Vec<RuntimeComponent> {
    let has_env_or_flag = |flag: Option<&Path>, env_name: &str, filename: &str| {
        flag.is_some()
            || nonempty_env_path(env_name).is_some()
            || sibling_dir.join(filename).is_file()
    };

    let mut needed = Vec::new();
    let has_kernel = has_env_or_flag(explicit_kernel, ENV_KERNEL, default_kernel_filename());
    let has_initrd = has_env_or_flag(explicit_initrd, ENV_INITRD, default_initrd_filename());
    if !has_kernel || !has_initrd {
        needed.push(RuntimeComponent::Kernel);
    }
    if !has_env_or_flag(
        explicit_vmm_binary,
        ENV_VMM_BINARY,
        DEFAULT_VMM_BINARY_FILENAME,
    ) {
        needed.push(RuntimeComponent::Openvmm);
    }
    if explicit_image.is_none() && nonempty_env_path(ENV_BASE_IMAGE).is_none() {
        needed.push(RuntimeComponent::Node24);
    }
    needed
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
) -> anyhow::Result<WindowsDaemonRuntimePrep> {
    let sibling_dir = daemon_sibling_dir()?;
    let needed = unoverridden_windows_runtime_components(
        explicit_image,
        explicit_vmm_binary,
        explicit_kernel,
        explicit_initrd,
        &sibling_dir,
    );
    let (cached_vmm_binary, cached_kernel, cached_initrd, expected_image_sha256) =
        if needed.is_empty() {
            (None, None, None, None)
        } else {
            let installer = RuntimeInstaller::with_embedded_lock(
                default_windows_install_paths(),
                OciClientConfig::default(),
            )
            .map_err(|err| format_windows_lock_error(&err))?;
            let report = installer
                .ensure_components(&needed, offline, false, None)
                .await
                .map_err(|err| format_windows_lock_error(&err))?;
            let has_override = |flag: Option<&Path>, env_name: &str, filename: &str| {
                flag.is_some()
                    || nonempty_env_path(env_name).is_some()
                    || sibling_dir.join(filename).is_file()
            };
            let vmm = needed
                .contains(&RuntimeComponent::Openvmm)
                .then_some(report.immutable_openvmm_path)
                .flatten();
            let kernel = (!has_override(explicit_kernel, ENV_KERNEL, default_kernel_filename()))
                .then_some(report.immutable_kernel_path);
            let initrd = (!has_override(explicit_initrd, ENV_INITRD, default_initrd_filename()))
                .then_some(report.immutable_initrd_path);
            let expected_img = needed
                .contains(&RuntimeComponent::Node24)
                .then_some(report.default_image_expected_sha256);
            (vmm, kernel, initrd, expected_img)
        };

    let image_path = if let Some(path) = explicit_image {
        canonicalize_normalized(path).context("resolve base disk image")?
    } else if let Some(env_img) = nonempty_env_path(ENV_BASE_IMAGE) {
        canonicalize_normalized(&env_img)
            .context("resolve GUEST_SANDBOX_BASE_IMAGE base disk image")?
    } else {
        canonicalize_normalized(&default_base_image_path())
            .context("resolve default node24 base disk image")?
    };

    Ok(WindowsDaemonRuntimePrep {
        image_path,
        cached_vmm_binary,
        cached_kernel,
        cached_initrd,
        expected_image_sha256,
    })
}

fn format_windows_lock_error(err: &OciError) -> anyhow::Error {
    match err {
        OciError::PlatformNotFound { detail, .. } => anyhow::anyhow!(
            "runtime-lock.json is missing a pinned Windows artifact ({detail}). \
             Pass explicit local overrides via --vmm-binary ({ENV_VMM_BINARY}), \
             --kernel ({ENV_KERNEL}), --initrd ({ENV_INITRD}), and --image ({ENV_BASE_IMAGE}), \
             or run on a supported windows-x86_64 host."
        ),
        OciError::Offline(detail) => anyhow::anyhow!(
            "{detail} (or pass explicit --vmm-binary / --kernel / --initrd / --image overrides)"
        ),
        other => anyhow::anyhow!("{other}"),
    }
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
    if let Ok(installer) = RuntimeInstaller::with_embedded_lock(
        default_windows_install_paths(),
        OciClientConfig::default(),
    ) {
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

#[allow(clippy::too_many_arguments)]
fn resolve_with_cached(
    label: &str,
    cli_flag: &str,
    env_var: &str,
    filename: &str,
    explicit: Option<PathBuf>,
    cached: Option<PathBuf>,
    sibling_dir: &Path,
    cache_dir: &Path,
) -> anyhow::Result<(PathBuf, String)> {
    match cached {
        Some(immutable)
            if explicit.is_none()
                && nonempty_env_path(env_var).is_none()
                && !sibling_dir.join(filename).is_file()
                && immutable.is_file() =>
        {
            Ok((
                canonicalize_normalized(&immutable).with_context(|| {
                    format!(
                        "canonicalize immutable cached {label} {}",
                        immutable.display()
                    )
                })?,
                "runtime_cache".to_string(),
            ))
        }
        _ => resolve_runtime_artifact(
            label,
            cli_flag,
            env_var,
            filename,
            explicit,
            nonempty_env_path(env_var),
            sibling_dir,
            cache_dir,
        ),
    }
}

fn daemon_sibling_dir() -> anyhow::Result<PathBuf> {
    let executable = std::env::current_exe().context("locate daemon executable")?;
    executable
        .parent()
        .map(Path::to_path_buf)
        .context("daemon executable has no parent directory")
}

fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[allow(clippy::too_many_arguments)]
fn resolve_runtime_artifact(
    label: &str,
    cli_flag: &str,
    env_var: &str,
    filename: &str,
    explicit: Option<PathBuf>,
    env_override: Option<PathBuf>,
    sibling_dir: &Path,
    cache_dir: &Path,
) -> anyhow::Result<(PathBuf, String)> {
    if let Some(path) = explicit {
        if !path.is_file() {
            bail!(
                "{label}_not_found: explicit {cli_flag} path does not exist or is not a file: {}",
                path.display()
            );
        }
        return Ok((
            canonicalize_normalized(&path).with_context(|| {
                format!("canonicalize explicit {cli_flag} path {}", path.display())
            })?,
            "explicit".to_string(),
        ));
    }
    if let Some(path) = env_override {
        if !path.is_file() {
            bail!(
                "{label}_not_found: {env_var} does not exist or is not a file: {}",
                path.display()
            );
        }
        return Ok((
            canonicalize_normalized(&path)
                .with_context(|| format!("canonicalize {env_var} path {}", path.display()))?,
            "explicit".to_string(),
        ));
    }
    let sibling = sibling_dir.join(filename);
    if sibling.is_file() {
        return Ok((
            canonicalize_normalized(&sibling)
                .with_context(|| format!("canonicalize sibling {label} {}", sibling.display()))?,
            "bundled_sibling".to_string(),
        ));
    }
    let cached = cache_dir.join(filename);
    if cached.is_file() {
        return Ok((
            canonicalize_normalized(&cached)
                .with_context(|| format!("canonicalize cached {label} {}", cached.display()))?,
            "runtime_cache".to_string(),
        ));
    }
    bail!(
        "{label}_not_found: {filename} was not found via {cli_flag}, {env_var}, sibling '{}', or cache '{}'; run `guest-sandbox runtime pull`",
        sibling_dir.display(),
        cache_dir.display()
    );
}
