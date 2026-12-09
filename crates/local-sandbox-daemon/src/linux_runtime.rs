//! Resolution, auto-pull, and host readiness verification for Linux KVM
//! Firecracker runtime artifacts (`firecracker`, `vmlinux-<arch>`,
//! `initrd-<arch>.cpio.gz`, and default `node24` rootfs) (RFC 0013).

use anyhow::{bail, Context};
use local_sandbox_linux::{
    check_linux_host_readiness, default_base_image_path, default_images_dir,
    default_initrd_filename, default_kernel_filename, default_runtime_dir,
    probe_firecracker_version, LinuxDoctorReport, DEFAULT_BASE_IMAGE_FILENAME,
    DEFAULT_VMM_BINARY_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL, ENV_VMM_BINARY,
};
use local_sandbox_oci::{
    OciClientConfig, OciError, RuntimeComponent, RuntimeInstallPaths, RuntimeInstaller,
};
use std::path::{Path, PathBuf};

/// Resolved and validated Linux KVM runtime artifacts used by
/// [`local_sandbox_linux::LinuxProvider`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxRuntimeArtifacts {
    /// Path to the validated Firecracker VMM binary.
    pub vmm_binary: PathBuf,
    /// Acquisition source (`explicit`, `bundled_sibling`, or `runtime_cache`).
    pub vmm_binary_source: String,
    /// Version line reported by `firecracker --version`.
    pub firecracker_version: String,
    /// Path to the guest Linux kernel image (`vmlinux-<arch>`).
    pub kernel: PathBuf,
    /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`).
    pub initrd: PathBuf,
    /// Host KVM and `FICLONE` readiness diagnostics.
    pub doctor_report: LinuxDoctorReport,
}

/// Result of ensuring Linux daemon runtime artifacts before VM/network startup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxDaemonRuntimePrep {
    /// Canonical ext4 rootfs image path for this daemon instance.
    pub image_path: PathBuf,
    /// Immutable digest-keyed `firecracker` binary path when using runtime cache.
    pub cached_vmm_binary: Option<PathBuf>,
    /// Immutable digest-keyed `vmlinux-<arch>` path when using runtime cache.
    pub cached_kernel: Option<PathBuf>,
    /// Immutable digest-keyed `initrd-<arch>.cpio.gz` path when using runtime cache.
    pub cached_initrd: Option<PathBuf>,
    /// Expected expanded SHA-256 hex digest for the auto-pulled default `node24` image.
    pub expected_image_sha256: Option<String>,
}

/// Resolve and verify `firecracker`, `vmlinux-<arch>`, `initrd-<arch>.cpio.gz`,
/// and Linux KVM host readiness.
///
/// Resolution order for each artifact:
/// 1. Explicit CLI flag (`--vmm-binary`, `--kernel`, `--initrd`).
/// 2. Environment variable (`LOCAL_SANDBOX_VMM_BINARY`, `LOCAL_SANDBOX_KERNEL`, `LOCAL_SANDBOX_INITRD`).
/// 3. Sibling file next to the daemon executable.
/// 4. `~/.cache/local-sandbox/runtime/<filename>`.
pub fn prepare_linux_runtime(
    explicit_vmm_binary: Option<PathBuf>,
    explicit_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
    data_dir: &Path,
) -> anyhow::Result<LinuxRuntimeArtifacts> {
    prepare_linux_runtime_with_cached_paths(
        explicit_vmm_binary,
        None,
        explicit_kernel,
        None,
        explicit_initrd,
        None,
        data_dir,
    )
}

/// Variant of [`prepare_linux_runtime`] that accepts immutable digest-keyed
/// runtime-cache paths so concurrent pulls cannot mutate a running daemon's
/// VM boot inputs.
#[allow(clippy::too_many_arguments)]
pub fn prepare_linux_runtime_with_cached_paths(
    explicit_vmm_binary: Option<PathBuf>,
    cached_vmm_binary: Option<PathBuf>,
    explicit_kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
    data_dir: &Path,
) -> anyhow::Result<LinuxRuntimeArtifacts> {
    let doctor_report = check_linux_host_readiness(data_dir);
    #[cfg(target_os = "linux")]
    if !doctor_report.is_ready() {
        bail!(
            "linux_kvm_not_ready: {}",
            doctor_report.readiness_error_message()
        );
    }

    let sibling_dir = daemon_sibling_dir()?;
    let cache_dir = default_runtime_dir();

    let (vmm_binary, vmm_binary_source) = resolve_with_cached(
        "vmm_binary",
        "--vmm-binary",
        ENV_VMM_BINARY,
        DEFAULT_VMM_BINARY_FILENAME,
        explicit_vmm_binary,
        cached_vmm_binary,
        &sibling_dir,
        &cache_dir,
    )?;
    let firecracker_version = probe_firecracker_version(&vmm_binary)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "firecracker_probe: failed validating Firecracker binary at {}",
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

    Ok(LinuxRuntimeArtifacts {
        vmm_binary,
        vmm_binary_source,
        firecracker_version,
        kernel,
        initrd,
        doctor_report,
    })
}

/// Return default Linux runtime installation paths (`~/.cache/local-sandbox/{runtime,images}`).
#[must_use]
pub fn default_linux_install_paths() -> RuntimeInstallPaths {
    RuntimeInstallPaths {
        runtime_dir: default_runtime_dir(),
        images_dir: default_images_dir(),
        default_image_filename: DEFAULT_BASE_IMAGE_FILENAME.to_string(),
    }
}

/// Determine which pinned GHCR runtime components are not overridden by CLI flags,
/// environment variables, or sibling files beside the executable.
#[must_use]
pub fn unoverridden_linux_runtime_components(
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
        needed.push(RuntimeComponent::Firecracker);
    }
    if explicit_image.is_none() && nonempty_env_path(ENV_BASE_IMAGE).is_none() {
        needed.push(RuntimeComponent::Node24);
    }
    needed
}

/// Ensure missing or outdated pinned Linux runtime artifacts are installed
/// (auto-pulling from GHCR unless `offline` is set), and resolve the effective
/// base ext4 disk path plus immutable digest-keyed runtime binary paths.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub async fn ensure_linux_daemon_runtime_and_image(
    explicit_image: Option<&Path>,
    explicit_vmm_binary: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    offline: bool,
) -> anyhow::Result<LinuxDaemonRuntimePrep> {
    let sibling_dir = daemon_sibling_dir()?;
    let needed = unoverridden_linux_runtime_components(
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
                default_linux_install_paths(),
                OciClientConfig::default(),
            )
            .map_err(|err| format_linux_lock_error(&err))?;
            let report = installer
                .ensure_components(&needed, offline, false, None)
                .await
                .map_err(|err| format_linux_lock_error(&err))?;
            let has_override = |flag: Option<&Path>, env_name: &str, filename: &str| {
                flag.is_some()
                    || nonempty_env_path(env_name).is_some()
                    || sibling_dir.join(filename).is_file()
            };
            let vmm = needed
                .contains(&RuntimeComponent::Firecracker)
                .then_some(report.immutable_firecracker_path)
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
        path.canonicalize().context("resolve base disk image")?
    } else if let Some(env_img) = nonempty_env_path(ENV_BASE_IMAGE) {
        env_img
            .canonicalize()
            .context("resolve LOCAL_SANDBOX_BASE_IMAGE base disk image")?
    } else {
        default_base_image_path()
            .canonicalize()
            .context("resolve default node24 base disk image")?
    };

    Ok(LinuxDaemonRuntimePrep {
        image_path,
        cached_vmm_binary,
        cached_kernel,
        cached_initrd,
        expected_image_sha256,
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn format_linux_lock_error(err: &OciError) -> anyhow::Error {
    match err {
        OciError::PlatformNotFound { detail, .. } => anyhow::anyhow!(
            "runtime-lock.json is missing a pinned Linux artifact ({detail}). \
             Pass explicit local overrides via --vmm-binary ({ENV_VMM_BINARY}), \
             --kernel ({ENV_KERNEL}), --initrd ({ENV_INITRD}), and --image ({ENV_BASE_IMAGE}), \
             or update runtime-lock.json after publishing Linux GHCR artifacts."
        ),
        OciError::Offline(detail) => anyhow::anyhow!(
            "{detail} (or pass explicit --vmm-binary / --kernel / --initrd / --image overrides)"
        ),
        other => anyhow::anyhow!("{other}"),
    }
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
            Ok((immutable, "runtime_cache".to_string()))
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
        let canonical = path.canonicalize().with_context(|| {
            format!(
                "{label}_not_found: failed to canonicalize explicit {cli_flag} path {}",
                path.display()
            )
        })?;
        return Ok((canonical, "explicit".to_string()));
    }
    if let Some(path) = env_override {
        if !path.is_file() {
            bail!(
                "{label}_not_found: {env_var} does not exist or is not a file: {}",
                path.display()
            );
        }
        let canonical = path.canonicalize().with_context(|| {
            format!(
                "{label}_not_found: failed to canonicalize {env_var} path {}",
                path.display()
            )
        })?;
        return Ok((canonical, "explicit".to_string()));
    }
    let sibling = sibling_dir.join(filename);
    if sibling.is_file() {
        return Ok((sibling, "bundled_sibling".to_string()));
    }
    let cached = cache_dir.join(filename);
    if cached.is_file() {
        return Ok((cached, "runtime_cache".to_string()));
    }

    bail!(
        "{label}_not_found: could not find {filename} at {} or {}; pass {cli_flag} <PATH>, \
         set {env_var}, or install runtime artifacts under {}",
        sibling.display(),
        cached.display(),
        cache_dir.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resolves_firecracker_explicit_then_env_then_sibling_then_cache() {
        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("bin");
        let cache_dir = dir.path().join("cache/runtime");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();

        let explicit = dir.path().join("explicit-fc");
        let env_file = dir.path().join("env-fc");
        let sibling = sibling_dir.join(DEFAULT_VMM_BINARY_FILENAME);
        let cached = cache_dir.join(DEFAULT_VMM_BINARY_FILENAME);
        fs::write(&explicit, b"e").unwrap();
        fs::write(&env_file, b"v").unwrap();
        fs::write(&sibling, b"s").unwrap();
        fs::write(&cached, b"c").unwrap();

        let (p, src) = resolve_runtime_artifact(
            "vmm_binary",
            "--vmm-binary",
            ENV_VMM_BINARY,
            DEFAULT_VMM_BINARY_FILENAME,
            Some(explicit.clone()),
            Some(env_file.clone()),
            &sibling_dir,
            &cache_dir,
        )
        .unwrap();
        assert_eq!(p, explicit.canonicalize().unwrap());
        assert_eq!(src, "explicit");

        let (p, src) = resolve_runtime_artifact(
            "vmm_binary",
            "--vmm-binary",
            ENV_VMM_BINARY,
            DEFAULT_VMM_BINARY_FILENAME,
            None,
            Some(env_file.clone()),
            &sibling_dir,
            &cache_dir,
        )
        .unwrap();
        assert_eq!(p, env_file.canonicalize().unwrap());
        assert_eq!(src, "explicit");

        let (p, src) = resolve_runtime_artifact(
            "vmm_binary",
            "--vmm-binary",
            ENV_VMM_BINARY,
            DEFAULT_VMM_BINARY_FILENAME,
            None,
            None,
            &sibling_dir,
            &cache_dir,
        )
        .unwrap();
        assert_eq!(p, sibling);
        assert_eq!(src, "bundled_sibling");

        fs::remove_file(&sibling).unwrap();
        let (p, src) = resolve_runtime_artifact(
            "vmm_binary",
            "--vmm-binary",
            ENV_VMM_BINARY,
            DEFAULT_VMM_BINARY_FILENAME,
            None,
            None,
            &sibling_dir,
            &cache_dir,
        )
        .unwrap();
        assert_eq!(p, cached);
        assert_eq!(src, "runtime_cache");

        fs::remove_file(&cached).unwrap();
        let err = resolve_runtime_artifact(
            "vmm_binary",
            "--vmm-binary",
            ENV_VMM_BINARY,
            DEFAULT_VMM_BINARY_FILENAME,
            None,
            None,
            &sibling_dir,
            &cache_dir,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("vmm_binary_not_found"), "{err}");
        assert!(err.contains("--vmm-binary"), "{err}");
        assert!(err.contains(ENV_VMM_BINARY), "{err}");
    }

    #[test]
    fn unoverridden_linux_components_skip_explicit_and_sibling_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("bin");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::write(sibling_dir.join(DEFAULT_VMM_BINARY_FILENAME), b"fc").unwrap();

        let explicit_img = dir.path().join("disk.ext4");
        let needed = unoverridden_linux_runtime_components(
            Some(&explicit_img),
            None,
            None,
            None,
            &sibling_dir,
        );
        assert!(needed.contains(&RuntimeComponent::Kernel));
        assert!(!needed.contains(&RuntimeComponent::Firecracker));
        assert!(!needed.contains(&RuntimeComponent::Node24));

        // When all four are explicitly supplied, no lockfile pull is needed.
        let explicit_vmm = dir.path().join("firecracker");
        let explicit_kernel = dir.path().join("vmlinux");
        let explicit_initrd = dir.path().join("initrd");
        let none_needed = unoverridden_linux_runtime_components(
            Some(&explicit_img),
            Some(&explicit_vmm),
            Some(&explicit_kernel),
            Some(&explicit_initrd),
            &sibling_dir,
        );
        assert!(none_needed.is_empty());
    }

    #[test]
    fn missing_lock_error_gives_actionable_override_flags() {
        let err = format_linux_lock_error(&OciError::PlatformNotFound {
            reference: "runtime-lock.json".to_string(),
            detail: "firecracker runner is not yet pinned in runtime-lock.json".to_string(),
        })
        .to_string();
        assert!(err.contains("--vmm-binary"), "{err}");
        assert!(err.contains(ENV_VMM_BINARY), "{err}");
        assert!(err.contains("--kernel"), "{err}");
        assert!(err.contains("--initrd"), "{err}");
        assert!(err.contains("--image"), "{err}");
    }
}
