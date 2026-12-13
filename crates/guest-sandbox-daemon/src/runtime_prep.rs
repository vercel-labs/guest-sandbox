//! Shared OS-neutral daemon runtime-artifact resolution and GHCR auto-pull helpers.
//!
//! Per-OS modules (`vz_runtime`, `linux_runtime`, `windows_runtime`) supply a small
//! [`RuntimePrepSpec`] describing their VMM/runner binary name, CLI flag, env var,
//! [`RuntimeComponent`], and OS-specific probes (VZ/Rosetta, KVM/Firecracker,
//! WHP/`OpenVMM`).

use anyhow::{bail, Context};
use guest_sandbox_core::runtime::{
    canonicalize_normalized, default_base_image_path, default_images_dir, default_runtime_dir,
    DEFAULT_BASE_IMAGE_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL,
};
use guest_sandbox_oci::{
    OciClientConfig, OciError, RuntimeComponent, RuntimeInstallPaths, RuntimeInstallReport,
    RuntimeInstaller,
};
use std::path::{Path, PathBuf};

/// Parameterization for an OS runtime's artifact names, override env vars, and
/// GHCR component mapping.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RuntimePrepSpec {
    /// Human/machine label for the VMM or runner binary (`"vz_runner"` or `"vmm_binary"`).
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub(crate) binary_label: &'static str,
    /// CLI flag used to override the VMM/runner binary (`"--vz-runner"` or `"--vmm-binary"`).
    pub(crate) binary_cli_flag: &'static str,
    /// Environment variable overriding the VMM/runner binary.
    pub(crate) binary_env_var: &'static str,
    /// Default filename of the VMM/runner binary in sibling/cache directories.
    pub(crate) binary_filename: &'static str,
    /// GHCR runtime component corresponding to the VMM/runner binary.
    pub(crate) binary_component: RuntimeComponent,
    /// Default guest Linux kernel filename (`vmlinux-<arch>`).
    pub(crate) kernel_filename: &'static str,
    /// Default guest initramfs filename (`initrd-<arch>.cpio.gz`).
    pub(crate) initrd_filename: &'static str,
    /// Whether sibling/cached artifact paths should be normalized via `canonicalize_normalized`
    /// (required on Windows to strip `\\?\` extended-length prefixes).
    pub(crate) canonicalize_non_explicit: bool,
    /// Hint appended to `PlatformNotFound` lock errors when non-empty.
    pub(crate) platform_missing_hint: Option<&'static str>,
}

/// Result of ensuring daemon runtime artifacts before VM/network preflight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonRuntimePrep {
    /// Canonical ext4 rootfs image path for this daemon instance.
    pub image_path: PathBuf,
    /// Immutable digest-keyed VMM/runner binary path when using runtime cache.
    pub cached_vmm_binary: Option<PathBuf>,
    /// Immutable digest-keyed `vmlinux-<arch>` path when using runtime cache.
    pub cached_kernel: Option<PathBuf>,
    /// Immutable digest-keyed `initrd-<arch>.cpio.gz` path when using runtime cache.
    pub cached_initrd: Option<PathBuf>,
    /// Expected expanded SHA-256 hex digest for the auto-pulled default `node24` image.
    /// Enforced during `startup::prepare_image_with_expected` when pinning `base.img`.
    pub expected_image_sha256: Option<String>,
}

/// Resolved kernel and initrd paths alongside the daemon sibling/cache directories.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedKernelAndInitrd {
    pub(crate) kernel: PathBuf,
    pub(crate) initrd: PathBuf,
}

/// Return default runtime installation paths (`~/.cache/guest-sandbox/{runtime,images}`).
#[must_use]
pub(crate) fn default_install_paths() -> RuntimeInstallPaths {
    RuntimeInstallPaths {
        runtime_dir: default_runtime_dir(),
        images_dir: default_images_dir(),
        default_image_filename: DEFAULT_BASE_IMAGE_FILENAME.to_string(),
    }
}

/// Locate the directory containing the currently running daemon executable.
pub(crate) fn daemon_sibling_dir() -> anyhow::Result<PathBuf> {
    let executable = std::env::current_exe().context("locate daemon executable")?;
    executable
        .parent()
        .map(Path::to_path_buf)
        .context("daemon executable has no parent directory")
}

/// Read an environment variable as a [`PathBuf`], ignoring empty values.
#[must_use]
pub(crate) fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn has_artifact_override(
    flag: Option<&Path>,
    env_name: &str,
    filename: &str,
    sibling_dir: &Path,
) -> bool {
    flag.is_some() || nonempty_env_path(env_name).is_some() || sibling_dir.join(filename).is_file()
}

/// Determine which pinned GHCR runtime components are not overridden by CLI flags,
/// environment variables, or sibling files beside the executable.
#[must_use]
pub(crate) fn unoverridden_runtime_components(
    spec: &RuntimePrepSpec,
    explicit_image: Option<&Path>,
    explicit_binary: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    sibling_dir: &Path,
) -> Vec<RuntimeComponent> {
    let mut needed = Vec::new();
    let has_kernel = has_artifact_override(
        explicit_kernel,
        ENV_KERNEL,
        spec.kernel_filename,
        sibling_dir,
    );
    let has_initrd = has_artifact_override(
        explicit_initrd,
        ENV_INITRD,
        spec.initrd_filename,
        sibling_dir,
    );
    if !has_kernel || !has_initrd {
        needed.push(RuntimeComponent::Kernel);
    }
    if !has_artifact_override(
        explicit_binary,
        spec.binary_env_var,
        spec.binary_filename,
        sibling_dir,
    ) {
        needed.push(spec.binary_component);
    }
    if explicit_image.is_none() && nonempty_env_path(ENV_BASE_IMAGE).is_none() {
        needed.push(RuntimeComponent::Node24);
    }
    needed
}

fn immutable_binary_path_from_report(
    component: RuntimeComponent,
    report: &RuntimeInstallReport,
) -> Option<PathBuf> {
    match component {
        RuntimeComponent::VzRunner => report.immutable_vz_runner_path.clone(),
        RuntimeComponent::Firecracker => report.immutable_firecracker_path.clone(),
        RuntimeComponent::Openvmm => report.immutable_openvmm_path.clone(),
        RuntimeComponent::Kernel | RuntimeComponent::Node24 => None,
    }
}

/// Format an [`OciError`] with actionable local override hints for the target OS.
#[must_use]
pub(crate) fn format_lock_error(spec: &RuntimePrepSpec, err: &OciError) -> anyhow::Error {
    let Some(hint) = spec.platform_missing_hint else {
        return anyhow::anyhow!("{err}");
    };
    let flag = spec.binary_cli_flag;
    let env_var = spec.binary_env_var;
    match err {
        OciError::PlatformNotFound { detail, .. } => anyhow::anyhow!(
            "runtime-lock.json is missing a pinned artifact ({detail}). \
             Pass explicit local overrides via {flag} ({env_var}), \
             --kernel ({ENV_KERNEL}), --initrd ({ENV_INITRD}), and --image ({ENV_BASE_IMAGE}), \
             {hint}"
        ),
        OciError::Offline(detail) => anyhow::anyhow!(
            "{detail} (or pass explicit {flag} / --kernel / --initrd / --image overrides)"
        ),
        other => anyhow::anyhow!("{other}"),
    }
}

/// Ensure missing or outdated pinned runtime artifacts are installed (auto-pulling
/// from GHCR unless `offline` is set), and resolve the effective base ext4 disk
/// path plus immutable digest-keyed runtime binary paths.
pub(crate) async fn ensure_daemon_runtime_and_image(
    spec: &RuntimePrepSpec,
    explicit_image: Option<&Path>,
    explicit_binary: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    offline: bool,
) -> anyhow::Result<DaemonRuntimePrep> {
    let sibling_dir = daemon_sibling_dir()?;
    let needed = unoverridden_runtime_components(
        spec,
        explicit_image,
        explicit_binary,
        explicit_kernel,
        explicit_initrd,
        &sibling_dir,
    );
    let (cached_vmm_binary, cached_kernel, cached_initrd, expected_image_sha256) =
        if needed.is_empty() {
            (None, None, None, None)
        } else {
            let installer = RuntimeInstaller::with_embedded_lock(
                default_install_paths(),
                OciClientConfig::default(),
            )
            .map_err(|err| format_lock_error(spec, &err))?;
            let report = installer
                .ensure_components(&needed, offline, false, None)
                .await
                .map_err(|err| format_lock_error(spec, &err))?;
            let binary = needed
                .contains(&spec.binary_component)
                .then(|| immutable_binary_path_from_report(spec.binary_component, &report))
                .flatten();
            let kernel = (!has_artifact_override(
                explicit_kernel,
                ENV_KERNEL,
                spec.kernel_filename,
                &sibling_dir,
            ))
            .then_some(report.immutable_kernel_path);
            let initrd = (!has_artifact_override(
                explicit_initrd,
                ENV_INITRD,
                spec.initrd_filename,
                &sibling_dir,
            ))
            .then_some(report.immutable_initrd_path);
            let expected_img = needed
                .contains(&RuntimeComponent::Node24)
                .then_some(report.default_image_expected_sha256);
            (binary, kernel, initrd, expected_img)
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

    Ok(DaemonRuntimePrep {
        image_path,
        cached_vmm_binary,
        cached_kernel,
        cached_initrd,
        expected_image_sha256,
    })
}

/// Resolve an artifact with optional immutable digest-keyed runtime-cache path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_with_cached(
    label: &str,
    cli_flag: &str,
    env_var: &str,
    filename: &str,
    explicit: Option<PathBuf>,
    cached: Option<PathBuf>,
    sibling_dir: &Path,
    cache_dir: &Path,
    canonicalize_non_explicit: bool,
) -> anyhow::Result<(PathBuf, String)> {
    match cached {
        Some(immutable)
            if explicit.is_none()
                && nonempty_env_path(env_var).is_none()
                && !sibling_dir.join(filename).is_file()
                && immutable.is_file() =>
        {
            let resolved = if canonicalize_non_explicit {
                canonicalize_normalized(&immutable).with_context(|| {
                    format!(
                        "canonicalize immutable cached {label} {}",
                        immutable.display()
                    )
                })?
            } else {
                immutable
            };
            Ok((resolved, "runtime_cache".to_string()))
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
            canonicalize_non_explicit,
        ),
    }
}

/// Resolve `vmlinux-<arch>` and `initrd-<arch>.cpio.gz` using `spec`.
pub(crate) fn resolve_kernel_and_initrd(
    spec: &RuntimePrepSpec,
    explicit_kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
    sibling_dir: &Path,
    cache_dir: &Path,
) -> anyhow::Result<ResolvedKernelAndInitrd> {
    let (kernel, _) = resolve_with_cached(
        "kernel",
        "--kernel",
        ENV_KERNEL,
        spec.kernel_filename,
        explicit_kernel,
        cached_kernel,
        sibling_dir,
        cache_dir,
        spec.canonicalize_non_explicit,
    )?;
    let (initrd, _) = resolve_with_cached(
        "initrd",
        "--initrd",
        ENV_INITRD,
        spec.initrd_filename,
        explicit_initrd,
        cached_initrd,
        sibling_dir,
        cache_dir,
        spec.canonicalize_non_explicit,
    )?;
    Ok(ResolvedKernelAndInitrd { kernel, initrd })
}

/// Resolve a single runtime artifact in priority order:
/// explicit CLI flag -> environment variable -> bundled sibling -> runtime cache.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_runtime_artifact(
    label: &str,
    cli_flag: &str,
    env_var: &str,
    filename: &str,
    explicit: Option<PathBuf>,
    env_override: Option<PathBuf>,
    sibling_dir: &Path,
    cache_dir: &Path,
    canonicalize_non_explicit: bool,
) -> anyhow::Result<(PathBuf, String)> {
    if let Some(path) = explicit {
        if !path.is_file() {
            bail!(
                "{label}_not_found: explicit {cli_flag} path does not exist or is not a file: {}",
                path.display()
            );
        }
        let canonical = canonicalize_normalized(&path).with_context(|| {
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
        let canonical = canonicalize_normalized(&path).with_context(|| {
            format!(
                "{label}_not_found: failed to canonicalize {env_var} path {}",
                path.display()
            )
        })?;
        return Ok((canonical, "explicit".to_string()));
    }
    let sibling = sibling_dir.join(filename);
    if sibling.is_file() {
        let resolved = if canonicalize_non_explicit {
            canonicalize_normalized(&sibling)
                .with_context(|| format!("canonicalize sibling {label} {}", sibling.display()))?
        } else {
            sibling
        };
        return Ok((resolved, "bundled_sibling".to_string()));
    }
    let cached = cache_dir.join(filename);
    if cached.is_file() {
        let resolved = if canonicalize_non_explicit {
            canonicalize_normalized(&cached)
                .with_context(|| format!("canonicalize cached {label} {}", cached.display()))?
        } else {
            cached
        };
        return Ok((resolved, "runtime_cache".to_string()));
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
    fn resolves_explicit_then_env_then_sibling_then_runtime_cache() {
        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("bin");
        let cache_dir = dir.path().join("cache/runtime");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();

        let filename = "vmlinux-test";
        let explicit = dir.path().join("explicit-kernel");
        let env_file = dir.path().join("env-kernel");
        let sibling = sibling_dir.join(filename);
        let cached = cache_dir.join(filename);
        fs::write(&explicit, b"e").unwrap();
        fs::write(&env_file, b"v").unwrap();
        fs::write(&sibling, b"s").unwrap();
        fs::write(&cached, b"c").unwrap();

        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            filename,
            Some(dir.path().join(".").join("explicit-kernel")),
            Some(env_file.clone()),
            &sibling_dir,
            &cache_dir,
            false,
        )
        .unwrap();
        assert_eq!(p, canonicalize_normalized(&explicit).unwrap());
        assert_eq!(src, "explicit");

        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            filename,
            None,
            Some(dir.path().join(".").join("env-kernel")),
            &sibling_dir,
            &cache_dir,
            false,
        )
        .unwrap();
        assert_eq!(p, canonicalize_normalized(&env_file).unwrap());
        assert_eq!(src, "explicit");

        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            filename,
            None,
            None,
            &sibling_dir,
            &cache_dir,
            false,
        )
        .unwrap();
        assert_eq!(p, sibling);
        assert_eq!(src, "bundled_sibling");

        fs::remove_file(&sibling).unwrap();
        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            filename,
            None,
            None,
            &sibling_dir,
            &cache_dir,
            false,
        )
        .unwrap();
        assert_eq!(p, cached);
        assert_eq!(src, "runtime_cache");

        fs::remove_file(&cached).unwrap();
        let err = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            filename,
            None,
            None,
            &sibling_dir,
            &cache_dir,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("kernel_not_found"), "{err}");
        assert!(err.contains("--kernel"), "{err}");
        assert!(err.contains(ENV_KERNEL), "{err}");
    }
}
