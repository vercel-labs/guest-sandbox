//! Resolution and protocol verification for RFC 0011 VM runtime artifacts:
//! `guest-sandbox-vz`, `vmlinux-arm64`, and `initrd-arm64.cpio.gz`.

use anyhow::{bail, Context};
use guest_sandbox_oci::{OciClientConfig, RuntimeComponent, RuntimeInstallPaths, RuntimeInstaller};
use guest_sandbox_vz::{
    default_base_image_path, default_images_dir, default_runtime_dir, probe_vz_runner,
    query_vz_capabilities, VzRunnerBuild, DEFAULT_BASE_IMAGE_FILENAME, DEFAULT_INITRD_FILENAME,
    DEFAULT_KERNEL_FILENAME, DEFAULT_VZ_RUNNER_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL,
    ENV_VZ_RUNNER, VZ_RUNNER_PROTOCOL_VERSION,
};
use std::path::{Path, PathBuf};

/// Resolved and validated VM runtime artifacts used by [`guest_sandbox_vz::VzProvider`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VzRuntimeArtifacts {
    /// Path to the validated protocol-1 `guest-sandbox-vz` binary.
    pub vz_runner: PathBuf,
    /// Acquisition source (`explicit`, `bundled_sibling`, or `runtime_cache`).
    pub vz_runner_source: String,
    /// Build metadata reported by `guest-sandbox-vz --version-json`.
    pub vz_runner_build: VzRunnerBuild,
    /// Whether Apple Silicon Rosetta `x86_64` emulation is available on this host.
    pub rosetta_available: bool,
    /// Whether `Virtualization.framework` live VM save/restore is supported on this host.
    pub save_restore_supported: bool,
    /// Whether `Virtualization.framework` live VM save/restore is supported with Rosetta attached.
    pub save_restore_with_rosetta_supported: bool,
    /// Path to the guest Linux kernel image (`vmlinux-arm64`).
    pub kernel: PathBuf,
    /// Path to the guest initramfs (`initrd-arm64.cpio.gz`).
    pub initrd: PathBuf,
}

/// Result of ensuring daemon runtime artifacts before VM/network preflight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonRuntimePrep {
    /// Canonical ext4 rootfs image path for this daemon instance.
    pub image_path: PathBuf,
    /// Immutable digest-keyed `guest-sandbox-vz` binary path when using runtime cache.
    pub cached_vz_runner: Option<PathBuf>,
    /// Immutable digest-keyed `vmlinux-arm64` path when using runtime cache.
    pub cached_kernel: Option<PathBuf>,
    /// Immutable digest-keyed `initrd-arm64.cpio.gz` path when using runtime cache.
    pub cached_initrd: Option<PathBuf>,
    /// Expected expanded SHA-256 hex digest for the auto-pulled default `node24` image.
    /// Enforced during `startup::prepare_image_with_expected` when pinning `base.img`.
    pub expected_image_sha256: Option<String>,
}

/// Resolve and verify `guest-sandbox-vz`, `vmlinux-arm64`, and `initrd-arm64.cpio.gz`.
///
/// Resolution order for each artifact:
/// 1. Explicit CLI flag (`--vz-runner`, `--kernel`, `--initrd`).
/// 2. Environment variable (`GUEST_SANDBOX_VZ_RUNNER`, `GUEST_SANDBOX_KERNEL`, `GUEST_SANDBOX_INITRD`).
/// 3. Sibling file next to the daemon executable.
/// 4. `~/.cache/guest-sandbox/runtime/<filename>`.
pub fn prepare_vz_runtime(
    explicit_runner: Option<PathBuf>,
    explicit_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
) -> anyhow::Result<VzRuntimeArtifacts> {
    prepare_vz_runtime_with_cached_paths(
        explicit_runner,
        None,
        explicit_kernel,
        None,
        explicit_initrd,
        None,
    )
}

/// Variant of [`prepare_vz_runtime`] that accepts immutable digest-keyed
/// runtime-cache paths for `guest-sandbox-vz`, `vmlinux-arm64`, and `initrd-arm64.cpio.gz`
/// so concurrent pulls cannot mutate a running daemon's VM boot inputs.
pub fn prepare_vz_runtime_with_cached_paths(
    explicit_runner: Option<PathBuf>,
    cached_runner: Option<PathBuf>,
    explicit_kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    explicit_initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
) -> anyhow::Result<VzRuntimeArtifacts> {
    let sibling_dir = daemon_sibling_dir()?;
    let cache_dir = default_runtime_dir();

    let (vz_runner, vz_runner_source) = resolve_with_cached(
        "vz_runner",
        "--vz-runner",
        ENV_VZ_RUNNER,
        DEFAULT_VZ_RUNNER_FILENAME,
        explicit_runner,
        cached_runner,
        &sibling_dir,
        &cache_dir,
    )?;
    let vz_runner_build = probe_vz_runner(&vz_runner)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "vz_runner_probe: failed validating protocol-{VZ_RUNNER_PROTOCOL_VERSION} runner at {}",
                vz_runner.display()
            )
        })?;
    let (rosetta_available, save_restore_supported, save_restore_with_rosetta_supported) =
        match query_vz_capabilities(&vz_runner) {
            Ok(caps) => (
                caps.rosetta_available,
                caps.save_restore_supported,
                caps.save_restore_with_rosetta_supported,
            ),
            Err(error) => {
                tracing::warn!(
                    runner = %vz_runner.display(),
                    error = %error,
                    "failed querying guest-sandbox-vz capabilities; defaulting to arm64-only without save/restore"
                );
                (false, false, false)
            }
        };

    let (kernel, _) = resolve_with_cached(
        "kernel",
        "--kernel",
        ENV_KERNEL,
        DEFAULT_KERNEL_FILENAME,
        explicit_kernel,
        cached_kernel,
        &sibling_dir,
        &cache_dir,
    )?;
    let (initrd, _) = resolve_with_cached(
        "initrd",
        "--initrd",
        ENV_INITRD,
        DEFAULT_INITRD_FILENAME,
        explicit_initrd,
        cached_initrd,
        &sibling_dir,
        &cache_dir,
    )?;

    Ok(VzRuntimeArtifacts {
        vz_runner,
        vz_runner_source,
        vz_runner_build,
        rosetta_available,
        save_restore_supported,
        save_restore_with_rosetta_supported,
        kernel,
        initrd,
    })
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

/// Return default runtime installation paths (`~/.cache/guest-sandbox/{runtime,images}`).
#[must_use]
pub fn default_install_paths() -> RuntimeInstallPaths {
    RuntimeInstallPaths {
        runtime_dir: default_runtime_dir(),
        images_dir: default_images_dir(),
        default_image_filename: DEFAULT_BASE_IMAGE_FILENAME.to_string(),
    }
}

/// Determine which pinned GHCR runtime components are not overridden by CLI flags,
/// environment variables, or sibling files beside the executable.
#[must_use]
pub fn unoverridden_runtime_components(
    explicit_image: Option<&Path>,
    explicit_runner: Option<&Path>,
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
    let has_kernel = has_env_or_flag(explicit_kernel, ENV_KERNEL, DEFAULT_KERNEL_FILENAME);
    let has_initrd = has_env_or_flag(explicit_initrd, ENV_INITRD, DEFAULT_INITRD_FILENAME);
    if !has_kernel || !has_initrd {
        needed.push(RuntimeComponent::Kernel);
    }
    if !has_env_or_flag(explicit_runner, ENV_VZ_RUNNER, DEFAULT_VZ_RUNNER_FILENAME) {
        needed.push(RuntimeComponent::VzRunner);
    }
    if explicit_image.is_none() && nonempty_env_path(ENV_BASE_IMAGE).is_none() {
        needed.push(RuntimeComponent::Node24);
    }
    needed
}

/// Ensure missing or outdated pinned runtime artifacts are installed (auto-pulling from
/// GHCR unless `offline` is set), and resolve the effective base ext4 disk path plus
/// immutable digest-keyed runtime binary paths when resolved from runtime cache.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub async fn ensure_daemon_runtime_and_image(
    explicit_image: Option<&Path>,
    explicit_runner: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    offline: bool,
) -> anyhow::Result<DaemonRuntimePrep> {
    let sibling_dir = daemon_sibling_dir()?;
    let needed = unoverridden_runtime_components(
        explicit_image,
        explicit_runner,
        explicit_kernel,
        explicit_initrd,
        &sibling_dir,
    );
    let (cached_vz_runner, cached_kernel, cached_initrd, expected_image_sha256) = if needed
        .is_empty()
    {
        (None, None, None, None)
    } else {
        let installer = RuntimeInstaller::with_embedded_lock(
            default_install_paths(),
            OciClientConfig::default(),
        )
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        let report = installer
            .ensure_components(&needed, offline, false, None)
            .await
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        let has_kernel_override = |flag: Option<&Path>, env_name: &str, filename: &str| {
            flag.is_some()
                || nonempty_env_path(env_name).is_some()
                || sibling_dir.join(filename).is_file()
        };
        let runner = needed
            .contains(&RuntimeComponent::VzRunner)
            .then_some(report.immutable_vz_runner_path)
            .flatten();
        let kernel = (!has_kernel_override(explicit_kernel, ENV_KERNEL, DEFAULT_KERNEL_FILENAME))
            .then_some(report.immutable_kernel_path);
        let initrd = (!has_kernel_override(explicit_initrd, ENV_INITRD, DEFAULT_INITRD_FILENAME))
            .then_some(report.immutable_initrd_path);
        let expected_img = needed
            .contains(&RuntimeComponent::Node24)
            .then_some(report.default_image_expected_sha256);
        (runner, kernel, initrd, expected_img)
    };

    let image_path = if let Some(path) = explicit_image {
        path.canonicalize().context("resolve base disk image")?
    } else if let Some(env_img) = nonempty_env_path(ENV_BASE_IMAGE) {
        env_img
            .canonicalize()
            .context("resolve GUEST_SANDBOX_BASE_IMAGE base disk image")?
    } else {
        default_base_image_path()
            .canonicalize()
            .context("resolve default node24 base disk image")?
    };

    Ok(DaemonRuntimePrep {
        image_path,
        cached_vz_runner,
        cached_kernel,
        cached_initrd,
        expected_image_sha256,
    })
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
    fn resolves_explicit_then_env_then_sibling_then_runtime_cache() {
        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("bin");
        let cache_dir = dir.path().join("cache/runtime");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();

        let explicit = dir.path().join("explicit-kernel");
        let env_file = dir.path().join("env-kernel");
        let sibling = sibling_dir.join(DEFAULT_KERNEL_FILENAME);
        let cached = cache_dir.join(DEFAULT_KERNEL_FILENAME);
        fs::write(&explicit, b"e").unwrap();
        fs::write(&env_file, b"v").unwrap();
        fs::write(&sibling, b"s").unwrap();
        fs::write(&cached, b"c").unwrap();

        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            DEFAULT_KERNEL_FILENAME,
            Some(dir.path().join(".").join("explicit-kernel")),
            Some(env_file.clone()),
            &sibling_dir,
            &cache_dir,
        )
        .unwrap();
        assert_eq!(p, explicit.canonicalize().unwrap());
        assert_eq!(src, "explicit");

        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            DEFAULT_KERNEL_FILENAME,
            None,
            Some(dir.path().join(".").join("env-kernel")),
            &sibling_dir,
            &cache_dir,
        )
        .unwrap();
        assert_eq!(p, env_file.canonicalize().unwrap());
        assert_eq!(src, "explicit");

        let (p, src) = resolve_runtime_artifact(
            "kernel",
            "--kernel",
            ENV_KERNEL,
            DEFAULT_KERNEL_FILENAME,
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
            "kernel",
            "--kernel",
            ENV_KERNEL,
            DEFAULT_KERNEL_FILENAME,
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
            "kernel",
            "--kernel",
            ENV_KERNEL,
            DEFAULT_KERNEL_FILENAME,
            None,
            None,
            &sibling_dir,
            &cache_dir,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("kernel_not_found"), "{err}");
        assert!(err.contains("--kernel"), "{err}");
        assert!(err.contains(ENV_KERNEL), "{err}");
    }

    #[test]
    fn unoverridden_components_skip_explicit_and_sibling_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("bin");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::write(sibling_dir.join(DEFAULT_VZ_RUNNER_FILENAME), b"r").unwrap();

        let explicit_img = dir.path().join("disk.ext4");
        let needed =
            unoverridden_runtime_components(Some(&explicit_img), None, None, None, &sibling_dir);
        assert!(needed.contains(&RuntimeComponent::Kernel));
        assert!(!needed.contains(&RuntimeComponent::VzRunner));
        assert!(!needed.contains(&RuntimeComponent::Node24));
    }
}
