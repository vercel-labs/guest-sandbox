//! Resolution and protocol verification for RFC 0011 VM runtime artifacts:
//! `guest-sandbox-vz`, `vmlinux-arm64`, and `initrd-arm64.cpio.gz`.

use crate::runtime_prep::{
    daemon_sibling_dir, default_install_paths, resolve_kernel_and_initrd, resolve_with_cached,
    unoverridden_runtime_components, RuntimePrepSpec,
};
pub(crate) use crate::runtime_prep::{ensure_daemon_runtime_and_image, DaemonRuntimePrep};
use anyhow::Context;
use guest_sandbox_oci::{RuntimeComponent, RuntimeInstallPaths};
use guest_sandbox_vz::{
    default_runtime_dir, probe_vz_runner, query_vz_capabilities, VzRunnerBuild,
    DEFAULT_INITRD_FILENAME, DEFAULT_KERNEL_FILENAME, DEFAULT_VZ_RUNNER_FILENAME, ENV_VZ_RUNNER,
    VZ_RUNNER_PROTOCOL_VERSION,
};
use std::path::{Path, PathBuf};

const VZ_RUNTIME_SPEC: RuntimePrepSpec = RuntimePrepSpec {
    binary_label: "vz_runner",
    binary_cli_flag: "--vz-runner",
    binary_env_var: ENV_VZ_RUNNER,
    binary_filename: DEFAULT_VZ_RUNNER_FILENAME,
    binary_component: RuntimeComponent::VzRunner,
    kernel_filename: DEFAULT_KERNEL_FILENAME,
    initrd_filename: DEFAULT_INITRD_FILENAME,
    canonicalize_non_explicit: false,
    platform_missing_hint: None,
};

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
        VZ_RUNTIME_SPEC.binary_label,
        VZ_RUNTIME_SPEC.binary_cli_flag,
        VZ_RUNTIME_SPEC.binary_env_var,
        VZ_RUNTIME_SPEC.binary_filename,
        explicit_runner,
        cached_runner,
        &sibling_dir,
        &cache_dir,
        VZ_RUNTIME_SPEC.canonicalize_non_explicit,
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

    let resolved = resolve_kernel_and_initrd(
        &VZ_RUNTIME_SPEC,
        explicit_kernel,
        cached_kernel,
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
        kernel: resolved.kernel,
        initrd: resolved.initrd,
    })
}

/// Return default runtime installation paths (`~/.cache/guest-sandbox/{runtime,images}`).
#[must_use]
#[allow(dead_code)]
pub fn default_vz_install_paths() -> RuntimeInstallPaths {
    default_install_paths()
}

/// Determine which pinned GHCR runtime components are not overridden by CLI flags,
/// environment variables, or sibling files beside the executable.
#[must_use]
#[allow(dead_code)]
pub fn unoverridden_vz_runtime_components(
    explicit_image: Option<&Path>,
    explicit_runner: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    sibling_dir: &Path,
) -> Vec<RuntimeComponent> {
    unoverridden_runtime_components(
        &VZ_RUNTIME_SPEC,
        explicit_image,
        explicit_runner,
        explicit_kernel,
        explicit_initrd,
        sibling_dir,
    )
}

/// Ensure missing or outdated pinned runtime artifacts are installed (auto-pulling from
/// GHCR unless `offline` is set), and resolve the effective base ext4 disk path plus
/// immutable digest-keyed runtime binary paths when resolved from runtime cache.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub async fn ensure_vz_daemon_runtime_and_image(
    explicit_image: Option<&Path>,
    explicit_runner: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    offline: bool,
) -> anyhow::Result<DaemonRuntimePrep> {
    ensure_daemon_runtime_and_image(
        &VZ_RUNTIME_SPEC,
        explicit_image,
        explicit_runner,
        explicit_kernel,
        explicit_initrd,
        offline,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn unoverridden_components_skip_explicit_and_sibling_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("bin");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::write(sibling_dir.join(DEFAULT_VZ_RUNNER_FILENAME), b"r").unwrap();

        let explicit_img = dir.path().join("disk.ext4");
        let needed =
            unoverridden_vz_runtime_components(Some(&explicit_img), None, None, None, &sibling_dir);
        assert!(needed.contains(&RuntimeComponent::Kernel));
        assert!(!needed.contains(&RuntimeComponent::VzRunner));
        assert!(!needed.contains(&RuntimeComponent::Node24));
    }
}
