//! Resolution, auto-pull, and host readiness verification for Linux KVM
//! Firecracker runtime artifacts (`firecracker`, `vmlinux-<arch>`,
//! `initrd-<arch>.cpio.gz`, and default `node24` rootfs) (RFC 0013).

use crate::runtime_prep::{
    daemon_sibling_dir, resolve_kernel_and_initrd, resolve_with_cached,
    unoverridden_runtime_components, RuntimePrepSpec,
};
pub(crate) use crate::runtime_prep::{ensure_daemon_runtime_and_image, DaemonRuntimePrep};
#[cfg(target_os = "linux")]
use anyhow::bail;
use anyhow::Context;
use guest_sandbox_linux::{
    check_linux_host_readiness, default_initrd_filename, default_kernel_filename,
    default_runtime_dir, probe_firecracker_version, LinuxDoctorReport, DEFAULT_VMM_BINARY_FILENAME,
    ENV_VMM_BINARY,
};
use guest_sandbox_oci::RuntimeComponent;
use std::path::{Path, PathBuf};

fn linux_runtime_spec() -> RuntimePrepSpec {
    RuntimePrepSpec {
        binary_label: "vmm_binary",
        binary_cli_flag: "--vmm-binary",
        binary_env_var: ENV_VMM_BINARY,
        binary_filename: DEFAULT_VMM_BINARY_FILENAME,
        binary_component: RuntimeComponent::Firecracker,
        kernel_filename: default_kernel_filename(),
        initrd_filename: default_initrd_filename(),
        canonicalize_non_explicit: false,
        platform_missing_hint: Some(
            "or update runtime-lock.json after publishing Linux runtime artifacts.",
        ),
    }
}

/// Resolved and validated Linux KVM runtime artifacts used by
/// [`guest_sandbox_linux::LinuxProvider`].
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

/// Resolve and verify `firecracker`, `vmlinux-<arch>`, `initrd-<arch>.cpio.gz`,
/// and Linux KVM host readiness.
///
/// Resolution order for each artifact:
/// 1. Explicit CLI flag (`--vmm-binary`, `--kernel`, `--initrd`).
/// 2. Environment variable (`GUEST_SANDBOX_VMM_BINARY`, `GUEST_SANDBOX_KERNEL`, `GUEST_SANDBOX_INITRD`).
/// 3. Sibling file next to the daemon executable.
/// 4. `~/.cache/guest-sandbox/runtime/<filename>`.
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

    let spec = linux_runtime_spec();
    let sibling_dir = daemon_sibling_dir()?;
    let cache_dir = default_runtime_dir();

    let (vmm_binary, vmm_binary_source) = resolve_with_cached(
        spec.binary_label,
        spec.binary_cli_flag,
        spec.binary_env_var,
        spec.binary_filename,
        explicit_vmm_binary,
        cached_vmm_binary,
        &sibling_dir,
        &cache_dir,
        spec.canonicalize_non_explicit,
    )?;
    let firecracker_version = probe_firecracker_version(&vmm_binary)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "firecracker_probe: failed validating Firecracker binary at {}",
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

    Ok(LinuxRuntimeArtifacts {
        vmm_binary,
        vmm_binary_source,
        firecracker_version,
        kernel: resolved.kernel,
        initrd: resolved.initrd,
        doctor_report,
    })
}

/// Determine which pinned GHCR runtime components are not overridden by CLI flags,
/// environment variables, or sibling files beside the executable.
#[must_use]
#[allow(dead_code)]
pub fn unoverridden_linux_runtime_components(
    explicit_image: Option<&Path>,
    explicit_vmm_binary: Option<&Path>,
    explicit_kernel: Option<&Path>,
    explicit_initrd: Option<&Path>,
    sibling_dir: &Path,
) -> Vec<RuntimeComponent> {
    let spec = linux_runtime_spec();
    unoverridden_runtime_components(
        &spec,
        explicit_image,
        explicit_vmm_binary,
        explicit_kernel,
        explicit_initrd,
        sibling_dir,
    )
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
) -> anyhow::Result<DaemonRuntimePrep> {
    let spec = linux_runtime_spec();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_prep::format_lock_error;
    use guest_sandbox_oci::OciError;
    use std::fs;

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
        let spec = linux_runtime_spec();
        let err = format_lock_error(
            &spec,
            &OciError::PlatformNotFound {
                reference: "runtime-lock.json".to_string(),
                detail: "firecracker runner is not yet pinned in runtime-lock.json".to_string(),
            },
        )
        .to_string();
        assert!(err.contains("--vmm-binary"), "{err}");
        assert!(err.contains(ENV_VMM_BINARY), "{err}");
        assert!(err.contains("--kernel"), "{err}");
        assert!(err.contains("--initrd"), "{err}");
        assert!(err.contains("--image"), "{err}");
    }
}
