//! Host readiness diagnostics for `local-sandbox doctor` (macOS and Linux).

use anyhow::bail;
use clap::Args;
use local_sandbox_linux::{KvmStatus, ReflinkStatus};
use local_sandbox_oci::{
    ArtifactCacheState, OciClientConfig, OciError, RuntimeArtifactStatus, RuntimeInstallPaths,
    RuntimeInstaller,
};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Arguments for `local-sandbox doctor`.
#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub(crate) json: bool,
    /// Sandbox data directory to inspect (defaults to `~/.cache/local-sandbox/sandboxes`).
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VirtualizationCheck {
    pub(crate) status: String,
    pub(crate) detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) kvm: Option<KvmStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) is_wsl: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rosetta_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) save_restore_supported: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StorageCheck {
    pub(crate) data_dir: PathBuf,
    pub(crate) status: String,
    pub(crate) detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reflink: Option<ReflinkStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) warning: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuntimeArtifactsCheck {
    pub(crate) status: String,
    pub(crate) detail: String,
    pub(crate) artifacts: Vec<RuntimeArtifactStatus>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DoctorReport {
    pub(crate) os: String,
    pub(crate) arch: String,
    pub(crate) provider: String,
    pub(crate) ready: bool,
    pub(crate) virtualization: VirtualizationCheck,
    pub(crate) storage: StorageCheck,
    pub(crate) runtime_artifacts: RuntimeArtifactsCheck,
    pub(crate) remediation: Vec<String>,
}

pub(crate) fn run(args: &DoctorArgs) -> anyhow::Result<()> {
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(local_sandbox_linux::default_sandboxes_dir);
    let report = collect_report(&data_dir);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_human(&report));
    }

    if !report.ready {
        bail!("host is not ready for local-sandbox (see diagnostics above)");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn collect_linux_report(
    data_dir: &Path,
    remediation: &mut Vec<String>,
) -> (String, bool, VirtualizationCheck, StorageCheck) {
    let linux = local_sandbox_linux::check_linux_host_readiness(data_dir);
    let ready = linux.is_ready();
    remediation.extend(linux.remediation().iter().cloned());

    let (virt_status, virt_detail) = match &linux.kvm_status {
        KvmStatus::Ready => (
            "ok".to_string(),
            format!("{} is readable and writable", linux.kvm_device.display()),
        ),
        KvmStatus::PermissionDenied { detail, .. }
        | KvmStatus::DeviceMissing { detail, .. }
        | KvmStatus::Unavailable { detail, .. } => ("fail".to_string(), detail.clone()),
    };

    let (mut storage_status, mut storage_detail) = match &linux.reflink_status {
        ReflinkStatus::Supported => (
            "ok".to_string(),
            "filesystem supports instant copy-on-write FICLONE reflinks".to_string(),
        ),
        ReflinkStatus::UnsupportedFallback { detail } | ReflinkStatus::Unavailable { detail } => {
            ("info".to_string(), detail.clone())
        }
    };
    if let Some(ref warning) = linux.wsl_windows_fs_warning {
        storage_status = "warn".to_string();
        storage_detail.clone_from(warning);
        remediation.push(
            "Move sandbox storage off `/mnt/<drive>` onto the native WSL2 Linux ext4 filesystem (for example `--data-dir \"$HOME/.cache/local-sandbox/sandboxes\"`).".to_string(),
        );
    }

    (
        "kvm-firecracker".to_string(),
        ready,
        VirtualizationCheck {
            status: virt_status,
            detail: virt_detail,
            kvm: Some(linux.kvm_status),
            is_wsl: Some(linux.is_wsl),
            rosetta_available: None,
            save_restore_supported: Some(ready),
        },
        StorageCheck {
            data_dir: linux.data_dir,
            status: storage_status,
            detail: storage_detail,
            reflink: Some(linux.reflink_status),
            warning: linux.wsl_windows_fs_warning,
        },
    )
}

pub(crate) fn collect_report(data_dir: &Path) -> DoctorReport {
    let runtime_artifacts = check_runtime_artifacts();
    let mut remediation = Vec::new();

    #[cfg(target_os = "linux")]
    let (provider, ready, virtualization, storage) =
        collect_linux_report(data_dir, &mut remediation);

    #[cfg(target_os = "macos")]
    let (provider, ready, virtualization, storage) = {
        let (ready, virtualization, mac_remediation) = check_macos_virtualization();
        remediation.extend(mac_remediation);
        let storage = StorageCheck {
            data_dir: data_dir.to_path_buf(),
            status: "ok".to_string(),
            detail: "macOS uses copy-on-write `cp -c` clones on APFS".to_string(),
            reflink: None,
            warning: None,
        };
        ("vz".to_string(), ready, virtualization, storage)
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (provider, ready, virtualization, storage) = {
        let detail = format!(
            "local-sandbox VM providers require macOS (Apple Silicon) or Linux with KVM (current OS: {})",
            std::env::consts::OS
        );
        remediation.push(
            "Use `--in-memory` on unsupported hosts, or run on Linux with /dev/kvm or Apple Silicon macOS.".to_string(),
        );
        (
            "unsupported".to_string(),
            false,
            VirtualizationCheck {
                status: "fail".to_string(),
                detail,
                kvm: None,
                is_wsl: None,
                rosetta_available: None,
                save_restore_supported: None,
            },
            StorageCheck {
                data_dir: data_dir.to_path_buf(),
                status: "info".to_string(),
                detail: "filesystem clone probing is not available on this OS".to_string(),
                reflink: None,
                warning: None,
            },
        )
    };

    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    };

    DoctorReport {
        os: std::env::consts::OS.to_string(),
        arch: arch.to_string(),
        provider,
        ready,
        virtualization,
        storage,
        runtime_artifacts,
        remediation,
    }
}

#[cfg(target_os = "macos")]
fn check_macos_virtualization() -> (bool, VirtualizationCheck, Vec<String>) {
    if std::env::consts::ARCH != "aarch64" {
        return (
            false,
            VirtualizationCheck {
                status: "fail".to_string(),
                detail: format!(
                    "macOS Virtualization.framework provider requires Apple Silicon (arm64); detected {}",
                    std::env::consts::ARCH
                ),
                kvm: None,
                is_wsl: None,
                rosetta_available: None,
                save_restore_supported: None,
            },
            vec!["Run on an Apple Silicon Mac (arm64) or use `--in-memory` for API testing.".to_string()],
        );
    }

    let runner_path = find_local_vz_runner();
    if let Some(runner) = runner_path {
        match local_sandbox_vz::query_vz_capabilities(&runner) {
            Ok(caps) => {
                let detail = format!(
                    "Virtualization.framework available (runner: {}, rosetta={}, save_restore={})",
                    runner.display(),
                    caps.rosetta_available,
                    caps.save_restore_supported
                );
                return (
                    true,
                    VirtualizationCheck {
                        status: "ok".to_string(),
                        detail,
                        kvm: None,
                        is_wsl: None,
                        rosetta_available: Some(caps.rosetta_available),
                        save_restore_supported: Some(caps.save_restore_supported),
                    },
                    Vec::new(),
                );
            }
            Err(error) => {
                return (
                    false,
                    VirtualizationCheck {
                        status: "fail".to_string(),
                        detail: format!(
                            "failed probing Virtualization.framework via {}: {error}",
                            runner.display()
                        ),
                        kvm: None,
                        is_wsl: None,
                        rosetta_available: None,
                        save_restore_supported: None,
                    },
                    vec![
                        "Re-pull the pinned runner with `local-sandbox runtime pull --force --only vz-runner`.".to_string(),
                    ],
                );
            }
        }
    }

    (
        true,
        VirtualizationCheck {
            status: "ok".to_string(),
            detail: "Apple Silicon macOS detected; Virtualization.framework runner will be auto-pulled on first start (or run `local-sandbox runtime pull`)".to_string(),
            kvm: None,
            is_wsl: None,
            rosetta_available: None,
            save_restore_supported: None,
        },
        Vec::new(),
    )
}

#[cfg(target_os = "macos")]
fn find_local_vz_runner() -> Option<PathBuf> {
    if let Some(env_path) =
        std::env::var_os(local_sandbox_vz::ENV_VZ_RUNNER).filter(|v| !v.is_empty())
    {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join(local_sandbox_vz::DEFAULT_VZ_RUNNER_FILENAME);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let cached = local_sandbox_vz::default_vz_runner_path();
    cached.is_file().then_some(cached)
}

fn check_runtime_artifacts() -> RuntimeArtifactsCheck {
    let paths = RuntimeInstallPaths {
        runtime_dir: local_sandbox_linux::default_runtime_dir(),
        images_dir: local_sandbox_linux::default_images_dir(),
        default_image_filename: local_sandbox_linux::DEFAULT_BASE_IMAGE_FILENAME.to_string(),
    };
    let installer = match RuntimeInstaller::with_embedded_lock(paths, OciClientConfig::default()) {
        Ok(installer) => installer,
        Err(error) => {
            return RuntimeArtifactsCheck {
                status: "warn".to_string(),
                detail: format!("failed loading embedded runtime-lock.json: {error}"),
                artifacts: Vec::new(),
            };
        }
    };

    match installer.status() {
        Ok(artifacts) => {
            let total = artifacts.len();
            let verified = artifacts
                .iter()
                .filter(|a| a.state == ArtifactCacheState::Verified)
                .count();
            let missing = artifacts
                .iter()
                .filter(|a| a.state == ArtifactCacheState::Missing)
                .count();
            let stale = artifacts
                .iter()
                .filter(|a| a.state == ArtifactCacheState::StaleOrModified)
                .count();
            if verified == total {
                RuntimeArtifactsCheck {
                    status: "ok".to_string(),
                    detail: format!("all {total} pinned runtime artifacts verified in cache"),
                    artifacts,
                }
            } else {
                RuntimeArtifactsCheck {
                    status: "info".to_string(),
                    detail: format!(
                        "{verified}/{total} verified ({missing} missing, {stale} stale); run `local-sandbox runtime pull` to populate cache"
                    ),
                    artifacts,
                }
            }
        }
        Err(OciError::PlatformNotFound { detail, .. }) => RuntimeArtifactsCheck {
            status: "info".to_string(),
            detail: format!(
                "pinned GHCR runtime artifacts not yet published for this host target ({detail}); \
                 pass explicit --vmm-binary / --kernel / --initrd / --image overrides"
            ),
            artifacts: Vec::new(),
        },
        Err(error) => RuntimeArtifactsCheck {
            status: "warn".to_string(),
            detail: format!("could not inspect runtime cache: {error}"),
            artifacts: Vec::new(),
        },
    }
}

pub(crate) fn render_human(report: &DoctorReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "local-sandbox doctor");
    let _ = writeln!(
        out,
        "  host:           {}/{} (provider: {})",
        report.os, report.arch, report.provider
    );
    let _ = writeln!(
        out,
        "  virtualization: [{}] {}",
        report.virtualization.status, report.virtualization.detail
    );
    if report.virtualization.is_wsl == Some(true) {
        let _ = writeln!(out, "  environment:    [info] WSL2 kernel detected");
    }
    let _ = writeln!(
        out,
        "  storage:        [{}] {} ({})",
        report.storage.status,
        report.storage.detail,
        report.storage.data_dir.display()
    );
    let _ = writeln!(
        out,
        "  runtime cache:  [{}] {}",
        report.runtime_artifacts.status, report.runtime_artifacts.detail
    );
    for artifact in &report.runtime_artifacts.artifacts {
        let label = match artifact.state {
            ArtifactCacheState::Verified => "verified",
            ArtifactCacheState::StaleOrModified => "stale",
            ArtifactCacheState::Missing => "missing",
        };
        let _ = writeln!(
            out,
            "    - [{label}] {}: {}",
            artifact.component.as_str(),
            artifact.path.display()
        );
    }
    let _ = writeln!(
        out,
        "  status:         {}",
        if report.ready { "ready" } else { "not ready" }
    );
    if !report.remediation.is_empty() {
        let _ = writeln!(out, "\nRemediation:");
        for step in &report.remediation {
            let _ = writeln!(out, "  - {step}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_human_and_json_report_for_missing_kvm_and_ready_host() {
        let not_ready = DoctorReport {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            provider: "kvm-firecracker".to_string(),
            ready: false,
            virtualization: VirtualizationCheck {
                status: "fail".to_string(),
                detail: "/dev/kvm exists but is not readable/writable".to_string(),
                kvm: Some(KvmStatus::PermissionDenied {
                    detail: "/dev/kvm permission denied".to_string(),
                    remediation: vec!["sudo usermod -aG kvm \"$USER\"".to_string()],
                }),
                is_wsl: Some(false),
                rosetta_available: None,
                save_restore_supported: None,
            },
            storage: StorageCheck {
                data_dir: PathBuf::from("/tmp/sandboxes"),
                status: "info".to_string(),
                detail: "ext4 sparse fallback".to_string(),
                reflink: Some(ReflinkStatus::UnsupportedFallback {
                    detail: "ext4 sparse fallback".to_string(),
                }),
                warning: None,
            },
            runtime_artifacts: RuntimeArtifactsCheck {
                status: "info".to_string(),
                detail: "0/4 verified".to_string(),
                artifacts: Vec::new(),
            },
            remediation: vec!["sudo usermod -aG kvm \"$USER\"".to_string()],
        };

        let human = render_human(&not_ready);
        assert!(human.contains("kvm-firecracker"), "{human}");
        assert!(human.contains("[fail]"), "{human}");
        assert!(human.contains("[info]"), "{human}");
        assert!(human.contains("not ready"), "{human}");
        assert!(human.contains("sudo usermod -aG kvm \"$USER\""), "{human}");

        let json = serde_json::to_string(&not_ready).unwrap();
        assert!(json.contains("\"ready\":false"), "{json}");
        assert!(json.contains("\"kvm-firecracker\""), "{json}");
    }
}
