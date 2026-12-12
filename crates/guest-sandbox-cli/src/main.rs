//! guest-sandbox command-line interface.

mod daemon_client;
mod doctor;
mod grants;
mod image_bundle;
mod pty_client;
mod run_cmd;
mod runtime_image;
mod sandbox_cmd;

use anyhow::{bail, Context};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use guest_sandbox_core::runtime::default_sandboxes_dir;
#[cfg(any(target_os = "macos", test))]
use guest_sandbox_core::runtime::DEFAULT_VZ_RUNNER_FILENAME;
use guest_sandbox_core::runtime::{
    canonicalize_normalized, check_legacy_vfkit_env, default_images_dir, default_kernel_filename,
    default_runtime_dir, host_native_architecture, validate_ext4_disk_image,
    DEFAULT_BASE_IMAGE_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL, ENV_VMM_BINARY,
    ENV_VZ_RUNNER,
};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use guest_sandbox_core::runtime::{default_base_image_path, default_initrd_filename};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use guest_sandbox_core::{
    CommandStatus, CommandWait, CreateCommandRequest, CreateSandboxRequest, FileWrite,
    ReadFileRequest, SandboxProvider, WriteFilesRequest,
};
use guest_sandbox_core::{SandboxArchitecture, SandboxId, SandboxInfo, SandboxStatus};
#[cfg(target_os = "linux")]
use guest_sandbox_linux::{
    check_linux_host_readiness, probe_firecracker_version,
    unpack_oci_layers as linux_unpack_oci_layers, LinuxConfig, LinuxImageResolver, LinuxProvider,
    UnpackOciRequest as LinuxUnpackOciRequest, DEFAULT_VMM_BINARY_FILENAME,
};
use guest_sandbox_oci::{
    is_default_image_alias, OciClientConfig, OciImageConfig, OciLayerInput, RuntimeComponent,
    RuntimeInstallPaths, RuntimeInstaller, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL,
};
#[cfg(target_os = "macos")]
use guest_sandbox_vz::{
    query_vz_capabilities, unpack_oci_layers as vz_unpack_oci_layers,
    UnpackOciRequest as VzUnpackOciRequest, VzConfig, VzImageResolver, VzProvider,
};
#[cfg(target_os = "windows")]
use guest_sandbox_windows::{
    check_windows_host_readiness, default_short_socket_root_dir, probe_openvmm_version,
    unpack_oci_layers as windows_unpack_oci_layers, UnpackOciRequest as WindowsUnpackOciRequest,
    WindowsConfig, WindowsImageResolver, WindowsProvider, DEFAULT_VMM_BINARY_FILENAME,
};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Parser)]
#[command(name = "guest-sandbox")]
#[command(about = "Manage local sandboxes and pure-OCI ext4 images")]
struct Args {
    /// Disable automatic GHCR runtime/image downloads; require pre-cached or explicit files.
    #[arg(long, global = true, env = "GUEST_SANDBOX_OFFLINE")]
    offline: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print CLI and contract health.
    Health,
    /// Check host virtualization, storage, and runtime cache readiness (macOS, Linux, and Windows).
    Doctor(doctor::DoctorArgs),
    /// Query host virtualization capabilities (`Virtualization.framework` on macOS, KVM Firecracker on Linux, WHP `OpenVMM` on Windows).
    Capabilities {
        /// Optional explicit path to the `guest-sandbox-vz` Swift runner binary (macOS).
        #[arg(long, env = ENV_VZ_RUNNER)]
        vz_runner: Option<PathBuf>,
        /// Optional explicit path to the VMM binary (Firecracker on Linux, `OpenVMM` on Windows).
        #[arg(long, env = ENV_VMM_BINARY)]
        vmm_binary: Option<PathBuf>,
    },
    /// Pull or inspect pinned GHCR runtime artifacts (`kernel`, `vz-runner`, `firecracker`, `openvmm`, `node24`).
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommand,
    },
    /// Unpack or validate pure-OCI ext4 root filesystem images.
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
    /// Package or install verified pure-OCI ext4 runtime disk bundles.
    RuntimeImage {
        #[command(subcommand)]
        command: runtime_image::Command,
    },
    /// Manage per-sandbox credential-binding grants on a running daemon.
    Grants(grants::GrantsArgs),
    /// Manage the per-user default `guest-sandbox-daemon` (`start`, `status`, `stop`).
    Daemon(sandbox_cmd::DaemonArgs),
    /// Print shell `export` lines for `GUEST_SANDBOX_ENDPOINT` and `GUEST_SANDBOX_TOKEN`.
    Env(sandbox_cmd::EnvArgs),
    /// Create a sandbox, optionally copy a workspace and bind SCB credentials, and run a command.
    Run(run_cmd::RunArgs),
    /// Create a new sandbox on the local daemon.
    Create(sandbox_cmd::CreateArgs),
    /// List sandboxes on the local daemon.
    #[command(alias = "ls")]
    List(sandbox_cmd::ListArgs),
    /// Execute a command in an existing sandbox.
    Exec(sandbox_cmd::ExecArgs),
    /// Open an interactive PTY shell inside an existing running sandbox.
    Connect(sandbox_cmd::ConnectArgs),
    /// Stop a running sandbox.
    Stop(sandbox_cmd::SandboxIdArgs),
    /// Delete a sandbox.
    Rm(sandbox_cmd::SandboxIdArgs),
    /// Copy files between the host and a sandbox (`<local>` <-> `<sandbox>:<path>`).
    Cp(sandbox_cmd::CpArgs),
    /// Create a snapshot of an existing sandbox.
    Snapshot(sandbox_cmd::SnapshotCreateArgs),
    /// List or delete sandbox snapshots.
    Snapshots(sandbox_cmd::SnapshotsArgs),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum RuntimeComponentArg {
    Kernel,
    VzRunner,
    Firecracker,
    Openvmm,
    Node24,
}

impl From<RuntimeComponentArg> for RuntimeComponent {
    fn from(arg: RuntimeComponentArg) -> Self {
        match arg {
            RuntimeComponentArg::Kernel => Self::Kernel,
            RuntimeComponentArg::VzRunner => Self::VzRunner,
            RuntimeComponentArg::Firecracker => Self::Firecracker,
            RuntimeComponentArg::Openvmm => Self::Openvmm,
            RuntimeComponentArg::Node24 => Self::Node24,
        }
    }
}

#[derive(Debug, Subcommand)]
enum RuntimeCommand {
    /// Pull and verify pinned runtime artifacts into `~/.cache/guest-sandbox/`.
    Pull {
        /// Re-download and verify even when cached files already match `runtime-lock.json`.
        #[arg(long)]
        force: bool,
        /// Pull only selected component(s) instead of all three.
        #[arg(long = "only", value_enum)]
        only: Vec<RuntimeComponentArg>,
    },
    /// Inspect local runtime cache state against `runtime-lock.json` without network I/O.
    Status,
}

#[derive(Debug, Subcommand)]
enum ImageCommand {
    /// Materialize ordered OCI tar layers into a pure ext4 disk image using an air-gapped microVM.
    Unpack {
        /// Ordered OCI layer tarball(s), applied from base to top (repeatable).
        #[arg(long = "layer", required = true)]
        layers: Vec<PathBuf>,
        /// Output path for the generated ext4 filesystem image.
        #[arg(long)]
        output: PathBuf,
        /// Sparse disk size in mebibytes.
        #[arg(long, default_value_t = DEFAULT_UNPACK_DISK_SIZE_MIB)]
        disk_size_mib: u64,
        /// Ext4 volume label (at most 16 safe ASCII characters).
        #[arg(long, default_value = DEFAULT_UNPACK_LABEL)]
        label: String,
        /// Optional OCI `WORKDIR` persisted to `/etc/guest-sandbox/oci-config.json`.
        #[arg(long)]
        workdir: Option<String>,
        /// Optional OCI `USER` (`user`, `uid`, `user:group`, or `uid:gid`).
        #[arg(long)]
        user: Option<String>,
        /// Optional OCI `ENV` entries (`KEY=VALUE`, repeatable).
        #[arg(long = "env")]
        envs: Vec<String>,
        /// Path to the guest Linux kernel (`vmlinux-<arch>`).
        #[arg(long, env = ENV_KERNEL)]
        kernel: Option<PathBuf>,
        /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`).
        #[arg(long, env = ENV_INITRD)]
        initrd: Option<PathBuf>,
        /// Path to the `guest-sandbox-vz` Swift runner binary (macOS).
        #[arg(long, env = ENV_VZ_RUNNER)]
        vz_runner: Option<PathBuf>,
        /// Path to the VMM binary (Firecracker on Linux, `OpenVMM` on Windows).
        #[arg(long, env = ENV_VMM_BINARY)]
        vmm_binary: Option<PathBuf>,
        /// Timeout in seconds for the air-gapped unpacker microVM.
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
    },
    /// Validate an ext4 disk image superblock and optionally run a live VM boot smoke check.
    Check {
        /// Path to the pure ext4 disk image to validate. Defaults to `~/.cache/guest-sandbox/images/default.ext4`.
        #[arg(long)]
        image: Option<PathBuf>,
        /// Also boot a live sandbox to verify command execution and file I/O.
        #[arg(long)]
        boot: bool,
        /// Path to the guest Linux kernel (`vmlinux-<arch>`), used with `--boot`.
        #[arg(long, env = ENV_KERNEL)]
        kernel: Option<PathBuf>,
        /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`), used with `--boot`.
        #[arg(long, env = ENV_INITRD)]
        initrd: Option<PathBuf>,
        /// Path to the `guest-sandbox-vz` Swift runner binary (macOS), used with `--boot`.
        #[arg(long, env = ENV_VZ_RUNNER)]
        vz_runner: Option<PathBuf>,
        /// Path to the VMM binary (Firecracker on Linux, `OpenVMM` on Windows), used with `--boot`.
        #[arg(long, env = ENV_VMM_BINARY)]
        vmm_binary: Option<PathBuf>,
    },
    /// Pull and unpack an OCI image into the local disk cache (`~/.cache/guest-sandbox/images/oci/`).
    Pull {
        /// OCI image reference (for example `alpine:3.21` or `ghcr.io/org/img:tag`).
        image: String,
        /// Target architecture (`arm64` or `amd64`). Defaults to the host native architecture.
        #[arg(long)]
        arch: Option<String>,
        /// Path to the guest Linux kernel (`vmlinux-<arch>`).
        #[arg(long, env = ENV_KERNEL)]
        kernel: Option<PathBuf>,
        /// Path to the guest initramfs (`initrd-<arch>.cpio.gz`).
        #[arg(long, env = ENV_INITRD)]
        initrd: Option<PathBuf>,
        /// Path to the `guest-sandbox-vz` Swift runner binary (macOS).
        #[arg(long, env = ENV_VZ_RUNNER)]
        vz_runner: Option<PathBuf>,
        /// Path to the VMM binary (Firecracker on Linux, `OpenVMM` on Windows).
        #[arg(long, env = ENV_VMM_BINARY)]
        vmm_binary: Option<PathBuf>,
    },
    /// List cached OCI ext4 images under `~/.cache/guest-sandbox/images/oci/`.
    Ls {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove a cached OCI image by tag reference or `sha256:` digest.
    Rm {
        /// Tag reference or `sha256:` digest (or unique hex prefix) to remove.
        target: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let offline = args.offline;

    match args.command {
        Command::Health => {
            let now = unix_time_ms();
            let info = SandboxInfo {
                id: SandboxId::new(),
                status: SandboxStatus::Created,
                architecture: SandboxArchitecture::Arm64,
                image: None,
                default_cwd: None,
                routes: Vec::new(),
                name: None,
                persistent: false,
                persist_processes: false,
                labels: std::collections::BTreeMap::new(),
                resources: guest_sandbox_core::SandboxResources::default(),
                created_at_unix_ms: now,
                expires_at_unix_ms: None,
                timeout_ms: None,
                status_updated_at_unix_ms: 0,
                network_policy: None,
            };
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Command::Doctor(doctor_args) => doctor::run(&doctor_args)?,
        Command::Capabilities {
            vz_runner,
            vmm_binary,
        } => {
            check_legacy_vfkit_env().map_err(|error| anyhow::anyhow!(error.to_string()))?;
            run_capabilities_command(vz_runner, vmm_binary, offline).await?;
        }
        Command::Runtime { command } => run_runtime_command(command, offline).await?,
        Command::Image { command } => run_image_command(command, offline).await?,
        Command::RuntimeImage { command } => runtime_image::run(command)?,
        Command::Grants(grants_args) => grants::run(grants_args).await?,
        Command::Daemon(daemon_args) => sandbox_cmd::run_daemon(daemon_args, offline).await?,
        Command::Env(env_args) => sandbox_cmd::run_env(env_args, offline).await?,
        Command::Run(run_args) => {
            let code = run_cmd::run_command(run_args, offline).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Command::Create(create_args) => sandbox_cmd::run_create(create_args, offline).await?,
        Command::List(list_args) => sandbox_cmd::run_list(list_args, offline).await?,
        Command::Exec(exec_args) => {
            let code = sandbox_cmd::run_exec(exec_args, offline).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Command::Connect(connect_args) => {
            let code = sandbox_cmd::run_connect(connect_args, offline).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Command::Stop(stop_args) => sandbox_cmd::run_stop(stop_args, offline).await?,
        Command::Rm(rm_args) => sandbox_cmd::run_rm(rm_args, offline).await?,
        Command::Cp(cp_args) => sandbox_cmd::run_cp(cp_args, offline).await?,
        Command::Snapshot(snap_args) => {
            sandbox_cmd::run_snapshot_create(snap_args, offline).await?;
        }
        Command::Snapshots(snaps_args) => sandbox_cmd::run_snapshots(snaps_args, offline).await?,
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows")),
    allow(clippy::unused_async)
)]
async fn run_capabilities_command(
    vz_runner: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    offline: bool,
) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = vmm_binary;
        let runner = resolve_or_pull_runtime_file(
            vz_runner,
            DEFAULT_VZ_RUNNER_FILENAME,
            "--vz-runner",
            RuntimeComponent::VzRunner,
            offline,
        )
        .await?;
        let caps =
            query_vz_capabilities(&runner).map_err(|error| anyhow::anyhow!(error.to_string()))?;
        println!("{}", serde_json::to_string_pretty(&caps)?);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = vz_runner;
        let doctor_report = check_linux_host_readiness(&default_sandboxes_dir());
        let vmm_path = if let Ok(path) = resolve_or_pull_runtime_file(
            vmm_binary,
            DEFAULT_VMM_BINARY_FILENAME,
            "--vmm-binary",
            RuntimeComponent::Firecracker,
            offline,
        )
        .await
        {
            Some(path)
        } else {
            let cached = guest_sandbox_linux::default_vmm_binary_path();
            cached.is_file().then_some(cached)
        };
        let firecracker_version = vmm_path
            .as_deref()
            .and_then(|p| probe_firecracker_version(p).ok());
        let provider = LinuxProvider::new(LinuxConfig::default());
        let caps = provider
            .capabilities()
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider": caps.provider,
                "architectures": caps.architectures,
                "features": caps.features,
                "kvm": doctor_report.kvm_status,
                "reflink": doctor_report.reflink_status,
                "isWsl": doctor_report.is_wsl,
                "vmmBinary": vmm_path,
                "firecrackerVersion": firecracker_version,
            }))?
        );
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let _ = vz_runner;
        let doctor_report = check_windows_host_readiness(&default_sandboxes_dir());
        let vmm_path = if let Ok(path) = resolve_or_pull_runtime_file(
            vmm_binary,
            DEFAULT_VMM_BINARY_FILENAME,
            "--vmm-binary",
            RuntimeComponent::Openvmm,
            offline,
        )
        .await
        {
            Some(path)
        } else {
            cli_runtime_installer()
                .ok()
                .and_then(|installer| installer.status().ok())
                .and_then(|statuses| {
                    statuses
                        .into_iter()
                        .find(|s| s.component == RuntimeComponent::Openvmm && s.path.is_file())
                        .map(|s| s.path)
                })
        };
        let openvmm_version = vmm_path
            .as_deref()
            .and_then(|p| probe_openvmm_version(p).ok());
        let provider = WindowsProvider::new(WindowsConfig::default());
        let caps = provider
            .capabilities()
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider": caps.provider,
                "architectures": caps.architectures,
                "features": caps.features,
                "whp": doctor_report.whp_status,
                "storage": doctor_report.storage_status,
                "vmmBinary": vmm_path,
                "openvmmVersion": openvmm_version,
            }))?
        );
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (vz_runner, vmm_binary, offline);
        bail!(
            "guest-sandbox capabilities is supported on macOS, Linux, and Windows (current OS: {})",
            std::env::consts::OS
        );
    }
}

async fn run_runtime_command(command: RuntimeCommand, offline: bool) -> anyhow::Result<()> {
    check_legacy_vfkit_env().map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let installer = cli_runtime_installer()?;
    match command {
        RuntimeCommand::Pull { force, only } => {
            let components: Vec<RuntimeComponent> = if only.is_empty() {
                installer.default_components().to_vec()
            } else {
                only.into_iter().map(RuntimeComponent::from).collect()
            };
            let report = installer
                .ensure_components(&components, offline, force, Some(&|msg| eprintln!("{msg}")))
                .await
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        RuntimeCommand::Status => {
            let statuses = installer
                .status()
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            println!("{}", serde_json::to_string_pretty(&statuses)?);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_image_command(command: ImageCommand, offline: bool) -> anyhow::Result<()> {
    check_legacy_vfkit_env().map_err(|error| anyhow::anyhow!(error.to_string()))?;
    match command {
        ImageCommand::Unpack {
            layers,
            output,
            disk_size_mib,
            label,
            workdir,
            user,
            envs,
            kernel,
            initrd,
            vz_runner,
            vmm_binary,
            timeout_secs,
        } => {
            validate_env_entries(&envs)?;
            let oci_config = build_oci_config(user, workdir, envs);
            let layer_inputs: Vec<OciLayerInput> =
                layers.into_iter().map(OciLayerInput::auto).collect();
            let timeout = Duration::from_secs(timeout_secs);

            #[cfg(target_os = "macos")]
            let report = {
                let _ = vmm_binary;
                let runner = resolve_or_pull_runtime_file(
                    vz_runner,
                    DEFAULT_VZ_RUNNER_FILENAME,
                    "--vz-runner",
                    RuntimeComponent::VzRunner,
                    offline,
                )
                .await?;
                let kernel = resolve_or_pull_runtime_file(
                    kernel,
                    default_kernel_filename(),
                    "--kernel",
                    RuntimeComponent::Kernel,
                    offline,
                )
                .await?;
                let initrd = resolve_or_pull_runtime_file(
                    initrd,
                    default_initrd_filename(),
                    "--initrd",
                    RuntimeComponent::Kernel,
                    offline,
                )
                .await?;

                let mut request =
                    VzUnpackOciRequest::new(runner, kernel, initrd, layer_inputs, output);
                request.disk_size_mib = disk_size_mib;
                request.label = Some(label);
                request.oci_config = oci_config;
                request.timeout = timeout;

                tokio::task::spawn_blocking(move || vz_unpack_oci_layers(request))
                    .await
                    .context("join OCI unpacker task")?
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?
            };

            #[cfg(target_os = "linux")]
            let report = {
                let _ = vz_runner;
                let vmm = resolve_or_pull_runtime_file(
                    vmm_binary,
                    DEFAULT_VMM_BINARY_FILENAME,
                    "--vmm-binary",
                    RuntimeComponent::Firecracker,
                    offline,
                )
                .await?;
                let kernel = resolve_or_pull_runtime_file(
                    kernel,
                    default_kernel_filename(),
                    "--kernel",
                    RuntimeComponent::Kernel,
                    offline,
                )
                .await?;
                let initrd = resolve_or_pull_runtime_file(
                    initrd,
                    default_initrd_filename(),
                    "--initrd",
                    RuntimeComponent::Kernel,
                    offline,
                )
                .await?;

                let mut request =
                    LinuxUnpackOciRequest::new(vmm, kernel, initrd, layer_inputs, output);
                request.disk_size_mib = disk_size_mib;
                request.label = Some(label);
                request.oci_config = oci_config;
                request.timeout = timeout;

                tokio::task::spawn_blocking(move || linux_unpack_oci_layers(request))
                    .await
                    .context("join Firecracker OCI unpacker task")?
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?
            };

            #[cfg(target_os = "windows")]
            let report = {
                let _ = vz_runner;
                let vmm = resolve_or_pull_runtime_file(
                    vmm_binary,
                    DEFAULT_VMM_BINARY_FILENAME,
                    "--vmm-binary",
                    RuntimeComponent::Openvmm,
                    offline,
                )
                .await?;
                let kernel = resolve_or_pull_runtime_file(
                    kernel,
                    default_kernel_filename(),
                    "--kernel",
                    RuntimeComponent::Kernel,
                    offline,
                )
                .await?;
                let initrd = resolve_or_pull_runtime_file(
                    initrd,
                    default_initrd_filename(),
                    "--initrd",
                    RuntimeComponent::Kernel,
                    offline,
                )
                .await?;

                let mut request =
                    WindowsUnpackOciRequest::new(vmm, kernel, initrd, layer_inputs, output);
                request.disk_size_mib = disk_size_mib;
                request.label = Some(label);
                request.oci_config = oci_config;
                request.timeout = timeout;

                tokio::task::spawn_blocking(move || windows_unpack_oci_layers(request))
                    .await
                    .context("join OpenVMM OCI unpacker task")?
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?
            };

            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                let _ = (
                    layer_inputs,
                    output,
                    disk_size_mib,
                    label,
                    oci_config,
                    kernel,
                    initrd,
                    vz_runner,
                    vmm_binary,
                    timeout,
                );
                bail!(
                    "OCI image unpack requires macOS, Linux, or Windows (current OS: {})",
                    std::env::consts::OS
                );
            }

            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        ImageCommand::Check {
            image,
            boot,
            kernel,
            initrd,
            vz_runner,
            vmm_binary,
        } => {
            run_image_check_command(image, boot, kernel, initrd, vz_runner, vmm_binary, offline)
                .await?;
        }
        ImageCommand::Pull {
            image,
            arch,
            kernel,
            initrd,
            vz_runner,
            vmm_binary,
        } => {
            run_image_pull_command(image, arch, kernel, initrd, vz_runner, vmm_binary, offline)
                .await?;
        }
        ImageCommand::Ls { json } => run_image_ls_command(json, offline)?,
        ImageCommand::Rm { target } => {
            #[cfg(target_os = "macos")]
            let report = VzImageResolver::from_config(&VzConfig {
                offline,
                ..VzConfig::default()
            })
            .remove_image(&target)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;

            #[cfg(target_os = "linux")]
            let report = LinuxImageResolver::from_config(&LinuxConfig {
                offline,
                ..LinuxConfig::default()
            })
            .remove_image(&target)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;

            #[cfg(target_os = "windows")]
            let report = WindowsImageResolver::from_config(&WindowsConfig {
                offline,
                ..WindowsConfig::default()
            })
            .remove_image(&target)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;

            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                let _ = target;
                bail!("image rm requires macOS, Linux, or Windows");
            }

            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            println!(
                "removed tags={} digests={} freed={}",
                report.removed_tags.len(),
                report.removed_digests.len(),
                format_bytes_human(report.freed_physical_bytes)
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows")),
    allow(clippy::unused_async)
)]
async fn run_image_pull_command(
    image: String,
    arch: Option<String>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    vz_runner: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    offline: bool,
) -> anyhow::Result<()> {
    let requested_arch = parse_cli_architecture(arch.as_deref())?;
    let native_arch = host_native_architecture();
    if is_default_image_alias(&image) {
        if let Some(req) = requested_arch {
            if req != native_arch {
                bail!("default node24 runtime image only supports {native_arch:?} on this host");
            }
        }
        let installer = cli_runtime_installer()?;
        let report = installer
            .ensure_components(&[RuntimeComponent::Node24], offline, false, None)
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        validate_ext4_disk_image(&report.default_image_path)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "image": "vercel/sandbox/node:24",
                "architecture": native_arch,
                "diskPath": report.default_image_path,
                "defaultCwd": serde_json::Value::Null,
            }))?
        );
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    let pulled = {
        let _ = vmm_binary;
        let runner = resolve_or_pull_runtime_file(
            vz_runner,
            DEFAULT_VZ_RUNNER_FILENAME,
            "--vz-runner",
            RuntimeComponent::VzRunner,
            offline,
        )
        .await?;
        let kernel = resolve_or_pull_runtime_file(
            kernel,
            default_kernel_filename(),
            "--kernel",
            RuntimeComponent::Kernel,
            offline,
        )
        .await?;
        let initrd = resolve_or_pull_runtime_file(
            initrd,
            default_initrd_filename(),
            "--initrd",
            RuntimeComponent::Kernel,
            offline,
        )
        .await?;
        let allow_amd64 = query_vz_capabilities(&runner).is_ok_and(|c| c.rosetta_available);
        let resolver = VzImageResolver::new(
            default_images_dir(),
            default_base_image_path(),
            runner,
            kernel,
            initrd,
            offline,
            allow_amd64,
            OciClientConfig::default(),
        );
        resolver
            .pull_image(&image, requested_arch)
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?
    };

    #[cfg(target_os = "linux")]
    let pulled = {
        let _ = vz_runner;
        let vmm = resolve_or_pull_runtime_file(
            vmm_binary,
            DEFAULT_VMM_BINARY_FILENAME,
            "--vmm-binary",
            RuntimeComponent::Firecracker,
            offline,
        )
        .await?;
        let kernel = resolve_or_pull_runtime_file(
            kernel,
            default_kernel_filename(),
            "--kernel",
            RuntimeComponent::Kernel,
            offline,
        )
        .await?;
        let initrd = resolve_or_pull_runtime_file(
            initrd,
            default_initrd_filename(),
            "--initrd",
            RuntimeComponent::Kernel,
            offline,
        )
        .await?;
        let resolver = LinuxImageResolver::new(
            default_images_dir(),
            default_base_image_path(),
            vmm,
            kernel,
            initrd,
            host_native_architecture(),
            offline,
            OciClientConfig::default(),
        );
        resolver
            .pull_image(&image, requested_arch)
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?
    };

    #[cfg(target_os = "windows")]
    let pulled = {
        let _ = vz_runner;
        let vmm = resolve_or_pull_runtime_file(
            vmm_binary,
            DEFAULT_VMM_BINARY_FILENAME,
            "--vmm-binary",
            RuntimeComponent::Openvmm,
            offline,
        )
        .await?;
        let kernel = resolve_or_pull_runtime_file(
            kernel,
            default_kernel_filename(),
            "--kernel",
            RuntimeComponent::Kernel,
            offline,
        )
        .await?;
        let initrd = resolve_or_pull_runtime_file(
            initrd,
            default_initrd_filename(),
            "--initrd",
            RuntimeComponent::Kernel,
            offline,
        )
        .await?;
        let resolver = WindowsImageResolver::new(
            default_images_dir(),
            default_base_image_path(),
            vmm,
            kernel,
            initrd,
            default_short_socket_root_dir(),
            host_native_architecture(),
            offline,
            OciClientConfig::default(),
        );
        resolver
            .pull_image(&image, requested_arch)
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (
            image,
            requested_arch,
            kernel,
            initrd,
            vz_runner,
            vmm_binary,
            offline,
        );
        bail!("image pull requires macOS, Linux, or Windows");
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "image": pulled.image_ref,
                "architecture": pulled.architecture,
                "diskPath": pulled.disk_path,
                "defaultCwd": pulled.default_cwd,
            }))?
        );
        Ok(())
    }
}

fn run_image_ls_command(json: bool, offline: bool) -> anyhow::Result<()> {
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (json, offline);
        bail!("image ls requires macOS, Linux, or Windows");
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        #[cfg(target_os = "macos")]
        let entries = VzImageResolver::from_config(&VzConfig {
            offline,
            ..VzConfig::default()
        })
        .list_images()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;

        #[cfg(target_os = "linux")]
        let entries = LinuxImageResolver::from_config(&LinuxConfig {
            offline,
            ..LinuxConfig::default()
        })
        .list_images()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;

        #[cfg(target_os = "windows")]
        let entries = WindowsImageResolver::from_config(&WindowsConfig {
            offline,
            ..WindowsConfig::default()
        })
        .list_images()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;

        if json {
            println!("{}", serde_json::to_string_pretty(&entries)?);
            return Ok(());
        }
        println!(
            "{:<36} {:<19} {:<7} {:<16} {:<10} DISK",
            "IMAGE", "DIGEST", "ARCH", "WORKDIR", "PHYSICAL"
        );
        for entry in entries {
            let image_label = if entry.tags.is_empty() {
                "<none>".to_string()
            } else {
                entry.tags.join(",")
            };
            let short_digest = entry
                .digest
                .strip_prefix("sha256:")
                .map_or(entry.digest.as_str(), |hex| &hex[..12.min(hex.len())]);
            let arch = match entry.architecture {
                SandboxArchitecture::Arm64 => "arm64",
                SandboxArchitecture::X86_64 => "amd64",
            };
            println!(
                "{:<36} sha256:{:<12} {:<7} {:<16} {:<10} {}",
                escape_terminal_text(&image_label),
                short_digest,
                arch,
                escape_terminal_text(entry.default_cwd.as_deref().unwrap_or("-")),
                format_bytes_human(entry.physical_bytes),
                escape_terminal_text(&entry.disk_path.display().to_string())
            );
        }
        Ok(())
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
fn escape_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            for escaped in ch.escape_default() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_cli_architecture(raw: Option<&str>) -> anyhow::Result<Option<SandboxArchitecture>> {
    match raw.map(str::trim) {
        None => Ok(None),
        Some("arm64" | "aarch64") => Ok(Some(SandboxArchitecture::Arm64)),
        Some("amd64" | "x86_64") => Ok(Some(SandboxArchitecture::X86_64)),
        Some(other) => bail!("invalid --arch {other:?}: expected arm64 or amd64"),
    }
}

#[allow(clippy::cast_precision_loss)]
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn format_bytes_human(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.1}GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1}MiB", bytes as f64 / MIB as f64)
    } else if bytes >= 1024 {
        format!("{:.1}KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes}B")
    }
}

#[allow(clippy::too_many_lines)]
async fn run_image_check_command(
    image: Option<PathBuf>,
    boot: bool,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    vz_runner: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    offline: bool,
) -> anyhow::Result<()> {
    let image_path = if let Some(path) = image {
        path
    } else if let Some(path) = std::env::var_os(ENV_BASE_IMAGE).filter(|v| !v.is_empty()) {
        PathBuf::from(path)
    } else {
        let installer = cli_runtime_installer()?;
        let report = installer
            .ensure_components(
                &[RuntimeComponent::Node24],
                offline,
                false,
                Some(&|msg| eprintln!("{msg}")),
            )
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        report.default_image_path
    };
    validate_ext4_disk_image(&image_path).map_err(|error| anyhow::anyhow!(error.to_string()))?;

    if boot {
        #[cfg(target_os = "macos")]
        {
            let _ = vmm_binary;
            let runner = resolve_or_pull_runtime_file(
                vz_runner,
                DEFAULT_VZ_RUNNER_FILENAME,
                "--vz-runner",
                RuntimeComponent::VzRunner,
                offline,
            )
            .await?;
            let kernel = resolve_or_pull_runtime_file(
                kernel,
                default_kernel_filename(),
                "--kernel",
                RuntimeComponent::Kernel,
                offline,
            )
            .await?;
            let initrd = resolve_or_pull_runtime_file(
                initrd,
                default_initrd_filename(),
                "--initrd",
                RuntimeComponent::Kernel,
                offline,
            )
            .await?;
            run_boot_smoke_check_macos(&image_path, runner, kernel, initrd).await?;
        }
        #[cfg(target_os = "linux")]
        {
            let _ = vz_runner;
            let vmm = resolve_or_pull_runtime_file(
                vmm_binary,
                DEFAULT_VMM_BINARY_FILENAME,
                "--vmm-binary",
                RuntimeComponent::Firecracker,
                offline,
            )
            .await?;
            let kernel = resolve_or_pull_runtime_file(
                kernel,
                default_kernel_filename(),
                "--kernel",
                RuntimeComponent::Kernel,
                offline,
            )
            .await?;
            let initrd = resolve_or_pull_runtime_file(
                initrd,
                default_initrd_filename(),
                "--initrd",
                RuntimeComponent::Kernel,
                offline,
            )
            .await?;
            run_boot_smoke_check_linux(&image_path, vmm, kernel, initrd).await?;
        }
        #[cfg(target_os = "windows")]
        {
            let _ = vz_runner;
            let vmm = resolve_or_pull_runtime_file(
                vmm_binary,
                DEFAULT_VMM_BINARY_FILENAME,
                "--vmm-binary",
                RuntimeComponent::Openvmm,
                offline,
            )
            .await?;
            let kernel = resolve_or_pull_runtime_file(
                kernel,
                default_kernel_filename(),
                "--kernel",
                RuntimeComponent::Kernel,
                offline,
            )
            .await?;
            let initrd = resolve_or_pull_runtime_file(
                initrd,
                default_initrd_filename(),
                "--initrd",
                RuntimeComponent::Kernel,
                offline,
            )
            .await?;
            run_boot_smoke_check_windows(&image_path, vmm, kernel, initrd).await?;
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = (kernel, initrd, vz_runner, vmm_binary);
            bail!(
                "image boot check requires Apple Silicon macOS, Linux with KVM, or Windows (x86_64) with WHP"
            );
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "image": image_path,
            "ext4": "ok",
            "bootCheck": if boot { "ok" } else { "skipped" },
        }))?
    );
    Ok(())
}

fn validate_env_entries(envs: &[String]) -> anyhow::Result<()> {
    for entry in envs {
        match entry.split_once('=') {
            Some((key, _)) if !key.is_empty() => {}
            _ => bail!("invalid --env entry {entry:?}: expected KEY=VALUE"),
        }
    }
    Ok(())
}

fn build_oci_config(
    user: Option<String>,
    working_dir: Option<String>,
    env: Vec<String>,
) -> Option<OciImageConfig> {
    if user.is_none() && working_dir.is_none() && env.is_empty() {
        None
    } else {
        Some(OciImageConfig {
            user,
            working_dir,
            env,
        })
    }
}

fn cli_runtime_installer() -> anyhow::Result<RuntimeInstaller> {
    RuntimeInstaller::with_embedded_lock(
        RuntimeInstallPaths {
            runtime_dir: default_runtime_dir(),
            images_dir: default_images_dir(),
            default_image_filename: DEFAULT_BASE_IMAGE_FILENAME.to_string(),
        },
        OciClientConfig::default(),
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
async fn resolve_or_pull_runtime_file(
    explicit: Option<PathBuf>,
    filename: &str,
    flag: &str,
    component: RuntimeComponent,
    offline: bool,
) -> anyhow::Result<PathBuf> {
    if explicit.is_some() {
        return resolve_runtime_file(explicit, filename, flag);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join(filename);
            if sibling.is_file() {
                return canonicalize_normalized(&sibling)
                    .with_context(|| format!("canonicalize sibling path {}", sibling.display()));
            }
        }
    }
    let installer = cli_runtime_installer()?;
    let report = installer
        .ensure_components(
            &[component],
            offline,
            false,
            Some(&|msg| eprintln!("{msg}")),
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let immutable = match component {
        RuntimeComponent::Kernel => {
            if filename == default_kernel_filename() {
                report.immutable_kernel_path
            } else {
                report.immutable_initrd_path
            }
        }
        RuntimeComponent::VzRunner => report
            .immutable_vz_runner_path
            .context("vz-runner artifact is not pinned for this target")?,
        RuntimeComponent::Firecracker => report
            .immutable_firecracker_path
            .context("firecracker artifact is not pinned for this target")?,
        RuntimeComponent::Openvmm => report
            .immutable_openvmm_path
            .context("openvmm artifact is not pinned for this target")?,
        RuntimeComponent::Node24 => report.default_image_path,
    };
    Ok(immutable)
}

#[allow(dead_code)]
fn resolve_runtime_file(
    explicit: Option<PathBuf>,
    filename: &str,
    flag: &str,
) -> anyhow::Result<PathBuf> {
    if let Some(path) = explicit {
        if !path.is_file() {
            bail!(
                "{flag} path does not exist or is not a file: {}",
                path.display()
            );
        }
        return canonicalize_normalized(&path)
            .with_context(|| format!("canonicalize {flag} path {}", path.display()));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join(filename);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    let cached = default_runtime_dir().join(filename);
    if cached.is_file() {
        return Ok(cached);
    }
    bail!(
        "could not find {filename} beside the CLI binary or at {}; pass {flag} <PATH>",
        cached.display()
    )
}

#[cfg(target_os = "macos")]
async fn run_boot_smoke_check_macos(
    image: &std::path::Path,
    vz_runner: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
) -> anyhow::Result<()> {
    if std::env::consts::ARCH != "aarch64" {
        bail!("image boot check requires Apple Silicon macOS");
    }

    let temp_root = tempfile::Builder::new()
        .prefix("guest-sandbox-image-check-")
        .tempdir()
        .context("create temporary image check directory")?;
    let provider = VzProvider::open(VzConfig {
        root_dir: temp_root.path().to_path_buf(),
        vz_runner_binary: vz_runner,
        kernel_path: kernel,
        initrd_path: initrd,
        base_image_path: image.to_path_buf(),
        rosetta: true,
        ..VzConfig::default()
    })
    .map_err(|error| anyhow::anyhow!(error.to_string()))
    .context("open VzProvider for image check")?;

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            architecture: Some(SandboxArchitecture::Arm64),
            ..CreateSandboxRequest::default()
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("boot VZ sandbox for image check")?;

    let check_result = run_sandbox_smoke_probes(&provider, sandbox.id).await;
    let delete_result = provider
        .delete_sandbox(sandbox.id)
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()));
    match (check_result, delete_result) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(check_err), _) => Err(check_err),
        (Ok(()), Err(delete_err)) => Err(delete_err.context("delete image check sandbox")),
    }
}

#[cfg(target_os = "linux")]
async fn run_boot_smoke_check_linux(
    image: &std::path::Path,
    vmm_binary: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
) -> anyhow::Result<()> {
    let temp_root = tempfile::Builder::new()
        .prefix("guest-sandbox-image-check-")
        .tempdir()
        .context("create temporary image check directory")?;
    let provider = LinuxProvider::open(LinuxConfig {
        root_dir: temp_root.path().to_path_buf(),
        vmm_binary,
        kernel_path: kernel,
        initrd_path: initrd,
        base_image_path: image.to_path_buf(),
        ..LinuxConfig::default()
    })
    .map_err(|error| anyhow::anyhow!(error.to_string()))
    .context("open LinuxProvider for image check")?;

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            architecture: Some(host_native_architecture()),
            ..CreateSandboxRequest::default()
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("boot Firecracker sandbox for image check")?;

    let check_result = run_sandbox_smoke_probes(&provider, sandbox.id).await;
    let delete_result = provider
        .delete_sandbox(sandbox.id)
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()));
    match (check_result, delete_result) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(check_err), _) => Err(check_err),
        (Ok(()), Err(delete_err)) => Err(delete_err.context("delete image check sandbox")),
    }
}

#[cfg(target_os = "windows")]
async fn run_boot_smoke_check_windows(
    image: &std::path::Path,
    vmm_binary: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
) -> anyhow::Result<()> {
    let temp_root = tempfile::Builder::new()
        .prefix("guest-sandbox-image-check-")
        .tempdir()
        .context("create temporary image check directory")?;
    let provider = WindowsProvider::open(WindowsConfig {
        root_dir: temp_root.path().to_path_buf(),
        vmm_binary,
        kernel_path: kernel,
        initrd_path: initrd,
        base_image_path: image.to_path_buf(),
        ..WindowsConfig::default()
    })
    .map_err(|error| anyhow::anyhow!(error.to_string()))
    .context("open WindowsProvider for image check")?;

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            architecture: Some(host_native_architecture()),
            ..CreateSandboxRequest::default()
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("boot OpenVMM sandbox for image check")?;

    let check_result = run_sandbox_smoke_probes(&provider, sandbox.id).await;
    let delete_result = provider
        .delete_sandbox(sandbox.id)
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()));
    match (check_result, delete_result) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(check_err), _) => Err(check_err),
        (Ok(()), Err(delete_err)) => Err(delete_err.context("delete image check sandbox")),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
async fn run_sandbox_smoke_probes<P: SandboxProvider>(
    provider: &P,
    sandbox_id: SandboxId,
) -> anyhow::Result<()> {
    let cmd = provider
        .create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo image-check-ok".to_string(),
                ],
                ..CreateCommandRequest::default()
            },
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let done = provider
        .get_command(
            sandbox_id,
            cmd.id,
            CommandWait {
                wait: true,
                timeout_ms: Some(30_000),
            },
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if done.status != CommandStatus::Exited || done.exit_code != Some(0) {
        bail!(
            "image check command failed: status={:?} exit_code={:?}",
            done.status,
            done.exit_code
        );
    }
    let marker = "/tmp/guest-sandbox-image-check.txt";
    let expected = "vz-check-ok\n";
    provider
        .write_files(
            sandbox_id,
            WriteFilesRequest {
                files: vec![FileWrite {
                    path: marker.to_string(),
                    contents_base64: BASE64.encode(expected),
                    mode: Some(0o644),
                }],
            },
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let read = provider
        .read_file(
            sandbox_id,
            ReadFileRequest {
                path: marker.to_string(),
            },
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if read.content != expected.as_bytes() {
        bail!("image check file round-trip mismatch");
    }
    Ok(())
}

fn unix_time_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_image_unpack_and_check_and_capabilities_cli_args() {
        let unpack = Args::try_parse_from([
            "guest-sandbox",
            "image",
            "unpack",
            "--layer",
            "/tmp/base.tar.gz",
            "--layer",
            "/tmp/app.tar.zst",
            "--output",
            "/tmp/out.ext4",
            "--disk-size-mib",
            "512",
            "--workdir",
            "/app",
            "--user",
            "1000:1000",
            "--env",
            "A=1",
            "--env",
            "B=2",
        ])
        .unwrap();
        match unpack.command {
            Command::Image {
                command:
                    ImageCommand::Unpack {
                        layers,
                        output,
                        disk_size_mib,
                        workdir,
                        user,
                        envs,
                        ..
                    },
            } => {
                assert_eq!(layers.len(), 2);
                assert_eq!(output, PathBuf::from("/tmp/out.ext4"));
                assert_eq!(disk_size_mib, 512);
                assert_eq!(workdir.as_deref(), Some("/app"));
                assert_eq!(user.as_deref(), Some("1000:1000"));
                assert_eq!(envs, vec!["A=1", "B=2"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let check = Args::try_parse_from([
            "guest-sandbox",
            "image",
            "check",
            "--image",
            "/tmp/out.ext4",
            "--boot",
        ])
        .unwrap();
        assert!(matches!(
            check.command,
            Command::Image {
                command: ImageCommand::Check { boot: true, .. }
            }
        ));

        let caps = Args::try_parse_from(["guest-sandbox", "capabilities"]).unwrap();
        assert!(matches!(caps.command, Command::Capabilities { .. }));

        let runtime_pull = Args::try_parse_from([
            "guest-sandbox",
            "runtime",
            "pull",
            "--force",
            "--only",
            "kernel",
            "--only",
            "node24",
        ])
        .unwrap();
        assert!(matches!(
            runtime_pull.command,
            Command::Runtime {
                command: RuntimeCommand::Pull { force: true, .. }
            }
        ));

        let runtime_status =
            Args::try_parse_from(["guest-sandbox", "--offline", "runtime", "status"]).unwrap();
        assert!(runtime_status.offline);
        assert!(matches!(
            runtime_status.command,
            Command::Runtime {
                command: RuntimeCommand::Status
            }
        ));

        // Retired `vfkit` subcommand must fail to parse.
        assert!(Args::try_parse_from(["guest-sandbox", "vfkit", "image", "check"]).is_err());

        let grants_set =
            Args::try_parse_from(["guest-sandbox", "grants", "set", "box-1", "--grants", "[]"])
                .unwrap();
        assert!(matches!(grants_set.command, Command::Grants(_)));
    }

    #[test]
    fn parses_runtime_pull_firecracker_cli_arg() {
        let runtime_pull_fc =
            Args::try_parse_from(["guest-sandbox", "runtime", "pull", "--only", "firecracker"])
                .unwrap();
        assert!(matches!(
            runtime_pull_fc.command,
            Command::Runtime {
                command: RuntimeCommand::Pull { only, .. }
            } if only == vec![RuntimeComponentArg::Firecracker]
        ));

        let runtime_pull_ov =
            Args::try_parse_from(["guest-sandbox", "runtime", "pull", "--only", "openvmm"])
                .unwrap();
        assert!(matches!(
            runtime_pull_ov.command,
            Command::Runtime {
                command: RuntimeCommand::Pull { only, .. }
            } if only == vec![RuntimeComponentArg::Openvmm]
        ));
    }

    #[test]
    fn parses_doctor_and_linux_vmm_binary_cli_args() {
        let doc = Args::try_parse_from([
            "guest-sandbox",
            "doctor",
            "--json",
            "--data-dir",
            "/tmp/sbx",
        ])
        .unwrap();
        assert!(matches!(
            doc.command,
            Command::Doctor(doctor::DoctorArgs {
                json: true,
                data_dir: Some(ref dir),
            }) if dir == std::path::Path::new("/tmp/sbx")
        ));

        let caps = Args::try_parse_from([
            "guest-sandbox",
            "capabilities",
            "--vmm-binary",
            "/usr/local/bin/firecracker",
        ])
        .unwrap();
        assert!(matches!(
            caps.command,
            Command::Capabilities {
                vmm_binary: Some(ref p),
                ..
            } if p == std::path::Path::new("/usr/local/bin/firecracker")
        ));

        let unpack = Args::try_parse_from([
            "guest-sandbox",
            "image",
            "unpack",
            "--layer",
            "/tmp/base.tar.gz",
            "--output",
            "/tmp/out.ext4",
            "--vmm-binary",
            "/usr/local/bin/firecracker",
        ])
        .unwrap();
        assert!(matches!(
            unpack.command,
            Command::Image {
                command: ImageCommand::Unpack {
                    vmm_binary: Some(ref p),
                    ..
                }
            } if p == std::path::Path::new("/usr/local/bin/firecracker")
        ));
    }

    #[test]
    fn parses_image_pull_ls_and_rm_cli_args() {
        let img_pull = Args::try_parse_from([
            "guest-sandbox",
            "image",
            "pull",
            "alpine:3.21",
            "--arch",
            "amd64",
        ])
        .unwrap();
        assert!(matches!(
            img_pull.command,
            Command::Image {
                command: ImageCommand::Pull {
                    image,
                    arch: Some(arch),
                    ..
                }
            } if image == "alpine:3.21" && arch == "amd64"
        ));

        let img_ls = Args::try_parse_from(["guest-sandbox", "image", "ls", "--json"]).unwrap();
        assert!(matches!(
            img_ls.command,
            Command::Image {
                command: ImageCommand::Ls { json: true }
            }
        ));

        let img_rm = Args::try_parse_from(["guest-sandbox", "image", "rm", "alpine:3.21"]).unwrap();
        assert!(matches!(
            img_rm.command,
            Command::Image {
                command: ImageCommand::Rm { target }
            } if target == "alpine:3.21"
        ));
    }

    #[test]
    fn escapes_terminal_control_sequences_in_image_listings() {
        assert_eq!(escape_terminal_text("/srv"), "/srv");
        assert_eq!(
            escape_terminal_text("/srv\x1b]52;c;dGVzdA==\x07"),
            "/srv\\u{1b}]52;c;dGVzdA==\\u{7}"
        );
    }

    #[test]
    fn env_entry_validation_rejects_malformed_entries() {
        assert!(validate_env_entries(&["FOO=bar".to_string(), "EMPTY=".to_string()]).is_ok());
        assert!(validate_env_entries(&["NO_EQUALS".to_string()]).is_err());
        assert!(validate_env_entries(&["=no_key".to_string()]).is_err());
    }

    #[test]
    fn resolve_runtime_file_canonicalizes_explicit_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("guest-sandbox-vz");
        std::fs::write(&file, b"runner").unwrap();
        let non_canonical = dir.path().join(".").join("guest-sandbox-vz");

        let resolved = resolve_runtime_file(
            Some(non_canonical),
            DEFAULT_VZ_RUNNER_FILENAME,
            "--vz-runner",
        )
        .unwrap();
        assert!(resolved.is_absolute());
        assert_eq!(resolved, canonicalize_normalized(&file).unwrap());
        #[cfg(windows)]
        assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));
    }
}
