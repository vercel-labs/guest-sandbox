//! Standalone `guest-sandbox` daemon entrypoint.

use clap::Parser;
use guest_sandbox_daemon::{
    run, run_in_memory, DaemonConfig, ENV_INITRD, ENV_KERNEL, ENV_VMM_BINARY, ENV_VZ_RUNNER,
};
use std::{future::Future, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "guest-sandbox-daemon",
    about = "Run a standalone guest-sandbox daemon"
)]
struct Args {
    /// Private instance directory owned by this daemon.
    #[arg(long)]
    instance_dir: PathBuf,

    /// Path to the base pure-OCI ext4 disk image for this instance (auto-pulled if omitted).
    #[arg(long)]
    image: Option<PathBuf>,

    /// Disable automatic GHCR runtime/image downloads; require pre-cached or explicit artifacts.
    #[arg(long, env = "GUEST_SANDBOX_OFFLINE", conflicts_with = "in_memory")]
    offline: bool,

    /// Optional explicit path to the `guest-sandbox-vz` Swift runner binary (macOS).
    #[arg(long, env = ENV_VZ_RUNNER, conflicts_with = "in_memory")]
    vz_runner: Option<PathBuf>,

    /// Optional explicit path to the VMM binary (Firecracker on Linux, `OpenVMM` on Windows).
    #[arg(long, env = ENV_VMM_BINARY, conflicts_with = "in_memory")]
    vmm_binary: Option<PathBuf>,

    /// Optional explicit path to the guest Linux kernel (`vmlinux-<arch>`).
    #[arg(long, env = ENV_KERNEL, conflicts_with = "in_memory")]
    kernel: Option<PathBuf>,

    /// Optional explicit path to the guest initramfs (`initrd-<arch>.cpio.gz`).
    #[arg(long, env = ENV_INITRD, conflicts_with = "in_memory")]
    initrd: Option<PathBuf>,

    /// Run with an in-memory sandbox provider (for SDK compatibility testing without VMs).
    #[arg(
        long,
        conflicts_with_all = ["image", "vz_runner", "vmm_binary", "kernel", "initrd"]
    )]
    in_memory: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    // Register signal handlers before startup performs any blocking image or runtime work.
    let shutdown = register_shutdown_signal()?;
    if args.in_memory {
        return run_in_memory(args.instance_dir, shutdown).await;
    }
    run(
        DaemonConfig {
            instance_dir: args.instance_dir,
            image: args.image,
            vz_runner: args.vz_runner,
            vmm_binary: args.vmm_binary,
            kernel: args.kernel,
            initrd: args.initrd,
            offline: args.offline,
        },
        shutdown,
    )
    .await
}

#[cfg(unix)]
fn register_shutdown_signal() -> anyhow::Result<impl Future<Output = ()> + Send + 'static> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

#[cfg(windows)]
fn register_shutdown_signal() -> anyhow::Result<impl Future<Output = ()> + Send + 'static> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
    let mut ctrl_close = tokio::signal::windows::ctrl_close()?;
    let mut ctrl_shutdown = tokio::signal::windows::ctrl_shutdown()?;
    Ok(async move {
        tokio::select! {
            _ = ctrl_c.recv() => {}
            _ = ctrl_break.recv() => {}
            _ = ctrl_close.recv() => {}
            _ = ctrl_shutdown.recv() => {}
        }
    })
}

#[cfg(not(any(unix, windows)))]
fn register_shutdown_signal() -> anyhow::Result<impl Future<Output = ()> + Send + 'static> {
    Ok(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %error, "failed to listen for shutdown signal");
        }
    })
}
