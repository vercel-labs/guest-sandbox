//! Daemon instance ownership, platform runtime preparation, listener publishing,
//! and top-level `run` / `run_in_memory` entrypoints.

#[cfg(target_os = "linux")]
use crate::linux_runtime;
#[cfg(target_os = "macos")]
use crate::vz_runtime;
#[cfg(target_os = "windows")]
use crate::windows_runtime;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::{runtime_prep, DaemonMetadata};
use crate::{
    server::serve_owned,
    startup::{self, Startup, StartupCancelled},
    DaemonConfig, DaemonState,
};
use anyhow::Context;
use guest_sandbox_core::runtime::{canonicalize_normalized, rename_atomic};
#[cfg(target_os = "macos")]
use guest_sandbox_core::SandboxArchitecture;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use guest_sandbox_core::SandboxProvider;
#[cfg(target_os = "linux")]
use guest_sandbox_linux::{LinuxConfig, LinuxProvider};
#[cfg(target_os = "macos")]
use guest_sandbox_vz::{VzConfig, VzProvider};
#[cfg(target_os = "windows")]
use guest_sandbox_windows::{WindowsConfig, WindowsProvider};
use serde_json::{json, Map, Value};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::sync::Arc;
use std::{
    fs,
    future::Future,
    path::{Path as FsPath, PathBuf},
};
use tokio::net::TcpListener;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
struct PreparedPlatform {
    provider: Arc<dyn SandboxProvider>,
    image_digest: String,
    runtime_fields: Map<String, Value>,
}

/// Run a standalone VM-backed daemon (`VzProvider` on macOS, `LinuxProvider` on Linux,
/// `WindowsProvider` on Windows) until `shutdown` completes and all owned sandboxes
/// have been stopped cleanly.
pub async fn run<F>(config: DaemonConfig, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let explicit_image = config
        .image
        .map(|path| canonicalize_normalized(&path).context("resolve base disk image"))
        .transpose()?;
    let vz_runner = config
        .vz_runner
        .map(|path| canonicalize_normalized(&path).context("resolve guest-sandbox-vz runner"))
        .transpose()?;
    let vmm_binary = config
        .vmm_binary
        .map(|path| canonicalize_normalized(&path).context("resolve VMM binary"))
        .transpose()?;
    let kernel = config
        .kernel
        .map(|path| canonicalize_normalized(&path).context("resolve guest kernel"))
        .transpose()?;
    let initrd = config
        .initrd
        .map(|path| canonicalize_normalized(&path).context("resolve guest initrd"))
        .transpose()?;
    let instance = prepare_instance_dir(&config.instance_dir)?;
    let _owner_lock = lock_instance(&instance)?;

    write_owner(&instance, "starting", None)?;
    let startup = Startup::new();
    let cancel = startup.cancellation();
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        cancel.cancel();
    });

    let result = run_owned(
        explicit_image,
        vz_runner,
        vmm_binary,
        kernel,
        initrd,
        config.offline,
        instance.clone(),
        startup.clone(),
    )
    .await;
    shutdown_task.abort();

    // A startup cancellation has no admitted guests. Join all setup work first,
    // then remove connection information while retaining instance identity and disk.
    let result = if result
        .as_ref()
        .is_err_and(anyhow::Error::is::<StartupCancelled>)
    {
        remove_cancelled_startup(&instance).map(|()| startup.cancelled())
    } else {
        result
    };
    write_owner(
        &instance,
        if result.is_ok() { "stopped" } else { "failed" },
        None,
    )?;
    result
}

/// Run an in-memory daemon serving `/v2/sandboxes` without booting VMs.
///
/// Intended for cross-platform SDK compatibility tests and local API verification.
pub async fn run_in_memory<F>(instance_dir: PathBuf, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let instance = prepare_instance_dir(&instance_dir)?;
    let _owner_lock = lock_instance(&instance)?;
    write_owner(&instance, "starting", None)?;

    let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
    let result =
        bind_and_serve_owned(instance.clone(), state, Map::new(), None, None, shutdown).await;
    write_owner(
        &instance,
        if result.is_ok() { "stopped" } else { "failed" },
        None,
    )?;
    result
}

/// Single shared listener-bind, `runtime.json` publication, ready-event emission,
/// and owned serving path for macOS, Linux, Windows, and in-memory daemons.
async fn bind_and_serve_owned<F>(
    instance: PathBuf,
    state: DaemonState,
    extra_runtime_fields: Map<String, Value>,
    image_digest: Option<&str>,
    startup: Option<&Startup>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener_phase = match startup {
        Some(startup) => Some(startup.phase("start_listener")?),
        None => None,
    };
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind daemon HTTP listener")?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let config_path = instance.join("runtime.json");

    let mut runtime_json = Map::from_iter([
        ("endpoint".to_string(), json!(endpoint)),
        ("token".to_string(), json!(token)),
        ("instanceDir".to_string(), json!(instance)),
    ]);
    if let Some(digest) = image_digest {
        runtime_json.insert("imageDigest".to_string(), json!(digest));
    }
    runtime_json.extend(extra_runtime_fields);
    replace_private(&config_path, &Value::Object(runtime_json))?;

    if let Some(phase) = listener_phase {
        phase.complete()?;
    }
    write_owner(&instance, "running", Some(&endpoint))?;

    let mut ready_event = Map::from_iter([
        ("event".to_string(), json!("guest-sandbox-daemon-ready")),
        ("endpoint".to_string(), json!(endpoint)),
        ("config".to_string(), json!(config_path)),
        ("pid".to_string(), json!(std::process::id())),
    ]);
    if let Some(digest) = image_digest {
        ready_event.insert("imageDigest".to_string(), json!(digest));
    }
    println!("{}", Value::Object(ready_event));

    serve_owned(listener, state, token, Some(instance), shutdown).await
}

pub(crate) fn prepare_instance_dir(path: &FsPath) -> anyhow::Result<PathBuf> {
    #[cfg(windows)]
    let create_res = guest_sandbox_win32::create_dir_owner_only(path);
    #[cfg(not(windows))]
    let create_res = {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(path)
    };
    match create_res {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            #[cfg(windows)]
            {
                guest_sandbox_win32::verify_dir_owner_only(path)
                    .context("verify daemon instance directory")?;
            }
            #[cfg(not(windows))]
            {
                let metadata = fs::symlink_metadata(path)?;
                anyhow::ensure!(
                    !metadata.file_type().is_symlink(),
                    "daemon instance directory must not be a symlink"
                );
                anyhow::ensure!(
                    metadata.is_dir(),
                    "daemon instance path must be a directory"
                );
                #[cfg(unix)]
                validate_instance_dir_ownership_and_mode(
                    &metadata,
                    rustix::process::geteuid().as_raw(),
                )?;
            }
            anyhow::ensure!(
                path.join("instance.json").is_file() || path.join("owner.lock").is_file(),
                "existing directory is not a recorded daemon instance"
            );
        }
        Err(error) => return Err(error).context("create private instance directory"),
    }
    canonicalize_normalized(path).context("resolve private instance directory")
}

#[cfg(unix)]
#[allow(clippy::verbose_bit_mask)]
pub(crate) fn validate_instance_dir_ownership_and_mode(
    metadata: &fs::Metadata,
    expected_uid: u32,
) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(
        metadata.uid() == expected_uid,
        "daemon instance directory must be owned by the current user"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "daemon instance directory must not be accessible to group or other users"
    );
    Ok(())
}

fn lock_instance(instance: &FsPath) -> anyhow::Result<fs::File> {
    let lock_path = instance.join("owner.lock");
    #[cfg(windows)]
    let owner_lock = guest_sandbox_win32::open_or_create_lock_file_owner_only(&lock_path)
        .context("open daemon instance lock")?;
    #[cfg(not(windows))]
    let owner_lock = {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        options
            .open(&lock_path)
            .context("open daemon instance lock")?
    };
    owner_lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => anyhow::anyhow!("lock daemon instance: already locked"),
        fs::TryLockError::Error(io_err) => {
            anyhow::Error::new(io_err).context("lock daemon instance")
        }
    })?;
    Ok(owner_lock)
}

pub(crate) fn remove_cancelled_startup(instance: &FsPath) -> anyhow::Result<()> {
    let path = instance.join("runtime.json");
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove cancelled startup artifact"),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
async fn run_cancellable_phase<T, Fut>(
    startup: &Startup,
    phase_name: &'static str,
    fut: Fut,
) -> anyhow::Result<T>
where
    Fut: Future<Output = anyhow::Result<T>>,
{
    let phase = startup.phase(phase_name)?;
    let cancel_token = startup.cancellation();
    let result = tokio::select! {
        () = cancel_token.cancelled() => return Err(StartupCancelled.into()),
        res = fut => res?,
    };
    phase.complete()?;
    Ok(result)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
async fn prepare_and_verify_instance_image(
    instance: &FsPath,
    prep: &runtime_prep::DaemonRuntimePrep,
    startup: &Startup,
) -> anyhow::Result<(PathBuf, String)> {
    let image = prep.image_path.clone();
    let expected_image_sha256 = prep.expected_image_sha256.clone();
    let image_startup = startup.clone();
    let image_instance = instance.to_path_buf();
    // Never drop or abort the blocking worker on cancellation. Its owner waits
    // for the chunk-boundary exit before releasing ownership of the pinned disk.
    let (pinned_image, image_digest) = tokio::task::spawn_blocking(move || {
        startup::prepare_image_with_expected(
            &image,
            &image_instance,
            expected_image_sha256.as_deref(),
            &image_startup,
        )
    })
    .await??;
    verify_instance_identity(instance, &image_digest)?;
    Ok((pinned_image, image_digest))
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows")),
    allow(clippy::unused_async)
)]
async fn run_owned(
    explicit_image: Option<PathBuf>,
    vz_runner: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: PathBuf,
    startup: Startup,
) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    let prepared = {
        let _ = vmm_binary;
        prepare_macos_platform(
            explicit_image,
            vz_runner,
            kernel,
            initrd,
            offline,
            &instance,
            &startup,
        )
        .await?
    };
    #[cfg(target_os = "linux")]
    let prepared = {
        let _ = vz_runner;
        prepare_linux_platform(
            explicit_image,
            vmm_binary,
            kernel,
            initrd,
            offline,
            &instance,
            &startup,
        )
        .await?
    };
    #[cfg(target_os = "windows")]
    let prepared = {
        let _ = vz_runner;
        prepare_windows_platform(
            explicit_image,
            vmm_binary,
            kernel,
            initrd,
            offline,
            &instance,
            &startup,
        )
        .await?
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (
            explicit_image,
            vz_runner,
            vmm_binary,
            kernel,
            initrd,
            offline,
            instance,
            startup,
        );
        anyhow::bail!(
            "VM-backed guest-sandbox daemon is only supported on macOS, Linux, and Windows (current OS: {}); \
             use `--in-memory` for API testing",
            std::env::consts::OS
        )
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        let state = DaemonState::from_arc(prepared.provider).with_metadata(DaemonMetadata {
            image_digest: Some(prepared.image_digest.clone()),
        });
        bind_and_serve_owned(
            instance,
            state,
            prepared.runtime_fields,
            Some(&prepared.image_digest),
            Some(&startup),
            startup.cancellation().cancelled_owned(),
        )
        .await
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
async fn prepare_macos_platform(
    explicit_image: Option<PathBuf>,
    vz_runner: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: &FsPath,
    startup: &Startup,
) -> anyhow::Result<PreparedPlatform> {
    let prep = run_cancellable_phase(
        startup,
        "ensure_runtime_artifacts",
        vz_runtime::ensure_vz_daemon_runtime_and_image(
            explicit_image.as_deref(),
            vz_runner.as_deref(),
            kernel.as_deref(),
            initrd.as_deref(),
            offline,
        ),
    )
    .await?;
    let (pinned_image, image_digest) =
        prepare_and_verify_instance_image(instance, &prep, startup).await?;

    let runtime_phase = startup.phase("check_vz_runtime")?;
    let cached_vz_runner = prep.cached_vmm_binary;
    let cached_kernel = prep.cached_kernel;
    let cached_initrd = prep.cached_initrd;
    let runtime_artifacts = tokio::task::spawn_blocking(move || {
        vz_runtime::prepare_vz_runtime_with_cached_paths(
            vz_runner,
            cached_vz_runner,
            kernel,
            cached_kernel,
            initrd,
            cached_initrd,
        )
    })
    .await??;
    startup.check_cancelled()?;
    runtime_phase.complete()?;

    let supported_architectures = if runtime_artifacts.rosetta_available {
        vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64]
    } else {
        vec![SandboxArchitecture::Arm64]
    };

    let vz = VzConfig {
        root_dir: instance.join("guests"),
        base_image_path: pinned_image,
        vz_runner_binary: runtime_artifacts.vz_runner.clone(),
        kernel_path: runtime_artifacts.kernel.clone(),
        initrd_path: runtime_artifacts.initrd.clone(),
        supported_architectures,
        offline,
        rosetta: true,
        save_restore_supported: runtime_artifacts.save_restore_supported,
        save_restore_with_rosetta_supported: runtime_artifacts.save_restore_with_rosetta_supported,
        initial_deny_all: true,
        credential_broker: true,
        command_deadlines: true,
        host_service_tcp_ports: Vec::new(),
        ..VzConfig::default()
    };

    let network_phase = startup.phase("check_networking")?;
    startup.check_cancelled()?;
    let network_helper_json = json!({ "source": "in_process_smoltcp" });
    network_phase.complete()?;

    let provider: Arc<dyn SandboxProvider> =
        Arc::new(VzProvider::open(vz).context("open vz provider")?);
    let runtime_fields = Map::from_iter([
        ("networkHelper".to_string(), network_helper_json),
        (
            "vzRunner".to_string(),
            json!({
                "source": runtime_artifacts.vz_runner_source,
                "build": runtime_artifacts.vz_runner_build,
            }),
        ),
    ]);
    Ok(PreparedPlatform {
        provider,
        image_digest,
        runtime_fields,
    })
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn prepare_linux_platform(
    explicit_image: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: &FsPath,
    startup: &Startup,
) -> anyhow::Result<PreparedPlatform> {
    let prep = run_cancellable_phase(
        startup,
        "ensure_runtime_artifacts",
        linux_runtime::ensure_linux_daemon_runtime_and_image(
            explicit_image.as_deref(),
            vmm_binary.as_deref(),
            kernel.as_deref(),
            initrd.as_deref(),
            offline,
        ),
    )
    .await?;
    let (pinned_image, image_digest) =
        prepare_and_verify_instance_image(instance, &prep, startup).await?;

    let runtime_phase = startup.phase("check_linux_runtime")?;
    let guests_dir = instance.join("guests");
    let check_dir = guests_dir.clone();
    let cached_vmm_binary = prep.cached_vmm_binary;
    let cached_kernel = prep.cached_kernel;
    let cached_initrd = prep.cached_initrd;
    let runtime_artifacts = tokio::task::spawn_blocking(move || {
        linux_runtime::prepare_linux_runtime_with_cached_paths(
            vmm_binary,
            cached_vmm_binary,
            kernel,
            cached_kernel,
            initrd,
            cached_initrd,
            &check_dir,
        )
    })
    .await??;
    startup.check_cancelled()?;
    runtime_phase.complete()?;

    let linux = LinuxConfig {
        root_dir: guests_dir,
        base_image_path: pinned_image,
        vmm_binary: runtime_artifacts.vmm_binary.clone(),
        kernel_path: runtime_artifacts.kernel.clone(),
        initrd_path: runtime_artifacts.initrd.clone(),
        offline,
        initial_deny_all: true,
        credential_broker: true,
        command_deadlines: true,
        host_service_tcp_ports: Vec::new(),
        ..LinuxConfig::default()
    };

    let network_phase = startup.phase("check_networking")?;
    startup.check_cancelled()?;
    let network_helper_json = json!({
        "source": "in_process_smoltcp",
        "transport": "vsock_frames",
    });
    network_phase.complete()?;

    let provider: Arc<dyn SandboxProvider> =
        Arc::new(LinuxProvider::open(linux).context("open linux kvm provider")?);
    let runtime_fields = Map::from_iter([
        ("networkHelper".to_string(), network_helper_json),
        (
            "firecracker".to_string(),
            json!({
                "source": runtime_artifacts.vmm_binary_source,
                "version": runtime_artifacts.firecracker_version,
            }),
        ),
        (
            "reflink".to_string(),
            json!(runtime_artifacts.doctor_report.reflink_status),
        ),
    ]);
    Ok(PreparedPlatform {
        provider,
        image_digest,
        runtime_fields,
    })
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
async fn prepare_windows_platform(
    explicit_image: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: &FsPath,
    startup: &Startup,
) -> anyhow::Result<PreparedPlatform> {
    let prep = run_cancellable_phase(
        startup,
        "ensure_runtime_artifacts",
        windows_runtime::ensure_windows_daemon_runtime_and_image(
            explicit_image.as_deref(),
            vmm_binary.as_deref(),
            kernel.as_deref(),
            initrd.as_deref(),
            offline,
        ),
    )
    .await?;
    let (pinned_image, image_digest) =
        prepare_and_verify_instance_image(instance, &prep, startup).await?;

    let runtime_phase = startup.phase("check_windows_runtime")?;
    let guests_dir = instance.join("guests");
    let check_dir = guests_dir.clone();
    let cached_vmm_binary = prep.cached_vmm_binary;
    let cached_kernel = prep.cached_kernel;
    let cached_initrd = prep.cached_initrd;
    let runtime_artifacts = tokio::task::spawn_blocking(move || {
        windows_runtime::prepare_windows_runtime_with_cached_paths(
            vmm_binary,
            cached_vmm_binary,
            kernel,
            cached_kernel,
            initrd,
            cached_initrd,
            &check_dir,
        )
    })
    .await??;
    startup.check_cancelled()?;
    runtime_phase.complete()?;

    let windows = WindowsConfig {
        root_dir: guests_dir,
        base_image_path: pinned_image,
        vmm_binary: runtime_artifacts.vmm_binary.clone(),
        kernel_path: runtime_artifacts.kernel.clone(),
        initrd_path: runtime_artifacts.initrd.clone(),
        offline,
        initial_deny_all: true,
        credential_broker: true,
        command_deadlines: true,
        host_service_tcp_ports: Vec::new(),
        ..WindowsConfig::default()
    };

    let network_phase = startup.phase("check_networking")?;
    startup.check_cancelled()?;
    let network_helper_json = json!({
        "source": "in_process_smoltcp",
        "transport": "vsock_frames",
    });
    network_phase.complete()?;

    let provider: Arc<dyn SandboxProvider> =
        Arc::new(WindowsProvider::open(windows).context("open windows whp provider")?);
    let runtime_fields = Map::from_iter([
        ("networkHelper".to_string(), network_helper_json),
        (
            "openvmm".to_string(),
            json!({
                "source": runtime_artifacts.vmm_binary_source,
                "version": runtime_artifacts.openvmm_version,
            }),
        ),
        (
            "storage".to_string(),
            json!(runtime_artifacts.doctor_report.storage_status),
        ),
    ]);
    Ok(PreparedPlatform {
        provider,
        image_digest,
        runtime_fields,
    })
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows", test)),
    allow(dead_code)
)]
pub(crate) fn verify_instance_identity(
    instance: &FsPath,
    image_digest: &str,
) -> anyhow::Result<()> {
    let path = instance.join("instance.json");
    let expected = json!({
        "schemaVersion": 1,
        "imageDigest": image_digest,
    });
    if path.exists() {
        let actual: Value = serde_json::from_slice(&fs::read(&path)?)?;
        anyhow::ensure!(
            actual["schemaVersion"] == 1 && actual["imageDigest"].as_str() == Some(image_digest),
            "saved workspace requires its original image; instance preserved"
        );
        Ok(())
    } else {
        write_private(&path, &expected)
    }
}

fn replace_private(path: &FsPath, value: &Value) -> anyhow::Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    write_private(&temporary, value)?;
    let result = rename_atomic(&temporary, path);
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(Into::into)
}

fn write_private(path: &FsPath, value: &Value) -> anyhow::Result<()> {
    use std::io::Write;
    #[cfg(windows)]
    let mut file = guest_sandbox_win32::create_file_owner_only(path)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        options.open(path)?
    };
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn write_owner(
    instance: &FsPath,
    status: &str,
    endpoint: Option<&str>,
) -> anyhow::Result<()> {
    let temp = instance.join(format!("owner.{}.tmp", uuid::Uuid::new_v4()));
    let result = write_private(
        &temp,
        &json!({
            "pid": std::process::id(),
            "state": status,
            "endpoint": endpoint,
        }),
    )
    .and_then(|()| {
        rename_atomic(&temp, &instance.join("owner.json"))?;
        Ok(())
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
