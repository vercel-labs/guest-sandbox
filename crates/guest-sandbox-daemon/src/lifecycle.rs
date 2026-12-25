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
    server::{serve_owned, DaemonListeners},
    startup::{self, Startup, StartupCancelled},
    DaemonConfig, DaemonListenMode, DaemonState,
};
use anyhow::Context;
use guest_sandbox_core::runtime::{
    canonicalize_normalized, local_socket::LocalListener, rename_atomic, validate_unix_socket_path,
};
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
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};

const DAEMON_SOCKET_FILENAME: &str = "daemon.sock";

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

    write_owner(&instance, "starting", None, None)?;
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
        config.listen,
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
        None,
    )?;
    result
}

/// Run an in-memory daemon serving `/v2/sandboxes` without booting VMs (UDS-only default).
///
/// Intended for cross-platform SDK compatibility tests and local API verification.
pub async fn run_in_memory<F>(instance_dir: PathBuf, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    run_in_memory_with_listen(instance_dir, DaemonListenMode::Uds, shutdown).await
}

/// Run an in-memory daemon serving `/v2/sandboxes` with an explicit [`DaemonListenMode`].
pub async fn run_in_memory_with_listen<F>(
    instance_dir: PathBuf,
    listen: DaemonListenMode,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let instance = prepare_instance_dir(&instance_dir)?;
    let _owner_lock = lock_instance(&instance)?;
    write_owner(&instance, "starting", None, None)?;

    let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
    let result = bind_and_serve_owned(
        instance.clone(),
        state,
        listen,
        Map::new(),
        None,
        None,
        shutdown,
    )
    .await;
    write_owner(
        &instance,
        if result.is_ok() { "stopped" } else { "failed" },
        None,
        None,
    )?;
    result
}

pub(crate) struct DaemonSocketGuard {
    socket_path: PathBuf,
    fallback_dir: Option<PathBuf>,
}

impl DaemonSocketGuard {
    pub(crate) fn socket_path(&self) -> &FsPath {
        &self.socket_path
    }
}

impl Drop for DaemonSocketGuard {
    fn drop(&mut self) {
        remove_socket_file_best_effort(&self.socket_path);
        if let Some(dir) = &self.fallback_dir {
            let _ = fs::remove_dir(dir);
        }
    }
}

fn remove_socket_file_best_effort(path: &FsPath) {
    #[cfg(windows)]
    {
        let _ = guest_sandbox_win32::remove_stale_unix_socket(path);
    }
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() && meta.file_type().is_socket() {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = fs::remove_file(path);
    }
}

fn create_short_socket_fallback_dir() -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        let sample_suffix = PathBuf::from("gsd-000000000000").join(DAEMON_SOCKET_FILENAME);
        let env_tmp = std::env::temp_dir();
        let base_dir = if validate_unix_socket_path(&env_tmp.join(&sample_suffix)).is_ok() {
            env_tmp
        } else {
            PathBuf::from("/tmp")
        };
        for _ in 0..8 {
            let short_id = &uuid::Uuid::new_v4().simple().to_string()[..12];
            let candidate = base_dir.join(format!("gsd-{short_id}"));
            match fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "create short owner-only daemon socket directory {}",
                            candidate.display()
                        )
                    });
                }
            }
        }
        anyhow::bail!("could not allocate unique short owner-only daemon socket directory");
    }
    #[cfg(windows)]
    {
        let root = guest_sandbox_windows::default_short_socket_root_dir();
        guest_sandbox_win32::create_dir_all_owner_only(&root).with_context(|| {
            format!(
                "create short owner-only daemon socket root {}",
                root.display()
            )
        })?;
        for _ in 0..8 {
            let short_id = &uuid::Uuid::new_v4().simple().to_string()[..12];
            let candidate = root.join(format!("d-{short_id}"));
            match guest_sandbox_win32::create_dir_owner_only(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "create short owner-only daemon socket directory {}",
                            candidate.display()
                        )
                    });
                }
            }
        }
        anyhow::bail!("could not allocate unique short owner-only daemon socket directory");
    }
    #[cfg(not(any(unix, windows)))]
    {
        anyhow::bail!("Unix domain sockets are not supported on this platform")
    }
}

pub(crate) fn bind_owner_only_daemon_socket(
    instance: &FsPath,
) -> anyhow::Result<(LocalListener, DaemonSocketGuard)> {
    let direct_candidate = instance.join(DAEMON_SOCKET_FILENAME);
    let (socket_dir, fallback_dir) = if validate_unix_socket_path(&direct_candidate).is_ok() {
        (instance.to_path_buf(), None)
    } else {
        let short_dir = create_short_socket_fallback_dir()?;
        (short_dir.clone(), Some(short_dir))
    };

    let target_path = socket_dir.join(DAEMON_SOCKET_FILENAME);
    validate_unix_socket_path(&target_path).map_err(|err| anyhow::anyhow!("{err}"))?;

    #[cfg(unix)]
    {
        match fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                anyhow::ensure!(
                    !meta.file_type().is_symlink(),
                    "refusing to bind daemon socket over symlink {}",
                    target_path.display()
                );
                anyhow::ensure!(
                    meta.file_type().is_socket(),
                    "refusing to overwrite non-socket file at {}",
                    target_path.display()
                );
                fs::remove_file(&target_path).with_context(|| {
                    format!("remove stale daemon socket {}", target_path.display())
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspect daemon socket {}", target_path.display()));
            }
        }

        let listener = LocalListener::bind(&target_path)
            .with_context(|| format!("bind daemon Unix domain socket {}", target_path.display()))?;
        if let Err(err) = fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)) {
            drop(listener);
            let _ = fs::remove_file(&target_path);
            if let Some(dir) = &fallback_dir {
                let _ = fs::remove_dir(dir);
            }
            return Err(err)
                .with_context(|| format!("chmod 0600 daemon socket {}", target_path.display()));
        }

        Ok((
            listener,
            DaemonSocketGuard {
                socket_path: target_path,
                fallback_dir,
            },
        ))
    }

    #[cfg(windows)]
    {
        guest_sandbox_win32::verify_dir_owner_only(&socket_dir).with_context(|| {
            format!(
                "verify daemon socket directory owner-only ACL {}",
                socket_dir.display()
            )
        })?;
        guest_sandbox_win32::remove_stale_unix_socket(&target_path)
            .with_context(|| format!("remove stale daemon socket {}", target_path.display()))?;
        let listener = LocalListener::bind(&target_path)
            .with_context(|| format!("bind daemon Unix domain socket {}", target_path.display()))?;
        if let Err(err) = guest_sandbox_win32::set_unix_socket_owner_only(&target_path) {
            drop(listener);
            let _ = guest_sandbox_win32::remove_stale_unix_socket(&target_path);
            if let Some(dir) = &fallback_dir {
                let _ = fs::remove_dir(dir);
            }
            return Err(err).with_context(|| {
                format!(
                    "restrict daemon socket DACL to owner-only {}",
                    target_path.display()
                )
            });
        }

        Ok((
            listener,
            DaemonSocketGuard {
                socket_path: target_path,
                fallback_dir,
            },
        ))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (socket_dir, fallback_dir, target_path);
        anyhow::bail!("Unix domain sockets are not supported on this platform")
    }
}

/// Single shared listener-bind, `runtime.json` publication, ready-event emission,
/// and owned serving path for macOS, Linux, Windows, and in-memory daemons.
async fn bind_and_serve_owned<F>(
    instance: PathBuf,
    state: DaemonState,
    listen: DaemonListenMode,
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

    let (uds_listener, socket_guard) = if listen.binds_uds() {
        let (listener, guard) = bind_owner_only_daemon_socket(&instance)?;
        (Some(listener), Some(guard))
    } else {
        (None, None)
    };
    let socket_path_str = socket_guard
        .as_ref()
        .map(|guard| guard.socket_path().to_string_lossy().into_owned());

    let (tcp_listener, endpoint) = if listen.binds_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind daemon HTTP listener")?;
        let ep = format!("http://{}", listener.local_addr()?);
        (Some(listener), Some(ep))
    } else {
        (None, None)
    };

    let listeners = DaemonListeners::new(uds_listener, tcp_listener)?;
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let config_path = instance.join("runtime.json");

    let mut runtime_json = Map::from_iter([
        ("token".to_string(), json!(token)),
        ("instanceDir".to_string(), json!(instance)),
    ]);
    if let Some(socket) = &socket_path_str {
        runtime_json.insert("socket".to_string(), json!(socket));
    }
    if let Some(ep) = &endpoint {
        runtime_json.insert("endpoint".to_string(), json!(ep));
    }
    if let Some(digest) = image_digest {
        runtime_json.insert("imageDigest".to_string(), json!(digest));
    }
    runtime_json.extend(extra_runtime_fields);
    replace_private(&config_path, &Value::Object(runtime_json))?;

    if let Some(phase) = listener_phase {
        phase.complete()?;
    }
    write_owner(
        &instance,
        "running",
        endpoint.as_deref(),
        socket_path_str.as_deref(),
    )?;

    let mut ready_event = Map::from_iter([
        ("event".to_string(), json!("guest-sandbox-daemon-ready")),
        ("config".to_string(), json!(config_path)),
        ("pid".to_string(), json!(std::process::id())),
    ]);
    if let Some(socket) = &socket_path_str {
        ready_event.insert("socket".to_string(), json!(socket));
    }
    if let Some(ep) = &endpoint {
        ready_event.insert("endpoint".to_string(), json!(ep));
    }
    if let Some(digest) = image_digest {
        ready_event.insert("imageDigest".to_string(), json!(digest));
    }
    println!("{}", Value::Object(ready_event));

    let serve_res = serve_owned(listeners, state, token, Some(instance), shutdown).await;
    drop(socket_guard);
    serve_res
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
    remove_socket_file_best_effort(&instance.join(DAEMON_SOCKET_FILENAME));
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
    listen: DaemonListenMode,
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
            listen,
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
            listen,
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
    socket: Option<&str>,
) -> anyhow::Result<()> {
    let temp = instance.join(format!("owner.{}.tmp", uuid::Uuid::new_v4()));
    let result = write_private(
        &temp,
        &json!({
            "pid": std::process::id(),
            "state": status,
            "endpoint": endpoint,
            "socket": socket,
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
