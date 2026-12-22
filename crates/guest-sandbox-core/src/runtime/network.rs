//! Host-network lifecycle seam for managed sandboxes.

use crate::{
    GuestSandboxNetworkRuntimeDiagnostics, SandboxError, SandboxId, SandboxResult,
    SetNetworkPolicyRequest,
};
use serde::{Deserialize, Serialize};
use std::{
    any::Any,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Maximum byte length accepted for host Unix domain socket paths (`sun_path` fits 104 bytes on
/// macOS and 108 bytes on Linux; 96 leaves safe headroom including the NUL terminator).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;

/// Egress interception state reported by a network backend.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
pub struct EgressDescribe {
    /// Public egress certificate authority in PEM form.
    #[serde(default)]
    pub egress_ca_pem: String,
    /// Hex SHA-256 of the egress certificate authority public key.
    #[serde(default)]
    pub ca_spki_sha256: String,
    /// Whether any host rule requires decrypted requests.
    #[serde(default)]
    pub requires_inspection: bool,
}

/// One owner-registered internal service destination sent to a network backend.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkServiceSpec {
    /// Normalized internal hostname ending in `.internal`.
    pub host: String,
    /// Runtime-owned loopback TLS listener port on `127.0.0.1`.
    pub loopback_port: u16,
    /// Internal forwarding protocol (currently `"tls-http"`).
    pub protocol: String,
    /// Base64-encoded DER server certificate pinned by the network backend.
    pub server_certificate: String,
}

/// VM network-device attachment selected for one sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkAttachment {
    /// In-process network backend attached over an inherited `AF_UNIX` `SOCK_DGRAM` socketpair.
    SocketPair,
    /// In-process network backend listening on a host Unix socket (`<vsock_path>_<port>`)
    /// for guest-initiated Firecracker `AF_VSOCK` L2 Ethernet frames.
    VsockFrames {
        /// Host Unix domain socket path bound by the network backend.
        listener_path: PathBuf,
        /// Guest-to-host vsock port number (for example `1025`).
        port: u32,
    },
    /// Backend-specific network attachment descriptor (for example a TAP interface).
    Custom(String),
}

/// Validate that `path` is non-empty and fits within [`MAX_UNIX_SOCKET_PATH_BYTES`].
pub fn validate_unix_socket_path(path: &Path) -> SandboxResult<()> {
    let bytes = path_byte_len(path);
    if bytes == 0 {
        return Err(SandboxError::invalid_request(
            "unix socket path must not be empty",
        ));
    }
    if bytes > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(SandboxError::invalid_request(format!(
            "unix socket path '{}' is {bytes} bytes (max {MAX_UNIX_SOCKET_PATH_BYTES})",
            path.display()
        )));
    }
    Ok(())
}

fn path_byte_len(path: &Path) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().len()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().len()
    }
}

/// RAII guard for a host Unix domain socket path validated against [`MAX_UNIX_SOCKET_PATH_BYTES`].
///
/// When `<dir>/<file_name>` exceeds 96 bytes, [`prepare_unix_socket_path`] creates a private
/// `0700` temporary directory containing a symlink `d -> <dir>` so callers can `bind` or
/// `connect` through a short `sun_path` while keeping the real socket inode inside `<dir>`.
/// Dropping the guard removes only the temporary symlink and `0700` directory, leaving the
/// socket inode inside `<dir>` intact.
#[cfg(unix)]
#[derive(Debug)]
pub struct UnixSocketPathGuard {
    target_path: PathBuf,
    bind_path: PathBuf,
    temp_dir: Option<PathBuf>,
}

#[cfg(unix)]
impl UnixSocketPathGuard {
    /// Short `<= 96`-byte path suitable for `UnixListener::bind` or `UnixStream::connect`.
    #[must_use]
    pub fn bind_path(&self) -> &Path {
        &self.bind_path
    }

    /// Canonical target socket path `<dir>/<file_name>` inside the sandbox directory.
    #[must_use]
    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    /// Returns `true` when a short `0700` symlink fallback was needed.
    #[must_use]
    pub const fn uses_short_symlink(&self) -> bool {
        self.temp_dir.is_some()
    }
}

#[cfg(unix)]
impl Drop for UnixSocketPathGuard {
    fn drop(&mut self) {
        if let Some(temp_dir) = &self.temp_dir {
            let _ = std::fs::remove_file(temp_dir.join("d"));
            let _ = std::fs::remove_dir(temp_dir);
        }
    }
}

/// Prepare a `<= 96`-byte host Unix socket path targeting `dir.join(file_name)`.
///
/// Prefers `dir.join(file_name)` directly when its byte length is within
/// [`MAX_UNIX_SOCKET_PATH_BYTES`], and falls back to a private `0700` short symlink directory
/// pointing at `dir` when `dir` is deep.
#[cfg(unix)]
pub fn prepare_unix_socket_path(dir: &Path, file_name: &str) -> SandboxResult<UnixSocketPathGuard> {
    use std::os::unix::fs::{symlink, DirBuilderExt};
    use std::path::Component;

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\', '\0'])
    {
        return Err(SandboxError::invalid_request(format!(
            "invalid unix socket filename '{file_name}'"
        )));
    }
    if dir.as_os_str().is_empty()
        || dir
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SandboxError::invalid_request(format!(
            "invalid unix socket directory '{}'",
            dir.display()
        )));
    }

    let target_path = dir.join(file_name);
    if path_byte_len(&target_path) <= MAX_UNIX_SOCKET_PATH_BYTES {
        return Ok(UnixSocketPathGuard {
            bind_path: target_path.clone(),
            target_path,
            temp_dir: None,
        });
    }

    let abs_dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                SandboxError::provider(format!("resolve current working directory: {err}"))
            })?
            .join(dir)
    };

    let sample_suffix = PathBuf::from("lsb-000000000000").join("d").join(file_name);
    let env_tmp = std::env::temp_dir();
    let base_dir = if path_byte_len(&env_tmp.join(&sample_suffix)) <= MAX_UNIX_SOCKET_PATH_BYTES {
        env_tmp
    } else {
        PathBuf::from("/tmp")
    };
    let sample_bind = base_dir.join(&sample_suffix);
    validate_unix_socket_path(&sample_bind)?;

    let mut last_error = None;
    for _ in 0..8 {
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let temp_dir = base_dir.join(format!("lsb-{short_id}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&temp_dir) {
            Ok(()) => {
                let link_path = temp_dir.join("d");
                if let Err(err) = symlink(&abs_dir, &link_path) {
                    let _ = std::fs::remove_dir(&temp_dir);
                    return Err(SandboxError::provider(format!(
                        "create short unix socket symlink {}: {err}",
                        link_path.display()
                    )));
                }
                let bind_path = link_path.join(file_name);
                if let Err(err) = validate_unix_socket_path(&bind_path) {
                    let _ = std::fs::remove_file(&link_path);
                    let _ = std::fs::remove_dir(&temp_dir);
                    return Err(err);
                }
                return Ok(UnixSocketPathGuard {
                    target_path,
                    bind_path,
                    temp_dir: Some(temp_dir),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(err);
            }
            Err(err) => {
                return Err(SandboxError::provider(format!(
                    "create short unix socket directory {}: {err}",
                    temp_dir.display()
                )));
            }
        }
    }

    Err(SandboxError::provider(format!(
        "failed to allocate unique short unix socket directory under {}: {}",
        base_dir.display(),
        last_error.map_or_else(|| "exhausted retries".to_string(), |err| err.to_string())
    )))
}

/// Live network session for a single sandbox, owned by a backend [`NetworkManager`].
pub trait NetworkSession: Send + Sync + std::fmt::Debug {
    /// Sandbox that owns this network session.
    fn sandbox_id(&self) -> SandboxId;

    /// VM network-device attachment descriptor.
    fn attachment(&self) -> &NetworkAttachment;

    /// Non-secret host-network runtime diagnostics for this sandbox.
    fn runtime_diagnostics(&self) -> SandboxResult<GuestSandboxNetworkRuntimeDiagnostics>;

    /// Report the egress authority for guest trust bootstrap, or `None` when
    /// the backend does not perform TLS interception.
    fn describe(&self) -> SandboxResult<Option<EgressDescribe>> {
        Ok(None)
    }

    /// Take ownership of the VM peer file descriptor for an inherited socketpair attachment.
    ///
    /// Returns `Ok(None)` when the session does not transfer a file descriptor, or after
    /// the descriptor has already been handed off to the hypervisor process.
    #[cfg(unix)]
    fn take_vm_net_fd(&self) -> SandboxResult<Option<std::os::fd::OwnedFd>> {
        Ok(None)
    }

    /// Path to the shared host-only `0600` egress CA keypair PEM file, if managed by this backend.
    fn egress_ca_keypair_path(&self) -> Option<&Path> {
        None
    }

    /// Return the embedded in-process [`guest_sandbox_scb::ScbProxy`] for this session, if any.
    fn embedded_scb_proxy(&self) -> Option<guest_sandbox_scb::ScbProxy> {
        None
    }

    /// Downcast escape hatch for backend-specific [`NetworkManager`] implementations.
    fn as_any(&self) -> &dyn Any;
}

/// Drop-triggered shutdown signal tied to a single [`NetworkHandle`] instance.
#[derive(Debug)]
struct NetworkShutdownSignal {
    tx: tokio::sync::watch::Sender<bool>,
}

impl NetworkShutdownSignal {
    fn new() -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        Self { tx }
    }

    fn signal(&self) {
        self.tx.send_replace(true);
    }

    fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

impl Drop for NetworkShutdownSignal {
    fn drop(&mut self) {
        self.tx.send_replace(true);
    }
}

/// Runtime handle for one sandbox network backend.
#[derive(Clone, Debug)]
pub struct NetworkHandle {
    session: Arc<dyn NetworkSession>,
    /// Per-instance serialization lock for service registration and target revocation.
    pub service_sync: Arc<Mutex<()>>,
    shutdown: Arc<NetworkShutdownSignal>,
}

impl NetworkHandle {
    /// Wrap a backend [`NetworkSession`] into a runtime handle.
    #[must_use]
    pub fn new(session: Arc<dyn NetworkSession>) -> Self {
        Self {
            session,
            service_sync: Arc::new(Mutex::new(())),
            shutdown: Arc::new(NetworkShutdownSignal::new()),
        }
    }

    /// Notify watchers (such as embedded SCB grant refresh loops) that this network session
    /// is stopping or has been torn down.
    pub fn signal_shutdown(&self) {
        self.shutdown.signal();
    }

    /// Subscribe to teardown notification for this network session instance.
    #[must_use]
    pub fn shutdown_receiver(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Sandbox that owns this network session.
    #[must_use]
    pub fn sandbox_id(&self) -> SandboxId {
        self.session.sandbox_id()
    }

    /// VM network-device attachment descriptor.
    #[must_use]
    pub fn attachment(&self) -> &NetworkAttachment {
        self.session.attachment()
    }

    /// True when two handles refer to the exact same network session instance.
    #[must_use]
    pub fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.service_sync, &other.service_sync)
    }

    /// Return non-secret runtime diagnostics for this network session.
    pub fn runtime_diagnostics(&self) -> SandboxResult<GuestSandboxNetworkRuntimeDiagnostics> {
        self.session.runtime_diagnostics()
    }

    /// Report the egress interception authority, if any.
    pub fn describe(&self) -> SandboxResult<Option<EgressDescribe>> {
        self.session.describe()
    }

    /// Take ownership of the VM peer file descriptor for an inherited socketpair attachment.
    #[cfg(unix)]
    pub fn take_vm_net_fd(&self) -> SandboxResult<Option<std::os::fd::OwnedFd>> {
        self.session.take_vm_net_fd()
    }

    /// Path to the shared host-only `0600` egress CA keypair PEM file, if managed by this backend.
    #[must_use]
    pub fn egress_ca_keypair_path(&self) -> Option<&Path> {
        self.session.egress_ca_keypair_path()
    }

    /// Return the embedded in-process [`guest_sandbox_scb::ScbProxy`] for this session, if any.
    #[must_use]
    pub fn embedded_scb_proxy(&self) -> Option<guest_sandbox_scb::ScbProxy> {
        self.session.embedded_scb_proxy()
    }

    /// Downcast the underlying [`NetworkSession`] to a concrete backend type.
    #[must_use]
    pub fn downcast_ref<T: NetworkSession + 'static>(&self) -> Option<&T> {
        self.session.as_any().downcast_ref::<T>()
    }
}

/// Fakeable host-network lifecycle boundary.
pub trait NetworkManager: Send + Sync {
    /// Start the backend and transfer cleanup ownership in any returned handle.
    ///
    /// Readiness or initial-policy errors can be reported by `ensure_healthy`; callers must
    /// retain the handle and check its health before starting the VM.
    fn start(
        &self,
        sandbox_id: SandboxId,
        runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle>;

    /// Start the backend with explicit egress CA persistence options.
    ///
    /// When `persist_egress_ca` is `true` (`persistent: "processes"`), backends
    /// that mint a per-sandbox egress CA should persist the host-only keypair
    /// outside `runtime_dir` so restored guest processes retain TLS continuity.
    /// Ephemeral, preflight, and disk-only sandboxes pass `false` so CA private
    /// keys remain in memory and never hit 14-day certificate expiry on resume.
    fn start_with_options(
        &self,
        sandbox_id: SandboxId,
        runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
        persist_egress_ca: bool,
    ) -> SandboxResult<NetworkHandle> {
        let _ = persist_egress_ca;
        self.start(sandbox_id, runtime_dir, initial_policy)
    }

    /// Stop the network backend for `handle`. Must be idempotent on repeated calls.
    fn stop(&self, handle: &NetworkHandle) -> SandboxResult<()>;

    /// Verify that the network backend for `handle` is still alive and healthy.
    fn ensure_healthy(&self, handle: &NetworkHandle) -> SandboxResult<()>;

    /// Apply a network policy to a running backend session.
    fn apply_policy(
        &self,
        handle: &NetworkHandle,
        request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()>;

    /// Atomically replace owner-registered local service routes in the backend.
    fn apply_services(
        &self,
        _handle: &NetworkHandle,
        _services: &[NetworkServiceSpec],
    ) -> SandboxResult<()> {
        Err(SandboxError::unsupported("service_registration"))
    }

    /// Whether network sessions started by this manager expose an embedded SCB egress proxy.
    fn supports_embedded_scb(&self) -> bool {
        false
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn prepare_unix_socket_path_uses_direct_for_short_dir_and_0700_symlink_for_deep_dir() {
        let short_dir = std::env::temp_dir().join(format!(
            "lsb-uds-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&short_dir).unwrap();
        let short_guard = prepare_unix_socket_path(&short_dir, "vsock.sock_1025").unwrap();
        assert!(!short_guard.uses_short_symlink());
        assert_eq!(short_guard.bind_path(), short_guard.target_path());
        validate_unix_socket_path(short_guard.bind_path()).unwrap();
        let _ = std::fs::remove_dir_all(&short_dir);

        // Build a > 110-byte deep directory to trigger the 0700 short-symlink fallback.
        let deep_root = std::env::temp_dir().join(format!(
            "lsb-deep-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let deep_dir = deep_root
            .join("segment-aaaaaaaaaaaaaaaaaaaaaa")
            .join("segment-bbbbbbbbbbbbbbbbbbbbbb")
            .join("segment-cccccccccccccccccccccc")
            .join("sandbox-dddddddddddddddddddddd");
        std::fs::create_dir_all(&deep_dir).unwrap();
        assert!(path_byte_len(&deep_dir.join("vsock.sock_1025")) > MAX_UNIX_SOCKET_PATH_BYTES);

        let guard = prepare_unix_socket_path(&deep_dir, "vsock.sock_1025").unwrap();
        assert!(guard.uses_short_symlink());
        validate_unix_socket_path(guard.bind_path()).unwrap();
        assert_eq!(guard.target_path(), deep_dir.join("vsock.sock_1025"));

        let temp_dir = guard.temp_dir.clone().unwrap();
        let meta = std::fs::symlink_metadata(&temp_dir).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);

        // Bind through the short symlink -> real socket inode is created inside `deep_dir`.
        let listener = UnixListener::bind(guard.bind_path()).unwrap();
        assert!(deep_dir.join("vsock.sock_1025").exists());

        // Dropping the guard cleans up the temp symlink dir while keeping the bound socket live.
        drop(guard);
        assert!(!temp_dir.exists());
        assert!(deep_dir.join("vsock.sock_1025").exists());

        // A second short-symlink guard can connect to the live listener inside `deep_dir`.
        let connect_guard = prepare_unix_socket_path(&deep_dir, "vsock.sock_1025").unwrap();
        let _client = UnixStream::connect(connect_guard.bind_path()).unwrap();
        let _accepted = listener.accept().unwrap();

        drop(connect_guard);
        drop(listener);
        let _ = std::fs::remove_dir_all(&deep_root);
    }

    #[test]
    fn prepare_unix_socket_path_rejects_invalid_names_and_traversal() {
        assert!(prepare_unix_socket_path(Path::new("/tmp"), "").is_err());
        assert!(prepare_unix_socket_path(Path::new("/tmp"), "..").is_err());
        assert!(prepare_unix_socket_path(Path::new("/tmp"), "a/b.sock").is_err());
        assert!(prepare_unix_socket_path(Path::new("/tmp/../etc"), "vsock.sock").is_err());
    }

    #[test]
    fn network_shutdown_signal_persists_before_first_subscriber() {
        let signal = NetworkShutdownSignal::new();
        signal.signal();
        let rx = signal.subscribe();
        assert!(
            *rx.borrow(),
            "late subscribers must observe shutdown signaled before the first subscription"
        );
    }
}
