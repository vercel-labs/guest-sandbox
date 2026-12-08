//! Host-network lifecycle seam for managed sandboxes.

use crate::{
    LocalSandboxNetworkRuntimeDiagnostics, SandboxError, SandboxId, SandboxResult,
    SetNetworkPolicyRequest,
};
use serde::{Deserialize, Serialize};
use std::{
    any::Any,
    path::Path,
    sync::{Arc, Mutex},
};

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
    /// Backend-specific network attachment descriptor (for example a TAP interface).
    Custom(String),
}

/// Live network session for a single sandbox, owned by a backend [`NetworkManager`].
pub trait NetworkSession: Send + Sync + std::fmt::Debug {
    /// Sandbox that owns this network session.
    fn sandbox_id(&self) -> SandboxId;

    /// VM network-device attachment descriptor.
    fn attachment(&self) -> &NetworkAttachment;

    /// Non-secret host-network runtime diagnostics for this sandbox.
    fn runtime_diagnostics(&self) -> SandboxResult<LocalSandboxNetworkRuntimeDiagnostics>;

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

    /// Return the embedded in-process [`local_sandbox_scb::ScbProxy`] for this session, if any.
    fn embedded_scb_proxy(&self) -> Option<local_sandbox_scb::ScbProxy> {
        None
    }

    /// Downcast escape hatch for backend-specific [`NetworkManager`] implementations.
    fn as_any(&self) -> &dyn Any;
}

/// Runtime handle for one sandbox network backend.
#[derive(Clone, Debug)]
pub struct NetworkHandle {
    session: Arc<dyn NetworkSession>,
    /// Per-instance serialization lock for service registration and target revocation.
    pub service_sync: Arc<Mutex<()>>,
}

impl NetworkHandle {
    /// Wrap a backend [`NetworkSession`] into a runtime handle.
    #[must_use]
    pub fn new(session: Arc<dyn NetworkSession>) -> Self {
        Self {
            session,
            service_sync: Arc::new(Mutex::new(())),
        }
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
    pub fn runtime_diagnostics(&self) -> SandboxResult<LocalSandboxNetworkRuntimeDiagnostics> {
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

    /// Return the embedded in-process [`local_sandbox_scb::ScbProxy`] for this session, if any.
    #[must_use]
    pub fn embedded_scb_proxy(&self) -> Option<local_sandbox_scb::ScbProxy> {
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
}
