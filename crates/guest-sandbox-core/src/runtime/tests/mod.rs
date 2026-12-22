//! Unit tests for the managed sandbox runtime engine, split by concern.

mod lifecycle;
mod policy;
mod recovery;
mod services;
mod updates;

use super::{
    agent::{
        AgentControlError, AgentControlFailure, AgentHealth, AgentOperationError, AgentResult,
        AgentSocketHandle, InMemoryAgent, SandboxAgent,
    },
    disk::{DiskHandle, DiskManager, LaunchState, PersistedNetworkPolicy, SandboxDiskPath},
    engine::ManagedSandboxProvider,
    network::{
        EgressDescribe, NetworkAttachment, NetworkHandle, NetworkManager, NetworkServiceSpec,
        NetworkSession,
    },
    policy::{broker_policy_expiry, persisted_network_policy, unrestricted_policy},
    process::{DiskBootMode, ProcessHandle, ProcessSpawner, ProcessSpec},
    proxy::{FakePortProxy, PortProxy},
    routes::{protocol_scheme, RouteAllocator},
    time::Clock,
    RuntimeComponents, RuntimeConfig,
};
use crate::{
    CommandId, CommandInfo, CommandOutput, CommandStatus, CommandWait, CreateCommandRequest,
    CreateSandboxRequest, CreateSandboxRouteRequest, CreateSnapshotRequest,
    ExtendSandboxTimeoutRequest, FileWrite, GuestSandboxNetworkRuntimeDiagnostics,
    ListSandboxesRequest, ListSnapshotsRequest, ListSnapshotsResponse, NetworkPolicy,
    NetworkPolicyDemands, NetworkPolicyMode, ReadFileRequest, ReadFileResponse,
    SandboxArchitecture, SandboxError, SandboxErrorCode, SandboxFeature, SandboxId, SandboxInfo,
    SandboxProvider, SandboxResources, SandboxResult, SandboxRoute, SandboxRouteProtocol,
    SandboxServiceProtocol, SandboxStatus, SetNetworkPolicyRequest, SetSandboxServicesRequest,
    SnapshotId, SnapshotInfo, SnapshotStatus, UpdateSandboxRequest, WriteFilesRequest,
    WriteFilesResponse,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use guest_sandbox_protocol::{AgentIdentity, AGENT_PROTOCOL_VERSION};
use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Debug)]
struct FakeNetworkSession {
    sandbox_id: SandboxId,
    describe: Option<Arc<Mutex<Option<EgressDescribe>>>>,
}

impl NetworkSession for FakeNetworkSession {
    fn sandbox_id(&self) -> SandboxId {
        self.sandbox_id
    }

    fn attachment(&self) -> &NetworkAttachment {
        &NetworkAttachment::SocketPair
    }

    fn runtime_diagnostics(&self) -> SandboxResult<GuestSandboxNetworkRuntimeDiagnostics> {
        Ok(GuestSandboxNetworkRuntimeDiagnostics {
            sandbox_id: self.sandbox_id,
            policy_revision: 0,
            backend_status: "ready".to_string(),
            log_path: None,
            last_error: None,
            policy_digest: None,
            intercepted_hosts: Vec::new(),
        })
    }

    fn describe(&self) -> SandboxResult<Option<EgressDescribe>> {
        match &self.describe {
            Some(describe) => Ok(describe.lock().unwrap().clone()),
            None => Ok(None),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn fake_network_handle(
    sandbox_id: SandboxId,
    describe: Option<Arc<Mutex<Option<EgressDescribe>>>>,
) -> NetworkHandle {
    NetworkHandle::new(Arc::new(FakeNetworkSession {
        sandbox_id,
        describe,
    }))
}

struct MutableClock {
    now: AtomicU64,
}

impl MutableClock {
    fn new(now: u64) -> Self {
        Self {
            now: AtomicU64::new(now),
        }
    }

    fn set(&self, now: u64) {
        self.now.store(now, Ordering::SeqCst);
    }
}

impl Clock for MutableClock {
    fn now_unix_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

fn route_request(name: &str, target_port: u16) -> CreateSandboxRouteRequest {
    CreateSandboxRouteRequest {
        name: name.to_string(),
        protocol: SandboxRouteProtocol::Http,
        target_port,
    }
}

async fn update_routes_to(
    provider: &ManagedSandboxProvider,
    sandbox_id: SandboxId,
    routes: Vec<CreateSandboxRouteRequest>,
) -> SandboxResult<SandboxInfo> {
    provider
        .update_sandbox(
            sandbox_id,
            UpdateSandboxRequest {
                routes: Some(routes),
                ..UpdateSandboxRequest::default()
            },
        )
        .await
}

fn disk_backed_with_network(
    config: RuntimeConfig,
    process: Arc<FakeProcess>,
    network: Arc<FakeNetwork>,
) -> ManagedSandboxProvider {
    let disk: Arc<dyn DiskManager> = Arc::new(crate::runtime::disk::open_root_when_unlocked(
        &config.root_dir,
        &config.default_root_dir,
    ));
    let components = RuntimeComponents {
        disk,
        network,
        process,
        agent: Arc::new(InMemoryAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy: Arc::new(FakePortProxy::default()),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    ManagedSandboxProvider::with_components(config, components)
}

fn policy(mode: NetworkPolicyMode, allowed_hosts: &[&str]) -> SetNetworkPolicyRequest {
    SetNetworkPolicyRequest {
        expires_at_unix_ms: None,
        mode,
        allowed_hosts: allowed_hosts.iter().map(ToString::to_string).collect(),
        demands: NetworkPolicyDemands::default(),
        policy: None,
    }
}

fn late_read_failure() -> AgentOperationError {
    FailingControlAgent::control(AgentControlFailure::Read, unavailable("late")).error
}

fn disk_root_config() -> RuntimeConfig {
    let root = std::env::temp_dir().join(format!("runtime-disk-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    RuntimeConfig {
        root_dir: root,
        base_image_path: base,
        ..RuntimeConfig::default()
    }
}

fn disk_backed_parts(
    config: RuntimeConfig,
    process: Arc<dyn ProcessSpawner>,
    network: Arc<dyn NetworkManager>,
    agent: Arc<dyn SandboxAgent>,
) -> ManagedSandboxProvider {
    let disk: Arc<dyn DiskManager> = Arc::new(crate::runtime::disk::open_root_when_unlocked(
        &config.root_dir,
        &config.default_root_dir,
    ));
    let components = RuntimeComponents {
        disk,
        network,
        process,
        agent,
        routes: Arc::new(FakeRoutes::default()),
        proxy: Arc::new(FakePortProxy::default()),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    ManagedSandboxProvider::with_components(config, components)
}

fn reopen_recovered(config: RuntimeConfig) -> ManagedSandboxProvider {
    let provider = disk_backed_parts(
        config,
        Arc::new(FakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        Arc::new(InMemoryAgent::default()),
    );
    provider.recover_persisted().unwrap();
    provider
}

fn write_disk_record(
    config: &RuntimeConfig,
    sandbox_id: SandboxId,
    record: &crate::runtime::disk::SandboxRecord,
) {
    let path = config
        .root_dir
        .join(sandbox_id.to_string())
        .join("sandbox.json");
    std::fs::write(path, serde_json::to_vec(record).unwrap()).unwrap();
}

async fn create_persistent_on_disk(
    provider: &ManagedSandboxProvider,
    config: &RuntimeConfig,
) -> SandboxId {
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    std::fs::write(
        config
            .root_dir
            .join(created.id.to_string())
            .join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    created.id
}

fn disk_record(
    config: &RuntimeConfig,
    sandbox_id: SandboxId,
) -> crate::runtime::disk::SandboxRecord {
    let path = config
        .root_dir
        .join(sandbox_id.to_string())
        .join("sandbox.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn disk_launch_state(config: &RuntimeConfig, sandbox_id: SandboxId) -> LaunchState {
    disk_record(config, sandbox_id).launch_state
}

fn provider_sharing_disk(disk: Arc<FakeDisk>) -> ManagedSandboxProvider {
    test_provider_sharing_disk(disk).0
}

fn test_provider_sharing_disk(disk: Arc<FakeDisk>) -> (ManagedSandboxProvider, Fakes) {
    let network = Arc::new(FakeNetwork::default());
    let process = Arc::new(FakeProcess::default());
    let routes = Arc::new(FakeRoutes::default());
    let proxy = Arc::new(FakePortProxy::default());
    let order: StartupOrder = Arc::new(Mutex::new(Vec::new()));
    let components = RuntimeComponents {
        disk: disk.clone(),
        network: network.clone(),
        process: process.clone(),
        agent: Arc::new(InMemoryAgent::default()),
        routes: routes.clone(),
        proxy: proxy.clone(),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(RuntimeConfig::default(), components);
    (
        provider,
        Fakes {
            disk,
            network,
            process,
            routes,
            proxy,
            order,
        },
    )
}

fn disk_backed_provider(
    config: RuntimeConfig,
    process: Arc<FakeProcess>,
) -> ManagedSandboxProvider {
    disk_backed_provider_with_fakes(config, process).0
}

fn disk_backed_provider_with_fakes(
    config: RuntimeConfig,
    process: Arc<FakeProcess>,
) -> (ManagedSandboxProvider, Fakes) {
    let disk: Arc<dyn DiskManager> = Arc::new(crate::runtime::disk::open_root_when_unlocked(
        &config.root_dir,
        &config.default_root_dir,
    ));
    let network = Arc::new(FakeNetwork::default());
    let routes = Arc::new(FakeRoutes::default());
    let proxy = Arc::new(FakePortProxy::default());
    let components = RuntimeComponents {
        disk,
        network: network.clone(),
        process: process.clone(),
        agent: Arc::new(InMemoryAgent::default()),
        routes: routes.clone(),
        proxy: proxy.clone(),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(config, components);
    (
        provider,
        Fakes {
            disk: Arc::new(FakeDisk::default()),
            network,
            process,
            routes,
            proxy,
            order: Arc::new(Mutex::new(Vec::new())),
        },
    )
}

fn dead_pid() -> u32 {
    #[cfg(windows)]
    let mut child = std::process::Command::new("cmd")
        .args(["/C", "exit", "0"])
        .spawn()
        .unwrap();
    #[cfg(not(windows))]
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

async fn assert_unsupported_create_fails_before_side_effects(request: CreateSandboxRequest) {
    let sandbox_id = SandboxId::new();
    let (provider, fakes) = test_provider();
    let result = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            ..request
        })
        .await;

    assert!(matches!(result, Err(SandboxError::Unsupported { .. })));
    assert!(fakes.disk.prepared_ids().is_empty());
    assert!(fakes.process.started_ids().is_empty());
    assert!(fakes.routes.allocated_ids().is_empty());
    assert!(matches!(
        provider.get_sandbox(sandbox_id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id: missing }) if missing == sandbox_id
    ));
}

fn persistent_request() -> CreateSandboxRequest {
    CreateSandboxRequest {
        persistent: true,
        ..CreateSandboxRequest::default()
    }
}

fn unavailable(detail: &str) -> AgentHealth {
    AgentHealth::Unavailable {
        detail: detail.to_string(),
    }
}

async fn status(provider: &ManagedSandboxProvider, sandbox_id: SandboxId) -> SandboxStatus {
    provider.get_sandbox(sandbox_id).await.unwrap().status
}

fn test_provider() -> (ManagedSandboxProvider, Fakes) {
    test_provider_with_agent(Arc::new(InMemoryAgent::default()))
}

fn test_provider_with_agent(agent: Arc<dyn SandboxAgent>) -> (ManagedSandboxProvider, Fakes) {
    let disk = Arc::new(FakeDisk::default());
    let order: StartupOrder = Arc::new(Mutex::new(Vec::new()));
    let process = Arc::new(FakeProcess {
        order: Arc::clone(&order),
        ..FakeProcess::default()
    });
    let network = Arc::new(FakeNetwork {
        order: Arc::clone(&order),
        ..FakeNetwork::default()
    });
    let routes = Arc::new(FakeRoutes::default());
    let proxy = Arc::new(FakePortProxy::default());
    let clock = Arc::new(FixedClock { now: 1_000 });
    let components = RuntimeComponents {
        disk: disk.clone(),
        network: network.clone(),
        process: process.clone(),
        agent,
        routes: routes.clone(),
        proxy: proxy.clone(),
        clock,
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(RuntimeConfig::default(), components);
    (
        provider,
        Fakes {
            disk,
            network,
            process,
            routes,
            proxy,
            order,
        },
    )
}

fn decode_output(encoded: &str) -> String {
    String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap()
}

#[derive(Default)]
struct TrackingAgent {
    state: Mutex<TrackingAgentState>,
}

#[derive(Default)]
struct TrackingAgentState {
    registered: Vec<SandboxId>,
    unregistered: Vec<SandboxId>,
    fail_unregister: bool,
    sandboxes: BTreeMap<SandboxId, BTreeMap<CommandId, TrackingCommand>>,
}

#[derive(Clone)]
struct TrackingCommand {
    info: CommandInfo,
    env: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
}

impl TrackingAgent {
    fn registered_ids(&self) -> Vec<SandboxId> {
        self.state.lock().unwrap().registered.clone()
    }

    fn unregistered_ids(&self) -> Vec<SandboxId> {
        self.state.lock().unwrap().unregistered.clone()
    }

    fn command_info(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> SandboxResult<CommandInfo> {
        let state = self.state.lock().unwrap();
        let sandbox = state
            .sandboxes
            .get(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        sandbox
            .get(&command_id)
            .map(|command| command.info.clone())
            .ok_or(SandboxError::CommandNotFound {
                sandbox_id,
                command_id,
            })
    }

    fn command_env(&self, command_id: CommandId, key: &str) -> Option<String> {
        let state = self.state.lock().unwrap();
        state
            .sandboxes
            .values()
            .find_map(|commands| commands.get(&command_id))
            .and_then(|command| command.env.get(key).cloned())
    }
}

impl SandboxAgent for TrackingAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut state = self.state.lock().unwrap();
        state.registered.push(sandbox_id);
        state.sandboxes.entry(sandbox_id).or_default();
        Ok(())
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut state = self.state.lock().unwrap();
        state.unregistered.push(sandbox_id);
        if state.fail_unregister {
            return Err(SandboxError::provider("agent unregister failed"));
        }
        state.sandboxes.remove(&sandbox_id);
        Ok(())
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if request.argv.is_empty() {
            return Err(SandboxError::invalid_request("command argv must not be empty").into());
        }
        let mut state = self.state.lock().unwrap();
        let sandbox = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let command_id = CommandId::new();
        let (status, finished_at_unix_ms, exit_code, output) = if request.detached {
            (CommandStatus::Running, None, None, CommandOutput::default())
        } else {
            (
                CommandStatus::Exited,
                Some(now_unix_ms),
                Some(7),
                CommandOutput {
                    incomplete: false,
                    stdout_base64: STANDARD.encode("stdout from guest\n"),
                    stderr_base64: STANDARD.encode("stderr from guest\n"),
                },
            )
        };
        let command = CommandInfo {
            id: command_id,
            sandbox_id,
            status,
            argv: request.argv,
            cwd: request.cwd,
            started_at_unix_ms: Some(now_unix_ms),
            finished_at_unix_ms,
            exit_code,
            output,
        };
        sandbox.insert(
            command_id,
            TrackingCommand {
                info: command.clone(),
                env: request.env,
                timeout_ms: request.timeout_ms,
            },
        );
        Ok(command)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        _wait: CommandWait,
        _now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.command_info(sandbox_id, command_id)
            .map_err(Into::into)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        let mut state = self.state.lock().unwrap();
        let sandbox = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let command = sandbox
            .get_mut(&command_id)
            .ok_or(SandboxError::CommandNotFound {
                sandbox_id,
                command_id,
            })?;
        command.info.status = CommandStatus::Cancelled;
        command.info.finished_at_unix_ms = Some(now_unix_ms);
        command.info.exit_code = None;
        Ok(command.info.clone())
    }

    fn read_file(
        &self,
        _sandbox_id: SandboxId,
        _request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        Err(SandboxError::unsupported("file_read").into())
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        if !self
            .state
            .lock()
            .unwrap()
            .sandboxes
            .contains_key(&sandbox_id)
        {
            return Err(SandboxError::SandboxNotFound { sandbox_id }.into());
        }
        Ok(WriteFilesResponse {
            paths: request.files.into_iter().map(|file| file.path).collect(),
        })
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        if !self
            .state
            .lock()
            .unwrap()
            .sandboxes
            .contains_key(&sandbox_id)
        {
            return Err(SandboxError::SandboxNotFound { sandbox_id }.into());
        }
        Ok(SnapshotInfo {
            id: SnapshotId::new(),
            sandbox_id,
            source_sandbox_name: None,
            source_session_id: None,
            status: SnapshotStatus::Ready,
            created_at_unix_ms: now_unix_ms,
            expires_at_unix_ms: None,
            label: request.label,
            architecture: None,
            image: None,
            default_cwd: None,
        })
    }

    fn probe_health(&self, _sandbox_id: SandboxId) -> AgentHealth {
        AgentHealth::SameInstance { identity: None }
    }
}

struct FailingControlAgent {
    error: AgentOperationError,
    health: AgentHealth,
    unregistered: Mutex<Vec<SandboxId>>,
    sync_delay: Duration,
}

impl FailingControlAgent {
    fn operation(message: &str) -> Self {
        Self {
            error: AgentOperationError::Operation(SandboxError::provider(message)),
            health: AgentHealth::SameInstance { identity: None },
            unregistered: Mutex::new(Vec::new()),
            sync_delay: Duration::ZERO,
        }
    }

    fn control(failure: AgentControlFailure, health: AgentHealth) -> Self {
        Self {
            error: AgentOperationError::Control(AgentControlError::new(
                failure,
                "RunCommand",
                !matches!(
                    failure,
                    AgentControlFailure::AdmissionTimeout
                        | AgentControlFailure::Connect
                        | AgentControlFailure::Write
                ),
                "injected control failure",
            )),
            health,
            unregistered: Mutex::new(Vec::new()),
            sync_delay: Duration::ZERO,
        }
    }

    fn error<T>(&self) -> AgentResult<T> {
        Err(self.error.clone())
    }

    fn unregistered_ids(&self) -> Vec<SandboxId> {
        self.unregistered.lock().unwrap().clone()
    }
}

impl SandboxAgent for FailingControlAgent {
    fn register(&self, _sandbox_id: SandboxId) -> SandboxResult<()> {
        Ok(())
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.unregistered.lock().unwrap().push(sandbox_id);
        Ok(())
    }

    fn create_command(
        &self,
        _sandbox_id: SandboxId,
        _request: CreateCommandRequest,
        _now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.error()
    }

    fn get_command(
        &self,
        _sandbox_id: SandboxId,
        _command_id: CommandId,
        _wait: CommandWait,
        _now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.error()
    }

    fn cancel_command(
        &self,
        _sandbox_id: SandboxId,
        _command_id: CommandId,
        _now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.error()
    }

    fn write_files(
        &self,
        _sandbox_id: SandboxId,
        _request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        self.error()
    }

    fn read_file(
        &self,
        _sandbox_id: SandboxId,
        _request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        self.error()
    }

    fn create_snapshot(
        &self,
        _sandbox_id: SandboxId,
        _request: CreateSnapshotRequest,
        _now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        self.error()
    }

    fn sync_filesystem(&self, _sandbox_id: SandboxId) -> AgentResult<()> {
        std::thread::sleep(self.sync_delay);
        self.error()
    }

    fn probe_health(&self, _sandbox_id: SandboxId) -> AgentHealth {
        self.health.clone()
    }
}

struct Fakes {
    disk: Arc<FakeDisk>,
    network: Arc<FakeNetwork>,
    process: Arc<FakeProcess>,
    routes: Arc<FakeRoutes>,
    proxy: Arc<FakePortProxy>,
    order: Arc<Mutex<Vec<&'static str>>>,
}

type StartupOrder = Arc<Mutex<Vec<&'static str>>>;

#[derive(Default)]
struct FakeNetwork {
    started: Mutex<Vec<SandboxId>>,
    stopped: Mutex<Vec<SandboxId>>,
    policies: Mutex<Vec<(SandboxId, SetNetworkPolicyRequest)>>,
    initial_policies: Mutex<Vec<Option<SetNetworkPolicyRequest>>>,
    describe: Arc<Mutex<Option<crate::runtime::network::EgressDescribe>>>,
    health_error: Mutex<Option<&'static str>>,
    stop_failures_remaining: Mutex<usize>,
    fail_policy: Mutex<bool>,
    fail_policy_after: Mutex<Option<usize>>,
    fail_policy_at_call: Mutex<Option<usize>>,
    fail_policy_invalid: Mutex<bool>,
    fail_start: Mutex<bool>,
    order: StartupOrder,
}

impl FakeNetwork {
    fn fail_policy_after(&self, applied: usize) {
        *self.fail_policy_after.lock().unwrap() = Some(applied);
    }

    fn fail_start(&self) {
        *self.fail_start.lock().unwrap() = true;
    }

    fn allow_start(&self) {
        *self.fail_start.lock().unwrap() = false;
    }

    fn started_ids(&self) -> Vec<SandboxId> {
        self.started.lock().unwrap().clone()
    }

    fn stopped_ids(&self) -> Vec<SandboxId> {
        self.stopped.lock().unwrap().clone()
    }

    fn policies(&self) -> Vec<(SandboxId, SetNetworkPolicyRequest)> {
        self.policies.lock().unwrap().clone()
    }

    fn fail_health(&self) {
        *self.health_error.lock().unwrap() = Some("network helper crashed");
    }

    fn fail_next_stop(&self) {
        *self.stop_failures_remaining.lock().unwrap() += 1;
    }

    fn fail_policy(&self) {
        *self.fail_policy.lock().unwrap() = true;
    }

    fn fail_policy_at_call(&self, call: usize) {
        *self.fail_policy_at_call.lock().unwrap() = Some(call);
    }

    fn fail_policy_as_invalid(&self) {
        *self.fail_policy_invalid.lock().unwrap() = true;
    }
}

impl NetworkManager for FakeNetwork {
    fn start(
        &self,
        sandbox_id: SandboxId,
        _runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle> {
        if *self.fail_start.lock().unwrap() {
            return Err(SandboxError::provider("network start failed"));
        }
        if let Some(policy) = initial_policy {
            if *self.fail_policy.lock().unwrap() {
                *self.health_error.lock().unwrap() = Some("network helper policy ack failed");
            } else {
                self.policies
                    .lock()
                    .unwrap()
                    .push((sandbox_id, policy.clone()));
            }
        }
        self.order.lock().unwrap().push("network_start");
        self.started.lock().unwrap().push(sandbox_id);
        self.initial_policies
            .lock()
            .unwrap()
            .push(initial_policy.cloned());
        Ok(fake_network_handle(
            sandbox_id,
            Some(Arc::clone(&self.describe)),
        ))
    }

    fn stop(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        self.stopped.lock().unwrap().push(handle.sandbox_id());
        let mut failures = self.stop_failures_remaining.lock().unwrap();
        if *failures > 0 {
            *failures -= 1;
            return Err(SandboxError::provider("network stop failed"));
        }
        Ok(())
    }

    fn ensure_healthy(&self, _handle: &NetworkHandle) -> SandboxResult<()> {
        match *self.health_error.lock().unwrap() {
            Some(error) => Err(SandboxError::provider(error)),
            None => Ok(()),
        }
    }

    fn apply_policy(
        &self,
        handle: &NetworkHandle,
        request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        if *self.fail_policy.lock().unwrap() {
            return Err(SandboxError::provider("network helper policy ack failed"));
        }
        if *self.fail_policy_invalid.lock().unwrap() {
            return Err(SandboxError::invalid_request(
                "network_helper_apply_policy: match path regex is invalid",
            ));
        }
        let mut policies = self.policies.lock().unwrap();
        if *self.fail_policy_at_call.lock().unwrap() == Some(policies.len()) {
            return Err(SandboxError::provider("network helper policy ack failed"));
        }
        if self
            .fail_policy_after
            .lock()
            .unwrap()
            .is_some_and(|limit| policies.len() >= limit)
        {
            return Err(SandboxError::provider(
                "network helper policy restore failed",
            ));
        }
        let needs_inspection = |request: &SetNetworkPolicyRequest| {
            let demands = request.effective_demands();
            demands.transforms || demands.request_matching || demands.forwarding
        };
        let had_inspection = policies
            .last()
            .is_some_and(|(_, previous)| needs_inspection(previous));
        if had_inspection && !needs_inspection(request) {
            *self.describe.lock().unwrap() = None;
        }
        policies.push((handle.sandbox_id(), request.clone()));
        Ok(())
    }
}

struct FixedClock {
    now: u64,
}

impl Clock for FixedClock {
    fn now_unix_ms(&self) -> u64 {
        self.now
    }
}

#[derive(Default)]
struct FakeDisk {
    fail_save: Mutex<bool>,
    sandbox_records: Mutex<BTreeMap<SandboxId, crate::runtime::disk::SandboxRecord>>,
    snapshot_records: Mutex<BTreeMap<SnapshotId, SnapshotInfo>>,
    deleted_snapshots: Mutex<Vec<SnapshotId>>,
    fail_snapshot_record: Mutex<bool>,
    source_requests: Mutex<Vec<Option<SnapshotId>>>,
    known_snapshots: Mutex<BTreeMap<SnapshotId, PathBuf>>,
    prepared: Mutex<Vec<SandboxId>>,
    snapshots: Mutex<Vec<(SandboxId, SnapshotId)>>,
    cleaned: Mutex<Vec<SandboxId>>,
    fail_cleanup: Mutex<bool>,
    fail_snapshot: Mutex<bool>,
}

impl FakeDisk {
    fn add_snapshot(&self, snapshot_id: SnapshotId) -> PathBuf {
        let path = PathBuf::from(format!("/fake-snapshots/{snapshot_id}/disk.img"));
        self.known_snapshots
            .lock()
            .unwrap()
            .insert(snapshot_id, path.clone());
        path
    }

    fn fail_save(&self) {
        *self.fail_save.lock().unwrap() = true;
    }

    fn fail_cleanup(&self) {
        *self.fail_cleanup.lock().unwrap() = true;
    }

    fn allow_cleanup(&self) {
        *self.fail_cleanup.lock().unwrap() = false;
    }

    fn fail_snapshot(&self) {
        *self.fail_snapshot.lock().unwrap() = true;
    }

    fn source_requests(&self) -> Vec<Option<SnapshotId>> {
        self.source_requests.lock().unwrap().clone()
    }

    fn prepared_ids(&self) -> Vec<SandboxId> {
        self.prepared.lock().unwrap().clone()
    }

    fn snapshot_ids(&self) -> Vec<SnapshotId> {
        self.snapshots
            .lock()
            .unwrap()
            .iter()
            .map(|(_, snapshot_id)| *snapshot_id)
            .collect()
    }

    fn cleaned_ids(&self) -> Vec<SandboxId> {
        self.cleaned.lock().unwrap().clone()
    }

    fn fail_snapshot_record(&self) {
        *self.fail_snapshot_record.lock().unwrap() = true;
    }

    fn deleted_snapshot_ids(&self) -> Vec<SnapshotId> {
        self.deleted_snapshots.lock().unwrap().clone()
    }
}

impl DiskManager for FakeDisk {
    fn source_image_path(
        &self,
        snapshot_id: Option<SnapshotId>,
        base_image_path: &Path,
    ) -> SandboxResult<PathBuf> {
        self.source_requests.lock().unwrap().push(snapshot_id);
        let Some(snapshot_id) = snapshot_id else {
            return Ok(base_image_path.to_path_buf());
        };
        self.known_snapshots
            .lock()
            .unwrap()
            .get(&snapshot_id)
            .cloned()
            .ok_or_else(|| {
                SandboxError::invalid_request(format!("snapshot not found: {snapshot_id}"))
            })
    }

    fn prepare(&self, sandbox_id: SandboxId) -> SandboxResult<DiskHandle> {
        self.prepared.lock().unwrap().push(sandbox_id);
        Ok(DiskHandle {
            sandbox_id,
            path: SandboxDiskPath::new(
                &std::env::temp_dir().join("fake-disk"),
                &sandbox_id.to_string(),
            )?,
        })
    }

    fn create_snapshot(&self, handle: &DiskHandle, info: &SnapshotInfo) -> SandboxResult<()> {
        if *self.fail_snapshot.lock().unwrap() {
            return Err(SandboxError::provider("snapshot clone failed"));
        }
        if *self.fail_snapshot_record.lock().unwrap() {
            return Err(SandboxError::provider("snapshot record write failed"));
        }
        self.snapshots
            .lock()
            .unwrap()
            .push((handle.sandbox_id, info.id));
        self.snapshot_records
            .lock()
            .unwrap()
            .insert(info.id, info.clone());
        self.add_snapshot(info.id);
        Ok(())
    }

    fn open_existing(&self, sandbox_id: SandboxId) -> SandboxResult<DiskHandle> {
        Ok(DiskHandle {
            sandbox_id,
            path: SandboxDiskPath::new(
                &std::env::temp_dir().join("fake-disk"),
                &sandbox_id.to_string(),
            )?,
        })
    }

    fn save_sandbox_record(
        &self,
        handle: &DiskHandle,
        record: &crate::runtime::disk::SandboxRecord,
    ) -> SandboxResult<()> {
        if *self.fail_save.lock().unwrap() {
            return Err(SandboxError::provider("disk save failed"));
        }
        self.sandbox_records
            .lock()
            .unwrap()
            .insert(handle.sandbox_id, record.clone());
        Ok(())
    }

    fn load_persisted_sandboxes(&self) -> SandboxResult<Vec<crate::runtime::disk::SandboxRecord>> {
        Ok(self
            .sandbox_records
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect())
    }

    fn load_persisted_snapshots(&self) -> SandboxResult<Vec<SnapshotInfo>> {
        Ok(self
            .snapshot_records
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect())
    }

    fn delete_snapshot(&self, snapshot_id: SnapshotId) -> SandboxResult<()> {
        self.snapshot_records.lock().unwrap().remove(&snapshot_id);
        self.deleted_snapshots.lock().unwrap().push(snapshot_id);
        match self.known_snapshots.lock().unwrap().remove(&snapshot_id) {
            Some(_) => Ok(()),
            None => Err(SandboxError::snapshot_not_found(snapshot_id)),
        }
    }

    fn cleanup(&self, handle: &DiskHandle) -> SandboxResult<()> {
        self.cleaned.lock().unwrap().push(handle.sandbox_id);
        if *self.fail_cleanup.lock().unwrap() {
            return Err(SandboxError::provider("disk cleanup failed"));
        }
        self.sandbox_records
            .lock()
            .unwrap()
            .remove(&handle.sandbox_id);
        Ok(())
    }
}

#[derive(Default)]
struct FakeProcess {
    started: Mutex<Vec<ProcessSpec>>,
    stopped: Mutex<Vec<SandboxId>>,
    fail_start: Mutex<bool>,
    fail_stop: Mutex<bool>,
    runtime_pid: Mutex<Option<u32>>,
    order: StartupOrder,
}

impl FakeProcess {
    fn set_runtime_pid(&self, pid: Option<u32>) {
        *self.runtime_pid.lock().unwrap() = pid;
    }

    fn fail_start(&self) {
        *self.fail_start.lock().unwrap() = true;
    }

    fn fail_stop(&self) {
        *self.fail_stop.lock().unwrap() = true;
    }

    fn started_ids(&self) -> Vec<SandboxId> {
        self.started
            .lock()
            .unwrap()
            .iter()
            .map(|spec| spec.sandbox_id)
            .collect()
    }

    fn started_specs(&self) -> Vec<ProcessSpec> {
        self.started.lock().unwrap().clone()
    }

    fn stopped_ids(&self) -> Vec<SandboxId> {
        self.stopped.lock().unwrap().clone()
    }
}

impl ProcessSpawner for FakeProcess {
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        if *self.fail_start.lock().unwrap() {
            return Err(SandboxError::provider("process start failed"));
        }
        self.order.lock().unwrap().push("process_start");
        self.started.lock().unwrap().push(spec.clone());
        let runtime_pid = *self.runtime_pid.lock().unwrap();
        let token = match runtime_pid {
            Some(pid) => format!("fake-pid:{pid}"),
            None => format!("fake-process:{}", spec.sandbox_id),
        };
        Ok(ProcessHandle::from_static(
            spec.sandbox_id,
            token,
            runtime_pid,
            None,
        ))
    }

    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()> {
        self.stopped.lock().unwrap().push(handle.sandbox_id());
        if *self.fail_stop.lock().unwrap() {
            return Err(SandboxError::provider("process stop failed"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct FakeRoutes {
    allocated: Mutex<Vec<SandboxId>>,
    released: Mutex<Vec<SandboxId>>,
    allocated_requests: Mutex<Vec<CreateSandboxRouteRequest>>,
    released_routes: Mutex<Vec<SandboxRoute>>,
    fail_allocate: Mutex<bool>,
    fail_release: Mutex<bool>,
}

impl FakeRoutes {
    fn allocated_ids(&self) -> Vec<SandboxId> {
        self.allocated.lock().unwrap().clone()
    }

    fn released_ids(&self) -> Vec<SandboxId> {
        self.released.lock().unwrap().clone()
    }

    fn allocated_names(&self) -> Vec<String> {
        self.allocated_requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.name.clone())
            .collect()
    }

    fn released_names(&self) -> Vec<String> {
        self.released_routes
            .lock()
            .unwrap()
            .iter()
            .map(|route| route.name.clone())
            .collect()
    }

    fn fail_allocate(&self) {
        *self.fail_allocate.lock().unwrap() = true;
    }
}

impl RouteAllocator for FakeRoutes {
    fn allocate(
        &self,
        sandbox_id: SandboxId,
        requests: &[CreateSandboxRouteRequest],
    ) -> SandboxResult<Vec<SandboxRoute>> {
        if *self.fail_allocate.lock().unwrap() {
            return Err(SandboxError::provider("route allocation failed"));
        }
        self.allocated_requests
            .lock()
            .unwrap()
            .extend(requests.iter().cloned());
        self.allocated.lock().unwrap().push(sandbox_id);
        Ok(requests
            .iter()
            .map(|request| SandboxRoute {
                name: request.name.clone(),
                protocol: request.protocol,
                target_port: request.target_port,
                url: format!(
                    "{}://127.0.0.1:{}",
                    protocol_scheme(request.protocol),
                    request.target_port
                ),
            })
            .collect())
    }

    fn release(&self, sandbox_id: SandboxId, routes: &[SandboxRoute]) -> SandboxResult<()> {
        self.released.lock().unwrap().push(sandbox_id);
        if *self.fail_release.lock().unwrap() {
            return Err(SandboxError::provider("route release failed"));
        }
        self.released_routes
            .lock()
            .unwrap()
            .extend(routes.iter().cloned());
        Ok(())
    }
}
