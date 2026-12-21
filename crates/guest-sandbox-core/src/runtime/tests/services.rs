use super::*;

type ServiceApplyGate = (SandboxId, Arc<std::sync::Barrier>, Arc<std::sync::Barrier>);

struct RecordingServiceNetwork {
    events: Arc<Mutex<Vec<String>>>,
    fail_apply_for: Mutex<BTreeMap<SandboxId, SandboxError>>,
    fail_stop_for: Mutex<BTreeSet<SandboxId>>,
    fail_health_for: Mutex<BTreeSet<SandboxId>>,
    block_first_apply_for: Mutex<Option<ServiceApplyGate>>,
}

impl RecordingServiceNetwork {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            fail_apply_for: Mutex::new(BTreeMap::new()),
            fail_stop_for: Mutex::new(BTreeSet::new()),
            fail_health_for: Mutex::new(BTreeSet::new()),
            block_first_apply_for: Mutex::new(None),
        }
    }
}

impl NetworkManager for RecordingServiceNetwork {
    fn start(
        &self,
        sandbox_id: SandboxId,
        _runtime_dir: &Path,
        _initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle> {
        Ok(fake_network_handle(sandbox_id, None))
    }

    fn stop(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("network_stop:{}", handle.sandbox_id()));
        if self
            .fail_stop_for
            .lock()
            .unwrap()
            .contains(&handle.sandbox_id())
        {
            return Err(SandboxError::provider("forced helper stop failed"));
        }
        Ok(())
    }

    fn ensure_healthy(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        if self
            .fail_health_for
            .lock()
            .unwrap()
            .contains(&handle.sandbox_id())
        {
            return Err(SandboxError::provider("injected target health failure"));
        }
        Ok(())
    }

    fn apply_policy(
        &self,
        _handle: &NetworkHandle,
        _request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        Ok(())
    }

    fn apply_services(
        &self,
        handle: &NetworkHandle,
        services: &[NetworkServiceSpec],
    ) -> SandboxResult<()> {
        let block = {
            let mut slot = self.block_first_apply_for.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|(id, _, _)| *id == handle.sandbox_id())
            {
                slot.take().map(|(_, entered, release)| (entered, release))
            } else {
                None
            }
        };
        if let Some((entered, release)) = block {
            entered.wait();
            release.wait();
        }
        let ports: Vec<String> = services
            .iter()
            .map(|spec| format!("{}={}", spec.host, spec.loopback_port))
            .collect();
        self.events.lock().unwrap().push(format!(
            "apply_services:{}:[{}]",
            handle.sandbox_id(),
            ports.join(",")
        ));
        if let Some(err) = self
            .fail_apply_for
            .lock()
            .unwrap()
            .get(&handle.sandbox_id())
            .cloned()
        {
            return Err(err);
        }
        Ok(())
    }
}

struct RecordingPortProxy {
    events: Arc<Mutex<Vec<String>>>,
    next_port: Mutex<u16>,
}

impl RecordingPortProxy {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            next_port: Mutex::new(41_000),
        }
    }
}

impl PortProxy for RecordingPortProxy {
    fn start(
        &self,
        sandbox_id: SandboxId,
        _agent_socket: crate::runtime::agent::AgentSocketHandle,
        guest_port: u16,
    ) -> SandboxResult<u16> {
        let mut next = self.next_port.lock().unwrap();
        *next += 1;
        let host_port = *next;
        self.events.lock().unwrap().push(format!(
            "proxy_start:{sandbox_id}:{guest_port}->{host_port}"
        ));
        Ok(host_port)
    }

    fn service_endpoint(
        &self,
        _sandbox_id: SandboxId,
        _guest_port: u16,
        published_port: u16,
    ) -> SandboxResult<crate::runtime::proxy::ServiceEndpoint> {
        Ok(crate::runtime::proxy::ServiceEndpoint {
            loopback_port: published_port,
            server_certificate: "fake-service-certificate".to_string(),
        })
    }

    fn stop_port(&self, sandbox_id: SandboxId, guest_port: u16) -> SandboxResult<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("proxy_stop_port:{sandbox_id}:{guest_port}"));
        Ok(())
    }

    fn stop_all(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("proxy_stop_all:{sandbox_id}"));
        Ok(())
    }
}

struct SocketedFakeProcess;

impl ProcessSpawner for SocketedFakeProcess {
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        Ok(ProcessHandle::from_static(
            spec.sandbox_id,
            format!("fake-process:{}", spec.sandbox_id),
            None,
            Some(PathBuf::from(format!(
                "/tmp/service-test-{}.sock",
                spec.sandbox_id
            ))),
        ))
    }

    fn stop(&self, _handle: &ProcessHandle) -> SandboxResult<()> {
        Ok(())
    }
}

#[derive(Default)]
struct SocketedTestAgent(InMemoryAgent);

impl SandboxAgent for SocketedTestAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.0.register(sandbox_id)
    }

    fn register_protocol_client(
        &self,
        sandbox_id: SandboxId,
        socket_path: PathBuf,
    ) -> SandboxResult<AgentSocketHandle> {
        self.0.register(sandbox_id)?;
        Ok(AgentSocketHandle::new(socket_path))
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.0.unregister(sandbox_id)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.0.create_command(sandbox_id, request, now_unix_ms)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.0
            .get_command(sandbox_id, command_id, wait, now_unix_ms)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.0.cancel_command(sandbox_id, command_id, now_unix_ms)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> crate::runtime::agent::AgentResult<WriteFilesResponse> {
        self.0.write_files(sandbox_id, request)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> crate::runtime::agent::AgentResult<ReadFileResponse> {
        self.0.read_file(sandbox_id, request)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<SnapshotInfo> {
        self.0.create_snapshot(sandbox_id, request, now_unix_ms)
    }

    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        self.0.probe_health(sandbox_id)
    }
}

fn service_harness() -> (
    ManagedSandboxProvider,
    Arc<RecordingServiceNetwork>,
    Arc<Mutex<Vec<String>>>,
) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let network = Arc::new(RecordingServiceNetwork::new(Arc::clone(&events)));
    let proxy = Arc::new(RecordingPortProxy::new(Arc::clone(&events)));
    let components = RuntimeComponents {
        disk: Arc::new(FakeDisk::default()),
        network: network.clone(),
        process: Arc::new(SocketedFakeProcess),
        agent: Arc::new(SocketedTestAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy,
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    (
        ManagedSandboxProvider::with_components(RuntimeConfig::default(), components),
        network,
        events,
    )
}

fn board_service_request(target_name: &str, target_port: u16) -> SetSandboxServicesRequest {
    SetSandboxServicesRequest {
        services: vec![crate::ServiceRegistrationSpec {
            host: "board.example.internal".to_string(),
            target_sandbox: target_name.to_string(),
            target_port,
            protocol: SandboxServiceProtocol::Http,
        }],
    }
}

#[tokio::test]
async fn target_stop_restart_and_port_removal_revoke_client_before_proxy_release() {
    let (provider, _network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws--board".to_string()),
            persistent: true,
            resources: Some(SandboxResources {
                vcpus: Some(1),
                memory_mib: Some(1024),
                disk_mib: None,
            }),
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-worker-1".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    provider
        .set_sandbox_services(client.id, board_service_request("ws--board", 4100))
        .await
        .unwrap();
    events.lock().unwrap().clear();

    provider.stop_sandbox(board.id).await.unwrap();
    let log = events.lock().unwrap().clone();
    let revoke_pos = log
        .iter()
        .position(|entry| entry == &format!("apply_services:{}:[]", client.id))
        .expect("client services must be cleared on board stop");
    let proxy_pos = log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("board proxy must stop");
    assert!(
        revoke_pos < proxy_pos,
        "client helper must revoke before proxy release: {log:?}"
    );
    assert!(provider
        .get_sandbox_services(client.id)
        .await
        .unwrap()
        .is_empty());

    // Resume board -> binds new ephemeral port 41002; client remains empty until explicit re-registration.
    provider.resume_sandbox(board.id).await.unwrap();
    assert!(provider
        .get_sandbox_services(client.id)
        .await
        .unwrap()
        .is_empty());
    events.lock().unwrap().clear();
    provider
        .set_sandbox_services(client.id, board_service_request("ws--board", 4100))
        .await
        .unwrap();
    let re_reg_log = events.lock().unwrap().clone();
    assert!(
        re_reg_log.iter().any(|entry| {
            entry
                == &format!(
                    "apply_services:{}:[board.example.internal=41002]",
                    client.id
                )
        }),
        "re-registration must bind new ephemeral port: {re_reg_log:?}"
    );

    // Target port removal revokes client strictly before proxy_stop_port.
    events.lock().unwrap().clear();
    update_routes_to(&provider, board.id, vec![]).await.unwrap();
    let port_log = events.lock().unwrap().clone();
    let revoke_pos = port_log
        .iter()
        .position(|entry| entry == &format!("apply_services:{}:[]", client.id))
        .expect("client services must be cleared on port removal");
    let stop_port_pos = port_log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_port:{}:4100", board.id))
        .expect("board port proxy must stop");
    assert!(
        revoke_pos < stop_port_pos,
        "client helper must revoke before proxy_stop_port: {port_log:?}"
    );
}

#[tokio::test]
async fn target_failure_and_delete_revoke_client_before_proxy_release() {
    let (provider, network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-fail-target--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-fail-target-worker".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    provider
        .set_sandbox_services(
            client.id,
            board_service_request("ws-fail-target--board", 4100),
        )
        .await
        .unwrap();
    events.lock().unwrap().clear();
    network.fail_health_for.lock().unwrap().insert(board.id);
    let _ = provider
        .create_command(
            board.id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;
    let fail_log = events.lock().unwrap().clone();
    let revoke_pos = fail_log
        .iter()
        .position(|entry| entry == &format!("apply_services:{}:[]", client.id))
        .expect("client services must be cleared on target failure");
    let proxy_pos = fail_log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("failed target proxy must stop");
    assert!(
        revoke_pos < proxy_pos,
        "client helper must revoke before failed target proxy release: {fail_log:?}"
    );

    let board2 = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws2--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    provider
        .set_sandbox_services(client.id, board_service_request("ws2--board", 4100))
        .await
        .unwrap();
    events.lock().unwrap().clear();
    provider.delete_sandbox(board2.id).await.unwrap();
    let del_log = events.lock().unwrap().clone();
    let revoke_pos = del_log
        .iter()
        .position(|entry| entry == &format!("apply_services:{}:[]", client.id))
        .expect("client services must be cleared on target delete");
    let proxy_pos = del_log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board2.id))
        .expect("deleted target proxy must stop");
    assert!(
        revoke_pos < proxy_pos,
        "client helper must revoke before target delete proxy release: {del_log:?}"
    );
}

#[tokio::test]
async fn failed_helper_ack_kills_client_helper_before_listener_release_and_retains_listener_if_kill_fails(
) {
    let (provider, network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-fail--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-fail-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    provider
        .set_sandbox_services(client.id, board_service_request("ws-fail--board", 4100))
        .await
        .unwrap();
    network.fail_apply_for.lock().unwrap().insert(
        client.id,
        SandboxError::provider("helper apply_services timed out"),
    );
    events.lock().unwrap().clear();

    provider.stop_sandbox(board.id).await.unwrap();
    let log = events.lock().unwrap().clone();
    let stop_helper_pos = log
        .iter()
        .position(|entry| entry == &format!("network_stop:{}", client.id))
        .expect("unresponsive client helper must be force-stopped");
    let proxy_pos = log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("board proxy must stop after client helper stops");
    assert!(
        stop_helper_pos < proxy_pos,
        "client helper must be stopped before target proxy release: {log:?}"
    );
    assert_eq!(
        provider.get_sandbox(client.id).await.unwrap().status,
        SandboxStatus::Failed
    );

    // If BOTH apply_services AND stopping the dependent helper fail, the target's
    // listener MUST NOT be released to the OS (preventing ephemeral port recycling).
    let (provider2, network2, events2) = service_harness();
    let board2 = provider2
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-stuck--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client2 = provider2
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-stuck-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    provider2
        .set_sandbox_services(client2.id, board_service_request("ws-stuck--board", 4100))
        .await
        .unwrap();
    network2.fail_apply_for.lock().unwrap().insert(
        client2.id,
        SandboxError::provider("helper apply_services failed"),
    );
    network2.fail_stop_for.lock().unwrap().insert(client2.id);
    events2.lock().unwrap().clear();

    let err = provider2.stop_sandbox(board2.id).await.unwrap_err();
    assert_eq!(err.code(), crate::SandboxErrorCode::Provider);
    let stuck_log = events2.lock().unwrap().clone();
    assert!(
        !stuck_log
            .iter()
            .any(|entry| entry == &format!("proxy_stop_all:{}", board2.id)),
        "target proxy must stay bound when dependent helper could not be stopped: {stuck_log:?}"
    );
}

#[tokio::test]
async fn concurrent_registration_and_target_stop_never_leaves_stale_binding_after_proxy_release() {
    let (provider, network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-race--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-race-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let entered = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    *network.block_first_apply_for.lock().unwrap() =
        Some((client.id, Arc::clone(&entered), Arc::clone(&release)));

    let reg_provider = provider.clone();
    let reg_handle = std::thread::spawn(move || {
        reg_provider
            .set_sandbox_services_sync(client.id, &board_service_request("ws-race--board", 4100))
    });

    // Wait until registration has reserved the binding and entered apply_services.
    entered.wait();

    let stop_provider = provider.clone();
    let stop_handle = std::thread::spawn(move || stop_provider.stop_sandbox_sync(board.id));

    // Wait deterministically until target stop has marked board Stopping (and is
    // blocked awaiting client's service_sync) rather than relying on a fixed sleep.
    let stop_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while provider.info_of(board.id).unwrap().status != SandboxStatus::Stopping {
        assert!(
            std::time::Instant::now() < stop_deadline,
            "timed out waiting for target stop to enter Stopping state"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == &format!("proxy_stop_all:{}", board.id)),
        "target stop released proxy while registration was still in flight"
    );

    // Unblock registration; both operations must complete cleanly without deadlock.
    release.wait();
    let reg_result = reg_handle.join().unwrap();
    let stop_result = stop_handle.join().unwrap();

    assert!(
        matches!(reg_result, Err(SandboxError::Conflict { .. })),
        "concurrent registration against stopping target must return conflict, got {reg_result:?}"
    );
    stop_result.unwrap();

    let log = events.lock().unwrap().clone();
    let last_apply_idx = log
        .iter()
        .rposition(|entry| entry.starts_with(&format!("apply_services:{}:", client.id)))
        .expect("client must have received apply_services");
    let proxy_stop_idx = log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("board proxy must stop");
    assert_eq!(
        log[last_apply_idx],
        format!("apply_services:{}:[]", client.id),
        "final client service state must be empty: {log:?}"
    );
    assert!(
        last_apply_idx < proxy_stop_idx,
        "final client revocation must finish before proxy_stop_all: {log:?}"
    );
}

#[tokio::test]
async fn unsupported_helper_leaves_client_running_and_client_resume_clears_services() {
    let (provider, network, _events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-v3--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-v3-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    // Protocol-3 helper returns Unsupported without failing the client sandbox.
    network
        .fail_apply_for
        .lock()
        .unwrap()
        .insert(client.id, SandboxError::unsupported("service_registration"));
    let err = provider
        .set_sandbox_services(client.id, board_service_request("ws-v3--board", 4100))
        .await
        .unwrap_err();
    assert_eq!(err.code(), crate::SandboxErrorCode::Unsupported);
    assert_eq!(
        provider.get_sandbox(client.id).await.unwrap().status,
        SandboxStatus::Running
    );
    assert!(provider
        .get_sandbox_services(client.id)
        .await
        .unwrap()
        .is_empty());

    // Clear fault, register service, then stop & resume client -> bindings are ephemeral (empty).
    network.fail_apply_for.lock().unwrap().clear();
    provider
        .set_sandbox_services(client.id, board_service_request("ws-v3--board", 4100))
        .await
        .unwrap();
    assert_eq!(
        provider
            .get_sandbox_services(client.id)
            .await
            .unwrap()
            .len(),
        1
    );
    provider.stop_sandbox(client.id).await.unwrap();
    assert!(provider
        .get_sandbox_services(client.id)
        .await
        .unwrap()
        .is_empty());
    provider.resume_sandbox(client.id).await.unwrap();
    assert!(provider
        .get_sandbox_services(client.id)
        .await
        .unwrap()
        .is_empty());
    let _ = board;
}

#[tokio::test]
async fn replacing_service_retains_old_target_authority_until_helper_acknowledges_replacement() {
    let (provider, network, events) = service_harness();
    let board_a = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-replace-a--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let board_b = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-replace-b--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-replace-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    provider
        .set_sandbox_services(
            client.id,
            board_service_request("ws-replace-a--board", 4100),
        )
        .await
        .unwrap();
    events.lock().unwrap().clear();

    let entered = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    *network.block_first_apply_for.lock().unwrap() =
        Some((client.id, Arc::clone(&entered), Arc::clone(&release)));

    let replace_provider = provider.clone();
    let replace_handle = std::thread::spawn(move || {
        replace_provider.set_sandbox_services_sync(
            client.id,
            &board_service_request("ws-replace-b--board", 4100),
        )
    });

    // Wait until replacement has updated desired bindings and paused inside apply_services.
    entered.wait();

    let stop_provider = provider.clone();
    let stop_handle = std::thread::spawn(move || stop_provider.stop_sandbox_sync(board_a.id));

    // Wait deterministically until stop_sandbox_sync has marked board_a Stopping,
    // then verify A's listener has not been released while replacement B is unacknowledged.
    let stop_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while provider.info_of(board_a.id).unwrap().status != SandboxStatus::Stopping {
        assert!(
            std::time::Instant::now() < stop_deadline,
            "timed out waiting for old target stop to enter Stopping state"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == &format!("proxy_stop_all:{}", board_a.id)),
        "concurrent stop of old target released listener before replacement was acknowledged"
    );

    release.wait();
    let replaced = replace_handle.join().unwrap().unwrap();
    stop_handle.join().unwrap().unwrap();

    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].target_sandbox_id, board_b.id);
    let log = events.lock().unwrap().clone();
    let apply_b_idx = log
        .iter()
        .position(|entry| {
            entry
                == &format!(
                    "apply_services:{}:[board.example.internal=41002]",
                    client.id
                )
        })
        .expect("client must acknowledge replacement B");
    let proxy_stop_a_idx = log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board_a.id))
        .expect("old target proxy must stop after replacement acknowledgement");
    assert!(
        apply_b_idx < proxy_stop_a_idx,
        "old target listener released before helper acknowledged replacement B: {log:?}"
    );
    let remaining = provider.get_sandbox_services(client.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].target_sandbox_id, board_b.id);
}

#[tokio::test]
async fn repeated_target_stop_retains_listener_while_revocation_and_helper_stop_fail() {
    let (provider, network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-retry--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-retry-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    provider
        .set_sandbox_services(client.id, board_service_request("ws-retry--board", 4100))
        .await
        .unwrap();
    network.fail_apply_for.lock().unwrap().insert(
        client.id,
        SandboxError::provider("helper apply_services timed out"),
    );
    network.fail_stop_for.lock().unwrap().insert(client.id);
    events.lock().unwrap().clear();

    // First stop fails and retains target listener.
    let first_err = provider.stop_sandbox(board.id).await.unwrap_err();
    assert_eq!(first_err.code(), crate::SandboxErrorCode::Provider);
    // Repeated stop and delete must STILL observe retained revocation debt and keep the listener.
    let second_err = provider.stop_sandbox(board.id).await.unwrap_err();
    assert_eq!(second_err.code(), crate::SandboxErrorCode::Provider);
    let delete_err = provider.delete_sandbox(board.id).await.unwrap_err();
    assert_eq!(delete_err.code(), crate::SandboxErrorCode::Provider);
    let stuck_log = events.lock().unwrap().clone();
    assert!(
        !stuck_log
            .iter()
            .any(|entry| entry == &format!("proxy_stop_all:{}", board.id)),
        "repeated target stop/delete released listener while helper remained unstopped: {stuck_log:?}"
    );

    // Once the dependent helper can actually be stopped, target stop retires it before releasing proxy.
    network.fail_stop_for.lock().unwrap().remove(&client.id);
    events.lock().unwrap().clear();
    provider.stop_sandbox(board.id).await.unwrap();
    let recovery_log = events.lock().unwrap().clone();
    let helper_stop_idx = recovery_log
        .iter()
        .position(|entry| entry == &format!("network_stop:{}", client.id))
        .expect("client helper must be stopped on recovery");
    let proxy_stop_idx = recovery_log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("board proxy must stop after helper termination");
    assert!(
        helper_stop_idx < proxy_stop_idx,
        "target listener released before client helper stopped: {recovery_log:?}"
    );
}

#[tokio::test]
async fn consumer_stop_failure_preserves_authority_while_helper_remains_alive() {
    let (provider, network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-consumer-stop--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-consumer-stop-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    provider
        .set_sandbox_services(
            client.id,
            board_service_request("ws-consumer-stop--board", 4100),
        )
        .await
        .unwrap();
    network.fail_apply_for.lock().unwrap().insert(
        client.id,
        SandboxError::provider("helper control socket closed"),
    );
    network.fail_stop_for.lock().unwrap().insert(client.id);

    let client_stop_err = provider.stop_sandbox(client.id).await.unwrap_err();
    assert_eq!(client_stop_err.code(), crate::SandboxErrorCode::Provider);
    events.lock().unwrap().clear();

    let board_stop_err = provider.stop_sandbox(board.id).await.unwrap_err();
    assert_eq!(board_stop_err.code(), crate::SandboxErrorCode::Provider);
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == &format!("proxy_stop_all:{}", board.id)),
        "target listener released after failed consumer stop left helper alive"
    );

    network.fail_stop_for.lock().unwrap().remove(&client.id);
    events.lock().unwrap().clear();
    provider.stop_sandbox(board.id).await.unwrap();
    let log = events.lock().unwrap().clone();
    let stop_idx = log
        .iter()
        .position(|entry| entry == &format!("network_stop:{}", client.id))
        .expect("client helper must be stopped before board proxy release");
    let proxy_idx = log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("board proxy must stop after client helper stops");
    assert!(
        stop_idx < proxy_idx,
        "helper stop must precede proxy stop: {log:?}"
    );
}

#[tokio::test]
async fn consumer_teardown_failure_preserves_authority_while_helper_remains_alive() {
    let (provider, network, events) = service_harness();
    let board = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-consumer-fail--board".to_string()),
            persistent: true,
            routes: vec![route_request("board", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let client = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-consumer-fail-client".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    provider
        .set_sandbox_services(
            client.id,
            board_service_request("ws-consumer-fail--board", 4100),
        )
        .await
        .unwrap();
    network.fail_health_for.lock().unwrap().insert(client.id);
    network.fail_apply_for.lock().unwrap().insert(
        client.id,
        SandboxError::provider("helper control socket closed"),
    );
    network.fail_stop_for.lock().unwrap().insert(client.id);

    let _ = provider
        .create_command(
            client.id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;
    assert_eq!(
        provider.get_sandbox(client.id).await.unwrap().status,
        SandboxStatus::Failed
    );
    events.lock().unwrap().clear();

    let board_err = provider.stop_sandbox(board.id).await.unwrap_err();
    assert_eq!(board_err.code(), crate::SandboxErrorCode::Provider);
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == &format!("proxy_stop_all:{}", board.id)),
        "target listener released after failed consumer teardown left helper alive"
    );

    network.fail_stop_for.lock().unwrap().remove(&client.id);
    events.lock().unwrap().clear();
    provider.stop_sandbox(board.id).await.unwrap();
    let log = events.lock().unwrap().clone();
    let stop_idx = log
        .iter()
        .position(|entry| entry == &format!("network_stop:{}", client.id))
        .expect("failed consumer helper must stop before board proxy release");
    let proxy_idx = log
        .iter()
        .position(|entry| entry == &format!("proxy_stop_all:{}", board.id))
        .expect("board proxy must stop after failed consumer helper stops");
    assert!(
        stop_idx < proxy_idx,
        "helper stop must precede proxy stop: {log:?}"
    );
}

#[tokio::test]
async fn mutual_service_bindings_stop_without_nested_op_lock_deadlock() {
    let (provider, network, _events) = service_harness();
    let svc_a = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-mutual-a".to_string()),
            persistent: true,
            routes: vec![route_request("a", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let svc_b = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("ws-mutual-b".to_string()),
            persistent: true,
            routes: vec![route_request("b", 4100)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    provider
        .set_sandbox_services(svc_a.id, board_service_request("ws-mutual-b", 4100))
        .await
        .unwrap();
    provider
        .set_sandbox_services(svc_b.id, board_service_request("ws-mutual-a", 4100))
        .await
        .unwrap();

    // Force svc_b revocation to fail so stop(svc_a) triggers fail_sandbox_after_network_error(svc_b),
    // whose teardown in turn revokes svc_a without deadlocking on svc_a's held op lock.
    network.fail_apply_for.lock().unwrap().insert(
        svc_b.id,
        SandboxError::provider("helper apply_services timed out"),
    );
    network.fail_apply_for.lock().unwrap().insert(
        svc_a.id,
        SandboxError::provider("helper apply_services timed out"),
    );

    let stop_provider = provider.clone();
    let stop_a_id = svc_a.id;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(stop_provider.stop_sandbox_sync(stop_a_id));
    });
    let result = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mutual service teardown must not deadlock on nested op locks");
    result.unwrap();
    assert_eq!(
        provider.get_sandbox(svc_a.id).await.unwrap().status,
        SandboxStatus::Stopped
    );
    assert_eq!(
        provider.get_sandbox(svc_b.id).await.unwrap().status,
        SandboxStatus::Failed
    );
}
