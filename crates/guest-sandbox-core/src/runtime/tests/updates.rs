use super::*;

fn route_names(routes: &[SandboxRoute]) -> Vec<String> {
    routes.iter().map(|route| route.name.clone()).collect()
}

async fn persistent_sandbox_with_route(provider: &ManagedSandboxProvider) -> SandboxInfo {
    provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            routes: vec![route_request("a", 3000)],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap()
}

fn persisted_routes(fakes: &Fakes, sandbox_id: SandboxId) -> Vec<CreateSandboxRouteRequest> {
    fakes.disk.sandbox_records.lock().unwrap()[&sandbox_id]
        .routes
        .clone()
}

#[tokio::test]
async fn route_update_adds_and_removes_running_routes_and_persists() {
    let (provider, fakes) = test_provider();
    let sandbox = persistent_sandbox_with_route(&provider).await;

    let updated = update_routes_to(&provider, sandbox.id, vec![route_request("b", 4000)])
        .await
        .unwrap();

    assert_eq!(route_names(&updated.routes), ["b"]);
    assert_eq!(fakes.routes.allocated_names(), ["a", "b"]);
    assert_eq!(fakes.routes.released_names(), ["a"]);
    assert_eq!(
        persisted_routes(&fakes, sandbox.id),
        vec![route_request("b", 4000)]
    );
}

#[tokio::test]
async fn route_metadata_change_on_same_port_retargets_without_releasing() {
    let (provider, fakes) = test_provider();
    let sandbox = persistent_sandbox_with_route(&provider).await;

    let updated = update_routes_to(
        &provider,
        sandbox.id,
        vec![CreateSandboxRouteRequest {
            name: "web".to_owned(),
            protocol: SandboxRouteProtocol::Https,
            target_port: 3000,
        }],
    )
    .await
    .unwrap();

    assert_eq!(route_names(&updated.routes), ["web"]);
    assert_eq!(updated.routes[0].url, "https://127.0.0.1:3000");
    assert_eq!(fakes.routes.allocated_names(), ["a", "web"]);
    assert!(fakes.routes.released_names().is_empty());
}

#[tokio::test]
async fn failed_route_addition_keeps_old_routes_and_releases_nothing() {
    let (provider, fakes) = test_provider();
    let sandbox = persistent_sandbox_with_route(&provider).await;
    fakes.routes.fail_allocate();

    let result = update_routes_to(&provider, sandbox.id, vec![route_request("c", 5000)]).await;

    assert!(result.is_err());
    let info = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(route_names(&info.routes), ["a"]);
    assert_eq!(info.status, SandboxStatus::Running);
    assert!(fakes.routes.released_names().is_empty());
    assert_eq!(
        persisted_routes(&fakes, sandbox.id),
        vec![route_request("a", 3000)]
    );
}

#[tokio::test]
async fn route_update_rejects_stopped_persistent_sandbox_and_keeps_routes() {
    let (provider, fakes) = test_provider();
    let sandbox = persistent_sandbox_with_route(&provider).await;
    provider.stop_sandbox(sandbox.id).await.unwrap();

    let result = update_routes_to(&provider, sandbox.id, vec![route_request("b", 4000)]).await;

    assert!(matches!(
        result,
        Err(SandboxError::InvalidRequest { message })
            if message.starts_with("routes can only be updated on running sandboxes")
    ));
    assert_eq!(
        persisted_routes(&fakes, sandbox.id),
        vec![route_request("a", 3000)]
    );
}

#[tokio::test]
async fn unsupported_policy_leaves_routes_and_timeout_unchanged() {
    let (provider, fakes) = test_provider();
    let sandbox = persistent_sandbox_with_route(&provider).await;
    let socket =
        crate::runtime::agent::AgentSocketHandle::new(PathBuf::from("/tmp/pr2-agent.sock"));
    provider
        .lock_state()
        .unwrap()
        .record_mut(sandbox.id)
        .unwrap()
        .agent_socket = Some(socket);
    let before = provider.get_sandbox(sandbox.id).await.unwrap();
    let started_before = fakes.proxy.started_proxies();
    let stopped_before = fakes.proxy.stopped_ports();
    let mut demanding = policy(NetworkPolicyMode::AllowAll, &[]);
    demanding.demands.transforms = true;

    let result = provider
        .update_sandbox(
            sandbox.id,
            UpdateSandboxRequest {
                routes: Some(vec![route_request("b", 4000)]),
                timeout_ms: Some(60_000),
                network_policy: Some(demanding),
                ..UpdateSandboxRequest::default()
            },
        )
        .await;

    assert!(matches!(result, Err(SandboxError::Unsupported { .. })));
    let after = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(after.routes, before.routes);
    assert_eq!(after.timeout_ms, before.timeout_ms);
    assert_eq!(after.expires_at_unix_ms, before.expires_at_unix_ms);
    assert_eq!(fakes.routes.allocated_names(), ["a"]);
    assert_eq!(fakes.proxy.started_proxies(), started_before);
    assert_eq!(fakes.proxy.stopped_ports(), stopped_before);
}

#[tokio::test]
async fn proxy_start_failure_restores_previous_policy() {
    let proxy = Arc::new(ScriptedPortProxy::default());
    let network = Arc::new(FakeNetwork::default());
    let components = RuntimeComponents {
        disk: Arc::new(FakeDisk::default()),
        network: network.clone(),
        process: Arc::new(FakeProcess::default()),
        agent: Arc::new(InMemoryAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy: proxy.clone(),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(RuntimeConfig::default(), components);
    let sandbox = persistent_sandbox_with_route(&provider).await;
    let previous = policy(NetworkPolicyMode::AllowList, &["api.example.com"]);
    provider
        .set_network_policy(sandbox.id, previous.clone())
        .await
        .unwrap();
    let socket =
        crate::runtime::agent::AgentSocketHandle::new(PathBuf::from("/tmp/pr2-agent.sock"));
    provider
        .lock_state()
        .unwrap()
        .record_mut(sandbox.id)
        .unwrap()
        .agent_socket = Some(socket);

    provider
        .update_sandbox(
            sandbox.id,
            UpdateSandboxRequest {
                timeout_ms: Some(30_000),
                ..UpdateSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    let before = provider.get_sandbox(sandbox.id).await.unwrap();

    let result = provider
        .update_sandbox(
            sandbox.id,
            UpdateSandboxRequest {
                routes: Some(vec![
                    route_request("a", 3000),
                    route_request("b", 4000),
                    route_request("c", 5000),
                ]),
                timeout_ms: Some(60_000),
                network_policy: Some(policy(NetworkPolicyMode::DenyAll, &[])),
                ..UpdateSandboxRequest::default()
            },
        )
        .await;

    assert!(result.is_err());
    assert_eq!(network.policies().last(), Some(&(sandbox.id, previous)));
    assert_eq!(*proxy.stopped.lock().unwrap(), [4000]);
    let info = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(info.status, SandboxStatus::Running);
    assert_eq!(info.routes, before.routes);
    assert_eq!(info.timeout_ms, before.timeout_ms);
    assert_eq!(info.expires_at_unix_ms, before.expires_at_unix_ms);
}

#[tokio::test]
async fn persisted_route_update_survives_stop_restart_and_resume() {
    let root = std::env::temp_dir().join(format!("runtime-route-restart-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let process = Arc::new(FakeProcess::default());

    let first = disk_backed_provider(config.clone(), process.clone());
    let sandbox = persistent_sandbox_with_route(&first).await;
    std::fs::write(
        root.join(sandbox.id.to_string())
            .join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    update_routes_to(&first, sandbox.id, vec![route_request("b", 4000)])
        .await
        .unwrap();
    first.stop_sandbox(sandbox.id).await.unwrap();
    drop(first);

    let restarted = disk_backed_provider(config, process);
    restarted.recover_persisted().unwrap();
    let resumed = restarted.resume_sandbox(sandbox.id).await.unwrap();

    assert_eq!(route_names(&resumed.routes), ["b"]);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn update_timeout_validates_sets_from_now_and_survives_restart() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    for timeout_ms in [0, crate::MAX_SANDBOX_TIMEOUT_MS + 1] {
        assert!(matches!(
            provider
                .update_sandbox(
                    sandbox.id,
                    UpdateSandboxRequest {
                        timeout_ms: Some(timeout_ms),
                        ..UpdateSandboxRequest::default()
                    },
                )
                .await,
            Err(SandboxError::InvalidRequest { .. })
        ));
    }
    let running = provider
        .update_sandbox(
            sandbox.id,
            UpdateSandboxRequest {
                timeout_ms: Some(500),
                ..UpdateSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(running.expires_at_unix_ms, Some(1_500));

    provider.stop_sandbox(sandbox.id).await.unwrap();
    let stopped = provider
        .update_sandbox(
            sandbox.id,
            UpdateSandboxRequest {
                timeout_ms: Some(700),
                ..UpdateSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(stopped.expires_at_unix_ms, Some(1_700));

    let restarted = provider_sharing_disk(fakes.disk.clone());
    restarted.recover_persisted().unwrap();
    let info = restarted.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(info.timeout_ms, Some(700));
    assert_eq!(info.expires_at_unix_ms, Some(1_700));
}

#[derive(Default)]
struct ScriptedPortProxy {
    starts: Mutex<usize>,
    stopped: Mutex<Vec<u16>>,
}

impl PortProxy for ScriptedPortProxy {
    fn start(
        &self,
        _sandbox_id: SandboxId,
        _agent_socket: crate::runtime::agent::AgentSocketHandle,
        guest_port: u16,
    ) -> SandboxResult<u16> {
        let mut starts = self.starts.lock().unwrap();
        *starts += 1;
        if *starts == 2 {
            return Err(SandboxError::provider(format!(
                "proxy start failed for port {guest_port}"
            )));
        }
        Ok(20_000 + guest_port)
    }

    fn stop_port(&self, _sandbox_id: SandboxId, guest_port: u16) -> SandboxResult<()> {
        self.stopped.lock().unwrap().push(guest_port);
        Ok(())
    }

    fn stop_all(&self, _sandbox_id: SandboxId) -> SandboxResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn proxied_route_addition_failure_stops_only_new_listener() {
    let proxy = Arc::new(ScriptedPortProxy::default());
    let components = RuntimeComponents {
        disk: Arc::new(FakeDisk::default()),
        network: Arc::new(FakeNetwork::default()),
        process: Arc::new(FakeProcess::default()),
        agent: Arc::new(InMemoryAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy: proxy.clone(),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(RuntimeConfig::default(), components);
    let sandbox = persistent_sandbox_with_route(&provider).await;
    let socket =
        crate::runtime::agent::AgentSocketHandle::new(PathBuf::from("/tmp/pr2-agent.sock"));
    provider
        .lock_state()
        .unwrap()
        .record_mut(sandbox.id)
        .unwrap()
        .agent_socket = Some(socket);

    let result = update_routes_to(
        &provider,
        sandbox.id,
        vec![
            route_request("a", 3000),
            route_request("b", 4000),
            route_request("c", 5000),
        ],
    )
    .await;

    assert!(result.is_err());
    let info = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(info.status, SandboxStatus::Running);
    assert_eq!(route_names(&info.routes), ["a"]);
    assert_eq!(info.routes[0].url, "http://127.0.0.1:3000");
    assert_eq!(*proxy.stopped.lock().unwrap(), [4000]);

    provider.stop_sandbox(sandbox.id).await.unwrap();
    let stopped = update_routes_to(&provider, sandbox.id, vec![route_request("a", 3000)]).await;
    assert!(matches!(
        stopped,
        Err(SandboxError::InvalidRequest { message })
            if message.starts_with("routes can only be updated on running sandboxes")
    ));
}
