use super::*;
use crate::{KeepLastSnapshots, KeepLastSnapshotsUpdate, ListSnapshotsRequest};

#[tokio::test]
async fn recovered_failed_status_stays_failed_when_launch_pid_is_dead() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    provider.stop_sandbox(created.id).await.unwrap();
    {
        let mut records = fakes.disk.sandbox_records.lock().unwrap();
        let record = records.get_mut(&created.id).unwrap();
        record.info.status = SandboxStatus::Failed;
        record.launch_state = LaunchState::Launched { pid: dead_pid() };
    }
    drop(provider);

    let restarted = provider_sharing_disk(fakes.disk.clone());
    restarted.recover_persisted().unwrap();

    assert_eq!(status(&restarted, created.id).await, SandboxStatus::Failed);
    assert!(restarted.delete_sandbox(created.id).await.is_ok());
}

#[tokio::test]
async fn shutdown_stops_persistent_sandbox_when_guest_sync_hangs_or_fails() {
    for agent in [
        FailingControlAgent {
            sync_delay: Duration::from_secs(3),
            ..FailingControlAgent::operation("unused")
        },
        FailingControlAgent::operation("guest sync refused"),
    ] {
        let (provider, fakes) = test_provider_with_agent(Arc::new(agent));
        let created = provider.create_sandbox(persistent_request()).await.unwrap();
        let started = std::time::Instant::now();

        provider.shutdown_sandboxes().await.unwrap();

        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(status(&provider, created.id).await, SandboxStatus::Stopped);
        assert_eq!(fakes.process.stopped_ids(), vec![created.id]);
        assert_eq!(fakes.network.stopped_ids(), vec![created.id]);
    }
}

#[tokio::test]
async fn control_failure_during_snapshot_returns_without_deadlock() {
    let agent = Arc::new(FailingControlAgent::control(
        AgentControlFailure::Read,
        unavailable("agent gone"),
    ));
    let (provider, _fakes) = test_provider_with_agent(agent);
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        provider.create_snapshot(created.id, CreateSnapshotRequest::default()),
    )
    .await;

    assert!(matches!(result, Ok(Err(SandboxError::Provider { .. }))));
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn stale_control_and_network_failures_do_nothing_after_resume() {
    let late_control = late_read_failure();
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    let stale = provider.ensure_running(created.id).unwrap();
    provider.stop_sandbox(created.id).await.unwrap();
    provider.resume_sandbox(created.id).await.unwrap();

    let network_error =
        provider.fenced_network_failure(stale, SandboxError::provider("late helper error"));
    let control_error =
        provider.fenced_control_failure(stale, "guest command readback", late_control);

    assert!(matches!(network_error, SandboxError::Provider { .. }));
    assert!(matches!(control_error, SandboxError::Provider { .. }));
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Running);
    assert_eq!(fakes.process.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.network.stopped_ids(), vec![created.id]);
}

#[tokio::test]
async fn pre_stop_fence_with_late_failures_leaves_stopped_sandbox_stopped() {
    let late_control = late_read_failure();
    let (provider, _fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    let stale = provider.ensure_running(created.id).unwrap();
    provider.stop_sandbox(created.id).await.unwrap();

    let network_error =
        provider.fenced_network_failure(stale, SandboxError::provider("late helper error"));
    let control_error =
        provider.fenced_control_failure(stale, "guest command readback", late_control);

    assert!(matches!(network_error, SandboxError::Provider { .. }));
    assert!(matches!(control_error, SandboxError::Provider { .. }));
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Stopped);
}

#[tokio::test]
async fn extended_timeout_is_persisted_and_survives_restart() {
    let root = std::env::temp_dir().join(format!("runtime-extend-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root,
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let process = Arc::new(FakeProcess::default());
    let first = disk_backed_provider(config.clone(), process.clone());
    let created = first
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            timeout_ms: Some(500),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let extended = first
        .extend_timeout(
            created.id,
            ExtendSandboxTimeoutRequest { additional_ms: 250 },
        )
        .await
        .unwrap();
    assert_eq!(extended.expires_at_unix_ms, 1_750);
    drop(first);
    let persisted =
        crate::runtime::disk::open_root_when_unlocked(&config.root_dir, &config.default_root_dir)
            .load_persisted_sandboxes()
            .unwrap();
    let record = persisted
        .iter()
        .find(|record| record.info.id == created.id)
        .unwrap();
    assert_eq!(record.timeout_ms, Some(750));

    let restarted = disk_backed_provider(config, process);
    restarted.recover_persisted().unwrap();
    assert_eq!(
        restarted
            .get_sandbox(created.id)
            .await
            .unwrap()
            .expires_at_unix_ms,
        Some(1_750)
    );
}

#[tokio::test]
async fn failure_persists_failed_across_reopen_for_network_and_control() {
    for control in [false, true] {
        let config = disk_root_config();
        let network = Arc::new(FakeNetwork::default());
        let agent: Arc<dyn SandboxAgent> = if control {
            Arc::new(FailingControlAgent::control(
                AgentControlFailure::Read,
                unavailable("agent gone"),
            ))
        } else {
            Arc::new(InMemoryAgent::default())
        };
        let first = disk_backed_parts(
            config.clone(),
            Arc::new(FakeProcess::default()),
            network.clone(),
            agent,
        );
        let id = create_persistent_on_disk(&first, &config).await;
        if control {
            assert!(first
                .create_command(id, CreateCommandRequest::default())
                .await
                .is_err());
        } else {
            network.fail_health();
            assert!(first.ensure_running(id).is_err());
        }
        drop(first);

        let restarted = reopen_recovered(config);

        assert_eq!(
            restarted.get_sandbox(id).await.unwrap().status,
            SandboxStatus::Failed,
            "control={control}"
        );
    }
}

#[tokio::test]
async fn vm_stop_failure_still_tears_down_network_and_holds_disk() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.network.fail_health();
    fakes.process.fail_stop();

    assert!(provider.ensure_running(created.id).is_err());

    assert_eq!(fakes.network.stopped_ids(), vec![created.id]);
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
    assert!(provider.delete_sandbox(created.id).await.is_err());
    assert!(fakes.disk.cleaned_ids().is_empty());
}

#[tokio::test]
async fn failed_failed_state_save_still_tears_down_and_reports_uncertainty() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.disk.fail_save();
    fakes.network.fail_health();

    let error = provider.ensure_running(created.id).unwrap_err();

    assert!(matches!(
        error,
        SandboxError::Provider { message } if message.contains("may not be durable on disk")
    ));
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
    assert_eq!(fakes.process.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.network.stopped_ids(), vec![created.id]);
}

/// Reads the launch state from `sandbox.json` without taking the disk root lock.

#[tokio::test]
async fn failed_persistent_sandbox_persists_empty_routes() {
    let config = disk_root_config();
    let network = Arc::new(FakeNetwork::default());
    let first = disk_backed_parts(
        config.clone(),
        Arc::new(FakeProcess::default()),
        network.clone(),
        Arc::new(InMemoryAgent::default()),
    );
    let created = first
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(created.routes.len(), 1);
    network.fail_health();
    assert!(first.ensure_running(created.id).is_err());
    drop(first);

    let record = disk_record(&config, created.id);
    assert_eq!(record.info.status, SandboxStatus::Failed);
    assert!(record.info.routes.is_empty());
}

#[tokio::test]
async fn shutdown_sync_and_process_stop_failure_still_tears_down_network_and_proxy() {
    let agent = FailingControlAgent {
        sync_delay: Duration::from_secs(3),
        ..FailingControlAgent::operation("unused")
    };
    let (provider, fakes) = test_provider_with_agent(Arc::new(agent));
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.process.fail_stop();

    assert!(provider.shutdown_sandboxes().await.is_err());

    assert_eq!(fakes.network.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.proxy.stopped_ids(), vec![created.id]);
    assert!(fakes.disk.cleaned_ids().is_empty());
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Stopping);
}

struct SpawnBoundaryProbe {
    config: RuntimeConfig,
    observed: Mutex<Vec<LaunchState>>,
}

impl ProcessSpawner for SpawnBoundaryProbe {
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        self.observed
            .lock()
            .unwrap()
            .push(disk_launch_state(&self.config, spec.sandbox_id));
        Err(SandboxError::provider("crash at spawn boundary"))
    }

    fn stop(&self, _handle: &ProcessHandle) -> SandboxResult<()> {
        Ok(())
    }
}

struct NetworkPrepProbe {
    config: RuntimeConfig,
    inner: Arc<FakeNetwork>,
    observed: Mutex<Vec<LaunchState>>,
}

impl NetworkManager for NetworkPrepProbe {
    fn start(
        &self,
        sandbox_id: SandboxId,
        runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle> {
        self.observed
            .lock()
            .unwrap()
            .push(disk_launch_state(&self.config, sandbox_id));
        self.inner.start(sandbox_id, runtime_dir, initial_policy)
    }

    fn stop(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        self.inner.stop(handle)
    }

    fn ensure_healthy(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        self.inner.ensure_healthy(handle)
    }

    fn apply_policy(
        &self,
        handle: &NetworkHandle,
        request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        self.inner.apply_policy(handle, request)
    }
}

#[tokio::test]
async fn resume_persists_not_launched_during_network_prep_and_launching_at_spawn() {
    let config = disk_root_config();
    let first = disk_backed_parts(
        config.clone(),
        Arc::new(FakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        Arc::new(InMemoryAgent::default()),
    );
    let id = create_persistent_on_disk(&first, &config).await;
    first.stop_sandbox(id).await.unwrap();
    drop(first);
    let spawn = Arc::new(SpawnBoundaryProbe {
        config: config.clone(),
        observed: Mutex::new(Vec::new()),
    });
    let network = Arc::new(NetworkPrepProbe {
        config: config.clone(),
        inner: Arc::new(FakeNetwork::default()),
        observed: Mutex::new(Vec::new()),
    });

    let restarted = disk_backed_parts(
        config,
        spawn.clone(),
        network.clone(),
        Arc::new(InMemoryAgent::default()),
    );
    restarted.recover_persisted().unwrap();

    assert!(restarted.resume_sandbox(id).await.is_err());
    assert_eq!(
        *network.observed.lock().unwrap(),
        vec![LaunchState::NotLaunched]
    );
    assert_eq!(
        *spawn.observed.lock().unwrap(),
        vec![LaunchState::Launching]
    );
}

#[tokio::test]
async fn launched_pid_is_persisted_right_after_spawn() {
    let config = disk_root_config();
    let process = Arc::new(FakeProcess::default());
    *process.runtime_pid.lock().unwrap() = Some(4242);
    let provider = disk_backed_parts(
        config.clone(),
        process,
        Arc::new(FakeNetwork::default()),
        Arc::new(InMemoryAgent::default()),
    );

    let id = create_persistent_on_disk(&provider, &config).await;

    assert_eq!(
        disk_launch_state(&config, id),
        LaunchState::Launched { pid: 4242 }
    );
}

#[tokio::test]
async fn failed_resume_advances_generation_and_stale_failure_is_a_no_op() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    let stale = provider.ensure_running(created.id).unwrap();
    provider
        .set_network_policy(created.id, policy(NetworkPolicyMode::AllowAll, &[]))
        .await
        .unwrap();
    provider.stop_sandbox(created.id).await.unwrap();
    fakes.network.fail_policy();
    assert!(provider.resume_sandbox(created.id).await.is_err());

    assert!(provider.fence_of(created.id).unwrap().generation > stale.generation);
    let process_stops = fakes.process.stopped_ids().len();
    let network_stops = fakes.network.stopped_ids().len();
    let late = provider.fenced_network_failure(stale, SandboxError::provider("late"));

    assert!(matches!(late, SandboxError::Provider { message } if message == "late"));
    assert_eq!(fakes.process.stopped_ids().len(), process_stops);
    assert_eq!(fakes.network.stopped_ids().len(), network_stops);
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn shutdown_releases_lingering_network_of_failed_persistent_sandbox_without_touching_disk() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.network.fail_health();
    fakes.process.fail_stop();
    assert!(provider.ensure_running(created.id).is_err());
    let process_stops = fakes.process.stopped_ids().len();
    let network_stops = fakes.network.stopped_ids().len();

    provider.shutdown_sandboxes().await.unwrap();

    assert_eq!(fakes.network.stopped_ids().len(), network_stops + 1);
    assert_eq!(fakes.process.stopped_ids().len(), process_stops);
    assert!(fakes.disk.cleaned_ids().is_empty());
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn recovered_ephemeral_failed_records_are_pruned_unless_launch_is_unproven() {
    let cases = [
        ("not launched", LaunchState::NotLaunched, false),
        ("dead pid", LaunchState::Launched { pid: dead_pid() }, false),
        ("launching", LaunchState::Launching, true),
        (
            "live pid",
            LaunchState::Launched {
                pid: std::process::id(),
            },
            true,
        ),
    ];
    for (name, launch, kept) in cases {
        let config = disk_root_config();
        let first = disk_backed_parts(
            config.clone(),
            Arc::new(FakeProcess::default()),
            Arc::new(FakeNetwork::default()),
            Arc::new(InMemoryAgent::default()),
        );
        let id = first
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap()
            .id;
        drop(first);
        let mut record = disk_record(&config, id);
        record.info.status = SandboxStatus::Failed;
        record.launch_state = launch;
        write_disk_record(&config, id, &record);

        let reopened = reopen_recovered(config);
        let status = reopened.get_sandbox(id).await.map(|info| info.status);

        assert_eq!(status.is_ok(), kept, "{name}");
        if kept {
            assert_eq!(status.unwrap(), SandboxStatus::Failed, "{name}");
        }
    }
}

#[tokio::test]
async fn ephemeral_stop_retries_disk_cleanup_after_failure() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.disk.fail_cleanup();
    assert!(provider.stop_sandbox(created.id).await.is_err());
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Stopped);

    fakes.disk.allow_cleanup();
    assert_eq!(
        provider.stop_sandbox(created.id).await.unwrap().status,
        SandboxStatus::Stopped
    );
    assert_eq!(fakes.disk.cleaned_ids(), vec![created.id, created.id]);
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[tokio::test]
async fn live_pid_blocks_delete_until_child_is_reaped_without_reopen() {
    #[cfg(windows)]
    let mut child = std::process::Command::new("ping")
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    #[cfg(not(windows))]
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let (provider, fakes) = test_provider();
    *fakes.process.runtime_pid.lock().unwrap() = Some(child.id());
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.network.fail_health();
    fakes.process.fail_stop();
    assert!(provider.ensure_running(created.id).is_err());
    *fakes.process.fail_stop.lock().unwrap() = false;

    assert!(provider.delete_sandbox(created.id).await.is_err());
    assert!(fakes.disk.cleaned_ids().is_empty());

    child.kill().unwrap();
    child.wait().unwrap();
    provider.delete_sandbox(created.id).await.unwrap();

    assert_eq!(fakes.disk.cleaned_ids(), vec![created.id]);
}

#[tokio::test]
async fn resume_of_running_sandbox_returns_current_info_without_second_vm() {
    for persistent in [false, true] {
        let (provider, fakes) = test_provider();
        let created = provider
            .create_sandbox(CreateSandboxRequest {
                persistent,
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap();

        let resumed = provider.resume_sandbox(created.id).await.unwrap();

        assert_eq!(
            resumed.status,
            SandboxStatus::Running,
            "persistent={persistent}"
        );
        assert_eq!(
            fakes.process.started_ids(),
            vec![created.id],
            "persistent={persistent}"
        );
    }
}

#[tokio::test]
async fn failed_failed_save_keeps_memory_routes_matching_disk() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    fakes.disk.fail_save();
    fakes.network.fail_health();

    assert!(provider.ensure_running(created.id).is_err());

    let memory_routes = provider.get_sandbox(created.id).await.unwrap().routes;
    let disk_routes = fakes.disk.sandbox_records.lock().unwrap()[&created.id]
        .info
        .routes
        .clone();
    assert_eq!(memory_routes, disk_routes);
}

#[tokio::test]
async fn failed_launch_save_leaves_memory_launch_unchanged() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    provider.stop_sandbox(created.id).await.unwrap();
    fakes.disk.fail_save();

    assert!(provider.resume_sandbox(created.id).await.is_err());

    let state = provider.state.lock().unwrap();
    let record = state.record(created.id).unwrap();
    assert_eq!(record.launch, LaunchState::Stopped);
    assert_eq!(record.info.status, SandboxStatus::Stopped);
}

#[tokio::test]
async fn failed_process_stop_on_stop_keeps_persistent_disk() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.process.fail_stop();

    let result = provider.stop_sandbox(created.id).await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message == "process stop failed"
    ));
    assert!(fakes.disk.cleaned_ids().is_empty());
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Stopping
    ));
}

#[tokio::test]
async fn restart_recovery_fails_closed_and_preserves_persisted_disk() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    drop(provider);

    let restarted = provider_sharing_disk(fakes.disk.clone());
    restarted.recover_persisted().unwrap();

    assert!(matches!(
        restarted.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Failed
    ));
    assert!(matches!(
        restarted.delete_sandbox(created.id).await,
        Err(SandboxError::Provider { .. })
    ));
    assert!(fakes.disk.cleaned_ids().is_empty());
}

#[tokio::test]
async fn resolve_accepts_uppercase_uuid_for_requested_id() {
    let (provider, _fakes) = test_provider();
    let requested = SandboxId::new();
    let created = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(requested),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(created.id, requested);
    let upper = requested.to_string().to_uppercase();
    assert!(matches!(
        provider.resolve_sandbox_id(&upper).await,
        Ok(id) if id == requested
    ));
}

#[tokio::test]
async fn persisted_stopped_sandbox_survives_restart_on_disk_and_resumes_existing_disk() {
    let root = std::env::temp_dir().join(format!("runtime-restart-{}", SandboxId::new()));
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
    let created = first.create_sandbox(persistent_request()).await.unwrap();
    let sandbox_dir = root.join(created.id.to_string());
    let disk_image = sandbox_dir.join(crate::runtime::disk::DISK_IMAGE_FILE);
    std::fs::write(&disk_image, b"disk").unwrap();
    first.stop_sandbox(created.id).await.unwrap();
    drop(first);

    let restarted = disk_backed_provider(config.clone(), process.clone());
    restarted.recover_persisted().unwrap();
    assert!(matches!(
        restarted.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Stopped
    ));

    let resumed = restarted.resume_sandbox(created.id).await.unwrap();
    assert_eq!(resumed.status, SandboxStatus::Running);
    let specs = process.started_specs();
    let resume_spec = specs.last().unwrap();
    assert_eq!(resume_spec.disk_boot_mode, DiskBootMode::ExistingDisk);
    assert_eq!(resume_spec.disk_path, sandbox_dir);
    assert_eq!(std::fs::read(&disk_image).unwrap(), b"disk");

    restarted.delete_sandbox(created.id).await.unwrap();
    assert!(!sandbox_dir.exists());
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn delete_snapshot_reaches_disk_for_images_missing_from_registry() {
    let (provider, fakes) = test_provider();
    let legacy = SnapshotId::new();
    fakes
        .disk
        .known_snapshots
        .lock()
        .unwrap()
        .insert(legacy, PathBuf::from("/legacy/disk.img"));

    provider.delete_snapshot(legacy).await.unwrap();

    assert_eq!(fakes.disk.deleted_snapshot_ids(), vec![legacy]);
    assert!(matches!(
        provider.delete_snapshot(legacy).await,
        Err(SandboxError::SnapshotNotFound { .. })
    ));
}

#[tokio::test]
async fn snapshot_metadata_failure_removes_partial_image() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.disk.fail_snapshot_record();

    let result = provider
        .create_snapshot(created.id, CreateSnapshotRequest::default())
        .await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message == "snapshot record write failed"
    ));
    assert_eq!(fakes.disk.deleted_snapshot_ids(), fakes.disk.snapshot_ids());
    assert!(provider
        .list_snapshots(ListSnapshotsRequest::default())
        .await
        .unwrap()
        .snapshots
        .is_empty());
}

#[tokio::test]
async fn abort_cleanup_failure_keeps_failed_record_and_allows_retry() {
    let (provider, fakes) = test_provider();
    fakes.network.fail_start();
    fakes.disk.fail_cleanup();
    let sandbox_id = SandboxId::new();

    let result = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            ..CreateSandboxRequest::default()
        })
        .await;

    assert!(result.is_err());
    assert!(matches!(
        provider.get_sandbox(sandbox_id).await,
        Ok(info) if info.status == SandboxStatus::Failed
    ));

    fakes.disk.allow_cleanup();
    provider.delete_sandbox(sandbox_id).await.unwrap();

    assert_eq!(fakes.disk.cleaned_ids(), vec![sandbox_id, sandbox_id]);
    assert!(matches!(
        provider.get_sandbox(sandbox_id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[tokio::test]
async fn shutdown_removes_failed_ephemeral_and_keeps_persistent_stopped() {
    let (provider, fakes) = test_provider();
    let persistent = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.network.fail_start();
    fakes.disk.fail_cleanup();
    let failed_id = SandboxId::new();
    assert!(provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(failed_id),
            ..CreateSandboxRequest::default()
        })
        .await
        .is_err());

    assert!(provider.shutdown_sandboxes().await.is_err());
    assert!(matches!(
        provider.get_sandbox(failed_id).await,
        Ok(info) if info.status == SandboxStatus::Stopping
    ));

    fakes.disk.allow_cleanup();
    fakes.network.allow_start();
    let infos = provider.shutdown_sandboxes().await.unwrap();

    assert!(matches!(
        provider.get_sandbox(failed_id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].id, persistent.id);
    assert_eq!(infos[0].status, SandboxStatus::Stopped);
}

#[tokio::test]
async fn name_prefix_matches_uuid_for_unnamed_sandboxes() {
    let (provider, _fakes) = test_provider();
    let unnamed = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let listed = provider
        .list_sandboxes(ListSandboxesRequest {
            name_prefix: Some(unnamed.id.to_string()[..8].to_string()),
            ..ListSandboxesRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(
        listed
            .sandboxes
            .iter()
            .map(|info| info.id)
            .collect::<Vec<_>>(),
        vec![unnamed.id]
    );
}

#[tokio::test]
async fn network_failure_with_process_stop_failure_holds_process_and_keeps_disk() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.network.fail_health();
    fakes.process.fail_stop();

    assert!(provider.guest_agent_identity(created.id).is_err());

    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Failed
    ));
    assert!(matches!(
        provider.delete_sandbox(created.id).await,
        Err(SandboxError::Provider { .. })
    ));
    assert!(fakes.disk.cleaned_ids().is_empty());
}

#[tokio::test]
async fn stale_running_sandbox_with_dead_runtime_pid_recovers_stopped_and_resumes() {
    let root = std::env::temp_dir().join(format!("runtime-stale-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let process = Arc::new(FakeProcess::default());
    process.set_runtime_pid(Some(dead_pid()));

    let first = disk_backed_provider(config.clone(), process.clone());
    let created = first.create_sandbox(persistent_request()).await.unwrap();
    let sandbox_dir = root.join(created.id.to_string());
    std::fs::write(
        sandbox_dir.join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    drop(first);
    process.set_runtime_pid(None);

    let restarted = disk_backed_provider(config.clone(), process.clone());
    restarted.recover_persisted().unwrap();
    assert!(matches!(
        restarted.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Stopped
    ));

    let resumed = restarted.resume_sandbox(created.id).await.unwrap();
    assert_eq!(resumed.status, SandboxStatus::Running);
    restarted.stop_sandbox(created.id).await.unwrap();
    restarted.delete_sandbox(created.id).await.unwrap();
    assert!(!sandbox_dir.exists());
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn alive_runtime_pid_keeps_recovered_sandbox_blocked_and_disk_preserved() {
    let root = std::env::temp_dir().join(format!("runtime-alive-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let process = Arc::new(FakeProcess::default());
    process.set_runtime_pid(Some(std::process::id()));

    let first = disk_backed_provider(config.clone(), process.clone());
    let created = first.create_sandbox(persistent_request()).await.unwrap();
    let sandbox_dir = root.join(created.id.to_string());
    std::fs::write(
        sandbox_dir.join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    drop(first);

    let restarted = disk_backed_provider(config.clone(), process.clone());
    restarted.recover_persisted().unwrap();
    assert!(matches!(
        restarted.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Failed
    ));
    assert!(matches!(
        restarted.delete_sandbox(created.id).await,
        Err(SandboxError::Provider { .. })
    ));
    assert!(sandbox_dir
        .join(crate::runtime::disk::DISK_IMAGE_FILE)
        .is_file());
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn recover_persisted_cleans_up_ephemeral_ca_keypair() {
    let root = std::env::temp_dir().join(format!("runtime-ephemeral-ca-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let process = Arc::new(FakeProcess::default());
    process.set_runtime_pid(Some(dead_pid()));

    let first = disk_backed_provider(config.clone(), process.clone());
    let created = first
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sandbox_dir = root.join(created.id.to_string());
    let ca_path = crate::runtime::egress_ca_keypair_path(created.id, &sandbox_dir).unwrap();
    std::fs::create_dir_all(ca_path.parent().unwrap()).unwrap();
    std::fs::write(&ca_path, b"dummy-ca-pem").unwrap();
    assert!(ca_path.is_file());
    drop(first);

    let restarted = disk_backed_provider(config.clone(), process.clone());
    restarted.recover_persisted().unwrap();
    assert!(
        !ca_path.exists(),
        "recover_persisted must clean up CA keypair for discarded ephemeral sandbox"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn snapshot_expiration_and_keep_last_snapshots_persist_and_reap_from_disk() {
    let root = std::env::temp_dir().join(format!("runtime-snap-exp-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let clock = Arc::new(MutableClock::new(10_000));
    let make_provider = |clock: Arc<MutableClock>| {
        let disk: Arc<dyn DiskManager> = Arc::new(crate::runtime::disk::open_root_when_unlocked(
            &config.root_dir,
            &config.default_root_dir,
        ));
        ManagedSandboxProvider::with_components(
            config.clone(),
            RuntimeComponents {
                disk,
                network: Arc::new(FakeNetwork::default()),
                process: Arc::new(FakeProcess::default()),
                agent: Arc::new(InMemoryAgent::default()),
                routes: Arc::new(FakeRoutes::default()),
                proxy: Arc::new(FakePortProxy::default()),
                clock,
                images: None,
            },
        )
    };

    let first = make_provider(clock.clone());
    let created = first
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            snapshot_expiration_ms: Some(5_000),
            keep_last_snapshots: Some(KeepLastSnapshots {
                count: 1,
                expiration: None,
                delete_evicted: true,
            }),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    std::fs::write(
        root.join(created.id.to_string())
            .join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    let snap1 = first
        .create_snapshot(created.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    assert_eq!(snap1.expires_at_unix_ms, Some(15_000));
    let snap1_dir = root.join("snapshots").join(snap1.id.to_string());
    assert!(snap1_dir.is_dir());

    // Taking a second snapshot evicts snap1 from disk because keep_last_snapshots.count == 1.
    clock.set(11_000);
    first.resume_sandbox(created.id).await.unwrap();
    let snap2 = first
        .create_snapshot(created.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    assert_eq!(snap2.expires_at_unix_ms, Some(16_000));
    let snap2_dir = root.join("snapshots").join(snap2.id.to_string());
    assert!(
        !snap1_dir.exists(),
        "evicted snapshot directory must be deleted"
    );
    assert!(snap2_dir.is_dir());

    // Updating retention policy on a stopped persistent sandbox persists across restart.
    let updated = first
        .update_sandbox(
            created.id,
            UpdateSandboxRequest {
                snapshot_expiration_ms: Some(30_000),
                keep_last_snapshots: Some(KeepLastSnapshotsUpdate::Set(KeepLastSnapshots {
                    count: 2,
                    expiration: Some(60_000),
                    delete_evicted: false,
                })),
                ..UpdateSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.snapshot_expiration_ms, Some(30_000));
    assert_eq!(
        updated.keep_last_snapshots,
        Some(KeepLastSnapshots {
            count: 2,
            expiration: Some(60_000),
            delete_evicted: false,
        })
    );
    drop(first);

    // Advance clock past snap2's expiration (16_000) before restarting: recover_persisted reaps it.
    clock.set(17_000);
    let restarted = make_provider(clock);
    restarted.recover_persisted().unwrap();

    let recovered_box = restarted.get_sandbox(created.id).await.unwrap();
    assert_eq!(recovered_box.snapshot_expiration_ms, Some(30_000));
    assert_eq!(
        recovered_box.keep_last_snapshots,
        Some(KeepLastSnapshots {
            count: 2,
            expiration: Some(60_000),
            delete_evicted: false,
        })
    );
    assert!(
        !snap2_dir.exists(),
        "expired snapshot directory must be reaped on recovery"
    );
    assert!(restarted
        .list_snapshots(ListSnapshotsRequest::default())
        .await
        .unwrap()
        .snapshots
        .is_empty());
    assert!(matches!(
        restarted.get_snapshot(snap2.id).await,
        Err(SandboxError::SnapshotNotFound { .. })
    ));
    std::fs::remove_dir_all(&root).ok();
}
