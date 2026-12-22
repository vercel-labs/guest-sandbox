use super::*;
use crate::runtime::{ImageResolver, ResolvedSandboxImage};

#[tokio::test]
async fn managed_capabilities_describe_supported_features() {
    let (provider, _fakes) = test_provider();

    let capabilities = provider.capabilities().await.unwrap();

    assert_eq!(capabilities.provider, "managed");
    assert_eq!(capabilities.architectures, vec![SandboxArchitecture::Arm64]);
    assert!(capabilities.features.contains(&SandboxFeature::Commands));
    assert!(capabilities.features.contains(&SandboxFeature::Files));
    assert!(capabilities.features.contains(&SandboxFeature::Routes));
    assert!(capabilities.features.contains(&SandboxFeature::Snapshots));
    assert!(capabilities
        .features
        .contains(&SandboxFeature::UserlandSpawning));
    assert!(capabilities
        .features
        .contains(&SandboxFeature::NetworkPolicy));
}

#[tokio::test]
async fn deadlines_are_opt_in_by_default() {
    for enabled in [false, true] {
        let agent = Arc::new(TrackingAgent::default());
        let (mut provider, _fakes) = test_provider_with_agent(agent.clone());
        provider.config.command_deadlines = enabled;
        let sandbox = provider
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        let command = provider
            .create_command(
                sandbox.id,
                CreateCommandRequest {
                    argv: vec!["true".into()],
                    timeout_ms: Some(100),
                    ..CreateCommandRequest::default()
                },
            )
            .await
            .unwrap();
        let state = agent.state.lock().unwrap();
        assert_eq!(
            state.sandboxes[&sandbox.id][&command.id].timeout_ms,
            enabled.then_some(100)
        );
    }
}

#[tokio::test]
async fn network_diagnostics_report_backend_and_runtime_health() {
    let (provider, _fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let diagnostics = provider.network_diagnostics().await.unwrap().unwrap();

    assert_eq!(diagnostics.backend, "smoltcp");
    assert_eq!(diagnostics.sandboxes.len(), 1);
    assert_eq!(diagnostics.sandboxes[0].sandbox_id, sandbox.id);
    assert_eq!(diagnostics.sandboxes[0].backend_status, "ready");
    assert_eq!(diagnostics.sandboxes[0].policy_revision, 0);
    assert_eq!(diagnostics.sandboxes[0].last_error, None);
}

#[tokio::test]
async fn create_success_records_running_sandbox_routes_and_expiry() {
    let (provider, fakes) = test_provider();
    let sandbox_id = SandboxId::new();

    let created = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            timeout_ms: Some(500),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(created.id, sandbox_id);
    assert_eq!(created.status, SandboxStatus::Running);
    assert_eq!(created.created_at_unix_ms, 1_000);
    assert_eq!(created.expires_at_unix_ms, Some(1_500));
    assert_eq!(created.routes.len(), 1);
    assert_eq!(created.routes[0].url, "http://127.0.0.1:3000");
    assert_eq!(provider.get_sandbox(sandbox_id).await.unwrap(), created);
    assert_eq!(fakes.disk.prepared_ids(), vec![sandbox_id]);
    assert_eq!(fakes.network.started_ids(), vec![sandbox_id]);
    assert_eq!(fakes.process.started_ids(), vec![sandbox_id]);
    assert_eq!(fakes.routes.allocated_ids(), vec![sandbox_id]);
}

#[tokio::test]
async fn create_accepts_node24_runtime_alias() {
    let (provider, fakes) = test_provider();

    let created = provider
        .create_sandbox(CreateSandboxRequest {
            runtime: Some("node24".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(created.status, SandboxStatus::Running);
    assert_eq!(fakes.disk.prepared_ids(), vec![created.id]);
    assert_eq!(fakes.process.started_ids(), vec![created.id]);
}

#[tokio::test]
async fn userland_spawning_uses_guest_agent_command_lifecycle() {
    let agent = Arc::new(TrackingAgent::default());
    let (provider, fakes) = test_provider_with_agent(agent.clone());
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            userland_spawning: Some(true),
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(sandbox.status, SandboxStatus::Running);
    assert_eq!(fakes.disk.prepared_ids(), vec![sandbox.id]);
    assert_eq!(fakes.process.started_ids(), vec![sandbox.id]);
    assert_eq!(agent.registered_ids(), vec![sandbox.id]);

    let command = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["sh".to_string(), "-lc".to_string(), "echo out".to_string()],
                cwd: Some("/workspace".to_string()),
                env: BTreeMap::from([("SANDBOX_MODE".to_string(), "1".to_string())]),
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(command.status, CommandStatus::Exited);
    assert_eq!(command.argv, vec!["sh", "-lc", "echo out"]);
    assert_eq!(command.cwd.as_deref(), Some("/workspace"));
    assert_eq!(command.exit_code, Some(7));
    assert_eq!(
        decode_output(&command.output.stdout_base64),
        "stdout from guest\n"
    );
    assert_eq!(
        decode_output(&command.output.stderr_base64),
        "stderr from guest\n"
    );
    assert_eq!(
        agent.command_env(command.id, "SANDBOX_MODE").as_deref(),
        Some("1")
    );

    let fetched = provider
        .get_command(
            sandbox.id,
            command.id,
            CommandWait {
                wait: true,
                ..CommandWait::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched.id, command.id);
    assert_eq!(fetched.status, CommandStatus::Exited);

    let detached = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["sleep".to_string(), "60".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(detached.status, CommandStatus::Running);

    let cancelled = provider
        .signal_command(sandbox.id, detached.id, 15)
        .await
        .unwrap();
    assert_eq!(cancelled.status, CommandStatus::Cancelled);

    provider.delete_sandbox(sandbox.id).await.unwrap();
    assert_eq!(agent.unregistered_ids(), vec![sandbox.id]);
    assert!(matches!(
        agent.command_info(sandbox.id, command.id),
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == sandbox.id
    ));
}

#[tokio::test]
async fn fatal_guest_agent_error_marks_running_sandbox_failed() {
    let agent = Arc::new(FailingControlAgent::control(
        AgentControlFailure::Connect,
        unavailable("connection refused"),
    ));
    let (provider, fakes) = test_provider_with_agent(agent);
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let result = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;

    assert!(
        matches!(result, Err(SandboxError::Provider { message }) if message.contains("marked failed"))
    );
    let failed = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(failed.status, SandboxStatus::Failed);
    assert!(failed.routes.is_empty());
    assert_eq!(fakes.routes.released_ids(), vec![sandbox.id]);
    assert_eq!(fakes.proxy.stopped_ids(), vec![sandbox.id]);
    assert_eq!(fakes.network.stopped_ids(), vec![sandbox.id]);
}

#[tokio::test]
async fn same_agent_read_failure_keeps_running_sandbox_available() {
    let agent = Arc::new(FailingControlAgent::control(
        AgentControlFailure::Read,
        AgentHealth::SameInstance {
            identity: Some(AgentIdentity {
                instance_id: "agent-a".to_string(),
                started_at_unix_ms: 1,
                protocol_version: AGENT_PROTOCOL_VERSION,
            }),
        },
    ));
    let (provider, fakes) = test_provider_with_agent(agent.clone());
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let result = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message.contains("remains running")
    ));
    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
    assert!(fakes.routes.released_ids().is_empty());
    assert!(fakes.proxy.stopped_ids().is_empty());
    assert!(fakes.process.stopped_ids().is_empty());
    assert!(agent.unregistered_ids().is_empty());
}

#[tokio::test]
async fn restarted_guest_agent_marks_running_sandbox_failed() {
    let agent = Arc::new(FailingControlAgent::control(
        AgentControlFailure::Read,
        AgentHealth::Restarted {
            expected: Some(AgentIdentity {
                instance_id: "agent-a".to_string(),
                started_at_unix_ms: 1,
                protocol_version: AGENT_PROTOCOL_VERSION,
            }),
            observed: Some(AgentIdentity {
                instance_id: "agent-b".to_string(),
                started_at_unix_ms: 2,
                protocol_version: AGENT_PROTOCOL_VERSION,
            }),
        },
    ));
    let (provider, _fakes) = test_provider_with_agent(agent);
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let result = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message.contains("marked failed")
    ));
    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn host_admission_timeout_keeps_running_sandbox_available() {
    let agent = Arc::new(FailingControlAgent::control(
        AgentControlFailure::AdmissionTimeout,
        unavailable("probe must not decide admission outcome"),
    ));
    let (provider, fakes) = test_provider_with_agent(agent);
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let result = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message.contains("control admission")
    ));
    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
    assert!(fakes.process.stopped_ids().is_empty());
}

#[tokio::test]
async fn bounded_command_wait_failures_keep_running_sandbox_without_health_probe() {
    for (failure, detail, expected) in [
        (
            AgentControlFailure::WaitTimeout,
            "wait timeout must not trigger a health probe",
            "bounded command wait deadline",
        ),
        (
            AgentControlFailure::WaitTransport,
            "bounded transport failure must not trigger a health probe",
            "bounded command wait transport",
        ),
    ] {
        let agent = Arc::new(FailingControlAgent::control(failure, unavailable(detail)));
        let (provider, fakes) = test_provider_with_agent(agent);
        let sandbox = provider
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();

        let result = provider
            .get_command(
                sandbox.id,
                CommandId::new(),
                CommandWait {
                    wait: true,
                    timeout_ms: Some(40),
                },
            )
            .await;

        assert!(
            matches!(
                result,
                Err(SandboxError::Provider { message })
                    if message.contains(expected) && message.contains("remains running")
            ),
            "{expected}"
        );
        assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
        assert!(fakes.process.stopped_ids().is_empty());
        assert!(fakes.network.stopped_ids().is_empty());
    }
}

#[tokio::test]
async fn missing_command_executable_does_not_mark_sandbox_failed() {
    let agent = Arc::new(FailingControlAgent::operation(
        "spawn failed: No such file or directory",
    ));
    let (provider, fakes) = test_provider_with_agent(agent);
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let result = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["false".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;

    assert!(
        matches!(result, Err(SandboxError::Provider { message }) if message == "spawn failed: No such file or directory")
    );
    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
    assert!(fakes.routes.released_ids().is_empty());
    assert!(fakes.proxy.stopped_ids().is_empty());
}

#[tokio::test]
async fn remembered_command_missing_from_guest_agent_marks_sandbox_failed() {
    let agent = Arc::new(FailingControlAgent::control(
        AgentControlFailure::StateLost,
        AgentHealth::SameInstance { identity: None },
    ));
    let (provider, fakes) = test_provider_with_agent(agent.clone());
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Http,
                target_port: 3000,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let result = provider
        .get_command(sandbox.id, CommandId::new(), CommandWait::default())
        .await;

    assert!(
        matches!(result, Err(SandboxError::Provider { message }) if message.contains("marked failed"))
    );
    let failed = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(failed.status, SandboxStatus::Failed);
    assert!(failed.routes.is_empty());
    assert_eq!(fakes.routes.released_ids(), vec![sandbox.id]);
    assert_eq!(fakes.proxy.stopped_ids(), vec![sandbox.id]);
    assert_eq!(fakes.process.stopped_ids(), vec![sandbox.id]);
    assert_eq!(agent.unregistered_ids(), vec![sandbox.id]);
}

#[tokio::test]
async fn duplicate_sandbox_id_conflicts_without_new_side_effects() {
    let (provider, fakes) = test_provider();
    let sandbox_id = SandboxId::new();
    provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let result = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            ..CreateSandboxRequest::default()
        })
        .await;

    assert!(matches!(
        result,
        Err(SandboxError::Conflict { message }) if message.contains("sandbox already exists")
    ));
    assert_eq!(fakes.disk.prepared_ids(), vec![sandbox_id]);
    assert_eq!(fakes.process.started_ids(), vec![sandbox_id]);
    assert_eq!(fakes.routes.allocated_ids(), vec![sandbox_id]);
}

#[tokio::test]
async fn unsupported_create_options_fail_before_side_effects() {
    assert_unsupported_create_fails_before_side_effects(CreateSandboxRequest {
        architecture: Some(SandboxArchitecture::X86_64),
        ..CreateSandboxRequest::default()
    })
    .await;
    assert_unsupported_create_fails_before_side_effects(CreateSandboxRequest {
        runtime: Some("linux-default".to_string()),
        ..CreateSandboxRequest::default()
    })
    .await;
}

#[tokio::test]
async fn delete_stops_process_releases_routes_and_cleans_disk() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest {
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Https,
                target_port: 3443,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let deleted = provider.delete_sandbox(created.id).await.unwrap();

    assert_eq!(deleted.status, SandboxStatus::Stopped);
    assert_eq!(fakes.process.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.network.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![created.id]);
    assert_eq!(fakes.routes.released_ids(), vec![created.id]);
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == created.id
    ));
}

#[tokio::test]
async fn delete_keeps_sandbox_tracked_when_cleanup_fails() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.disk.fail_cleanup();

    let result = provider.delete_sandbox(created.id).await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message == "disk cleanup failed"
    ));
    assert_eq!(fakes.process.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![created.id]);
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Ok(info) if info.status == SandboxStatus::Stopping
    ));
}

#[tokio::test]
async fn failed_process_stop_keeps_disk_and_sandbox_tracked() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.process.fail_stop();

    let result = provider.delete_sandbox(created.id).await;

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
async fn delete_waits_for_agent_cleanup_before_removing_disk() {
    let agent = Arc::new(TrackingAgent::default());
    let (provider, fakes) = test_provider_with_agent(agent.clone());
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.network.fail_next_stop();
    agent.state.lock().unwrap().fail_unregister = true;

    let first = provider.delete_sandbox(created.id).await;

    assert!(matches!(
        first,
        Err(SandboxError::Provider { message }) if message == "network stop failed"
    ));
    assert_eq!(fakes.process.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.proxy.stopped_ids(), vec![created.id]);
    assert_eq!(fakes.routes.released_ids(), vec![created.id]);
    assert_eq!(agent.unregistered_ids(), vec![created.id]);
    assert!(fakes.disk.cleaned_ids().is_empty());

    let second = provider.delete_sandbox(created.id).await;

    assert!(matches!(
        second,
        Err(SandboxError::Provider { message }) if message == "agent unregister failed"
    ));
    assert!(fakes.disk.cleaned_ids().is_empty());
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Stopping);
    assert!(agent
        .state
        .lock()
        .unwrap()
        .sandboxes
        .contains_key(&created.id));

    agent.state.lock().unwrap().fail_unregister = false;
    provider.delete_sandbox(created.id).await.unwrap();

    assert_eq!(agent.unregistered_ids(), vec![created.id; 3]);
    assert_eq!(fakes.network.stopped_ids(), vec![created.id; 3]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![created.id]);
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[tokio::test]
async fn recreated_uuid_rejects_operation_queued_on_previous_incarnation() {
    let (provider, _fakes) = test_provider();
    let sandbox_id = SandboxId::new();
    let request = || CreateSandboxRequest {
        id: Some(sandbox_id),
        ..CreateSandboxRequest::default()
    };
    provider.create_sandbox(request()).await.unwrap();
    let stale = provider.fence_of(sandbox_id).unwrap();
    let stale_op = provider
        .state
        .lock()
        .unwrap()
        .record(sandbox_id)
        .unwrap()
        .op
        .clone();
    provider.delete_sandbox(sandbox_id).await.unwrap();
    provider.create_sandbox(request()).await.unwrap();

    assert_ne!(
        provider.fence_of(sandbox_id).unwrap().incarnation,
        stale.incarnation
    );
    assert!(matches!(
        provider.lock_op(sandbox_id, stale.incarnation, &stale_op),
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[tokio::test]
async fn stale_network_error_does_not_mark_recreated_sandbox_failed() {
    let (provider, fakes) = test_provider();
    let sandbox_id = SandboxId::new();
    let request = || CreateSandboxRequest {
        id: Some(sandbox_id),
        ..CreateSandboxRequest::default()
    };
    provider.create_sandbox(request()).await.unwrap();
    let stale = provider.ensure_running(sandbox_id).unwrap();
    provider.delete_sandbox(sandbox_id).await.unwrap();
    provider.create_sandbox(request()).await.unwrap();

    let _ = provider.fenced_network_failure(stale, SandboxError::provider("late helper error"));

    assert_eq!(status(&provider, sandbox_id).await, SandboxStatus::Running);
    assert_eq!(fakes.process.stopped_ids(), vec![sandbox_id]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_resumes_of_stopped_sandbox_start_one_vm() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    provider.stop_sandbox(created.id).await.unwrap();

    let (first, second) = tokio::join!(
        provider.resume_sandbox(created.id),
        provider.resume_sandbox(created.id)
    );

    assert_eq!(first.unwrap().status, SandboxStatus::Running);
    assert_eq!(second.unwrap().status, SandboxStatus::Running);
    assert_eq!(fakes.process.started_ids(), vec![created.id, created.id]);
}

#[tokio::test]
async fn disk_size_request_fails_before_any_side_effect() {
    let (provider, fakes) = test_provider();

    let error = provider
        .create_sandbox(CreateSandboxRequest {
            resources: Some(SandboxResources {
                disk_mib: Some(8192),
                ..SandboxResources::default()
            }),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();

    assert!(matches!(error, SandboxError::InvalidRequest { .. }));
    assert!(fakes.disk.prepared_ids().is_empty());
    assert!(fakes.network.started_ids().is_empty());
    assert!(fakes.process.started_ids().is_empty());
}

#[tokio::test]
async fn created_info_reports_effective_resources_for_omitted_and_partial_requests() {
    let (provider, _fakes) = test_provider();

    let omitted = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let partial = provider
        .create_sandbox(CreateSandboxRequest {
            resources: Some(SandboxResources {
                vcpus: Some(3),
                ..SandboxResources::default()
            }),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(
        omitted.resources,
        SandboxResources {
            vcpus: Some(2),
            memory_mib: Some(4096),
            disk_mib: None,
        }
    );
    assert_eq!(partial.resources.vcpus, Some(3));
    assert_eq!(partial.resources.memory_mib, Some(4096));
    assert_eq!(
        provider.get_sandbox(partial.id).await.unwrap().resources,
        partial.resources
    );
}

#[tokio::test]
async fn list_sorts_names_bytewise_for_punctuated_names() {
    let (provider, _fakes) = test_provider();
    for name in ["a.1", "a", "a-1"] {
        provider
            .create_sandbox(CreateSandboxRequest {
                name: Some(name.to_string()),
                persistent: true,
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap();
    }

    let listed = provider
        .list_sandboxes(ListSandboxesRequest {
            sort_by: Some("name".to_string()),
            ..ListSandboxesRequest::default()
        })
        .await
        .unwrap();
    let names: Vec<_> = listed
        .sandboxes
        .iter()
        .map(|info| info.name.clone().unwrap())
        .collect();

    assert_eq!(names, ["a", "a-1", "a.1"]);
}

#[tokio::test]
async fn stopping_ephemeral_sandbox_removes_it_and_its_name() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("scratch".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    let stopped = provider.stop_sandbox(created.id).await.unwrap();

    assert_eq!(stopped.status, SandboxStatus::Stopped);
    assert_eq!(fakes.disk.cleaned_ids(), vec![created.id]);
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
    assert!(provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("scratch".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .is_ok());
}

#[tokio::test]
async fn stopping_an_already_stopped_persistent_sandbox_is_idempotent() {
    let (provider, _fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    provider.stop_sandbox(created.id).await.unwrap();

    let again = provider.stop_sandbox(created.id).await.unwrap();

    assert_eq!(again.status, SandboxStatus::Stopped);
}

#[tokio::test]
async fn uuid_shaped_name_supplies_the_sandbox_id() {
    let (provider, _fakes) = test_provider();
    let requested = SandboxId::new();

    let created = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some(requested.to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(created.id, requested);
    assert!(created.name.is_none());

    let conflict = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(SandboxId::new()),
            name: Some(requested.to_string()),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(conflict, Err(SandboxError::InvalidRequest { .. })));
}

#[tokio::test]
async fn unknown_name_and_snapshot_return_not_found_codes() {
    let (provider, _fakes) = test_provider();
    let snapshot_id = SnapshotId::new();

    assert!(matches!(
        provider.resolve_sandbox_id("missing").await,
        Err(SandboxError::SandboxNameNotFound { .. })
    ));
    assert!(matches!(
        provider.delete_snapshot(snapshot_id).await,
        Err(SandboxError::SnapshotNotFound { .. })
    ));
}

#[tokio::test]
async fn partial_delete_retries_process_cleanup_after_later_cleanup_failure() {
    let (provider, fakes) = test_provider();
    let created = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.disk.fail_cleanup();

    let first = provider.delete_sandbox(created.id).await;
    assert!(matches!(
        first,
        Err(SandboxError::Provider { message }) if message == "disk cleanup failed"
    ));
    fakes.disk.allow_cleanup();

    let stopped = provider.shutdown_sandboxes().await.unwrap();

    assert!(stopped.is_empty());
    assert_eq!(
        fakes.process.stopped_ids(),
        vec![created.id, created.id],
        "the process spawner must allow repeated stop calls for the same sandbox"
    );
    assert!(matches!(
        provider.get_sandbox(created.id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == created.id
    ));
}

#[tokio::test]
async fn reset_attempts_every_sandbox_after_cleanup_failure() {
    let (provider, fakes) = test_provider();
    let first = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let second = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.disk.fail_cleanup();

    let result = provider.shutdown_sandboxes().await;

    assert!(matches!(
        result,
        Err(SandboxError::Provider { message }) if message == "disk cleanup failed"
    ));
    for cleaned in [
        fakes.process.stopped_ids(),
        fakes.network.stopped_ids(),
        fakes.disk.cleaned_ids(),
    ] {
        assert_eq!(cleaned.len(), 2);
        assert!(cleaned.contains(&first.id));
        assert!(cleaned.contains(&second.id));
    }
}

#[tokio::test]
async fn early_boot_failure_retains_helper_and_disk_until_shutdown() {
    for persistent in [false, true] {
        for health_failure in [false, true] {
            let (mut provider, fakes) = test_provider();
            provider.config.initial_deny_all = true;
            let failure = if health_failure {
                fakes.network.fail_health();
                "network helper crashed"
            } else {
                fakes.process.fail_start();
                "process start failed"
            };
            fakes.network.fail_next_stop();
            let id = SandboxId::new();

            let error = provider
                .create_sandbox(CreateSandboxRequest {
                    id: Some(id),
                    persistent,
                    ..CreateSandboxRequest::default()
                })
                .await
                .unwrap_err();

            assert!(matches!(
                error,
                SandboxError::Provider { message }
                    if message.contains(failure) && message.contains("network stop failed")
            ));
            assert_eq!(fakes.network.started_ids(), vec![id]);
            assert_eq!(fakes.network.stopped_ids(), vec![id]);
            assert!(fakes.disk.cleaned_ids().is_empty());
            assert!(fakes.process.started_specs().is_empty());
            assert_eq!(
                fakes.disk.sandbox_records.lock().unwrap()[&id].info.status,
                SandboxStatus::Failed
            );
            {
                let state = provider.lock_state().unwrap();
                let record = state.record(id).unwrap();
                assert_eq!(record.network.as_ref().unwrap().sandbox_id(), id);
                assert!(record.disk.is_some());
                assert!(record.process.is_none());
                if health_failure {
                    assert!(
                        record.policy.is_none(),
                        "unacknowledged policy was retained"
                    );
                }
            }

            provider.shutdown_sandboxes().await.unwrap();

            assert_eq!(fakes.network.started_ids(), vec![id]);
            assert_eq!(fakes.network.stopped_ids(), vec![id, id]);
            assert!(fakes.process.stopped_ids().is_empty());
            if persistent {
                assert_eq!(status(&provider, id).await, SandboxStatus::Failed);
                assert!(fakes.disk.cleaned_ids().is_empty());
                assert!(provider
                    .lock_state()
                    .unwrap()
                    .record(id)
                    .unwrap()
                    .network
                    .is_none());
            } else {
                assert_eq!(fakes.disk.cleaned_ids(), vec![id]);
                assert!(matches!(
                    provider.get_sandbox(id).await,
                    Err(SandboxError::SandboxNotFound { .. })
                ));
            }
        }
    }
}

#[tokio::test]
async fn repeated_helper_stop_failure_preserves_disk_through_shutdown() {
    for persistent in [false, true] {
        let (provider, fakes) = test_provider();
        fakes.network.fail_health();
        fakes.network.fail_next_stop();
        fakes.network.fail_next_stop();
        let id = SandboxId::new();
        assert!(provider
            .create_sandbox(CreateSandboxRequest {
                id: Some(id),
                persistent,
                ..CreateSandboxRequest::default()
            })
            .await
            .is_err());

        let first_retry = provider.shutdown_sandboxes().await;

        assert!(matches!(
            first_retry,
            Err(SandboxError::Provider { message }) if message.contains("network stop failed")
        ));
        assert_eq!(fakes.network.stopped_ids(), vec![id, id]);
        assert!(fakes.disk.cleaned_ids().is_empty());
        assert_eq!(
            fakes.disk.sandbox_records.lock().unwrap()[&id].info.status,
            SandboxStatus::Failed
        );
        {
            let state = provider.lock_state().unwrap();
            let record = state.record(id).unwrap();
            assert_eq!(record.network.as_ref().unwrap().sandbox_id(), id);
            assert!(record.disk.is_some());
            assert_eq!(
                record.info.status,
                if persistent {
                    SandboxStatus::Failed
                } else {
                    SandboxStatus::Stopping
                }
            );
        }

        provider.shutdown_sandboxes().await.unwrap();

        assert_eq!(fakes.network.started_ids(), vec![id]);
        assert_eq!(fakes.network.stopped_ids(), vec![id; 3]);
        if persistent {
            assert_eq!(status(&provider, id).await, SandboxStatus::Failed);
            assert!(fakes.disk.cleaned_ids().is_empty());
            assert!(provider
                .lock_state()
                .unwrap()
                .record(id)
                .unwrap()
                .network
                .is_none());
        } else {
            assert_eq!(fakes.disk.cleaned_ids(), vec![id]);
            assert!(matches!(
                provider.get_sandbox(id).await,
                Err(SandboxError::SandboxNotFound { .. })
            ));
        }
    }
}

#[tokio::test]
async fn failed_route_cleanup_preserves_boot_disk_until_reset() {
    let (provider, fakes) = test_provider();
    fakes.process.fail_start();
    *fakes.routes.fail_release.lock().unwrap() = true;
    let id = SandboxId::new();

    let error = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(id),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SandboxError::Provider { message }
            if message.contains("process start failed") && message.contains("route release failed")
    ));
    assert_eq!(fakes.network.stopped_ids(), vec![id]);
    assert!(fakes.disk.cleaned_ids().is_empty());
    assert_eq!(
        fakes.disk.sandbox_records.lock().unwrap()[&id].info.status,
        SandboxStatus::Failed
    );

    *fakes.routes.fail_release.lock().unwrap() = false;
    provider.shutdown_sandboxes().await.unwrap();

    assert_eq!(fakes.routes.released_ids(), vec![id, id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![id]);
    assert!(matches!(
        provider.get_sandbox(id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[tokio::test]
async fn failed_create_cleanup_keeps_ownership_available_to_reset() {
    let (provider, fakes) = test_provider();
    fakes.process.fail_start();
    fakes.disk.fail_cleanup();
    let id = SandboxId::new();
    assert!(provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(id),
            ..CreateSandboxRequest::default()
        })
        .await
        .is_err());
    assert_eq!(
        provider.get_sandbox(id).await.unwrap().status,
        SandboxStatus::Failed
    );
    assert!(provider.shutdown_sandboxes().await.is_err());
    assert_eq!(fakes.disk.cleaned_ids(), vec![id, id]);
}

#[tokio::test]
async fn create_failure_cleans_up_allocated_resources() {
    let (provider, fakes) = test_provider();
    fakes.process.fail_start();
    let sandbox_id = SandboxId::new();

    let result = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Tcp,
                target_port: 5432,
            }],
            ..CreateSandboxRequest::default()
        })
        .await;

    assert!(
        matches!(result, Err(SandboxError::Provider { message }) if message == "process start failed")
    );
    assert_eq!(fakes.disk.prepared_ids(), vec![sandbox_id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![sandbox_id]);
    // Routes are allocated after agent registration, so if process fails to start,
    // routes are never allocated. However, cleanup still calls release with an empty list.
    assert!(fakes.routes.allocated_ids().is_empty());
    assert_eq!(fakes.routes.released_ids(), vec![sandbox_id]);
    assert!(fakes.process.stopped_ids().is_empty());
    assert!(matches!(
        provider.get_sandbox(sandbox_id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id: missing }) if missing == sandbox_id
    ));
}

#[tokio::test]
async fn agent_backed_command_files_and_snapshots_work() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let command = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["echo".to_string(), "hello".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(command.status, crate::CommandStatus::Exited);
    assert_eq!(
        provider
            .get_command(sandbox.id, command.id, CommandWait::default())
            .await
            .unwrap()
            .argv,
        vec!["echo", "hello"]
    );

    let write_response = provider
        .write_files(
            sandbox.id,
            WriteFilesRequest {
                files: vec![FileWrite {
                    path: "/workspace/index.ts".to_string(),
                    contents_base64: "Y29uc29sZS5sb2coJ2hpJyk=".to_string(),
                    mode: None,
                }],
            },
        )
        .await
        .unwrap();
    assert_eq!(write_response.paths, vec!["/workspace/index.ts"]);

    let snapshot = provider
        .create_snapshot(
            sandbox.id,
            CreateSnapshotRequest {
                label: Some("checkpoint".to_string()),
                ..CreateSnapshotRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(snapshot.status, SnapshotStatus::Ready);
    assert_eq!(snapshot.label.as_deref(), Some("checkpoint"));
    assert_eq!(fakes.disk.snapshot_ids(), vec![snapshot.id]);
}

#[tokio::test]
async fn create_from_snapshot_uses_snapshot_source_image() {
    let (provider, fakes) = test_provider();
    let snapshot_id = SnapshotId::new();
    let snapshot_path = fakes.disk.add_snapshot(snapshot_id);
    let sandbox_id = SandboxId::new();

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            snapshot_id: Some(snapshot_id),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(sandbox.id, sandbox_id);
    assert_eq!(fakes.disk.source_requests(), vec![Some(snapshot_id)]);
    assert_eq!(
        fakes.process.started_specs()[0].source_image_path,
        snapshot_path
    );
}

#[tokio::test]
async fn unknown_snapshot_fails_before_create_side_effects() {
    let (provider, fakes) = test_provider();
    let snapshot_id = SnapshotId::new();
    let sandbox_id = SandboxId::new();

    let result = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(sandbox_id),
            snapshot_id: Some(snapshot_id),
            ..CreateSandboxRequest::default()
        })
        .await;

    assert!(
        matches!(result, Err(SandboxError::InvalidRequest { message }) if message.contains("snapshot not found"))
    );
    assert_eq!(fakes.disk.source_requests(), vec![Some(snapshot_id)]);
    assert!(fakes.disk.prepared_ids().is_empty());
    assert!(fakes.process.started_ids().is_empty());
    assert!(fakes.routes.allocated_ids().is_empty());
    assert!(matches!(
        provider.get_sandbox(sandbox_id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id: missing }) if missing == sandbox_id
    ));
}

#[tokio::test]
async fn deleting_source_sandbox_preserves_snapshot_for_restore() {
    let (provider, fakes) = test_provider();
    let source = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let snapshot = provider
        .create_snapshot(source.id, CreateSnapshotRequest::default())
        .await
        .unwrap();

    provider.delete_sandbox(source.id).await.unwrap();
    let restored = provider
        .create_sandbox(CreateSandboxRequest {
            snapshot_id: Some(snapshot.id),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(fakes.disk.snapshot_ids(), vec![snapshot.id]);
    assert_ne!(restored.id, source.id);
    assert_eq!(
        fakes
            .process
            .started_specs()
            .last()
            .unwrap()
            .source_image_path,
        fakes
            .disk
            .known_snapshots
            .lock()
            .unwrap()
            .get(&snapshot.id)
            .unwrap()
            .clone()
    );
}

fn snapshot_ids(response: &ListSnapshotsResponse) -> std::collections::BTreeSet<SnapshotId> {
    response
        .snapshots
        .iter()
        .map(|snapshot| snapshot.id)
        .collect()
}
fn list_by_name(provider: &ManagedSandboxProvider, name: &str) -> ListSnapshotsResponse {
    provider
        .list_snapshots_sync(&ListSnapshotsRequest {
            sandbox_name: Some(name.to_string()),
            ..ListSnapshotsRequest::default()
        })
        .unwrap()
}
fn check_filters(
    provider: &ManagedSandboxProvider,
    source_id: SandboxId,
    unrelated: &SnapshotInfo,
    expected: &std::collections::BTreeSet<SnapshotId>,
) {
    let page_one = provider
        .list_snapshots_sync(&ListSnapshotsRequest {
            sandbox_name: Some("dev".to_string()),
            limit: Some(1),
            ..ListSnapshotsRequest::default()
        })
        .unwrap();
    assert_eq!(page_one.snapshots.len(), 1);
    assert!(page_one.next_cursor.is_some());
    let page_two = provider
        .list_snapshots_sync(&ListSnapshotsRequest {
            sandbox_name: Some("dev".to_string()),
            limit: Some(1),
            cursor: page_one.next_cursor.clone(),
            ..ListSnapshotsRequest::default()
        })
        .unwrap();
    assert_eq!(page_two.snapshots.len(), 1);
    assert!(page_two.next_cursor.is_none());
    let paged: std::collections::BTreeSet<_> = snapshot_ids(&page_one)
        .union(&snapshot_ids(&page_two))
        .copied()
        .collect();
    assert_eq!(&paged, expected);

    let by_uuid = list_by_name(provider, &source_id.to_string());
    assert_eq!(&snapshot_ids(&by_uuid), expected);

    let by_other = list_by_name(provider, "other");
    assert_eq!(
        snapshot_ids(&by_other),
        [unrelated.id].into_iter().collect()
    );
    assert_eq!(by_other.snapshots[0].sandbox_id, unrelated.sandbox_id);

    let unknown = list_by_name(provider, "missing");
    assert!(unknown.snapshots.is_empty());
    assert_eq!(unknown.next_cursor, None);
}

#[tokio::test]
async fn snapshots_list_by_source_name_after_deletion_and_restart() {
    let (provider, fakes) = test_provider();
    let source = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("dev".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let first = provider
        .create_snapshot(source.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    let second = provider
        .create_snapshot(source.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    let other = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("other".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let unrelated = provider
        .create_snapshot(other.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    assert_eq!(first.source_sandbox_name.as_deref(), Some("dev"));
    assert_eq!(unrelated.source_sandbox_name.as_deref(), Some("other"));
    provider.delete_sandbox(source.id).await.unwrap();
    provider.delete_sandbox(other.id).await.unwrap();

    let expected: std::collections::BTreeSet<SnapshotId> =
        [first.id, second.id].into_iter().collect();

    check_filters(&provider, source.id, &unrelated, &expected);
    drop(provider);

    let restarted = provider_sharing_disk(fakes.disk.clone());
    restarted.recover_persisted().unwrap();
    check_filters(&restarted, source.id, &unrelated, &expected);
    let restored = restarted
        .list_snapshots_sync(&ListSnapshotsRequest {
            sandbox_name: Some("dev".to_string()),
            ..ListSnapshotsRequest::default()
        })
        .unwrap();
    assert!(restored
        .snapshots
        .iter()
        .all(
            |snapshot| snapshot.source_sandbox_name.as_deref() == Some("dev")
                && snapshot.sandbox_id == source.id
        ));
    restarted.delete_snapshot(first.id).await.unwrap();
    restarted.delete_snapshot(second.id).await.unwrap();
    let cleared = list_by_name(&restarted, "dev");
    assert!(cleared.snapshots.is_empty());
    assert_eq!(cleared.next_cursor, None);
    assert_eq!(
        snapshot_ids(&list_by_name(&restarted, "other")),
        [unrelated.id].into_iter().collect()
    );
}

#[tokio::test]
async fn failed_snapshot_clone_does_not_record_snapshot() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.disk.fail_snapshot();

    let result = provider
        .create_snapshot(sandbox.id, CreateSnapshotRequest::default())
        .await;

    assert!(
        matches!(result, Err(SandboxError::Provider { message }) if message == "snapshot clone failed")
    );
    assert!(fakes.disk.snapshot_ids().is_empty());
}

#[tokio::test]
async fn extend_timeout_rejects_zero_and_extends_from_now_when_expired() {
    let (provider, _fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            timeout_ms: Some(1),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert!(matches!(
        provider
            .extend_timeout(
                sandbox.id,
                ExtendSandboxTimeoutRequest { additional_ms: 0 },
            )
            .await,
        Err(SandboxError::InvalidRequest { message })
            if message == "additional_ms must be greater than zero"
    ));

    let timeout = provider
        .extend_timeout(
            sandbox.id,
            ExtendSandboxTimeoutRequest { additional_ms: 500 },
        )
        .await
        .unwrap();

    assert_eq!(timeout.expires_at_unix_ms, 1_501);
}

#[tokio::test]
async fn read_file_returns_written_contents() {
    let (provider, _fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    provider
        .write_files(
            sandbox.id,
            WriteFilesRequest {
                files: vec![FileWrite {
                    path: "notes.txt".to_owned(),
                    contents_base64: STANDARD.encode(b"hi"),
                    mode: None,
                }],
            },
        )
        .await
        .unwrap();

    let file = provider
        .read_file(
            sandbox.id,
            ReadFileRequest {
                path: "notes.txt".to_owned(),
            },
        )
        .await
        .unwrap();

    assert_eq!(file.content, b"hi".to_vec());
    let invalid = provider
        .read_file(
            sandbox.id,
            ReadFileRequest {
                path: "../notes.txt".to_owned(),
            },
        )
        .await;
    assert!(matches!(invalid, Err(SandboxError::InvalidRequest { .. })));
}

struct MockImageResolver {
    resolved: ResolvedSandboxImage,
}

impl ImageResolver for MockImageResolver {
    fn resolve(
        &self,
        image: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        let mut result = self.resolved.clone();
        result.image_ref = image.to_string();
        if let Some(arch) = requested_architecture {
            result.architecture = arch;
        }
        Ok(result)
    }
}

#[tokio::test]
async fn create_with_image_resolver_propagates_disk_arch_and_default_cwd() {
    let custom_disk = std::env::temp_dir().join("mock-caddy-disk.ext4");
    let resolver = Arc::new(MockImageResolver {
        resolved: ResolvedSandboxImage {
            disk_path: custom_disk.clone(),
            architecture: SandboxArchitecture::Arm64,
            image_ref: "caddy:2-alpine".to_string(),
            default_cwd: Some("/srv".to_string()),
            disk_lease: None,
        },
    });
    let config = RuntimeConfig {
        supported_architectures: vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64],
        base_image_path: std::env::temp_dir().join("default-node24.ext4"),
        ..RuntimeConfig::default()
    };
    let network = Arc::new(FakeNetwork::default());
    let process = Arc::new(FakeProcess::default());
    let components = RuntimeComponents {
        disk: Arc::new(FakeDisk::default()),
        network,
        process: process.clone(),
        agent: Arc::new(InMemoryAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy: Arc::new(FakePortProxy::default()),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: Some(resolver),
    };
    let provider = ManagedSandboxProvider::with_components(config, components);

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            image: Some("caddy:2-alpine".to_string()),
            architecture: Some(SandboxArchitecture::X86_64),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    assert_eq!(sandbox.image.as_deref(), Some("caddy:2-alpine"));
    assert_eq!(sandbox.default_cwd.as_deref(), Some("/srv"));
    assert_eq!(sandbox.architecture, SandboxArchitecture::X86_64);
    assert_eq!(process.started_specs()[0].source_image_path, custom_disk);

    let snapshot = provider
        .create_snapshot(sandbox.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    assert_eq!(snapshot.architecture, Some(SandboxArchitecture::X86_64));
    assert_eq!(snapshot.image.as_deref(), Some("caddy:2-alpine"));
    assert_eq!(snapshot.default_cwd.as_deref(), Some("/srv"));

    let restored = provider
        .create_sandbox(CreateSandboxRequest {
            snapshot_id: Some(snapshot.id),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(restored.architecture, SandboxArchitecture::X86_64);
    assert_eq!(restored.image.as_deref(), Some("caddy:2-alpine"));
    assert_eq!(restored.default_cwd.as_deref(), Some("/srv"));

    let arch_mismatch = provider
        .create_sandbox(CreateSandboxRequest {
            snapshot_id: Some(snapshot.id),
            architecture: Some(SandboxArchitecture::Arm64),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(
        arch_mismatch,
        Err(SandboxError::InvalidRequest { .. })
    ));

    let default_x86 = provider
        .create_sandbox(CreateSandboxRequest {
            architecture: Some(SandboxArchitecture::X86_64),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(
        default_x86,
        Err(SandboxError::Unsupported { operation }) if operation == "architecture"
    ));

    let conflicting_snapshot = provider
        .create_sandbox(CreateSandboxRequest {
            image: Some("alpine:3.21".to_string()),
            snapshot_id: Some(snapshot.id),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(
        conflicting_snapshot,
        Err(SandboxError::InvalidRequest { .. })
    ));

    let conflicting_runtime = provider
        .create_sandbox(CreateSandboxRequest {
            image: Some("alpine:3.21".to_string()),
            runtime: Some("node24".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(
        conflicting_runtime,
        Err(SandboxError::InvalidRequest { .. })
    ));
}

#[tokio::test]
async fn create_with_image_without_resolver_returns_unsupported() {
    let (provider, _fakes) = test_provider();
    let result = provider
        .create_sandbox(CreateSandboxRequest {
            image: Some("alpine:3.21".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(
        result,
        Err(SandboxError::Unsupported { operation }) if operation == "image"
    ));
}

#[tokio::test]
async fn create_default_uses_configured_base_image_architecture() {
    let config = RuntimeConfig {
        supported_architectures: vec![SandboxArchitecture::X86_64],
        base_image_architecture: SandboxArchitecture::X86_64,
        ..RuntimeConfig::default()
    };
    let components = RuntimeComponents {
        disk: Arc::new(FakeDisk::default()),
        network: Arc::new(FakeNetwork::default()),
        process: Arc::new(FakeProcess::default()),
        agent: Arc::new(InMemoryAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy: Arc::new(FakePortProxy::default()),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(config, components);
    assert!(matches!(
        provider
            .create_sandbox(CreateSandboxRequest::default())
            .await,
        Ok(s) if s.architecture == SandboxArchitecture::X86_64
    ));
}

#[tokio::test]
async fn legacy_snapshot_without_recorded_architecture_rejects_mismatched_arch_request() {
    let config = RuntimeConfig {
        supported_architectures: vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64],
        base_image_architecture: SandboxArchitecture::Arm64,
        ..RuntimeConfig::default()
    };
    let components = RuntimeComponents {
        disk: Arc::new(FakeDisk::default()),
        network: Arc::new(FakeNetwork::default()),
        process: Arc::new(FakeProcess::default()),
        agent: Arc::new(InMemoryAgent::default()),
        routes: Arc::new(FakeRoutes::default()),
        proxy: Arc::new(FakePortProxy::default()),
        clock: Arc::new(FixedClock { now: 1_000 }),
        images: None,
    };
    let provider = ManagedSandboxProvider::with_components(config, components);
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let mut legacy_snapshot = provider
        .create_snapshot(sandbox.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    legacy_snapshot.architecture = None;
    provider
        .lock_state()
        .unwrap()
        .snapshots
        .insert(legacy_snapshot.id, legacy_snapshot.clone());

    let mismatch = provider
        .create_sandbox(CreateSandboxRequest {
            snapshot_id: Some(legacy_snapshot.id),
            architecture: Some(SandboxArchitecture::X86_64),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(matches!(mismatch, Err(SandboxError::InvalidRequest { .. })));

    let restored = provider
        .create_sandbox(CreateSandboxRequest {
            snapshot_id: Some(legacy_snapshot.id),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(restored.architecture, SandboxArchitecture::Arm64);
}

#[derive(Default)]
struct SaveRestoreFakeProcess {
    starts: Mutex<Vec<ProcessSpec>>,
    stops: Mutex<Vec<SandboxId>>,
    saves: Mutex<Vec<SandboxId>>,
    validate_calls: Mutex<usize>,
    discards: Mutex<usize>,
    fail_validate: Mutex<Option<SandboxError>>,
}

impl ProcessSpawner for SaveRestoreFakeProcess {
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        self.starts.lock().unwrap().push(spec.clone());
        let disk_img = spec.disk_path.join(crate::runtime::disk::DISK_IMAGE_FILE);
        if !disk_img.exists() {
            std::fs::write(&disk_img, b"fake-ext4").unwrap();
        }
        Ok(ProcessHandle::from_static(
            spec.sandbox_id,
            format!("fake-sr:{}", spec.sandbox_id),
            Some(999_999),
            None,
        ))
    }

    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()> {
        self.stops.lock().unwrap().push(handle.sandbox_id());
        Ok(())
    }

    fn has_saved_state(&self, sandbox_dir: &std::path::Path) -> bool {
        sandbox_dir.join("vm-state.json").is_file()
    }

    fn validate_restore(&self, _sandbox_dir: &std::path::Path) -> SandboxResult<()> {
        *self.validate_calls.lock().unwrap() += 1;
        if let Some(err) = self.fail_validate.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(())
    }

    fn pause_and_save_and_stop(
        &self,
        handle: &ProcessHandle,
        sandbox_dir: &std::path::Path,
    ) -> SandboxResult<std::path::PathBuf> {
        self.saves.lock().unwrap().push(handle.sandbox_id());
        let manifest = sandbox_dir.join("vm-state.json");
        std::fs::write(&manifest, b"{\"version\":1}").unwrap();
        Ok(manifest)
    }

    fn discard_saved_state(&self, sandbox_dir: &std::path::Path) -> SandboxResult<()> {
        *self.discards.lock().unwrap() += 1;
        let _ = std::fs::remove_file(sandbox_dir.join("vm-state.json"));
        Ok(())
    }
}

struct ClockRecordingAgent {
    inner: InMemoryAgent,
    set_clock_calls: Mutex<Vec<(SandboxId, i64, u32)>>,
}

impl Default for ClockRecordingAgent {
    fn default() -> Self {
        Self {
            inner: InMemoryAgent::default(),
            set_clock_calls: Mutex::new(Vec::new()),
        }
    }
}

impl SandboxAgent for ClockRecordingAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.register(sandbox_id)
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.unregister(sandbox_id)
    }

    fn detach_transport(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.detach_transport(sandbox_id)
    }

    fn export_commands(&self, sandbox_id: SandboxId) -> SandboxResult<Vec<CommandInfo>> {
        self.inner.export_commands(sandbox_id)
    }

    fn import_commands(
        &self,
        sandbox_id: SandboxId,
        commands: Vec<CommandInfo>,
    ) -> SandboxResult<()> {
        self.inner.import_commands(sandbox_id, commands)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.inner.create_command(sandbox_id, request, now_unix_ms)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.inner
            .get_command(sandbox_id, command_id, wait, now_unix_ms)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.inner
            .cancel_command(sandbox_id, command_id, now_unix_ms)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<CommandInfo> {
        self.inner
            .signal_command(sandbox_id, command_id, signal, now_unix_ms)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> crate::runtime::agent::AgentResult<WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> crate::runtime::agent::AgentResult<ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> crate::runtime::agent::AgentResult<SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request, now_unix_ms)
    }

    fn sync_filesystem(&self, sandbox_id: SandboxId) -> crate::runtime::agent::AgentResult<()> {
        self.inner.sync_filesystem(sandbox_id)
    }

    fn set_clock(
        &self,
        sandbox_id: SandboxId,
        unix_seconds: i64,
        subsec_nanos: u32,
    ) -> crate::runtime::agent::AgentResult<()> {
        self.set_clock_calls
            .lock()
            .unwrap()
            .push((sandbox_id, unix_seconds, subsec_nanos));
        self.inner.set_clock(sandbox_id, unix_seconds, subsec_nanos)
    }

    fn probe_health(&self, sandbox_id: SandboxId) -> crate::runtime::agent::AgentHealth {
        self.inner.probe_health(sandbox_id)
    }
}

#[tokio::test]
async fn process_persistence_feature_and_create_validation() {
    let mut disabled_config = disk_root_config();
    disabled_config.process_persistence = false;
    let disabled = disk_backed_parts(
        disabled_config,
        Arc::new(SaveRestoreFakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        Arc::new(ClockRecordingAgent::default()),
    );
    let caps = disabled.capabilities().await.unwrap();
    assert!(!caps.features.contains(&SandboxFeature::ProcessPersistence));

    let unsupported = disabled
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        unsupported,
        SandboxError::Unsupported { ref operation } if operation == "persistent_processes"
    ));

    let mut enabled_config = disk_root_config();
    enabled_config.process_persistence = true;
    let enabled = disk_backed_parts(
        enabled_config,
        Arc::new(SaveRestoreFakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        Arc::new(ClockRecordingAgent::default()),
    );
    let caps = enabled.capabilities().await.unwrap();
    assert!(caps.features.contains(&SandboxFeature::ProcessPersistence));

    let invalid = enabled
        .create_sandbox(CreateSandboxRequest {
            persistent: false,
            persist_processes: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(invalid, SandboxError::InvalidRequest { .. }));
}

#[tokio::test]
async fn process_persistence_stop_resume_syncs_clock_preserves_ca_and_cleans_up_on_delete() {
    let mut config = disk_root_config();
    config.process_persistence = true;
    let process = Arc::new(SaveRestoreFakeProcess::default());
    let agent = Arc::new(ClockRecordingAgent::default());
    let provider = disk_backed_parts(
        config.clone(),
        Arc::clone(&process) as Arc<dyn ProcessSpawner>,
        Arc::new(FakeNetwork::default()),
        Arc::clone(&agent) as Arc<dyn SandboxAgent>,
    );

    let created = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("proc-persist".to_string()),
            persistent: true,
            persist_processes: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    assert!(created.persistent);
    assert!(created.persist_processes);

    let sandbox_dir = config.root_dir.join(created.id.to_string());
    let ca_path = crate::runtime::egress_ca_keypair_path(created.id, &sandbox_dir).unwrap();
    std::fs::create_dir_all(ca_path.parent().unwrap()).unwrap();
    std::fs::write(&ca_path, b"fake-ca-keypair").unwrap();

    // First stop checkpoints live state and retains egress CA keypair.
    let stopped = provider.stop_sandbox(created.id).await.unwrap();
    assert_eq!(stopped.status, SandboxStatus::Stopped);
    assert_eq!(process.saves.lock().unwrap().as_slice(), &[created.id]);
    assert!(process.stops.lock().unwrap().is_empty());
    assert!(sandbox_dir.join("vm-state.json").is_file());
    assert!(ca_path.is_file());

    // Resume validates checkpoint, restores via RestoreFromState, syncs guest clock, and discards consumed state.
    let resumed = provider.resume_sandbox(created.id).await.unwrap();
    assert_eq!(resumed.status, SandboxStatus::Running);
    assert_eq!(*process.validate_calls.lock().unwrap(), 1);
    assert_eq!(*process.discards.lock().unwrap(), 1);
    assert!(!sandbox_dir.join("vm-state.json").exists());
    assert!(ca_path.is_file());
    {
        let starts = process.starts.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[0].disk_boot_mode, DiskBootMode::CloneFromBase);
        assert!(starts[0].persist_processes);
        assert_eq!(starts[1].disk_boot_mode, DiskBootMode::RestoreFromState);
        assert!(starts[1].persist_processes);
    }
    assert_eq!(
        agent.set_clock_calls.lock().unwrap().as_slice(),
        &[(created.id, 1, 0)]
    );

    // Second stop/resume cycle works cleanly.
    provider.stop_sandbox(created.id).await.unwrap();
    assert_eq!(process.saves.lock().unwrap().len(), 2);
    provider.resume_sandbox(created.id).await.unwrap();
    assert_eq!(*process.discards.lock().unwrap(), 2);
    assert_eq!(agent.set_clock_calls.lock().unwrap().len(), 2);

    // Delete cleans up both sandbox disk directory and egress CA keypair.
    provider.delete_sandbox(created.id).await.unwrap();
    assert!(!sandbox_dir.exists());
    assert!(!ca_path.exists());
}

#[tokio::test]
async fn process_persistence_resume_fails_closed_without_discarding_saved_state() {
    let mut config = disk_root_config();
    config.process_persistence = true;
    let process = Arc::new(SaveRestoreFakeProcess::default());
    let provider = disk_backed_parts(
        config.clone(),
        Arc::clone(&process) as Arc<dyn ProcessSpawner>,
        Arc::new(FakeNetwork::default()),
        Arc::new(ClockRecordingAgent::default()),
    );

    let created = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    provider.stop_sandbox(created.id).await.unwrap();
    let manifest_path = config
        .root_dir
        .join(created.id.to_string())
        .join("vm-state.json");
    assert!(manifest_path.is_file());

    // Validation error fails closed without mutating status or discarding saved state.
    *process.fail_validate.lock().unwrap() = Some(SandboxError::provider("kernel hash mismatch"));
    let err = provider.resume_sandbox(created.id).await.unwrap_err();
    assert!(err.to_string().contains("kernel hash mismatch"));
    assert_eq!(
        provider.get_sandbox(created.id).await.unwrap().status,
        SandboxStatus::Stopped
    );
    assert!(manifest_path.is_file());
    *process.fail_validate.lock().unwrap() = None;

    // Reopen on a host without process_persistence: resume fails closed with Unsupported, preserving state.
    drop(provider);
    let mut unsupported_config = config.clone();
    unsupported_config.process_persistence = false;
    let reopened = disk_backed_parts(
        unsupported_config,
        Arc::new(SaveRestoreFakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        Arc::new(ClockRecordingAgent::default()),
    );
    reopened.recover_persisted().unwrap();
    let err = reopened.resume_sandbox(created.id).await.unwrap_err();
    assert!(matches!(
        err,
        SandboxError::Unsupported { ref operation } if operation == "persistent_processes"
    ));
    assert_eq!(
        reopened.get_sandbox(created.id).await.unwrap().status,
        SandboxStatus::Stopped
    );
    assert!(manifest_path.is_file());
}

#[tokio::test]
async fn process_persistence_preserves_command_metadata_across_stop_and_restart() {
    let mut config = disk_root_config();
    config.process_persistence = true;
    let process = Arc::new(SaveRestoreFakeProcess::default());
    let provider = disk_backed_parts(
        config.clone(),
        Arc::clone(&process) as Arc<dyn ProcessSpawner>,
        Arc::new(FakeNetwork::default()),
        Arc::new(ClockRecordingAgent::default()),
    );

    let created = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let cmd = provider
        .create_command(
            created.id,
            CreateCommandRequest {
                argv: vec!["node".to_string(), "server.js".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();

    // Stop saves checkpoint + commands.json without deleting command metadata.
    provider.stop_sandbox(created.id).await.unwrap();
    let commands_file = config
        .root_dir
        .join(created.id.to_string())
        .join("commands.json");
    assert!(commands_file.is_file());

    // Simulate a full daemon restart with a brand new agent instance.
    drop(provider);
    let restarted = disk_backed_parts(
        config.clone(),
        Arc::new(SaveRestoreFakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        Arc::new(ClockRecordingAgent::default()),
    );
    restarted.recover_persisted().unwrap();
    restarted.resume_sandbox(created.id).await.unwrap();

    // Persisted commands.json is cleaned up after successful resume, while the
    // surviving command ID remains queryable with its original argv.
    assert!(!commands_file.exists());
    let fetched = restarted
        .get_command(created.id, cmd.id, CommandWait::default())
        .await
        .unwrap();
    assert_eq!(fetched.id, cmd.id);
    assert_eq!(
        fetched.argv,
        vec!["node".to_string(), "server.js".to_string()]
    );
}

#[test]
fn validate_persisted_egress_ca_file_accepts_valid_and_rejects_expired() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let dir = disk_root_config().root_dir;
    std::fs::create_dir_all(&dir).unwrap();
    let valid_path = dir.join("valid.pem");
    let expired_path = dir.join("expired.pem");
    let future_path = dir.join("future.pem");
    let no_key_path = dir.join("no-key.pem");

    let mut valid_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    valid_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let key = rcgen::KeyPair::generate().unwrap();
    let valid_cert = valid_params.self_signed(&key).unwrap();
    std::fs::write(
        &valid_path,
        format!("{}\n{}", valid_cert.pem(), key.serialize_pem()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let perm_err = crate::runtime::validate_persisted_egress_ca_file(&valid_path).unwrap_err();
        assert!(perm_err.to_string().contains("0600"), "{perm_err}");
        std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    crate::runtime::validate_persisted_egress_ca_file(&valid_path)
        .expect("fresh CA cert should validate");

    // Missing PRIVATE KEY block must fail.
    std::fs::write(&no_key_path, valid_cert.pem()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&no_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let key_err = crate::runtime::validate_persisted_egress_ca_file(&no_key_path).unwrap_err();
    assert!(key_err.to_string().contains("PRIVATE KEY"), "{key_err}");

    // Not-yet-valid CA cert must fail.
    let mut future_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    future_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
    future_params.not_after = rcgen::date_time_ymd(2099, 1, 15);
    let future_cert = future_params.self_signed(&key).unwrap();
    std::fs::write(
        &future_path,
        format!("{}\n{}", future_cert.pem(), key.serialize_pem()),
    )
    .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&future_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let future_err = crate::runtime::validate_persisted_egress_ca_file(&future_path).unwrap_err();
    assert!(
        future_err.to_string().contains("not yet valid"),
        "{future_err}"
    );

    let mut expired_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    expired_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    expired_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired_params.not_after = rcgen::date_time_ymd(2020, 1, 15);
    let expired_cert = expired_params.self_signed(&key).unwrap();
    std::fs::write(
        &expired_path,
        format!("{}\n{}", expired_cert.pem(), key.serialize_pem()),
    )
    .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&expired_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = crate::runtime::validate_persisted_egress_ca_file(&expired_path).unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
}

#[tokio::test]
async fn managed_fork_stages_disk_atomically_defaults_deny_all_and_cleans_staging_orphans() {
    let config = disk_root_config();
    let root = config.root_dir.clone();
    std::fs::create_dir_all(&root).unwrap();
    let base_img = root.join("base.ext4");
    std::fs::write(&base_img, b"base-disk-bytes").unwrap();
    let config = RuntimeConfig {
        base_image_path: base_img,
        ..config
    };

    // Seed a stale `.fork-staging-*` dir and orphaned CA keypair to verify startup sweep.
    let stale_staging = root.join(".fork-staging-stale");
    std::fs::create_dir_all(&stale_staging).unwrap();
    std::fs::write(stale_staging.join("disk.img"), b"partial").unwrap();
    let ca_dir = root.join("egress-ca-keypairs");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let orphan_ca = ca_dir.join(format!("{}.pem", SandboxId::new()));
    std::fs::write(&orphan_ca, b"orphan-ca").unwrap();

    let process = Arc::new(FakeProcess::default());
    let network = Arc::new(FakeNetwork::default());
    let provider = disk_backed_parts(
        config.clone(),
        process,
        network,
        Arc::new(ClockRecordingAgent::default()),
    );
    provider.recover_persisted().unwrap();
    assert!(
        !stale_staging.exists(),
        "startup sweep must remove stale .fork-staging-* directories"
    );
    assert!(
        !orphan_ca.exists(),
        "startup sweep must remove orphaned egress-ca-keypairs/*.pem files"
    );

    let source = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("managed-src".to_string()),
            persistent: true,
            labels: [("env".to_string(), "prod".to_string())].into(),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let source_disk = root.join(source.id.to_string()).join("disk.img");
    std::fs::write(&source_disk, b"mutated-source-disk").unwrap();

    let forked = provider
        .fork_sandbox(
            source.id,
            crate::ForkSandboxRequest {
                name: Some("managed-fork".to_string()),
                ..crate::ForkSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(forked.name.as_deref(), Some("managed-fork"));
    assert_eq!(forked.status, SandboxStatus::Running);
    assert!(forked.persistent);
    assert_eq!(forked.labels.get("env").map(String::as_str), Some("prod"));
    assert_eq!(
        forked.network_policy.as_ref().map(|p| p.mode),
        Some(crate::RedactedNetworkPolicyMode::DenyAll)
    );
    let fork_disk = root.join(forked.id.to_string()).join("disk.img");
    assert_eq!(std::fs::read(&fork_disk).unwrap(), b"mutated-source-disk");

    // Mutating the fork disk leaves the source disk untouched.
    std::fs::write(&fork_disk, b"fork-only-write").unwrap();
    assert_eq!(std::fs::read(&source_disk).unwrap(), b"mutated-source-disk");

    // Clean up test root.
    let _ = provider.delete_sandbox(forked.id).await;
    let _ = provider.delete_sandbox(source.id).await;
    let _ = std::fs::remove_dir_all(&root);
}

struct FreezeRecordingAgent {
    inner: InMemoryAgent,
    freeze_calls: std::sync::atomic::AtomicUsize,
    thaw_calls: std::sync::atomic::AtomicUsize,
    still_frozen_on_thaw: std::sync::atomic::AtomicBool,
}

impl FreezeRecordingAgent {
    fn new(still_frozen_on_thaw: bool) -> Self {
        Self {
            inner: InMemoryAgent::default(),
            freeze_calls: std::sync::atomic::AtomicUsize::new(0),
            thaw_calls: std::sync::atomic::AtomicUsize::new(0),
            still_frozen_on_thaw: std::sync::atomic::AtomicBool::new(still_frozen_on_thaw),
        }
    }
}

impl SandboxAgent for FreezeRecordingAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.register(sandbox_id)
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.unregister(sandbox_id)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner.create_command(sandbox_id, request, now_unix_ms)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .get_command(sandbox_id, command_id, wait, now_unix_ms)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .cancel_command(sandbox_id, command_id, now_unix_ms)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request, now_unix_ms)
    }

    fn freeze_filesystem(&self, _sandbox_id: SandboxId, _timeout_ms: u64) -> AgentResult<()> {
        self.freeze_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn thaw_filesystem(&self, _sandbox_id: SandboxId) -> AgentResult<bool> {
        self.thaw_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.still_frozen_on_thaw.load(Ordering::SeqCst))
    }

    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        self.inner.probe_health(sandbox_id)
    }
}

#[tokio::test]
async fn fork_and_snapshot_freeze_thaw_and_fail_closed_when_watchdog_expires() {
    let config = disk_root_config();
    let root = config.root_dir.clone();
    std::fs::create_dir_all(&root).unwrap();
    let base_img = root.join("base.ext4");
    std::fs::write(&base_img, b"base-disk-bytes").unwrap();
    let config = RuntimeConfig {
        base_image_path: base_img,
        ..config
    };

    let agent = Arc::new(FreezeRecordingAgent::new(true));
    let provider = disk_backed_parts(
        config,
        Arc::new(FakeProcess::default()),
        Arc::new(FakeNetwork::default()),
        agent.clone(),
    );
    provider.recover_persisted().unwrap();

    let source = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("freeze-src".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    std::fs::write(
        root.join(source.id.to_string()).join("disk.img"),
        b"source-disk-bytes",
    )
    .unwrap();

    // 1. Healthy freeze -> clone -> thaw (still_frozen = true) succeeds for both fork and snapshot.
    let forked = provider
        .fork_sandbox(
            source.id,
            crate::ForkSandboxRequest {
                name: Some("freeze-fork-ok".to_string()),
                ..crate::ForkSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(agent.freeze_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.thaw_calls.load(Ordering::SeqCst), 1);
    let snap = provider
        .create_snapshot(source.id, CreateSnapshotRequest::default())
        .await
        .unwrap();
    assert_eq!(agent.freeze_calls.load(Ordering::SeqCst), 2);
    assert_eq!(agent.thaw_calls.load(Ordering::SeqCst), 2);

    // 2. When watchdog expires before clone completes (still_frozen = false), both fork and
    //    snapshot fail closed and clean up their staged/committed disk artifacts.
    agent.still_frozen_on_thaw.store(false, Ordering::SeqCst);
    let fork_err = provider
        .fork_sandbox(
            source.id,
            crate::ForkSandboxRequest {
                name: Some("freeze-fork-expired".to_string()),
                ..crate::ForkSandboxRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert!(fork_err.to_string().contains("auto-thawed"), "{fork_err}");
    assert!(
        provider
            .resolve_sandbox_id("freeze-fork-expired")
            .await
            .is_err(),
        "failed fork must not remain registered"
    );

    let snap_err = provider
        .create_snapshot(source.id, CreateSnapshotRequest::default())
        .await
        .unwrap_err();
    assert!(snap_err.to_string().contains("auto-thawed"), "{snap_err}");

    let _ = provider.delete_snapshot(snap.id).await;
    let _ = provider.delete_sandbox(forked.id).await;
    let _ = provider.delete_sandbox(source.id).await;
    let _ = std::fs::remove_dir_all(&root);
}

struct MountRecordingAgent {
    inner: InMemoryAgent,
    mounted: Mutex<Vec<(SandboxId, String, String, bool)>>,
}

impl MountRecordingAgent {
    fn new() -> Self {
        Self {
            inner: InMemoryAgent::default(),
            mounted: Mutex::new(Vec::new()),
        }
    }
}

impl SandboxAgent for MountRecordingAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.register(sandbox_id)
    }
    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.unregister(sandbox_id)
    }
    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner.create_command(sandbox_id, request, now_unix_ms)
    }
    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .get_command(sandbox_id, command_id, wait, now_unix_ms)
    }
    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .cancel_command(sandbox_id, command_id, now_unix_ms)
    }
    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }
    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }
    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request, now_unix_ms)
    }
    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        self.inner.probe_health(sandbox_id)
    }
    fn mount_share(
        &self,
        sandbox_id: SandboxId,
        tag: String,
        guest_path: String,
        read_only: bool,
    ) -> AgentResult<()> {
        self.mounted
            .lock()
            .unwrap()
            .push((sandbox_id, tag, guest_path, read_only));
        Ok(())
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn host_mounts_enforce_feature_flag_assign_tags_and_reattach_on_resume() {
    let tmp = tempfile::tempdir().unwrap();
    let host_dir = tmp.path().join("shared");
    std::fs::create_dir_all(&host_dir).unwrap();
    let canonical_host = std::fs::canonicalize(&host_dir).unwrap();

    // 1. Provider without supports_host_mounts fails fast with actionable `--copy` guidance.
    let unsupported_provider = ManagedSandboxProvider::with_components(
        RuntimeConfig {
            supports_host_mounts: false,
            ..RuntimeConfig::default()
        },
        RuntimeComponents {
            disk: Arc::new(FakeDisk::default()),
            network: Arc::new(FakeNetwork::default()),
            process: Arc::new(FakeProcess::default()),
            agent: Arc::new(InMemoryAgent::default()),
            routes: Arc::new(FakeRoutes::default()),
            proxy: Arc::new(FakePortProxy::default()),
            clock: Arc::new(FixedClock { now: 1000 }),
            images: None,
        },
    );
    assert!(!unsupported_provider
        .capabilities()
        .await
        .unwrap()
        .features
        .contains(&SandboxFeature::HostMounts));
    let unsupported_err = unsupported_provider
        .create_sandbox(CreateSandboxRequest {
            local_mounts: vec![crate::HostMountSpec {
                host_path: host_dir.display().to_string(),
                guest_path: "/mnt/shared".to_string(),
                read_only: true,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(unsupported_err.code(), crate::SandboxErrorCode::Unsupported);
    assert!(
        unsupported_err.to_string().contains("--copy"),
        "{unsupported_err}"
    );

    // 2. Provider with supports_host_mounts + process_persistence rejects combining both.
    let config = disk_root_config();
    let root = config.root_dir.clone();
    std::fs::create_dir_all(&root).unwrap();
    let base_img = root.join("base.ext4");
    std::fs::write(&base_img, b"base-disk-bytes").unwrap();
    let config = RuntimeConfig {
        base_image_path: base_img,
        supports_host_mounts: true,
        process_persistence: true,
        ..config
    };
    let process = Arc::new(SaveRestoreFakeProcess::default());
    let agent = Arc::new(MountRecordingAgent::new());
    let provider = disk_backed_parts(
        config,
        process.clone(),
        Arc::new(FakeNetwork::default()),
        agent.clone(),
    );
    assert!(provider
        .capabilities()
        .await
        .unwrap()
        .features
        .contains(&SandboxFeature::HostMounts));

    let proc_err = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: true,
            local_mounts: vec![crate::HostMountSpec {
                host_path: host_dir.display().to_string(),
                guest_path: "/mnt/shared".to_string(),
                read_only: true,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(proc_err.code(), crate::SandboxErrorCode::Unsupported);
    assert!(
        proc_err
            .to_string()
            .contains("persistent_processes_with_mounts"),
        "{proc_err}"
    );

    // 3. Disk-persistent sandbox mounts share on create and re-attaches it on stop + resume.
    let created = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("mounted-persistent".to_string()),
            persistent: true,
            local_mounts: vec![crate::HostMountSpec {
                host_path: host_dir.display().to_string(),
                guest_path: "/mnt/shared".to_string(),
                read_only: false,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    {
        let starts = process.starts.lock().unwrap();
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].mounts.len(), 1);
        assert_eq!(starts[0].mounts[0].tag, "mount-0");
        assert_eq!(starts[0].mounts[0].host_path, canonical_host);
        assert_eq!(starts[0].mounts[0].guest_path, "/mnt/shared");
        assert!(!starts[0].mounts[0].read_only);
    }
    {
        let mounted = agent.mounted.lock().unwrap();
        assert_eq!(mounted.len(), 1);
        assert_eq!(
            mounted[0],
            (
                created.id,
                "mount-0".to_string(),
                "/mnt/shared".to_string(),
                false
            )
        );
    }

    provider.stop_sandbox(created.id).await.unwrap();
    provider.resume_sandbox(created.id).await.unwrap();
    {
        let starts = process.starts.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[1].mounts.len(), 1);
        assert_eq!(starts[1].mounts[0].tag, "mount-0");
    }
    assert_eq!(agent.mounted.lock().unwrap().len(), 2);

    let _ = provider.delete_sandbox(created.id).await;

    // 4. Reject mounting the provider's own runtime root directory (or a subdirectory of it).
    let runtime_mount_err = provider
        .create_sandbox(CreateSandboxRequest {
            local_mounts: vec![crate::HostMountSpec {
                host_path: root.display().to_string(),
                guest_path: "/mnt/runtime".to_string(),
                read_only: false,
            }],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        runtime_mount_err.code(),
        crate::SandboxErrorCode::InvalidRequest
    );
    assert!(
        runtime_mount_err
            .to_string()
            .contains("protected guest-sandbox runtime directory"),
        "{runtime_mount_err}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

struct PtyEnvRecordingAgent {
    inner: InMemoryAgent,
    pty_envs: Mutex<Vec<BTreeMap<String, String>>>,
}

impl PtyEnvRecordingAgent {
    fn new() -> Self {
        Self {
            inner: InMemoryAgent::default(),
            pty_envs: Mutex::new(Vec::new()),
        }
    }
}

impl SandboxAgent for PtyEnvRecordingAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.register(sandbox_id)
    }
    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.unregister(sandbox_id)
    }
    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner.create_command(sandbox_id, request, now_unix_ms)
    }
    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .get_command(sandbox_id, command_id, wait, now_unix_ms)
    }
    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .cancel_command(sandbox_id, command_id, now_unix_ms)
    }
    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }
    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }
    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request, now_unix_ms)
    }
    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        self.inner.probe_health(sandbox_id)
    }
    fn prepare_pty_session(
        &self,
        _sandbox_id: SandboxId,
        request: crate::StartPtyRequest,
    ) -> SandboxResult<(crate::runtime::AgentSocketHandle, crate::StartPtyRequest)> {
        self.pty_envs.lock().unwrap().push(request.env);
        Err(SandboxError::unsupported("recorded_pty_env"))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn default_env_persists_across_restart_merges_into_commands_and_pty_and_forks() {
    let config = disk_root_config();
    let root = config.root_dir.clone();
    std::fs::create_dir_all(&root).unwrap();
    let base_image = root.join("base.ext4");
    std::fs::write(&base_image, b"base-disk-bytes").unwrap();
    let config = RuntimeConfig {
        base_image_path: base_image,
        ..config
    };

    let make_provider = |agent: Arc<PtyEnvRecordingAgent>| {
        disk_backed_parts(
            config.clone(),
            Arc::new(FakeProcess::default()),
            Arc::new(FakeNetwork::default()),
            agent,
        )
    };

    let agent1 = Arc::new(PtyEnvRecordingAgent::new());
    let provider1 = make_provider(Arc::clone(&agent1));

    // Invalid env is rejected before reservation.
    let bad = provider1
        .create_sandbox(CreateSandboxRequest {
            env: BTreeMap::from([("BAD=KEY".to_string(), "1".to_string())]),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code(), crate::SandboxErrorCode::InvalidRequest);

    let created = provider1
        .create_sandbox(CreateSandboxRequest {
            name: Some("env-box".to_string()),
            persistent: true,
            env: BTreeMap::from([
                ("BASE_ONLY".to_string(), "from-create".to_string()),
                ("SHARED".to_string(), "create-value".to_string()),
            ]),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();

    // Command inherits create.env and per-command env overrides it.
    let cmd = provider1
        .create_command(
            created.id,
            CreateCommandRequest {
                argv: vec!["env".to_string()],
                env: BTreeMap::from([
                    ("SHARED".to_string(), "cmd-override".to_string()),
                    ("CMD_ONLY".to_string(), "from-cmd".to_string()),
                ]),
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();
    let recorded = agent1
        .inner
        .recorded_command_env(created.id, cmd.id)
        .unwrap();
    assert_eq!(
        recorded.get("BASE_ONLY").map(String::as_str),
        Some("from-create")
    );
    assert_eq!(
        recorded.get("SHARED").map(String::as_str),
        Some("cmd-override")
    );
    assert_eq!(
        recorded.get("CMD_ONLY").map(String::as_str),
        Some("from-cmd")
    );

    // PTY also inherits create.env underneath explicit PTY env.
    let Err(pty_err) = provider1
        .open_pty_stream(
            created.id,
            crate::StartPtyRequest {
                cmd: None,
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::from([("SHARED".to_string(), "pty-override".to_string())]),
                cols: 80,
                rows: 24,
                term: None,
            },
        )
        .await
    else {
        panic!("expected recorded_pty_env error");
    };
    assert!(pty_err.to_string().contains("recorded_pty_env"));
    let pty_env = agent1.pty_envs.lock().unwrap().pop().unwrap();
    assert_eq!(
        pty_env.get("BASE_ONLY").map(String::as_str),
        Some("from-create")
    );
    assert_eq!(
        pty_env.get("SHARED").map(String::as_str),
        Some("pty-override")
    );

    // Fork inherits source default_env and overlays fork.env.
    let source_disk = root.join(created.id.to_string()).join("disk.img");
    std::fs::write(&source_disk, b"source-disk-bytes").unwrap();
    let forked = provider1
        .fork_sandbox(
            created.id,
            crate::ForkSandboxRequest {
                name: Some("env-fork".to_string()),
                env: BTreeMap::from([
                    ("SHARED".to_string(), "fork-override".to_string()),
                    ("FORK_ONLY".to_string(), "from-fork".to_string()),
                ]),
                ..crate::ForkSandboxRequest::default()
            },
        )
        .await
        .unwrap();
    let fork_cmd = provider1
        .create_command(
            forked.id,
            CreateCommandRequest {
                argv: vec!["env".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();
    let fork_env = agent1
        .inner
        .recorded_command_env(forked.id, fork_cmd.id)
        .unwrap();
    assert_eq!(
        fork_env.get("BASE_ONLY").map(String::as_str),
        Some("from-create")
    );
    assert_eq!(
        fork_env.get("SHARED").map(String::as_str),
        Some("fork-override")
    );
    assert_eq!(
        fork_env.get("FORK_ONLY").map(String::as_str),
        Some("from-fork")
    );

    // Stop, simulate daemon restart via recover_persisted, and resume: default_env survives on disk.
    provider1.stop_sandbox(created.id).await.unwrap();
    provider1.delete_sandbox(forked.id).await.unwrap();
    drop(provider1);

    let agent2 = Arc::new(PtyEnvRecordingAgent::new());
    let provider2 = make_provider(Arc::clone(&agent2));
    provider2.recover_persisted().unwrap();
    provider2.resume_sandbox(created.id).await.unwrap();

    let after_resume = provider2
        .create_command(
            created.id,
            CreateCommandRequest {
                argv: vec!["env".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();
    let resumed_env = agent2
        .inner
        .recorded_command_env(created.id, after_resume.id)
        .unwrap();
    assert_eq!(
        resumed_env.get("BASE_ONLY").map(String::as_str),
        Some("from-create")
    );
    assert_eq!(
        resumed_env.get("SHARED").map(String::as_str),
        Some("create-value")
    );

    let _ = provider2.delete_sandbox(created.id).await;
    let _ = std::fs::remove_dir_all(&root);
}
