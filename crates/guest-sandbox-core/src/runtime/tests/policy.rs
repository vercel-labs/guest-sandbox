use super::*;

async fn stopped_with_policy_on_disk(
    policy: SetNetworkPolicyRequest,
) -> (RuntimeConfig, SandboxId) {
    let root = std::env::temp_dir().join(format!("runtime-policy-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let first = disk_backed_with_network(
        config.clone(),
        Arc::new(FakeProcess::default()),
        Arc::new(FakeNetwork::default()),
    );
    let created = first.create_sandbox(persistent_request()).await.unwrap();
    std::fs::write(
        root.join(created.id.to_string())
            .join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    first.set_network_policy(created.id, policy).await.unwrap();
    first.stop_sandbox(created.id).await.unwrap();
    (config, created.id)
}

#[tokio::test]
async fn deny_all_and_allow_list_policies_are_reapplied_after_reopen() {
    for policy in [
        policy(NetworkPolicyMode::DenyAll, &[]),
        policy(NetworkPolicyMode::AllowList, &["api.example.com"]),
    ] {
        let (config, id) = stopped_with_policy_on_disk(policy.clone()).await;
        let process = Arc::new(FakeProcess::default());
        let network = Arc::new(FakeNetwork::default());
        let reopened = disk_backed_with_network(config, process.clone(), network.clone());
        reopened.recover_persisted().unwrap();

        reopened.resume_sandbox(id).await.unwrap();

        let applied = network.policies();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].0, id);
        assert_eq!(applied[0].1.mode, policy.mode);
        assert_eq!(applied[0].1.allowed_hosts, policy.allowed_hosts);
        assert_eq!(process.started_ids(), vec![id]);
    }
}

fn rewrite_network_policy_as_pr_109(
    config: &RuntimeConfig,
    sandbox_id: SandboxId,
    network_policy: serde_json::Value,
) {
    let path = config
        .root_dir
        .join(sandbox_id.to_string())
        .join("sandbox.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record
        .as_object_mut()
        .unwrap()
        .insert("network_policy".to_string(), network_policy);
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
}

#[tokio::test]
async fn pr_109_request_shaped_network_policy_records_recover_and_resume() {
    let legacy_demands = serde_json::json!({
        "transforms": false,
        "request_matching": false,
        "forwarding": false,
        "subnets": false
    });
    let cases = [
        (
            serde_json::json!({
                "mode": "deny_all",
                "allowed_hosts": [],
                "demands": legacy_demands
            }),
            NetworkPolicyMode::DenyAll,
            Vec::<String>::new(),
        ),
        (
            serde_json::json!({
                "mode": "allow_list",
                "allowed_hosts": ["API.example.com", "api.example.com"],
                "demands": legacy_demands
            }),
            NetworkPolicyMode::AllowList,
            vec!["api.example.com".to_string()],
        ),
    ];

    for (legacy, expected_mode, expected_hosts) in cases {
        let (config, id) =
            stopped_with_policy_on_disk(policy(NetworkPolicyMode::DenyAll, &[])).await;
        rewrite_network_policy_as_pr_109(&config, id, legacy.clone());
        let process = Arc::new(FakeProcess::default());
        let network = Arc::new(FakeNetwork::default());
        let reopened = disk_backed_with_network(config, process.clone(), network.clone());
        reopened.recover_persisted().unwrap();

        assert_eq!(
            status(&reopened, id).await,
            SandboxStatus::Stopped,
            "{legacy} was skipped during recovery"
        );

        reopened.resume_sandbox(id).await.unwrap();

        let applied = network.policies();
        assert_eq!(applied.len(), 1, "{legacy}");
        assert_eq!(applied[0].0, id);
        assert_eq!(applied[0].1.mode, expected_mode, "{legacy}");
        assert_eq!(applied[0].1.allowed_hosts, expected_hosts, "{legacy}");
        assert_eq!(process.started_ids(), vec![id]);
    }
}

#[tokio::test]
async fn failed_policy_restore_prevents_vm_start_on_resume() {
    let (config, id) = stopped_with_policy_on_disk(policy(NetworkPolicyMode::DenyAll, &[])).await;
    let process = Arc::new(FakeProcess::default());
    let network = Arc::new(FakeNetwork::default());
    network.fail_policy();
    let reopened = disk_backed_with_network(config, process.clone(), network);
    reopened.recover_persisted().unwrap();

    assert!(reopened.resume_sandbox(id).await.is_err());
    assert!(process.started_ids().is_empty());
}

#[tokio::test]
async fn failed_policy_save_keeps_disk_policy_and_fails_closed() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.disk.fail_save();

    assert!(provider
        .set_network_policy(created.id, policy(NetworkPolicyMode::DenyAll, &[]))
        .await
        .is_err());

    assert_eq!(
        fakes.disk.sandbox_records.lock().unwrap()[&created.id].network_policy,
        PersistedNetworkPolicy::Unrestricted
    );
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn failed_policy_save_restores_unrestricted_egress_when_no_prior_policy() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.disk.fail_save();

    assert!(provider
        .set_network_policy(created.id, policy(NetworkPolicyMode::DenyAll, &[]))
        .await
        .is_err());

    assert_eq!(
        fakes.network.policies().last(),
        Some(&(created.id, unrestricted_policy()))
    );
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn failed_policy_save_restores_previous_acknowledged_policy() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    let previous = policy(NetworkPolicyMode::AllowList, &["api.example.com"]);
    provider
        .set_network_policy(created.id, previous.clone())
        .await
        .unwrap();
    fakes.disk.fail_save();

    assert!(provider
        .set_network_policy(created.id, policy(NetworkPolicyMode::DenyAll, &[]))
        .await
        .is_err());

    assert_eq!(
        fakes.network.policies().last(),
        Some(&(created.id, previous))
    );
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn failed_policy_rollback_is_reported_and_sandbox_fails_closed() {
    let (provider, fakes) = test_provider();
    let created = provider.create_sandbox(persistent_request()).await.unwrap();
    fakes.disk.fail_save();
    fakes.network.fail_policy_after(1);

    let error = provider
        .set_network_policy(created.id, policy(NetworkPolicyMode::DenyAll, &[]))
        .await
        .unwrap_err();

    assert!(error.to_string().contains("policy rollback also failed"));
    assert_eq!(status(&provider, created.id).await, SandboxStatus::Failed);
}

#[tokio::test]
async fn initial_policy_failure_never_starts_a_vm_and_cleans_its_helper() {
    let (mut provider, fakes) = test_provider();
    provider.config.initial_deny_all = true;
    fakes.network.fail_policy();
    let id = SandboxId::new();
    assert!(provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(id),
            ..CreateSandboxRequest::default()
        })
        .await
        .is_err());
    assert!(fakes.process.started_specs().is_empty());
    assert_eq!(fakes.network.started_ids(), vec![id]);
    assert_eq!(fakes.network.stopped_ids(), vec![id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![id]);
    assert!(matches!(
        provider.get_sandbox(id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[tokio::test]
async fn unhealthy_network_never_starts_a_vm_and_cleans_its_helper() {
    let (provider, fakes) = test_provider();
    fakes.network.fail_health();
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
        SandboxError::Provider { message } if message == "network helper crashed"
    ));
    assert!(fakes.process.started_specs().is_empty());
    assert_eq!(fakes.network.started_ids(), vec![id]);
    assert_eq!(fakes.network.stopped_ids(), vec![id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![id]);
    assert!(matches!(
        provider.get_sandbox(id).await,
        Err(SandboxError::SandboxNotFound { .. })
    ));
}

#[test]
fn revocation_does_not_require_a_live_grant_deadline() {
    let info = SandboxInfo {
        id: SandboxId::new(),
        name: None,
        current_session_id: crate::SessionId::new(),
        current_session_created_at_unix_ms: 1,
        persistent: true,
        persist_processes: false,
        labels: BTreeMap::default(),
        resources: SandboxResources::default(),
        status_updated_at_unix_ms: 1,
        timeout_ms: None,
        snapshot_expiration_ms: None,
        keep_last_snapshots: None,
        status: SandboxStatus::Running,
        architecture: SandboxArchitecture::Arm64,
        image: None,
        default_cwd: None,
        routes: Vec::new(),
        created_at_unix_ms: 1,
        expires_at_unix_ms: Some(10),
        network_policy: None,
    };
    assert_eq!(
        broker_policy_expiry(&info, false, 11, Some(1)).unwrap(),
        None
    );
    assert!(broker_policy_expiry(&info, true, 11, None).is_err());
    assert_eq!(
        broker_policy_expiry(&info, true, 5, None).unwrap(),
        Some(10)
    );
}

#[tokio::test]
async fn broker_lease_respects_caller_runtime_and_workspace_bounds() {
    let (mut provider, fakes) = test_provider();
    let sandbox = provider.create_sandbox(persistent_request()).await.unwrap();
    provider.config.credential_broker = true;
    let make_request = |expiry| {
        let mut request = policy(NetworkPolicyMode::AllowAll, &[]);
        request.expires_at_unix_ms = expiry;
        request
    };
    for (caller, expected) in [
        (Some(2_000), 2_000),
        (None, 2_701_000),
        (Some(u64::MAX), 2_701_000),
    ] {
        let leased = provider
            .lease_policy(sandbox.id, make_request(caller))
            .unwrap();
        assert_eq!(leased.expires_at_unix_ms, Some(expected));
    }
    provider
        .lock_state()
        .unwrap()
        .record_mut(sandbox.id)
        .unwrap()
        .info
        .expires_at_unix_ms = Some(3_000);
    assert_eq!(
        provider
            .lease_policy(sandbox.id, make_request(Some(4_000)))
            .unwrap()
            .expires_at_unix_ms,
        Some(3_000)
    );
    for expiry in [0, 999, 1_000] {
        let error = provider
            .set_network_policy(sandbox.id, make_request(Some(expiry)))
            .await
            .unwrap_err();
        assert!(
            matches!(error, SandboxError::InvalidRequest { message } if message.contains("expiry must be in the future"))
        );
    }
    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
    assert!(fakes.network.policies().is_empty());
    assert!(fakes.network.stopped_ids().is_empty());
}

#[tokio::test]
async fn trust_failure_never_admits_the_guest_and_stops_all_owned_resources() {
    let (mut provider, fakes) = test_provider();
    provider.config.credential_broker = true;
    provider.config.initial_deny_all = true;
    let id = SandboxId::new();
    let result = provider
        .create_sandbox(CreateSandboxRequest {
            id: Some(id),
            timeout_ms: Some(10_000),
            ..CreateSandboxRequest::default()
        })
        .await;
    assert!(result.is_err()); // Fake network supplies no public certificate.
    assert_eq!(fakes.process.started_ids(), vec![id]);
    assert_eq!(fakes.process.stopped_ids(), vec![id]);
    assert_eq!(fakes.network.stopped_ids(), vec![id]);
    assert_eq!(fakes.disk.cleaned_ids(), vec![id]);
    assert!(provider.get_sandbox(id).await.is_err());
}

#[tokio::test]
async fn standalone_restart_reapplies_deny_all_to_a_persistent_workspace() {
    let (mut provider, fakes) = test_provider();
    provider.config.initial_deny_all = true;
    let guest = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    provider
        .set_network_policy(guest.id, policy(NetworkPolicyMode::AllowAll, &[]))
        .await
        .unwrap();
    provider.stop_sandbox(guest.id).await.unwrap();
    provider.resume_sandbox(guest.id).await.unwrap();
    let initial = fakes.network.initial_policies.lock().unwrap();
    assert_eq!(
        initial.last().as_ref().unwrap().as_ref().unwrap().mode,
        NetworkPolicyMode::DenyAll
    );
}

fn sdk_policy(value: &serde_json::Value) -> NetworkPolicy {
    NetworkPolicy::parse_sdk_value(value).expect("sdk policy")
}

fn transform_network_policy() -> NetworkPolicy {
    sdk_policy(&serde_json::json!({
        "mode": "allow-list",
        "allow": {"api.github.com": [{"transform": [{"headers": {"authorization": "Bearer super-secret-token"}}]}]}
    }))
}

fn match_network_policy() -> SetNetworkPolicyRequest {
    SetNetworkPolicyRequest::from_policy(sdk_policy(&serde_json::json!({
        "mode": "allow-list",
        "allow": {"api.github.com": [{"match": {"headers": {"x-tenant": "a"}}}]}
    })))
}

#[test]
fn secret_bearing_forward_and_match_rules_never_persist_as_non_secret() {
    let rules = [
        (
            "forward-path",
            "forward-path-token",
            serde_json::json!({"forwardURL": "https://upstream.example.com/v1/forward-path-token"}),
        ),
        (
            "forward-query",
            "forward-query-token",
            serde_json::json!({"forwardURL": "https://upstream.example.com/?token=forward-query-token"}),
        ),
        (
            "query-match",
            "query-match-token",
            serde_json::json!({"match": {"queryString": [{"key": {"exact": "key"}, "value": {"exact": "query-match-token"}}]}}),
        ),
        (
            "header-match",
            "header-match-token",
            serde_json::json!({"match": {"headers": {"x-api-key": "header-match-token"}}}),
        ),
    ];
    for (case_label, needle, rule) in rules {
        let policy = sdk_policy(
            &serde_json::json!({"mode": "allow-list", "allow": {"api.example.com": [rule]}}),
        );
        let persisted = persisted_network_policy(&SetNetworkPolicyRequest::from_policy(policy));
        assert_eq!(
            persisted,
            PersistedNetworkPolicy::RequiresSecretReapply,
            "{case_label}"
        );
        assert!(
            !serde_json::to_string(&persisted).unwrap().contains(needle),
            "{case_label}"
        );
    }
}

#[tokio::test]
async fn create_applies_the_initial_policy_inside_network_start() {
    let (provider, fakes) = test_provider();
    let policy = transform_network_policy();

    provider
        .create_sandbox(CreateSandboxRequest {
            network_policy: Some(policy),
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("create sandbox");

    assert_eq!(
        *fakes.order.lock().unwrap(),
        vec!["network_start", "process_start"]
    );
    let initial = fakes.network.initial_policies.lock().unwrap().clone();
    assert_eq!(initial.len(), 1);
    let initial = initial[0].clone().expect("initial policy");
    assert_eq!(initial.mode, NetworkPolicyMode::AllowList);
    assert_eq!(initial.allowed_hosts, vec!["api.github.com"]);
    assert!(initial.demands.transforms);
    assert!(initial.policy.is_some());
}

#[tokio::test]
async fn create_without_a_network_policy_starts_the_backend_without_one() {
    let (provider, fakes) = test_provider();

    provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .expect("create sandbox");

    assert_eq!(
        fakes.network.initial_policies.lock().unwrap().clone(),
        vec![None]
    );
}

#[tokio::test]
async fn set_network_policy_gates_on_guest_trust_bootstrap() {
    let (provider, fakes) = test_provider_with_agent(Arc::new(TrackingAgent::default()));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .expect("create sandbox");
    *fakes.network.describe.lock().unwrap() = Some(crate::runtime::network::EgressDescribe {
        egress_ca_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".to_string(),
        ca_spki_sha256: "spki".to_string(),
        requires_inspection: true,
    });

    let error = provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest {
                expires_at_unix_ms: None,
                mode: NetworkPolicyMode::AllowList,
                allowed_hosts: vec!["api.github.com".to_string()],
                demands: NetworkPolicyDemands::default(),
                policy: None,
            },
        )
        .await
        .expect_err("trust bootstrap must gate the policy change");

    assert!(
        error.to_string().contains("egress_trust_bootstrap"),
        "{error}"
    );
}

#[tokio::test]
async fn set_network_policy_rolls_back_when_trust_bootstrap_fails() {
    let (provider, fakes) = test_provider_with_agent(Arc::new(TrackingAgent::default()));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .expect("create sandbox");
    let baseline = SetNetworkPolicyRequest {
        expires_at_unix_ms: None,
        mode: NetworkPolicyMode::DenyAll,
        allowed_hosts: Vec::new(),
        demands: NetworkPolicyDemands::default(),
        policy: None,
    };
    provider
        .set_network_policy(sandbox.id, baseline)
        .await
        .expect("baseline policy");

    *fakes.network.describe.lock().unwrap() = Some(crate::runtime::network::EgressDescribe {
        egress_ca_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".to_string(),
        ca_spki_sha256: "spki".to_string(),
        requires_inspection: true,
    });
    let error = provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest::from_policy(transform_network_policy()),
        )
        .await
        .expect_err("trust bootstrap must gate the policy change");
    assert!(
        error.to_string().contains("egress_trust_bootstrap"),
        "{error}"
    );

    let applied = fakes.network.policies();
    assert_eq!(applied.len(), 3, "expected apply, failed apply, rollback");
    assert_eq!(applied[2].1.mode, NetworkPolicyMode::DenyAll);
    assert_eq!(
        provider.get_sandbox(sandbox.id).await.unwrap().status,
        SandboxStatus::Running
    );
}

#[tokio::test]
async fn invalid_network_policy_requests_leave_the_running_sandbox_running() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .expect("create sandbox");

    let empty_allow_list = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: Vec::new(),
        subnets: crate::SubnetPolicy::default(),
    });
    let error = provider
        .set_network_policy(sandbox.id, empty_allow_list)
        .await
        .expect_err("rust-side validation must reject an empty allow-list");
    assert!(
        matches!(error, SandboxError::InvalidRequest { .. }),
        "{error}"
    );

    fakes.network.fail_policy_as_invalid();
    let error = provider
        .set_network_policy(sandbox.id, policy(NetworkPolicyMode::DenyAll, &[]))
        .await
        .expect_err("a helper rejection must surface as a request error");
    assert!(
        matches!(error, SandboxError::InvalidRequest { .. }),
        "{error}"
    );

    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
    assert!(fakes.network.stopped_ids().is_empty());
    assert!(fakes.process.stopped_ids().is_empty());
}

#[tokio::test]
async fn rollback_from_unrestricted_reapplies_allow_all_when_trust_bootstrap_fails() {
    let (provider, fakes) = test_provider_with_agent(Arc::new(TrackingAgent::default()));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("create sandbox");

    *fakes.network.describe.lock().unwrap() = Some(crate::runtime::network::EgressDescribe {
        egress_ca_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".to_string(),
        ca_spki_sha256: "spki".to_string(),
        requires_inspection: true,
    });
    let error = provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest::from_policy(transform_network_policy()),
        )
        .await
        .expect_err("trust bootstrap must gate the policy change");
    assert!(
        error.to_string().contains("egress_trust_bootstrap"),
        "{error}"
    );

    let applied = fakes.network.policies();
    assert_eq!(applied.len(), 2, "expected transform apply, rollback");
    assert_eq!(applied[1].1.mode, NetworkPolicyMode::AllowAll);
    assert_eq!(
        applied[1].1.policy.as_ref().unwrap().mode,
        NetworkPolicyMode::AllowAll
    );
    assert!(applied[1].1.effective_demands().is_empty());
    assert_eq!(
        provider.get_sandbox(sandbox.id).await.unwrap().status,
        SandboxStatus::Running
    );
    assert_eq!(
        fakes.disk.sandbox_records.lock().unwrap()[&sandbox.id].network_policy,
        PersistedNetworkPolicy::Unrestricted
    );
}

struct PersistedPolicyFixture {
    root: std::path::PathBuf,
    id: SandboxId,
    restarted: ManagedSandboxProvider,
    restarted_fakes: Fakes,
}

impl Drop for PersistedPolicyFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

async fn restart_with_persisted_policy(
    label: &str,
    policy: SetNetworkPolicyRequest,
) -> PersistedPolicyFixture {
    let root = std::env::temp_dir().join(format!("runtime-policy-{label}-{}", SandboxId::new()));
    std::fs::create_dir_all(&root).unwrap();
    let base = root.join("base.img");
    std::fs::write(&base, b"base").unwrap();
    let config = RuntimeConfig {
        root_dir: root.clone(),
        base_image_path: base,
        ..RuntimeConfig::default()
    };
    let process = Arc::new(FakeProcess::default());
    let (first, _) = disk_backed_provider_with_fakes(config.clone(), process.clone());
    let id = first
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap()
        .id;
    first.set_network_policy(id, policy).await.unwrap();
    std::fs::write(
        root.join(id.to_string())
            .join(crate::runtime::disk::DISK_IMAGE_FILE),
        b"disk",
    )
    .unwrap();
    first.stop_sandbox(id).await.unwrap();
    drop(first);
    let (restarted, restarted_fakes) = disk_backed_provider_with_fakes(config, process);
    restarted.recover_persisted().unwrap();
    PersistedPolicyFixture {
        root,
        id,
        restarted,
        restarted_fakes,
    }
}

#[tokio::test]
async fn resume_restores_a_persisted_deny_all_policy() {
    let fixture = restart_with_persisted_policy(
        "deny-all",
        SetNetworkPolicyRequest {
            expires_at_unix_ms: None,
            mode: NetworkPolicyMode::DenyAll,
            allowed_hosts: Vec::new(),
            demands: NetworkPolicyDemands::default(),
            policy: None,
        },
    )
    .await;
    fixture
        .restarted
        .resume_sandbox(fixture.id)
        .await
        .expect("resume with the persisted policy");
    let initial = fixture
        .restarted_fakes
        .network
        .initial_policies
        .lock()
        .unwrap()
        .clone();
    assert_eq!(
        initial[0]
            .as_ref()
            .expect("persisted policy must be applied at start")
            .mode,
        NetworkPolicyMode::DenyAll
    );
}

#[tokio::test]
async fn resume_fails_closed_when_credentials_must_be_reapplied() {
    let fixture = restart_with_persisted_policy(
        "secret",
        SetNetworkPolicyRequest::from_policy(transform_network_policy()),
    )
    .await;
    let error = fixture
        .restarted
        .resume_sandbox(fixture.id)
        .await
        .expect_err("credentials cannot be restored from disk");
    assert!(
        error
            .to_string()
            .contains("network_policy_reapply_required"),
        "{error}"
    );
    assert_eq!(
        fixture
            .restarted
            .get_sandbox(fixture.id)
            .await
            .unwrap()
            .status,
        SandboxStatus::Stopped
    );
    fixture
        .restarted
        .set_network_policy(
            fixture.id,
            SetNetworkPolicyRequest::from_policy(transform_network_policy()),
        )
        .await
        .expect("reapply on a stopped sandbox");
    fixture
        .restarted
        .resume_sandbox(fixture.id)
        .await
        .expect("resume after reapply");
    let initial = fixture
        .restarted_fakes
        .network
        .initial_policies
        .lock()
        .unwrap()
        .clone();
    assert!(
        initial[0].as_ref().expect("policy").policy.is_some(),
        "reapplied policy was not forwarded"
    );
}

async fn transform_change_with_failing_rollback(
    previous: Option<SetNetworkPolicyRequest>,
    configure: impl FnOnce(&Fakes),
) -> (ManagedSandboxProvider, Fakes, SandboxId, SandboxError) {
    let (provider, fakes) = test_provider_with_agent(Arc::new(TrackingAgent::default()));
    let id = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("create sandbox")
        .id;
    if let Some(previous) = previous {
        provider
            .set_network_policy(id, previous)
            .await
            .expect("previous policy");
    }
    *fakes.network.describe.lock().unwrap() = Some(crate::runtime::network::EgressDescribe {
        egress_ca_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".to_string(),
        ca_spki_sha256: "spki".to_string(),
        requires_inspection: true,
    });
    configure(&fakes);
    let error = provider
        .set_network_policy(
            id,
            SetNetworkPolicyRequest::from_policy(transform_network_policy()),
        )
        .await
        .expect_err("rollback failure must fail the policy change");
    (provider, fakes, id, error)
}

async fn assert_failed_and_torn_down(
    provider: &ManagedSandboxProvider,
    fakes: &Fakes,
    id: SandboxId,
) {
    assert_eq!(
        provider.get_sandbox(id).await.unwrap().status,
        SandboxStatus::Failed
    );
    assert!(
        fakes.network.stopped.lock().unwrap().contains(&id),
        "network not torn down"
    );
    assert!(
        fakes.process.stopped.lock().unwrap().contains(&id),
        "process not torn down"
    );
}

#[tokio::test]
async fn rollback_reapply_failure_marks_failed_and_tears_down() {
    let (provider, fakes, id, error) = transform_change_with_failing_rollback(None, |fakes| {
        fakes.network.fail_policy_at_call(1);
    })
    .await;
    assert!(
        error.to_string().contains("network_policy_rollback_failed"),
        "{error}"
    );
    assert_failed_and_torn_down(&provider, &fakes, id).await;
}

#[tokio::test]
async fn rollback_trust_restore_failure_marks_failed_and_tears_down() {
    let (provider, fakes, id, error) =
        transform_change_with_failing_rollback(Some(match_network_policy()), |_| {}).await;
    assert!(
        error
            .to_string()
            .contains("network_policy_rollback_bootstrap_failed"),
        "{error}"
    );
    assert_failed_and_torn_down(&provider, &fakes, id).await;
}

#[tokio::test]
async fn rollback_persist_failure_marks_failed_and_tears_down() {
    let (provider, fakes, id, _) =
        transform_change_with_failing_rollback(None, |fakes| fakes.disk.fail_save()).await;
    assert_failed_and_torn_down(&provider, &fakes, id).await;
}

#[tokio::test]
async fn restrictive_network_policy_is_forwarded_to_the_network_backend() {
    let (provider, fakes) = test_provider();
    let missing = SandboxId::new();
    let restrictive = SetNetworkPolicyRequest {
        expires_at_unix_ms: None,
        mode: NetworkPolicyMode::DenyAll,
        allowed_hosts: Vec::new(),
        policy: None,
        demands: NetworkPolicyDemands::default(),
    };

    assert!(matches!(
        provider
            .set_network_policy(missing, restrictive.clone())
            .await,
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == missing
    ));

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    provider
        .set_network_policy(sandbox.id, restrictive)
        .await
        .unwrap();

    assert_eq!(
        fakes.network.policies(),
        vec![(
            sandbox.id,
            SetNetworkPolicyRequest {
                expires_at_unix_ms: None,
                mode: NetworkPolicyMode::DenyAll,
                allowed_hosts: Vec::new(),
                policy: None,
                demands: NetworkPolicyDemands::default(),
            }
        )]
    );
}

#[tokio::test]
async fn network_policy_with_interception_demands_remains_typed_unsupported() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    let error = provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest {
                expires_at_unix_ms: None,
                mode: NetworkPolicyMode::AllowList,
                allowed_hosts: vec!["api.example.com".to_string()],
                policy: None,
                demands: NetworkPolicyDemands {
                    transforms: true,
                    ..NetworkPolicyDemands::default()
                },
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SandboxError::Unsupported { operation } if operation == "network_policy"
    ));
    assert!(fakes.network.policies().is_empty());
}

#[tokio::test]
async fn network_policy_control_failure_marks_sandbox_failed() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.network.fail_policy();

    let error = provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest {
                expires_at_unix_ms: None,
                mode: NetworkPolicyMode::DenyAll,
                allowed_hosts: Vec::new(),
                policy: None,
                demands: NetworkPolicyDemands::default(),
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SandboxError::Provider { message }
            if message.contains("network backend failed")
    ));
    assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Failed);
    assert_eq!(fakes.process.stopped_ids(), vec![sandbox.id]);
    assert_eq!(fakes.network.stopped_ids(), vec![sandbox.id]);
}

#[tokio::test]
async fn network_policy_satisfied_by_unrestricted_egress_is_accepted() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest {
                expires_at_unix_ms: None,
                mode: NetworkPolicyMode::AllowList,
                allowed_hosts: vec!["*".to_string(), "bucket.s3.aws".to_string()],
                policy: None,
                demands: NetworkPolicyDemands::default(),
            },
        )
        .await
        .unwrap();

    assert_eq!(fakes.network.policies().len(), 1);
}

#[tokio::test]
async fn network_helper_failure_marks_sandbox_failed() {
    let (provider, fakes) = test_provider();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    fakes.network.fail_health();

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
        Err(SandboxError::Provider { message })
            if message.contains("network backend failed")
    ));
    let failed = provider.get_sandbox(sandbox.id).await.unwrap();
    assert_eq!(failed.status, SandboxStatus::Failed);
    assert!(failed.routes.is_empty());
    assert_eq!(fakes.process.stopped_ids(), vec![sandbox.id]);
    assert_eq!(fakes.network.stopped_ids(), vec![sandbox.id]);
}

fn disk_backed_with_clock(
    config: RuntimeConfig,
    network: Arc<FakeNetwork>,
    process: Arc<FakeProcess>,
    clock: Arc<dyn Clock>,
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
        clock,
        images: None,
    };
    ManagedSandboxProvider::with_components(config, components)
}

fn last_initial_policy_expiry(network: &FakeNetwork) -> Option<u64> {
    network
        .initial_policies
        .lock()
        .unwrap()
        .last()
        .and_then(|p| p.as_ref())
        .and_then(|p| p.expires_at_unix_ms)
}

async fn assert_persisted_non_secret_lease_case(
    label: &str,
    credential_broker: bool,
    mut request: SetNetworkPolicyRequest,
    caller_expiry: Option<u64>,
    expected_expiry: u64,
) {
    let mut config = disk_root_config();
    config.credential_broker = credential_broker;
    request.expires_at_unix_ms = caller_expiry;

    let make_network = || {
        let network = Arc::new(FakeNetwork::default());
        if credential_broker {
            *network.describe.lock().unwrap() = Some(EgressDescribe {
                egress_ca_pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"
                    .to_string(),
                ca_spki_sha256: "spki".to_string(),
                requires_inspection: false,
            });
        }
        network
    };

    let first = disk_backed_with_clock(
        config.clone(),
        make_network(),
        Arc::new(FakeProcess::default()),
        Arc::new(MutableClock::new(1_000)),
    );
    let id = create_persistent_on_disk(&first, &config).await;
    first.set_network_policy(id, request.clone()).await.unwrap();
    first.stop_sandbox(id).await.unwrap();
    drop(first);

    // On-disk record must preserve the lease expiry and never collapse to Unrestricted.
    let persisted = disk_record(&config, id).network_policy;
    assert!(
        matches!(
            persisted,
            PersistedNetworkPolicy::NonSecret {
                expires_at_unix_ms: Some(exp),
                ..
            } if exp == expected_expiry
        ),
        "{label}: unexpected persisted policy {persisted:?}"
    );

    // Restart BEFORE expiry: resume succeeds and forwards the exact original expiry.
    let before_network = make_network();
    let before_expiry = disk_backed_with_clock(
        config.clone(),
        before_network.clone(),
        Arc::new(FakeProcess::default()),
        Arc::new(MutableClock::new(expected_expiry - 1)),
    );
    before_expiry.recover_persisted().unwrap();
    let resumed = before_expiry.resume_sandbox(id).await.unwrap();
    assert_eq!(resumed.status, SandboxStatus::Running, "{label}");
    assert_eq!(
        last_initial_policy_expiry(&before_network),
        Some(expected_expiry),
        "{label}: resumed policy must preserve original lease expiry"
    );
    before_expiry.stop_sandbox(id).await.unwrap();
    drop(before_expiry);

    // Restart AT expiry: resume fails closed BEFORE starting network/VM and stays Stopped.
    let expired_network = make_network();
    let expired_process = Arc::new(FakeProcess::default());
    let after_expiry = disk_backed_with_clock(
        config.clone(),
        expired_network.clone(),
        expired_process.clone(),
        Arc::new(MutableClock::new(expected_expiry)),
    );
    after_expiry.recover_persisted().unwrap();
    let error = after_expiry.resume_sandbox(id).await.unwrap_err();
    assert_eq!(
        error.code(),
        SandboxErrorCode::InvalidRequest,
        "{label}: {error}"
    );
    assert!(
        error.to_string().contains("network_policy_lease_expired"),
        "{label}: {error}"
    );
    assert!(expired_network.started_ids().is_empty(), "{label}");
    assert!(expired_process.started_ids().is_empty(), "{label}");
    assert_eq!(
        status(&after_expiry, id).await,
        SandboxStatus::Stopped,
        "{label}: expired lease must leave sandbox Stopped so it can be re-granted"
    );

    // Re-granting a fresh lease on the Stopped sandbox allows resume to succeed.
    let mut fresh = request;
    fresh.expires_at_unix_ms = Some(expected_expiry + 60_000);
    after_expiry.set_network_policy(id, fresh).await.unwrap();
    let recovered = after_expiry.resume_sandbox(id).await.unwrap();
    assert_eq!(recovered.status, SandboxStatus::Running, "{label}");
    assert_eq!(
        last_initial_policy_expiry(&expired_network),
        Some(expected_expiry + 60_000),
        "{label}"
    );
    drop(after_expiry);
    let _ = std::fs::remove_dir_all(&config.root_dir);
}

#[tokio::test]
async fn persisted_non_secret_lease_preserves_expiry_across_restart_and_fails_closed_after_expiry()
{
    let cases = [
        (
            "allow-list-non-broker",
            false,
            policy(NetworkPolicyMode::AllowList, &["example.com"]),
            Some(10_000),
            10_000,
        ),
        (
            "allow-all-non-broker",
            false,
            policy(NetworkPolicyMode::AllowAll, &[]),
            Some(10_000),
            10_000,
        ),
        (
            "allow-list-broker",
            true,
            policy(NetworkPolicyMode::AllowList, &["example.com"]),
            Some(10_000),
            10_000,
        ),
        (
            "allow-all-broker",
            true,
            policy(NetworkPolicyMode::AllowAll, &[]),
            Some(10_000),
            10_000,
        ),
        (
            "deny-all-subnet-allow-non-broker",
            false,
            SetNetworkPolicyRequest::from_policy(NetworkPolicy {
                mode: NetworkPolicyMode::DenyAll,
                rules: Vec::new(),
                subnets: crate::SubnetPolicy {
                    allow: vec!["10.0.0.0/24".to_string()],
                    deny: Vec::new(),
                },
            }),
            Some(10_000),
            10_000,
        ),
        (
            "deny-all-subnet-allow-broker",
            true,
            SetNetworkPolicyRequest::from_policy(NetworkPolicy {
                mode: NetworkPolicyMode::DenyAll,
                rules: Vec::new(),
                subnets: crate::SubnetPolicy {
                    allow: vec!["10.0.0.0/24".to_string()],
                    deny: Vec::new(),
                },
            }),
            Some(10_000),
            10_000,
        ),
        (
            "allow-all-broker-default-window",
            true,
            policy(NetworkPolicyMode::AllowAll, &[]),
            None,
            1_000 + 45 * 60 * 1000,
        ),
    ];

    for (label, credential_broker, request, caller_expiry, expected_expiry) in cases {
        assert_persisted_non_secret_lease_case(
            label,
            credential_broker,
            request,
            caller_expiry,
            expected_expiry,
        )
        .await;
    }
}

#[tokio::test]
async fn non_broker_rejects_expired_caller_lease_on_running_and_stopped_sandboxes() {
    let (provider, fakes) = test_provider();
    let sandbox = provider.create_sandbox(persistent_request()).await.unwrap();

    for (mode, hosts, expiry) in [
        (NetworkPolicyMode::AllowList, &["example.com"][..], 1_000),
        (NetworkPolicyMode::AllowList, &["example.com"][..], 500),
        (NetworkPolicyMode::AllowAll, &[][..], 1_000),
        (NetworkPolicyMode::AllowAll, &[][..], 500),
    ] {
        let mut req = policy(mode, hosts);
        req.expires_at_unix_ms = Some(expiry);
        let error = provider
            .set_network_policy(sandbox.id, req)
            .await
            .unwrap_err();
        assert_eq!(error.code(), SandboxErrorCode::InvalidRequest);
        assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Running);
    }
    assert!(fakes.network.policies().is_empty());

    // DenyAll clears any caller-supplied expiry even if it is in the past.
    let mut deny = policy(NetworkPolicyMode::DenyAll, &[]);
    deny.expires_at_unix_ms = Some(500);
    provider.set_network_policy(sandbox.id, deny).await.unwrap();
    assert_eq!(
        fakes
            .network
            .policies()
            .last()
            .and_then(|(_, p)| p.expires_at_unix_ms),
        None
    );

    provider.stop_sandbox(sandbox.id).await.unwrap();

    for (mode, hosts, expiry) in [
        (NetworkPolicyMode::AllowList, &["example.com"][..], 1_000),
        (NetworkPolicyMode::AllowAll, &[][..], 500),
    ] {
        let mut req = policy(mode, hosts);
        req.expires_at_unix_ms = Some(expiry);
        let error = provider
            .set_network_policy(sandbox.id, req)
            .await
            .unwrap_err();
        assert_eq!(error.code(), SandboxErrorCode::InvalidRequest);
        assert_eq!(status(&provider, sandbox.id).await, SandboxStatus::Stopped);
    }

    let mut deny_stopped = policy(NetworkPolicyMode::DenyAll, &[]);
    deny_stopped.expires_at_unix_ms = Some(500);
    provider
        .set_network_policy(sandbox.id, deny_stopped)
        .await
        .unwrap();
    assert_eq!(
        fakes.disk.sandbox_records.lock().unwrap()[&sandbox.id].network_policy,
        PersistedNetworkPolicy::NonSecret {
            policy: NetworkPolicy::deny_all(),
            expires_at_unix_ms: None,
        }
    );
}

#[tokio::test]
async fn in_process_stop_and_resume_after_lease_expiry_keeps_sandbox_stopped() {
    for credential_broker in [false, true] {
        let clock = Arc::new(MutableClock::new(1_000));
        let disk = Arc::new(FakeDisk::default());
        let network = Arc::new(FakeNetwork::default());
        if credential_broker {
            *network.describe.lock().unwrap() = Some(EgressDescribe {
                egress_ca_pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"
                    .to_string(),
                ca_spki_sha256: "spki".to_string(),
                requires_inspection: false,
            });
        }
        let process = Arc::new(FakeProcess::default());
        let config = RuntimeConfig {
            credential_broker,
            ..RuntimeConfig::default()
        };
        let provider = ManagedSandboxProvider::with_components(
            config,
            RuntimeComponents {
                disk,
                network: network.clone(),
                process: process.clone(),
                agent: Arc::new(InMemoryAgent::default()),
                routes: Arc::new(FakeRoutes::default()),
                proxy: Arc::new(FakePortProxy::default()),
                clock: clock.clone(),
                images: None,
            },
        );

        let sandbox = provider.create_sandbox(persistent_request()).await.unwrap();
        let mut leased = policy(NetworkPolicyMode::AllowList, &["example.com"]);
        leased.expires_at_unix_ms = Some(5_000);
        provider
            .set_network_policy(sandbox.id, leased.clone())
            .await
            .unwrap();
        provider.stop_sandbox(sandbox.id).await.unwrap();

        let started_before = process.started_ids().len();
        let net_started_before = network.started_ids().len();

        // Advance past the lease expiry in-process and attempt resume.
        clock.set(5_000);
        let error = provider.resume_sandbox(sandbox.id).await.unwrap_err();
        assert_eq!(error.code(), SandboxErrorCode::InvalidRequest);
        assert!(
            error.to_string().contains("network_policy_lease_expired"),
            "broker={credential_broker}: {error}"
        );
        assert_eq!(
            status(&provider, sandbox.id).await,
            SandboxStatus::Stopped,
            "broker={credential_broker}: sandbox must stay Stopped"
        );
        assert_eq!(process.started_ids().len(), started_before);
        assert_eq!(network.started_ids().len(), net_started_before);

        // Re-grant a fresh lease and resume cleanly.
        leased.expires_at_unix_ms = Some(20_000);
        provider
            .set_network_policy(sandbox.id, leased)
            .await
            .unwrap();
        let resumed = provider.resume_sandbox(sandbox.id).await.unwrap();
        assert_eq!(resumed.status, SandboxStatus::Running);
    }
}

#[tokio::test]
async fn explicit_allow_all_without_lease_preserves_redacted_policy_across_restart_and_resume() {
    let config = disk_root_config();
    let first = disk_backed_with_clock(
        config.clone(),
        Arc::new(FakeNetwork::default()),
        Arc::new(FakeProcess::default()),
        Arc::new(MutableClock::new(1_000)),
    );
    let id = create_persistent_on_disk(&first, &config).await;
    first
        .set_network_policy(id, policy(NetworkPolicyMode::AllowAll, &[]))
        .await
        .unwrap();
    let before_stop = first.get_sandbox(id).await.unwrap();
    assert_eq!(
        before_stop.network_policy.as_ref().map(|p| p.mode),
        Some(crate::RedactedNetworkPolicyMode::AllowAll)
    );
    first.stop_sandbox(id).await.unwrap();
    drop(first);

    assert_eq!(
        disk_record(&config, id).network_policy,
        PersistedNetworkPolicy::Unrestricted
    );

    let second = disk_backed_with_clock(
        config,
        Arc::new(FakeNetwork::default()),
        Arc::new(FakeProcess::default()),
        Arc::new(MutableClock::new(2_000)),
    );
    second.recover_persisted().unwrap();
    let recovered = second.get_sandbox(id).await.unwrap();
    assert_eq!(
        recovered.network_policy.as_ref().map(|p| p.mode),
        Some(crate::RedactedNetworkPolicyMode::AllowAll)
    );
    let resumed = second.resume_sandbox(id).await.unwrap();
    assert_eq!(resumed.status, SandboxStatus::Running);
    assert_eq!(
        resumed.network_policy.as_ref().map(|p| p.mode),
        Some(crate::RedactedNetworkPolicyMode::AllowAll)
    );
}
