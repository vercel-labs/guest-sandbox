//! Black-box contract tests for `SmoltcpNetworkManager` and `SmoltcpNetworkSession`
//! against `guest_sandbox_core::runtime::{NetworkManager, NetworkSession}`.

#![cfg(unix)]
#![allow(missing_docs, clippy::too_many_lines)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use guest_sandbox_core::runtime::{NetworkAttachment, NetworkManager, NetworkServiceSpec};
use guest_sandbox_core::{
    HeaderTransform, HostRule, MatchCondition, NetworkPolicy, NetworkPolicyMode, PathMatch,
    QueryParamMatch, SandboxError, SandboxId, SetNetworkPolicyRequest, SubnetPolicy,
};
use guest_sandbox_net::network::validate_net_fd;
use guest_sandbox_net::{
    PolicyMode, SmoltcpNetworkConfig, SmoltcpNetworkManager, SmoltcpNetworkSession,
};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use time::OffsetDateTime;

fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn issue_service_cert_b64() -> String {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("service cert params");
    params.subject_alt_names = vec![SanType::DnsName(
        "guest-sandbox-service.internal"
            .try_into()
            .expect("valid service DNS SAN"),
    )];
    params.is_ca = IsCa::NoCa;
    params.not_before = OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_after = OffsetDateTime::now_utc() + time::Duration::hours(1);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("service key");
    let cert = params.self_signed(&key).expect("service self-signed");
    BASE64.encode(cert.der())
}

fn run_lifecycle_contract(mgr: &dyn NetworkManager, runtime_dir: &std::path::Path) {
    let sandbox_id = SandboxId::new();
    let handle = mgr
        .start(sandbox_id, runtime_dir, None)
        .expect("start network session");

    assert_eq!(handle.sandbox_id(), sandbox_id);
    assert_eq!(handle.attachment(), &NetworkAttachment::SocketPair);
    mgr.ensure_healthy(&handle).expect("session healthy");

    // 1. take_vm_net_fd once-only ownership + valid connected AF_UNIX SOCK_DGRAM socketpair.
    let vm_fd = handle
        .take_vm_net_fd()
        .expect("take_vm_net_fd first")
        .expect("expected Some(OwnedFd) on first call");
    validate_net_fd(vm_fd.as_fd()).expect("returned vm_net_fd must be a valid socketpair peer");
    assert!(
        handle
            .take_vm_net_fd()
            .expect("take_vm_net_fd second")
            .is_none(),
        "second take_vm_net_fd call must return None"
    );
    drop(vm_fd);

    // 2. describe() under initial DenyAll returns Some(EgressDescribe) with requires_inspection=false.
    let desc_initial = handle
        .describe()
        .expect("describe")
        .expect("describe must return Some(EgressDescribe) even under DenyAll");
    assert!(desc_initial.egress_ca_pem.contains("BEGIN CERTIFICATE"));
    assert!(!desc_initial.egress_ca_pem.contains("PRIVATE KEY"));
    assert_eq!(desc_initial.ca_spki_sha256.len(), 64);
    assert!(!desc_initial.requires_inspection);

    let public_pem_path = runtime_dir.join("egress-ca.pem");
    let meta = fs::metadata(&public_pem_path).expect("egress-ca.pem stat");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::read_to_string(&public_pem_path).expect("read egress-ca.pem"),
        desc_initial.egress_ca_pem
    );

    // 3. GrantStore flips requires_inspection = true even under DenyAll.
    let session = handle
        .downcast_ref::<SmoltcpNetworkSession>()
        .expect("downcast SmoltcpNetworkSession");
    session
        .set_grants_json(&[json!({
            "spec_version": "0.1",
            "grant_id": "g-contract-1",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{
                    "id": "tok",
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{ "host": "api.example.com", "port": 443 }]
            },
            "bindings": {
                "tok": {
                    "placeholder": "scb_ph_v1_contract_aaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "SCB_INLINE_SECRET_VALUE_DO_NOT_LEAK" }
                }
            }
        })])
        .expect("set_grants_json");

    let desc_with_grant = handle
        .describe()
        .expect("describe with grant")
        .expect("Some(EgressDescribe)");
    assert!(
        desc_with_grant.requires_inspection,
        "GrantStore active grant must flip requires_inspection = true under DenyAll"
    );
    assert_eq!(desc_with_grant.ca_spki_sha256, desc_initial.ca_spki_sha256);

    // Revoking the grant clears active grants, flipping requires_inspection back to false.
    assert!(session.revoke_grant("g-contract-1").expect("revoke_grant"));
    let desc_after_revoke = handle
        .describe()
        .expect("describe after revoke")
        .expect("Some(EgressDescribe)");
    assert!(!desc_after_revoke.requires_inspection);

    // 4. apply_policy: valid passthrough AllowList -> monotonic revision 1.
    let future_1 = now_unix_ms() + 60_000;
    let passthrough_policy = NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![HostRule {
            host: "passthrough.example.com".to_string(),
            rules: Vec::new(),
        }],
        subnets: SubnetPolicy::default(),
    };
    let mut passthrough_req = SetNetworkPolicyRequest::from_policy(passthrough_policy.clone());
    passthrough_req.expires_at_unix_ms = Some(future_1);
    mgr.apply_policy(&handle, &passthrough_req)
        .expect("apply passthrough AllowList");

    let diag1 = handle.runtime_diagnostics().expect("diag1");
    assert_eq!(diag1.sandbox_id, sandbox_id);
    assert_eq!(diag1.policy_revision, 1);
    assert_eq!(diag1.backend_status, "ready");
    assert_eq!(diag1.log_path, None);
    assert_eq!(diag1.last_error, None);
    assert!(diag1.policy_digest.as_ref().is_some_and(|d| d.len() == 64));
    assert!(diag1.intercepted_hosts.is_empty());

    // Same-policy live lease extension preserves policy_revision = 1.
    let mut renew_req = passthrough_req.clone();
    renew_req.expires_at_unix_ms = Some(future_1 + 60_000);
    mgr.apply_policy(&handle, &renew_req)
        .expect("same-policy live lease extension");
    assert_eq!(
        handle
            .runtime_diagnostics()
            .expect("diag renew")
            .policy_revision,
        1,
        "live lease extension of identical policy must preserve revision"
    );

    // 5. Invalid policy rejected WITHOUT poisoning backend_status or mutating prior policy.
    let invalid_req = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: Vec::new(),
        subnets: SubnetPolicy::default(),
    });
    let invalid_err = mgr
        .apply_policy(&handle, &invalid_req)
        .expect_err("empty AllowList must fail");
    assert!(
        matches!(invalid_err, SandboxError::InvalidRequest { .. }),
        "expected InvalidRequest, got {invalid_err:?}"
    );
    mgr.ensure_healthy(&handle)
        .expect("backend must stay healthy after invalid apply_policy");

    // Unbounded lease on non-Host header transform also fails without poisoning.
    let unbounded_transform = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![HostRule {
            host: "api.example.com".to_string(),
            rules: vec![guest_sandbox_core::RequestRule {
                match_: None,
                transform: vec![HeaderTransform {
                    name: "Authorization".to_string(),
                    value: Some("Bearer SECRET_UNBOUNDED".to_string()),
                }],
                forward_url: None,
            }],
        }],
        subnets: SubnetPolicy::default(),
    });
    assert!(matches!(
        mgr.apply_policy(&handle, &unbounded_transform),
        Err(SandboxError::InvalidRequest { .. })
    ));
    mgr.ensure_healthy(&handle).expect("still healthy");
    let diag_after_invalid = handle.runtime_diagnostics().expect("diag after invalid");
    assert_eq!(diag_after_invalid.policy_revision, 1);
    assert_eq!(diag_after_invalid.policy_digest, diag1.policy_digest);
    assert_eq!(diag_after_invalid.backend_status, "ready");
    assert_eq!(diag_after_invalid.last_error, None);

    // 6. Inspecting AllowList with secrets -> diagnostics must NEVER leak secrets.
    let transform_secret = "SECRET_TRANSFORM_TOKEN_987654";
    let forward_secret = "SECRET_FORWARD_QUERY_123456";
    let query_match_secret = "SECRET_QUERY_MATCH_654321";
    let header_match_secret = "SECRET_HEADER_MATCH_246810";
    let regex_secret = "SECRET_REGEX_PATH_135790";

    let mut match_headers = BTreeMap::new();
    match_headers.insert("X-Match-Auth".to_string(), header_match_secret.to_string());

    let inspecting_policy = NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![HostRule {
            host: "api.example.com".to_string(),
            rules: vec![guest_sandbox_core::RequestRule {
                match_: Some(MatchCondition {
                    method: vec!["POST".to_string()],
                    path: Some(PathMatch {
                        exact: None,
                        prefix: None,
                        regex: Some(format!("^/v1/{regex_secret}/.*")),
                    }),
                    query_string: vec![QueryParamMatch {
                        key: "token".to_string(),
                        value: query_match_secret.to_string(),
                    }],
                    headers: match_headers,
                }),
                transform: vec![HeaderTransform {
                    name: "Authorization".to_string(),
                    value: Some(format!("Bearer {transform_secret}")),
                }],
                forward_url: Some(format!(
                    "https://upstream.example.com/hook?api_key={forward_secret}"
                )),
            }],
        }],
        subnets: SubnetPolicy::default(),
    };
    let mut inspecting_req = SetNetworkPolicyRequest::from_policy(inspecting_policy);
    inspecting_req.expires_at_unix_ms = Some(now_unix_ms() + 60_000);
    mgr.apply_policy(&handle, &inspecting_req)
        .expect("apply inspecting policy");

    let desc_inspect = handle
        .describe()
        .expect("describe inspect")
        .expect("Some(EgressDescribe)");
    assert!(desc_inspect.requires_inspection);

    let diag_inspect = handle.runtime_diagnostics().expect("diag inspect");
    assert_eq!(diag_inspect.policy_revision, 2);
    assert_eq!(
        diag_inspect.intercepted_hosts,
        vec!["api.example.com".to_string()]
    );
    let diag_debug = format!("{diag_inspect:?}");
    let diag_json = serde_json::to_string(&diag_inspect).expect("serialize diag");
    for (label, secret) in [
        ("transform", transform_secret),
        ("forward", forward_secret),
        ("query_match", query_match_secret),
        ("header_match", header_match_secret),
        ("regex", regex_secret),
        ("scb_inline", "SCB_INLINE_SECRET_VALUE_DO_NOT_LEAK"),
        ("private_key", "PRIVATE KEY"),
    ] {
        assert!(
            !diag_debug.contains(secret) && !diag_json.contains(secret),
            "runtime_diagnostics leaked {label} fixture value"
        );
    }

    // 7. apply_services: valid replacement and invalid rejection without poisoning.
    let svc_cert_b64 = issue_service_cert_b64();
    mgr.apply_services(
        &handle,
        &[
            NetworkServiceSpec {
                host: "svc-a.internal".to_string(),
                loopback_port: 41001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
            NetworkServiceSpec {
                host: "svc-b.internal".to_string(),
                loopback_port: 41002,
                protocol: "tls-http".to_string(),
                server_certificate: svc_cert_b64,
            },
        ],
    )
    .expect("apply valid services");

    let bad_svc_err = mgr
        .apply_services(
            &handle,
            &[NetworkServiceSpec {
                host: "not-internal.example.com".to_string(),
                loopback_port: 41003,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            }],
        )
        .expect_err("non-.internal service host must fail");
    assert!(matches!(bad_svc_err, SandboxError::InvalidRequest { .. }));
    mgr.ensure_healthy(&handle)
        .expect("invalid apply_services must not poison backend");

    // Clear services atomically.
    mgr.apply_services(&handle, &[]).expect("clear services");

    // 8. Idempotent stop + post-stop failures.
    mgr.stop(&handle).expect("first stop");
    mgr.stop(&handle).expect("second stop must be idempotent");

    assert!(
        mgr.ensure_healthy(&handle).is_err(),
        "ensure_healthy must fail after stop"
    );
    assert!(
        mgr.apply_policy(&handle, &passthrough_req).is_err(),
        "apply_policy must fail after stop"
    );
    assert!(
        mgr.apply_services(&handle, &[]).is_err(),
        "apply_services must fail after stop"
    );
    let diag_stopped = handle.runtime_diagnostics().expect("diag stopped");
    assert_eq!(diag_stopped.backend_status, "stopped");
}

#[test]
fn manager_contract_outside_tokio_runtime() {
    let dir = tempdir().expect("tempdir");
    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    run_lifecycle_contract(&mgr, dir.path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_contract_inside_multi_thread_tokio_runtime() {
    let dir = tempdir().expect("tempdir");
    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    run_lifecycle_contract(&mgr, dir.path());
}

#[tokio::test(flavor = "current_thread")]
async fn manager_contract_inside_current_thread_tokio_runtime() {
    let dir = tempdir().expect("tempdir");
    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    run_lifecycle_contract(&mgr, dir.path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_contract_lease_expiry_and_renewal_advances_revision() {
    let dir = tempdir().expect("tempdir");
    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    let handle = mgr
        .start(SandboxId::new(), dir.path(), None)
        .expect("start");
    let session = handle
        .downcast_ref::<SmoltcpNetworkSession>()
        .expect("session");

    let policy = NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![HostRule {
            host: "lease.example.com".to_string(),
            rules: Vec::new(),
        }],
        subnets: SubnetPolicy::default(),
    };

    let mut short_req = SetNetworkPolicyRequest::from_policy(policy.clone());
    short_req.expires_at_unix_ms = Some(now_unix_ms() + 150);
    mgr.apply_policy(&handle, &short_req)
        .expect("apply short lease");
    assert_eq!(
        handle.runtime_diagnostics().expect("diag").policy_revision,
        1
    );
    assert_eq!(
        session.backend().policies().current().mode,
        PolicyMode::AllowList
    );

    // Poll until expiry collapses the active snapshot to DenyAll instead of assuming a fixed sleep.
    let expiry_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while session.backend().policies().current().mode != PolicyMode::DenyAll {
        assert!(
            tokio::time::Instant::now() < expiry_deadline,
            "expired lease must collapse policy mode to DenyAll"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Reapplying the same policy after expiry must advance policy_revision monotonically.
    let mut refreshed_req = SetNetworkPolicyRequest::from_policy(policy);
    refreshed_req.expires_at_unix_ms = Some(now_unix_ms() + 60_000);
    mgr.apply_policy(&handle, &refreshed_req)
        .expect("reapply policy after expiry");
    assert_eq!(
        handle.runtime_diagnostics().expect("diag").policy_revision,
        2,
        "expired lease re-application must increment policy_revision"
    );
    assert_eq!(
        session.backend().policies().current().mode,
        PolicyMode::AllowList
    );

    mgr.stop(&handle).expect("stop");
}

#[test]
fn manager_contract_initial_policy_failure_retains_handle_and_prespawn_errors_fail() {
    let base = tempdir().expect("tempdir");
    let rt_bad_init = base.path().join("bad-init");
    fs::create_dir_all(&rt_bad_init).expect("mkdir");

    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    let invalid_initial = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: Vec::new(),
        subnets: SubnetPolicy::default(),
    });
    let handle = mgr
        .start(SandboxId::new(), &rt_bad_init, Some(&invalid_initial))
        .expect("start retains handle when initial policy fails");
    assert!(mgr.ensure_healthy(&handle).is_err());
    let diag = handle.runtime_diagnostics().expect("diag");
    assert_eq!(diag.backend_status, "failed");
    assert!(diag.last_error.is_some());
    mgr.stop(&handle).expect("stop failed handle");

    // Pre-spawn error: host_service_tcp_ports containing 0.
    let bad_port_mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
        host_service_tcp_ports: vec![0],
        ..SmoltcpNetworkConfig::default()
    });
    let err = bad_port_mgr
        .start(SandboxId::new(), &base.path().join("bad-port"), None)
        .expect_err("port 0 must fail pre-spawn");
    assert!(matches!(err, SandboxError::InvalidRequest { .. }));
}

#[test]
fn manager_contract_ca_keypair_persistence_and_path_validation_across_sessions() {
    let base = tempdir().expect("tempdir");
    let keypair_path = base.path().join("keys").join("egress-ca-keypair.pem");
    let rt1 = base.path().join("rt1");
    let rt2 = base.path().join("rt2");

    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
        egress_ca_keypair: Some(keypair_path.clone()),
        ..SmoltcpNetworkConfig::default()
    });

    // Session 1 mints and persists keypair + writes public-only rt1/egress-ca.pem (0600).
    let h1 = mgr.start(SandboxId::new(), &rt1, None).expect("start s1");
    let d1 = h1.describe().expect("d1").expect("Some(d1)");
    let keypair_meta = fs::metadata(&keypair_path).expect("keypair stat");
    assert_eq!(keypair_meta.permissions().mode() & 0o777, 0o600);
    let keypair_contents = fs::read_to_string(&keypair_path).expect("read keypair");
    assert!(keypair_contents.contains("BEGIN CERTIFICATE"));
    assert!(keypair_contents.contains("PRIVATE KEY"));

    let pub1_path = rt1.join("egress-ca.pem");
    assert_eq!(
        fs::metadata(&pub1_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let pub1 = fs::read_to_string(&pub1_path).expect("read pub1");
    assert!(!pub1.contains("PRIVATE KEY"));
    assert_eq!(pub1, d1.egress_ca_pem);
    mgr.stop(&h1).expect("stop s1");

    // Session 2 reloads exact same CA across restarts.
    let h2 = mgr.start(SandboxId::new(), &rt2, None).expect("start s2");
    let d2 = h2.describe().expect("d2").expect("Some(d2)");
    assert_eq!(d2.egress_ca_pem, d1.egress_ca_pem);
    assert_eq!(d2.ca_spki_sha256, d1.ca_spki_sha256);

    let pub2_path = rt2.join("egress-ca.pem");
    assert_eq!(
        fs::metadata(&pub2_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_to_string(&pub2_path).expect("read pub2"), pub1);
    mgr.stop(&h2).expect("stop s2");

    // Ancestor-dir symlink validation: outside/link -> rt_sym/sub, non-existent leaf.
    let rt_sym = base.path().join("rt_sym");
    let rt_sym_sub = rt_sym.join("sub");
    let outside = base.path().join("outside");
    fs::create_dir_all(&rt_sym_sub).expect("mkdir rt_sym_sub");
    fs::create_dir_all(&outside).expect("mkdir outside");
    let link_dir = outside.join("link");
    std::os::unix::fs::symlink(&rt_sym_sub, &link_dir).expect("symlink ancestor");

    let symlink_mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
        egress_ca_keypair: Some(link_dir.join("nested").join("ca-keypair.pem")),
        ..SmoltcpNetworkConfig::default()
    });
    assert!(
        matches!(
            symlink_mgr.start(SandboxId::new(), &rt_sym, None),
            Err(SandboxError::InvalidRequest { .. })
        ),
        "ancestor symlink resolving into runtime_dir must be rejected"
    );

    // '..' traversal validation.
    let dotdot_mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
        egress_ca_keypair: Some(outside.join("..").join("ca-keypair.pem")),
        ..SmoltcpNetworkConfig::default()
    });
    assert!(matches!(
        dotdot_mgr.start(SandboxId::new(), &rt_sym, None),
        Err(SandboxError::InvalidRequest { .. })
    ));

    // Symlink at <runtime_dir>/egress-ca.pem must be refused without modifying target.
    let rt_ca_sym = base.path().join("rt_ca_sym");
    fs::create_dir_all(&rt_ca_sym).expect("mkdir rt_ca_sym");
    let sentinel = base.path().join("sentinel.txt");
    fs::write(&sentinel, "untouched").expect("write sentinel");
    std::os::unix::fs::symlink(&sentinel, rt_ca_sym.join("egress-ca.pem")).expect("symlink ca");
    let plain_mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    assert!(matches!(
        plain_mgr.start(SandboxId::new(), &rt_ca_sym, None),
        Err(SandboxError::InvalidRequest { .. })
    ));
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "untouched");

    // Case-folding validation on macOS.
    if cfg!(target_os = "macos") {
        let rt_case = base.path().join("CaseRuntime");
        fs::create_dir_all(&rt_case).expect("mkdir CaseRuntime");
        let folded_inside = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            egress_ca_keypair: Some(
                base.path()
                    .join("caseruntime")
                    .join("egress-ca-keypair.pem"),
            ),
            ..SmoltcpNetworkConfig::default()
        });
        assert!(
            matches!(
                folded_inside.start(SandboxId::new(), &rt_case, None),
                Err(SandboxError::InvalidRequest { .. })
            ),
            "case-folded egress_ca_keypair inside runtime_dir must be rejected on macOS"
        );
    }
}
