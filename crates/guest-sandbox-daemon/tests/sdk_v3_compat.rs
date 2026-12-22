//! Compatibility tests for `@vercel/sandbox` 5.x and `/v3/sandboxes` facade contracts.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use guest_sandbox_core::{
    InMemorySandboxProvider, ProviderFuture, SandboxCapabilities, SandboxId, SandboxInfo,
    SandboxProvider, SetNetworkPolicyRequest,
};
use guest_sandbox_daemon::{api_router, DaemonState};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;

fn app() -> Router {
    api_router(DaemonState::from_arc(Arc::new(
        InMemorySandboxProvider::new(),
    )))
}

async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(match body {
            Some(value) => Body::from(value.to_string()),
            None => Body::empty(),
        })
        .expect("request should build");
    app.clone()
        .oneshot(request)
        .await
        .expect("router should respond")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("body should read");
    serde_json::from_slice(&bytes).expect("body should be JSON")
}

#[tokio::test]
async fn v3_create_supports_5x_fields_and_fails_closed_on_unsupported_options() {
    let app = app();

    let created = send(
        &app,
        "POST",
        "/v3/sandboxes",
        Some(json!({
            "name": "v3-box",
            "persistent": true,
            "ports": [3000],
            "image": "vercel/sandbox/node:24",
            "architecture": "arm64",
            "tags": { "env": "local" }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let body = json_body(created).await;
    assert_eq!(body["sandbox"]["name"], json!("v3-box"));
    assert_eq!(body["sandbox"]["architecture"], json!("arm64"));
    assert_eq!(
        body["sandbox"]["networkPolicy"],
        json!({ "mode": "deny-all" })
    );
    assert_eq!(
        body["session"]["networkPolicy"],
        json!({ "mode": "deny-all" })
    );
    assert!(body.get("resumed").is_none());

    for (label, payload) in [
        ("custom image", json!({ "image": "my-team/custom:v1" })),
        ("persistent processes", json!({ "persistent": "processes" })),
        (
            "mounts",
            json!({ "mounts": { "/data": { "drive": "d1", "mode": "read-write" } } }),
        ),
        ("credentials", json!({ "credentials": { "npm": true } })),
        ("networkId", json!({ "networkId": "net_123" })),
        ("region", json!({ "region": "iad1" })),
        ("failoverRegions", json!({ "failoverRegions": ["sfo1"] })),
        (
            "expiryNotificationLeadTime",
            json!({ "expiryNotificationLeadTime": 60_000 }),
        ),
    ] {
        let response = send(&app, "POST", "/v3/sandboxes", Some(payload)).await;
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED, "{label}");
        let body = json_body(response).await;
        assert_eq!(body["code"], json!("unsupported"), "{label}");
        assert_eq!(body["error"]["code"], json!("unsupported"), "{label}");
        assert_eq!(body["error"]["message"], body["message"], "{label}");
    }

    for (label, payload) in [
        (
            "both image and runtime",
            json!({ "image": "vercel/sandbox/node:24", "runtime": "node24" }),
        ),
        ("invalid architecture", json!({ "architecture": "riscv64" })),
        (
            "invalid persistent string",
            json!({ "persistent": "always" }),
        ),
        ("empty image", json!({ "image": "   " })),
    ] {
        let response = send(&app, "POST", "/v3/sandboxes", Some(payload)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        let body = json_body(response).await;
        assert_eq!(body["code"], json!("invalid_request"), "{label}");
    }
}

#[tokio::test]
async fn list_sandboxes_supports_tags_status_updated_at_and_pagination_count() {
    let app = app();
    for (name, env) in [("tag-a", "dev"), ("tag-b", "prod"), ("tag-c", "dev")] {
        let response = send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({ "name": name, "tags": { "env": env } })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let listed = send(
        &app,
        "GET",
        "/v2/sandboxes?tags=env%3Adev&sortBy=statusUpdatedAt&sortOrder=desc",
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let body = json_body(listed).await;
    assert_eq!(body["pagination"]["count"], json!(2));
    assert!(body["pagination"]["next"].is_null());
    let mut names: Vec<&str> = body["sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, vec!["tag-a", "tag-c"]);

    let bad_tag = send(&app, "GET", "/v2/sandboxes?tags=missing-colon", None).await;
    assert_eq!(bad_tag.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn snapshot_get_delete_and_list_sessions_and_mkdir_match_5x_schemas() {
    let app = app();
    let created = json_body(
        send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({ "name": "ops-box", "persistent": true })),
        )
        .await,
    )
    .await;
    let session_id = created["session"]["id"].as_str().unwrap();

    // fs/mkdir accepts valid paths and rejects traversal.
    let mkdir_ok = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/fs/mkdir"),
        Some(json!({ "path": "nested/dir" })),
    )
    .await;
    assert_eq!(mkdir_ok.status(), StatusCode::OK);
    assert_eq!(json_body(mkdir_ok).await, json!({}));

    let mkdir_bad = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/fs/mkdir"),
        Some(json!({ "path": "../escape" })),
    )
    .await;
    assert_eq!(mkdir_bad.status(), StatusCode::BAD_REQUEST);

    // GET /v2/sandboxes/sessions returns CursorPagination with count.
    let sessions = send(&app, "GET", "/v2/sandboxes/sessions?name=ops-box", None).await;
    assert_eq!(sessions.status(), StatusCode::OK);
    let body = json_body(sessions).await;
    assert_eq!(body["pagination"], json!({ "count": 1, "next": null }));
    assert_eq!(body["sessions"][0]["id"], json!(session_id));

    let missing_sessions = send(&app, "GET", "/v2/sandboxes/sessions?name=unknown", None).await;
    assert_eq!(missing_sessions.status(), StatusCode::OK);
    assert_eq!(
        json_body(missing_sessions).await,
        json!({ "sessions": [], "pagination": { "count": 0, "next": null } })
    );

    // Snapshot get, list with sortOrder=desc, and delete returning { snapshot: { status: "deleted" } }.
    let snap = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session_id}/snapshot"),
            None,
        )
        .await,
    )
    .await;
    let snap_id = snap["snapshot"]["id"].as_str().unwrap();

    let fetched = send(
        &app,
        "GET",
        &format!("/v2/sandboxes/snapshots/{snap_id}"),
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);
    let fetched_body = json_body(fetched).await;
    assert_eq!(fetched_body["snapshot"]["id"], json!(snap_id));
    assert_eq!(fetched_body["snapshot"]["status"], json!("created"));

    let listed = send(
        &app,
        "GET",
        "/v2/sandboxes/snapshots?name=ops-box&sortOrder=desc",
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = json_body(listed).await;
    assert_eq!(listed_body["pagination"]["count"], json!(1));
    assert_eq!(listed_body["snapshots"][0]["id"], json!(snap_id));

    let deleted = send(
        &app,
        "DELETE",
        &format!("/v2/sandboxes/snapshots/{snap_id}"),
        None,
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::OK);
    let deleted_body = json_body(deleted).await;
    assert_eq!(deleted_body["snapshot"]["id"], json!(snap_id));
    assert_eq!(deleted_body["snapshot"]["status"], json!("deleted"));

    let missing = send(
        &app,
        "GET",
        &format!("/v2/sandboxes/snapshots/{snap_id}"),
        None,
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn stopped_session_returns_410_gone_and_resume_sets_resumed_flag() {
    let app = app();
    let created = json_body(
        send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({ "name": "resume-box", "persistent": true })),
        )
        .await,
    )
    .await;
    let session_id = created["session"]["id"].as_str().unwrap();

    // Start a command before stopping so command readback/logs/kill endpoints can be verified on a stopped session.
    let started_cmd = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session_id}/cmd"),
            Some(json!({ "command": "echo", "args": ["before-stop"] })),
        )
        .await,
    )
    .await;
    let cmd_id = started_cmd["command"]["id"].as_str().unwrap();

    let stopped = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/stop"),
        None,
    )
    .await;
    assert_eq!(stopped.status(), StatusCode::OK);

    // Session runtime operations on a stopped sandbox return 410 Gone so @vercel/sandbox auto-resumes.
    for (label, method, uri, payload) in [
        (
            "cmd",
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/cmd"),
            Some(json!({ "command": "echo", "args": ["hi"] })),
        ),
        (
            "cmd/get",
            "GET",
            format!("/v2/sandboxes/sessions/{session_id}/cmd/{cmd_id}"),
            None,
        ),
        (
            "cmd/wait",
            "GET",
            format!("/v2/sandboxes/sessions/{session_id}/cmd/{cmd_id}?wait=true"),
            None,
        ),
        (
            "cmd/logs",
            "GET",
            format!("/v2/sandboxes/sessions/{session_id}/cmd/{cmd_id}/logs"),
            None,
        ),
        (
            "cmd/kill",
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/cmd/{cmd_id}/kill"),
            Some(json!({ "signal": 15 })),
        ),
        (
            "fs/read",
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/fs/read"),
            Some(json!({ "path": "/etc/hostname" })),
        ),
        (
            "fs/mkdir",
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/fs/mkdir"),
            Some(json!({ "path": "dir" })),
        ),
        (
            "snapshot",
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/snapshot"),
            None,
        ),
    ] {
        let response = send(&app, method, &uri, payload).await;
        assert_eq!(response.status(), StatusCode::GONE, "{label}");
        let body = json_body(response).await;
        assert_eq!(body["code"], json!("sandbox_stopped"), "{label}");
        assert_eq!(body["error"]["code"], json!("sandbox_stopped"), "{label}");
    }

    let resumed = send(&app, "GET", "/v2/sandboxes/resume-box?resume=true", None).await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let resumed_body = json_body(resumed).await;
    assert_eq!(resumed_body["resumed"], json!(true));
    assert_eq!(resumed_body["sandbox"]["status"], json!("running"));

    // Calling ?resume=true when already running does not report resumed: true.
    let already_running = send(&app, "GET", "/v2/sandboxes/resume-box?resume=true", None).await;
    assert_eq!(already_running.status(), StatusCode::OK);
    let running_body = json_body(already_running).await;
    assert!(running_body.get("resumed").is_none());
}

#[tokio::test]
async fn unsupported_5x_endpoints_and_patch_fields_fail_closed_with_501() {
    let app = app();
    let created = json_body(
        send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({ "name": "unsupported-box" })),
        )
        .await,
    )
    .await;
    let session_id = created["session"]["id"].as_str().unwrap();

    for (idx, (method, uri, body)) in [
        (
            "POST",
            "/v2/sandboxes/unsupported-box/fork".to_string(),
            Some(json!({ "image": "vercel/sandbox/ubuntu" })),
        ),
        (
            "POST",
            "/v2/sandboxes/unsupported-box/fork".to_string(),
            Some(json!({ "region": "iad1" })),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/interactive"),
            Some(json!({})),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/cmd/cmd-1/stdin"),
            Some(json!({ "close": true })),
        ),
        (
            "GET",
            "/v2/sandboxes/snapshots/tree?snapshotId=abc".to_string(),
            None,
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{session_id}/cmd"),
            Some(json!({ "command": "cat", "attachStdin": true })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "image": "vercel/sandbox/ubuntu" })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "networkId": "net_1" })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "networkId": null })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "mounts": {} })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "region": "fra1" })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "failoverRegions": ["sfo1"] })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "expiryNotificationLeadTime": 60_000 })),
        ),
        (
            "PATCH",
            "/v2/sandboxes/unsupported-box".to_string(),
            Some(json!({ "persistent": "processes" })),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let response = send(&app, method, &uri, body).await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_IMPLEMENTED,
            "unsupported case #{idx} ({method})"
        );
        assert_eq!(json_body(response).await["code"], json!("unsupported"));
    }
}

/// Provider wrapper that accepts any network policy so we can test response redaction.
#[derive(Clone, Default)]
struct PolicyAcceptingProvider {
    inner: InMemorySandboxProvider,
    policies: Arc<
        std::sync::Mutex<
            std::collections::BTreeMap<SandboxId, guest_sandbox_core::RedactedNetworkPolicy>,
        >,
    >,
}

impl PolicyAcceptingProvider {
    fn attach_policy(&self, mut info: SandboxInfo) -> SandboxInfo {
        if let Some(policy) = self.policies.lock().unwrap().get(&info.id).cloned() {
            info.network_policy = Some(policy);
        }
        info
    }
}

impl SandboxProvider for PolicyAcceptingProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        self.inner.capabilities()
    }

    fn create_sandbox(
        &self,
        mut request: guest_sandbox_core::CreateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        let redacted = request
            .network_policy
            .take()
            .map(|policy| policy.redacted());
        let provider = self.clone();
        Box::pin(async move {
            let mut info = provider.inner.create_sandbox(request).await?;
            if let Some(policy) = redacted {
                provider
                    .policies
                    .lock()
                    .unwrap()
                    .insert(info.id, policy.clone());
                info.network_policy = Some(policy);
            }
            Ok(info)
        })
    }

    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        Box::pin(async move {
            let info = provider.inner.get_sandbox(sandbox_id).await?;
            Ok(provider.attach_policy(info))
        })
    }

    fn update_sandbox(
        &self,
        sandbox_id: SandboxId,
        mut request: guest_sandbox_core::UpdateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        let redacted = request
            .network_policy
            .take()
            .map(|policy| policy.redacted());
        let provider = self.clone();
        Box::pin(async move {
            let info = provider.inner.update_sandbox(sandbox_id, request).await?;
            if let Some(policy) = redacted {
                provider.policies.lock().unwrap().insert(sandbox_id, policy);
            }
            Ok(provider.attach_policy(info))
        })
    }

    fn stop_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        Box::pin(async move {
            let info = provider.inner.stop_sandbox(sandbox_id).await?;
            Ok(provider.attach_policy(info))
        })
    }

    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        Box::pin(async move {
            let info = provider.inner.resume_sandbox(sandbox_id).await?;
            Ok(provider.attach_policy(info))
        })
    }

    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.delete_sandbox(sandbox_id)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::CreateCommandRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.create_command(sandbox_id, request)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: guest_sandbox_core::CommandId,
        wait: guest_sandbox_core::CommandWait,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.get_command(sandbox_id, command_id, wait)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: guest_sandbox_core::CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.signal_command(sandbox_id, command_id, signal)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::WriteFilesRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }

    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::SandboxTimeoutInfo> {
        self.inner.extend_timeout(sandbox_id, request)
    }

    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()> {
        let provider = self.clone();
        Box::pin(async move {
            provider
                .policies
                .lock()
                .unwrap()
                .insert(sandbox_id, request.redacted());
            Ok(())
        })
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::CreateSnapshotRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request)
    }

    fn resolve_sandbox_id(&self, name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        self.inner.resolve_sandbox_id(name_or_id)
    }

    fn resolve_session(
        &self,
        session_id: guest_sandbox_core::SessionId,
    ) -> ProviderFuture<'_, guest_sandbox_core::ResolvedSession> {
        let provider = self.clone();
        Box::pin(async move {
            match provider.inner.resolve_session(session_id).await? {
                guest_sandbox_core::ResolvedSession::Current(info) => Ok(
                    guest_sandbox_core::ResolvedSession::Current(provider.attach_policy(info)),
                ),
                guest_sandbox_core::ResolvedSession::Retired { sandbox, retired } => {
                    Ok(guest_sandbox_core::ResolvedSession::Retired {
                        sandbox: provider.attach_policy(sandbox),
                        retired,
                    })
                }
            }
        })
    }
}

#[tokio::test]
async fn network_policy_responses_echo_redacted_rules_without_leaking_secrets() {
    let app = api_router(DaemonState::from_arc(Arc::new(
        PolicyAcceptingProvider::default(),
    )));
    let created = json_body(
        send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({ "name": "policy-box", "persistent": true })),
        )
        .await,
    )
    .await;
    let session_id = created["session"]["id"].as_str().unwrap();

    let updated = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
        Some(json!({
            "allow": {
                "api.example.com": [
                    {
                        "match": {
                            "method": ["POST"],
                            "path": { "startsWith": "/v1/" },
                            "headers": [
                                { "key": { "exact": "x-api-key" }, "value": { "exact": "placeholder-secret" } }
                            ],
                            "queryString": [
                                { "key": { "exact": "token" }, "value": { "exact": "query-secret" } }
                            ]
                        },
                        "transform": [{ "headers": { "authorization": "Bearer top-secret" } }]
                    },
                    {
                        "match": { "path": { "startsWith": "/public/" } },
                        "transform": [{ "headers": {} }]
                    },
                    {
                        "forwardURL": "https://proxy.example.test/secret-path?key=url-secret"
                    }
                ]
            },
            "subnets": { "deny": ["169.254.0.0/16"] }
        })),
    )
    .await;
    assert_eq!(updated.status(), StatusCode::OK);
    let body = json_body(updated).await;
    let rendered = body.to_string();
    for (idx, forbidden) in [
        "top-secret",
        "placeholder-secret",
        "query-secret",
        "secret-path",
        "url-secret",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !rendered.contains(forbidden),
            "redaction fixture #{idx} leaked in response"
        );
    }
    let policy = &body["session"]["networkPolicy"];
    assert_eq!(policy["mode"], json!("custom"));
    assert_eq!(policy["allowedDomains"], json!(["api.example.com"]));
    assert_eq!(policy["deniedCIDRs"], json!(["169.254.0.0/16"]));
    assert_eq!(
        policy["injectionRules"][0]["headerNames"],
        json!(["authorization"])
    );
    assert_eq!(
        policy["injectionRules"][0]["match"]["path"],
        json!({ "startsWith": "/v1/" })
    );
    assert_eq!(policy["injectionRules"][1]["headerNames"], json!([]));
    assert_eq!(
        policy["injectionRules"][1]["match"]["path"],
        json!({ "startsWith": "/public/" })
    );
    assert_eq!(
        policy["forwardRules"][0]["forwardURL"],
        json!("https://proxy.example.test")
    );

    // Direct response rules fail closed with 501.
    let direct_response = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
        Some(json!({
            "allow": { "api.example.com": [{ "response": { "statusCode": 403 } }] }
        })),
    )
    .await;
    assert_eq!(direct_response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        json_body(direct_response).await["code"],
        json!("unsupported")
    );
}

#[tokio::test]
async fn network_policy_persists_across_get_patch_resume_and_allow_all_subnets() {
    let app = api_router(DaemonState::from_arc(Arc::new(
        PolicyAcceptingProvider::default(),
    )));
    let created = json_body(
        send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({
                "name": "policy-persist-box",
                "persistent": true,
                "networkPolicy": {
                    "allow": {
                        "api.example.com": [{
                            "match": { "path": { "startsWith": "/v1/" } },
                            "transform": [{ "headers": {} }]
                        }]
                    }
                }
            })),
        )
        .await,
    )
    .await;
    let session_id = created["session"]["id"].as_str().unwrap();
    let policy = &created["sandbox"]["networkPolicy"];
    assert_eq!(policy["mode"], json!("custom"));
    assert_eq!(policy["allowedDomains"], json!(["api.example.com"]));
    assert_eq!(policy["injectionRules"][0]["headerNames"], json!([]));
    assert_eq!(
        policy["injectionRules"][0]["match"]["path"],
        json!({ "startsWith": "/v1/" })
    );

    // Unrelated PATCH, GET sandbox, GET session, and resume preserve the current redacted policy.
    let timeout_patch = json_body(
        send(
            &app,
            "PATCH",
            "/v2/sandboxes/policy-persist-box",
            Some(json!({ "timeout": 120_000 })),
        )
        .await,
    )
    .await;
    assert_eq!(&timeout_patch["sandbox"]["networkPolicy"], policy);

    let fetched =
        json_body(send(&app, "GET", "/v2/sandboxes/policy-persist-box", None).await).await;
    assert_eq!(&fetched["sandbox"]["networkPolicy"], policy);
    assert_eq!(&fetched["session"]["networkPolicy"], policy);

    let fetched_session = json_body(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/sessions/{session_id}"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(&fetched_session["session"]["networkPolicy"], policy);

    let stop_uri = format!("/v2/sandboxes/sessions/{session_id}/stop");
    assert_eq!(
        send(&app, "POST", &stop_uri, None).await.status(),
        StatusCode::OK
    );
    let resumed = json_body(
        send(
            &app,
            "GET",
            "/v2/sandboxes/policy-persist-box?resume=true",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(&resumed["sandbox"]["networkPolicy"], policy);
    assert_eq!(&resumed["session"]["networkPolicy"], policy);
    let resumed_session_id = resumed["session"]["id"]
        .as_str()
        .expect("resumed session id");
    assert_ne!(resumed_session_id, session_id);

    // Subnet-bearing allow-all preserves unrestricted host access via allowedDomains: ["*"].
    let policy_uri = format!("/v2/sandboxes/sessions/{resumed_session_id}/network-policy");
    let allow_all_subnets = json_body(
        send(
            &app,
            "POST",
            &policy_uri,
            Some(json!({ "mode": "allow-all", "subnets": { "deny": ["169.254.0.0/16"] } })),
        )
        .await,
    )
    .await;
    assert_eq!(
        allow_all_subnets["session"]["networkPolicy"],
        json!({ "mode": "custom", "allowedDomains": ["*"], "deniedCIDRs": ["169.254.0.0/16"] })
    );
}

type ImageMetaMap = Arc<
    std::sync::Mutex<std::collections::BTreeMap<SandboxId, (Option<String>, Option<String>, bool)>>,
>;

#[derive(Clone, Default)]
struct CustomImageTestProvider {
    inner: InMemorySandboxProvider,
    image_meta: ImageMetaMap,
}

impl CustomImageTestProvider {
    fn attach_image_meta(&self, mut info: SandboxInfo) -> SandboxInfo {
        if let Some((image, default_cwd, persist_processes)) =
            self.image_meta.lock().unwrap().get(&info.id).cloned()
        {
            info.image = image;
            info.default_cwd = default_cwd;
            info.persist_processes = persist_processes;
        }
        info
    }
}

impl SandboxProvider for CustomImageTestProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut caps = inner.capabilities().await?;
            caps.features
                .push(guest_sandbox_core::SandboxFeature::ProcessPersistence);
            Ok(caps)
        })
    }

    fn create_sandbox(
        &self,
        mut request: guest_sandbox_core::CreateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        let requested_image = request.image.take();
        let requested_persist_processes = request.persist_processes;
        request.persist_processes = false;
        let default_cwd = requested_image
            .as_deref()
            .filter(|img| *img == "caddy:2-alpine")
            .map(|_| "/srv".to_string());
        let provider = self.clone();
        Box::pin(async move {
            let mut info = provider.inner.create_sandbox(request).await?;
            if requested_image.is_some() || requested_persist_processes {
                provider.image_meta.lock().unwrap().insert(
                    info.id,
                    (
                        requested_image.clone(),
                        default_cwd.clone(),
                        requested_persist_processes,
                    ),
                );
                info.image = requested_image;
                info.default_cwd = default_cwd;
                info.persist_processes = requested_persist_processes;
            }
            Ok(info)
        })
    }

    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        Box::pin(async move {
            let info = provider.inner.get_sandbox(sandbox_id).await?;
            Ok(provider.attach_image_meta(info))
        })
    }

    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.delete_sandbox(sandbox_id)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::CreateCommandRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.create_command(sandbox_id, request)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: guest_sandbox_core::CommandId,
        wait: guest_sandbox_core::CommandWait,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.get_command(sandbox_id, command_id, wait)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: guest_sandbox_core::CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.signal_command(sandbox_id, command_id, signal)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::WriteFilesRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::ReadFileRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }

    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::SandboxTimeoutInfo> {
        self.inner.extend_timeout(sandbox_id, request)
    }

    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()> {
        self.inner.set_network_policy(sandbox_id, request)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::CreateSnapshotRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request)
    }

    fn resolve_sandbox_id(&self, name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        self.inner.resolve_sandbox_id(name_or_id)
    }

    fn resolve_session(
        &self,
        session_id: guest_sandbox_core::SessionId,
    ) -> ProviderFuture<'_, guest_sandbox_core::ResolvedSession> {
        let provider = self.clone();
        Box::pin(async move {
            match provider.inner.resolve_session(session_id).await? {
                guest_sandbox_core::ResolvedSession::Current(info) => Ok(
                    guest_sandbox_core::ResolvedSession::Current(provider.attach_image_meta(info)),
                ),
                guest_sandbox_core::ResolvedSession::Retired { sandbox, retired } => {
                    Ok(guest_sandbox_core::ResolvedSession::Retired {
                        sandbox: provider.attach_image_meta(sandbox),
                        retired,
                    })
                }
            }
        })
    }
}

#[tokio::test]
async fn v3_create_custom_image_propagates_image_and_workdir_across_sdk_endpoints() {
    let app = api_router(DaemonState::from_arc(Arc::new(
        CustomImageTestProvider::default(),
    )));

    let created = send(
        &app,
        "POST",
        "/v3/sandboxes",
        Some(json!({
            "name": "caddy-box",
            "image": "caddy:2-alpine"
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let body = json_body(created).await;
    assert_eq!(body["sandbox"]["image"], json!("caddy:2-alpine"));
    assert_eq!(body["sandbox"]["cwd"], json!("/srv"));
    assert_eq!(body["session"]["cwd"], json!("/srv"));
    let session_id = body["session"]["id"].as_str().unwrap();

    let fetched = json_body(send(&app, "GET", "/v2/sandboxes/caddy-box", None).await).await;
    assert_eq!(fetched["sandbox"]["image"], json!("caddy:2-alpine"));
    assert_eq!(fetched["sandbox"]["cwd"], json!("/srv"));
    assert_eq!(fetched["session"]["cwd"], json!("/srv"));

    let mk = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/fs/mkdir"),
        Some(json!({ "path": "site" })),
    )
    .await;
    assert_eq!(mk.status(), StatusCode::OK);

    let cmd_res = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/cmd"),
        Some(json!({ "command": "echo", "args": ["ok"], "wait": false })),
    )
    .await;
    assert_eq!(cmd_res.status(), StatusCode::CREATED);
    let cmd_body = json_body(cmd_res).await;
    assert_eq!(cmd_body["command"]["cwd"], json!("/srv"));
}

#[tokio::test]
async fn v3_create_persistent_processes_succeeds_when_provider_supports_it() {
    let app = api_router(DaemonState::from_arc(Arc::new(
        CustomImageTestProvider::default(),
    )));

    let caps = json_body(send(&app, "GET", "/capabilities", None).await).await;
    let features = caps["provider"]["features"].as_array().unwrap();
    assert!(
        features.iter().any(|value| value == "process_persistence"),
        "expected process_persistence feature in {caps}"
    );

    let created = send(
        &app,
        "POST",
        "/v3/sandboxes",
        Some(json!({
            "name": "proc-persist-box",
            "persistent": "processes"
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let body = json_body(created).await;
    // @vercel/sandbox 5.x Zod schema expects boolean `sandbox.persistent`.
    assert_eq!(body["sandbox"]["persistent"], json!(true));
    assert_eq!(body["sandbox"]["persistenceMode"], json!("processes"));

    let fetched = json_body(send(&app, "GET", "/v2/sandboxes/proc-persist-box", None).await).await;
    assert_eq!(fetched["sandbox"]["persistent"], json!(true));
    assert_eq!(fetched["sandbox"]["persistenceMode"], json!("processes"));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn fork_sandbox_clones_files_defaults_to_deny_all_and_supports_stopped_source() {
    let app = app();
    let created = json_body(
        send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({
                "name": "fork-src",
                "persistent": true,
                "tags": { "env": "dev" },
                "networkPolicy": { "mode": "allow-all" },
            })),
        )
        .await,
    )
    .await;
    let source_id = created["session"]["id"].as_str().unwrap().to_string();

    // Seed a file into the source sandbox.
    let mut gz_bytes = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut gz_bytes, flate2::Compression::fast());
        let mut builder = tar::Builder::new(gz);
        let payload = b"from-source\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "note.txt", &payload[..])
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    let write_req = Request::builder()
        .method("POST")
        .uri(format!("/v2/sandboxes/sessions/{source_id}/fs/write"))
        .header("content-type", "application/gzip")
        .body(Body::from(gz_bytes))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(write_req).await.unwrap().status(),
        StatusCode::OK
    );

    // Fork while source is Running: inherits tags/persistence, defaults networkPolicy to deny-all.
    let fork1_resp = send(
        &app,
        "POST",
        "/v2/sandboxes/fork-src/fork",
        Some(json!({ "name": "fork-live" })),
    )
    .await;
    assert_eq!(fork1_resp.status(), StatusCode::CREATED);
    let fork1 = json_body(fork1_resp).await;
    assert_eq!(fork1["sandbox"]["name"], "fork-live");
    assert_eq!(fork1["sandbox"]["persistent"], true);
    assert_eq!(fork1["sandbox"]["tags"], json!({ "env": "dev" }));
    assert_eq!(fork1["sandbox"]["networkPolicy"]["mode"], "deny-all");
    let fork1_id = fork1["session"]["id"].as_str().unwrap().to_string();

    // Verify file content was cloned into fork1.
    let read_fork1 = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{fork1_id}/fs/read"),
        Some(json!({ "path": "/note.txt" })),
    )
    .await;
    assert_eq!(read_fork1.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(read_fork1.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .unwrap();
    assert_eq!(&body_bytes[..], b"from-source\n");

    // Stop the persistent source and fork it while Stopped.
    assert_eq!(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{source_id}/stop"),
            Some(json!({})),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let fork2_resp = send(
        &app,
        "POST",
        "/v2/sandboxes/fork-src/fork",
        Some(json!({ "name": "fork-from-stopped", "persistent": false })),
    )
    .await;
    assert_eq!(fork2_resp.status(), StatusCode::CREATED);
    let fork2 = json_body(fork2_resp).await;
    assert_eq!(fork2["sandbox"]["name"], "fork-from-stopped");
    assert_eq!(fork2["sandbox"]["persistent"], false);
    assert_eq!(fork2["session"]["status"], "running");
    let fork2_id = fork2["session"]["id"].as_str().unwrap().to_string();
    let read_fork2 = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{fork2_id}/fs/read"),
        Some(json!({ "path": "/note.txt" })),
    )
    .await;
    assert_eq!(read_fork2.status(), StatusCode::OK);
    let body2 = axum::body::to_bytes(read_fork2.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .unwrap();
    assert_eq!(&body2[..], b"from-source\n");

    // UUID-shaped fork name preserves the requested UUID as the fork's identity.
    let explicit_uuid = "11111111-2222-4333-8444-555555555555";
    let fork3_resp = send(
        &app,
        "POST",
        "/v2/sandboxes/fork-src/fork",
        Some(json!({ "name": explicit_uuid })),
    )
    .await;
    assert_eq!(fork3_resp.status(), StatusCode::CREATED);
    let fork3 = json_body(fork3_resp).await;
    assert!(fork3["session"]["id"]
        .as_str()
        .unwrap()
        .starts_with(guest_sandbox_core::SESSION_ID_PREFIX));
    assert_eq!(fork3["sandbox"]["currentSessionId"], fork3["session"]["id"]);
    assert_eq!(fork3["sandbox"]["name"], explicit_uuid);
}

#[tokio::test]
async fn v3_create_validates_local_mounts_and_rejects_invalid_paths_or_persistent_processes() {
    let app = app();
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    // Valid localMounts (defaulting readOnly to true when omitted).
    let created = send(
        &app,
        "POST",
        "/v3/sandboxes",
        Some(json!({
            "name": "mounted-box",
            "localMounts": [
                {
                    "hostPath": data_dir.display().to_string(),
                    "guestPath": "/mnt/data"
                }
            ]
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    // Invalid guest paths (`/etc/foo`, `/`, `..`) return 400 InvalidRequest.
    for bad_guest in ["/etc/foo", "/", "/mnt/../etc"] {
        let resp = send(
            &app,
            "POST",
            "/v3/sandboxes",
            Some(json!({
                "localMounts": [
                    {
                        "hostPath": data_dir.display().to_string(),
                        "guestPath": bad_guest,
                        "readOnly": true
                    }
                ]
            })),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for guestPath={bad_guest}"
        );
    }

    // Combining localMounts with persistent: "processes" returns 501 Unsupported.
    let persistent_proc = send(
        &app,
        "POST",
        "/v3/sandboxes",
        Some(json!({
            "persistent": "processes",
            "localMounts": [
                {
                    "hostPath": data_dir.display().to_string(),
                    "guestPath": "/mnt/data",
                    "readOnly": false
                }
            ]
        })),
    )
    .await;
    assert_eq!(persistent_proc.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn v4_sandboxes_accepts_create_env_and_fails_closed_on_unsupported_fields() {
    let app = app();

    // POST /v4/sandboxes mirrors /v3/sandboxes (including ignored cloud projectId and create.env).
    let created_resp = send(
        &app,
        "POST",
        "/v4/sandboxes",
        Some(json!({
            "name": "v4-box",
            "projectId": "prj_local_ignored",
            "persistent": true,
            "ports": [3000],
            "env": {
                "APP_ENV": "staging",
                "FEATURE_FLAG": "on"
            }
        })),
    )
    .await;
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created = json_body(created_resp).await;
    assert_eq!(created["sandbox"]["name"], json!("v4-box"));
    assert_eq!(created["sandbox"]["persistent"], json!(true));
    assert!(created["session"]["id"]
        .as_str()
        .unwrap()
        .starts_with(guest_sandbox_core::SESSION_ID_PREFIX));
    assert_eq!(created["routes"].as_array().unwrap().len(), 1);
    assert_eq!(created["routes"][0]["port"], json!(3000));
    // Privacy: default env is never returned in sandbox metadata or list responses.
    assert!(created["sandbox"].get("env").is_none());

    let listed = json_body(send(&app, "GET", "/v2/sandboxes", None).await).await;
    for sandbox in listed["sandboxes"].as_array().unwrap() {
        assert!(sandbox.get("env").is_none());
    }
    let fetched = json_body(send(&app, "GET", "/v2/sandboxes/v4-box", None).await).await;
    assert!(fetched["sandbox"].get("env").is_none());

    // Unsupported v4 fields continue to fail closed with 501 Not Implemented.
    for (label, payload) in [
        (
            "mounts",
            json!({ "mounts": { "vol": { "mountPath": "/mnt/vol" } } }),
        ),
        (
            "expiryNotificationLeadTime",
            json!({ "expiryNotificationLeadTime": 60_000 }),
        ),
        ("nonlocal region", json!({ "region": "iad1" })),
        ("failoverRegions", json!({ "failoverRegions": ["sfo1"] })),
        ("credentials", json!({ "credentials": { "token": "x" } })),
        ("networkId", json!({ "networkId": "net_123" })),
        (
            "custom image without OCI resolver",
            json!({ "image": "vercel/sandbox/universal" }),
        ),
    ] {
        let resp = send(&app, "POST", "/v4/sandboxes", Some(payload)).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_IMPLEMENTED,
            "expected 501 for v4 {label}"
        );
        assert_eq!(
            json_body(resp).await["code"],
            json!("unsupported"),
            "{label}"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn create_and_fork_env_respect_command_and_scb_precedence() {
    let provider = InMemorySandboxProvider::new();
    let app = api_router(DaemonState::new(provider.clone()));

    let created = json_body(
        send(
            &app,
            "POST",
            "/v4/sandboxes",
            Some(json!({
                "name": "precedence-box",
                "env": {
                    "FROM_CREATE": "create-only",
                    "SCB_WINS": "from-create",
                    "CMD_WINS": "from-create"
                }
            })),
        )
        .await,
    )
    .await;
    let session_id = created["session"]["id"].as_str().unwrap();
    let sandbox_id = provider.resolve_sandbox_id("precedence-box").await.unwrap();

    // Attach an SCB grant that injects SCB_WINS and CMD_WINS placeholders.
    let grant_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sessions/{session_id}/grants"),
        Some(json!({
            "grants": [{
                "spec_version": "0.1",
                "grant_id": "g-env-precedence",
                "expires_at": "2099-01-01T00:00:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "profile-env-precedence",
                    "credentials": [{
                        "id": "tok",
                        "env": ["SCB_WINS", "CMD_WINS"],
                        "files": [],
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{
                        "host": "api.example.com",
                        "port": 443,
                        "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/**"] }]
                    }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": "scb_ph_v1_cmdplaceholder0123456789",
                        "secret": { "kind": "inline", "value": "real-secret-value" }
                    }
                }
            }]
        })),
    )
    .await;
    assert_eq!(grant_resp.status(), StatusCode::OK);

    // Run a command supplying explicit CMD_WINS and CMD_ONLY.
    let cmd_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/cmd"),
        Some(json!({
            "command": "env",
            "env": {
                "CMD_WINS": "from-command",
                "CMD_ONLY": "command-only"
            }
        })),
    )
    .await;
    assert_eq!(cmd_resp.status(), StatusCode::CREATED);
    let cmd_id: guest_sandbox_core::CommandId = json_body(cmd_resp).await["command"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let observed = provider.recorded_command_env(sandbox_id, cmd_id).unwrap();
    assert_eq!(
        observed.get("FROM_CREATE").map(String::as_str),
        Some("create-only")
    );
    assert_eq!(
        observed.get("SCB_WINS").map(String::as_str),
        Some("scb_ph_v1_cmdplaceholder0123456789"),
        "active SCB grant placeholder must override sandbox create.env"
    );
    assert_eq!(
        observed.get("CMD_WINS").map(String::as_str),
        Some("from-command"),
        "explicit per-command env must override both SCB grant and create.env"
    );
    assert_eq!(
        observed.get("CMD_ONLY").map(String::as_str),
        Some("command-only")
    );

    // Fork inherits create.env and overlays fork.env without leaking source SCB grants.
    let fork_resp = send(
        &app,
        "POST",
        "/v2/sandboxes/precedence-box/fork",
        Some(json!({
            "name": "precedence-fork",
            "env": {
                "SCB_WINS": "from-fork",
                "FORK_ONLY": "fork-only"
            }
        })),
    )
    .await;
    assert_eq!(fork_resp.status(), StatusCode::CREATED);
    let fork_body = json_body(fork_resp).await;
    let fork_session_id = fork_body["session"]["id"].as_str().unwrap();
    let fork_sandbox_id = provider
        .resolve_sandbox_id("precedence-fork")
        .await
        .unwrap();

    let fork_cmd_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{fork_session_id}/cmd"),
        Some(json!({ "command": "env" })),
    )
    .await;
    assert_eq!(fork_cmd_resp.status(), StatusCode::CREATED);
    let fork_cmd_id: guest_sandbox_core::CommandId = json_body(fork_cmd_resp).await["command"]
        ["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let fork_observed = provider
        .recorded_command_env(fork_sandbox_id, fork_cmd_id)
        .unwrap();
    assert_eq!(
        fork_observed.get("FROM_CREATE").map(String::as_str),
        Some("create-only")
    );
    assert_eq!(
        fork_observed.get("SCB_WINS").map(String::as_str),
        Some("from-fork")
    );
    assert_eq!(
        fork_observed.get("CMD_WINS").map(String::as_str),
        Some("from-create")
    );
    assert_eq!(
        fork_observed.get("FORK_ONLY").map(String::as_str),
        Some("fork-only")
    );
}

#[tokio::test]
async fn sandbox_emits_ports_and_session_emits_source_sandbox_name() {
    let app = app();

    let created_resp = send(
        &app,
        "POST",
        "/v4/sandboxes",
        Some(json!({
            "name": "named-box",
            "persistent": true,
            "ports": [3000, 8080]
        })),
    )
    .await;
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created = json_body(created_resp).await;
    assert_eq!(created["sandbox"]["ports"], json!([3000, 8080]));
    assert_eq!(created["session"]["sourceSandboxName"], json!("named-box"));
    let first_session_id = created["session"]["id"].as_str().unwrap().to_string();

    let fetched_session = json_body(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/sessions/{first_session_id}"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        fetched_session["session"]["sourceSandboxName"],
        json!("named-box")
    );

    let listed_sessions = json_body(send(&app, "GET", "/v2/sandboxes/sessions", None).await).await;
    assert_eq!(
        listed_sessions["sessions"][0]["sourceSandboxName"],
        json!("named-box")
    );

    // PATCH ports updates top-level sandbox.ports as well as routes.
    let patched_resp = send(
        &app,
        "PATCH",
        "/v2/sandboxes/named-box",
        Some(json!({ "ports": [4000] })),
    )
    .await;
    assert_eq!(patched_resp.status(), StatusCode::OK);
    let patched = json_body(patched_resp).await;
    assert_eq!(patched["sandbox"]["ports"], json!([4000]));

    let fetched_box = json_body(send(&app, "GET", "/v2/sandboxes/named-box", None).await).await;
    assert_eq!(fetched_box["sandbox"]["ports"], json!([4000]));

    let listed_boxes = json_body(send(&app, "GET", "/v2/sandboxes", None).await).await;
    assert_eq!(listed_boxes["sandboxes"][0]["ports"], json!([4000]));

    // Stop + resume retires the first session and preserves sourceSandboxName on both.
    let stopped = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{first_session_id}/stop"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(stopped["session"]["sourceSandboxName"], json!("named-box"));

    let resumed =
        json_body(send(&app, "GET", "/v2/sandboxes/named-box?resume=true", None).await).await;
    let second_session_id = resumed["session"]["id"].as_str().unwrap().to_string();
    assert_ne!(second_session_id, first_session_id);
    assert_eq!(resumed["session"]["sourceSandboxName"], json!("named-box"));

    let retired = json_body(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/sessions/{first_session_id}"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(retired["session"]["status"], json!("stopped"));
    assert_eq!(retired["session"]["sourceSandboxName"], json!("named-box"));
}

struct TestClock(std::sync::atomic::AtomicU64);

impl TestClock {
    fn new(now: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(now))
    }

    fn set(&self, now: u64) {
        self.0.store(now, std::sync::atomic::Ordering::SeqCst);
    }
}

impl guest_sandbox_core::runtime::Clock for TestClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn snapshot_expiration_and_keep_last_snapshots_work_across_lifecycle() {
    let clock = Arc::new(TestClock::new(10_000));
    let provider = InMemorySandboxProvider::new().with_clock(clock.clone());
    let app = api_router(DaemonState::from_arc(Arc::new(provider)));

    // Invalid payloads fail cleanly (400 for domain validation, 422 for negative u64).
    for (label, payload) in [
        (
            "keepLastSnapshots count 0",
            json!({ "keepLastSnapshots": { "count": 0 } }),
        ),
        (
            "keepLastSnapshots scalar",
            json!({ "keepLastSnapshots": 3 }),
        ),
    ] {
        let resp = send(&app, "POST", "/v4/sandboxes", Some(payload)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{label}");
        assert_eq!(json_body(resp).await["code"], json!("invalid_request"));
    }
    assert_eq!(
        send(
            &app,
            "POST",
            "/v4/sandboxes",
            Some(json!({ "snapshotExpiration": -5 })),
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Create persistent sandbox with snapshotExpiration + keepLastSnapshots.
    let created_resp = send(
        &app,
        "POST",
        "/v4/sandboxes",
        Some(json!({
            "name": "retention-box",
            "persistent": true,
            "snapshotExpiration": 5_000,
            "keepLastSnapshots": { "count": 1, "deleteEvicted": true }
        })),
    )
    .await;
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created = json_body(created_resp).await;
    assert_eq!(created["sandbox"]["snapshotExpiration"], json!(5_000));
    assert_eq!(
        created["sandbox"]["keepLastSnapshots"],
        json!({ "count": 1, "deleteEvicted": true })
    );
    let session_id = created["session"]["id"].as_str().unwrap().to_string();

    // First snapshot inherits snapshotExpiration = 5_000 -> expiresAt = 15_000.
    let snap1_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/snapshot"),
        Some(json!({})),
    )
    .await;
    assert_eq!(snap1_resp.status(), StatusCode::CREATED);
    let snap1 = json_body(snap1_resp).await;
    let snap1_id = snap1["snapshot"]["id"].as_str().unwrap().to_string();
    assert_eq!(snap1["snapshot"]["expiresAt"], json!(15_000));

    // Resume sandbox and take a second snapshot; keepLastSnapshots.count=1 evicts snap1.
    clock.set(11_000);
    let resumed =
        json_body(send(&app, "GET", "/v2/sandboxes/retention-box?resume=true", None).await).await;
    let session2 = resumed["session"]["id"].as_str().unwrap().to_string();
    let snap2_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session2}/snapshot"),
        Some(json!({ "expiration": 2_000 })),
    )
    .await;
    assert_eq!(snap2_resp.status(), StatusCode::CREATED);
    let snap2 = json_body(snap2_resp).await;
    let snap2_id = snap2["snapshot"]["id"].as_str().unwrap().to_string();
    assert_eq!(snap2["snapshot"]["expiresAt"], json!(13_000));

    // snap1 was evicted by keepLastSnapshots.
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{snap1_id}"),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    // snap2 is still visible before 13_000.
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{snap2_id}"),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );

    // PATCH on a STOPPED persistent sandbox updates snapshotExpiration & keepLastSnapshots.
    let patched_resp = send(
        &app,
        "PATCH",
        "/v2/sandboxes/retention-box",
        Some(json!({
            "snapshotExpiration": 60_000,
            "keepLastSnapshots": { "count": 2, "deleteEvicted": false }
        })),
    )
    .await;
    assert_eq!(patched_resp.status(), StatusCode::OK);
    let patched = json_body(patched_resp).await;
    assert_eq!(patched["sandbox"]["snapshotExpiration"], json!(60_000));
    assert_eq!(
        patched["sandbox"]["keepLastSnapshots"],
        json!({ "count": 2, "deleteEvicted": false })
    );

    // Advance clock past snap2's expiration (13_000): GET returns 404, list omits it, create rejects it.
    clock.set(13_500);
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{snap2_id}"),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let listed_snaps = json_body(send(&app, "GET", "/v2/sandboxes/snapshots", None).await).await;
    assert_eq!(listed_snaps["snapshots"], json!([]));
    assert_eq!(
        send(
            &app,
            "POST",
            "/v4/sandboxes",
            Some(json!({ "source": { "type": "snapshot", "snapshotId": snap2_id } })),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Explicit expiration: 0 disables expiration even when sandbox has snapshotExpiration set.
    let resumed2 =
        json_body(send(&app, "GET", "/v2/sandboxes/retention-box?resume=true", None).await).await;
    let session3 = resumed2["session"]["id"].as_str().unwrap().to_string();
    let permanent_snap = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session3}/snapshot"),
            Some(json!({ "expiration": 0 })),
        )
        .await,
    )
    .await;
    assert!(permanent_snap["snapshot"].get("expiresAt").is_none());
}

#[tokio::test]
async fn delete_sandbox_supports_delete_orphan_snapshots_query_param() {
    let app = app();

    // Sandbox A: default DELETE preserves snapshots.
    let created_a = json_body(
        send(
            &app,
            "POST",
            "/v4/sandboxes",
            Some(json!({ "name": "keep-snaps", "persistent": true })),
        )
        .await,
    )
    .await;
    let session_a = created_a["session"]["id"].as_str().unwrap();
    let snap_a = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session_a}/snapshot"),
            Some(json!({})),
        )
        .await,
    )
    .await;
    let kept_snapshot_id = snap_a["snapshot"]["id"].as_str().unwrap();

    assert_eq!(
        send(&app, "DELETE", "/v2/sandboxes/keep-snaps", None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{kept_snapshot_id}"),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Sandbox B: DELETE ?deleteOrphanSnapshots=true deletes snapshots owned by sandbox B only.
    let created_b = json_body(
        send(
            &app,
            "POST",
            "/v4/sandboxes",
            Some(json!({ "name": "prune-snaps", "persistent": true })),
        )
        .await,
    )
    .await;
    let session_b = created_b["session"]["id"].as_str().unwrap();
    let snap_b = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session_b}/snapshot"),
            Some(json!({})),
        )
        .await,
    )
    .await;
    let pruned_snapshot_id = snap_b["snapshot"]["id"].as_str().unwrap();

    assert_eq!(
        send(
            &app,
            "DELETE",
            "/v2/sandboxes/prune-snaps?deleteOrphanSnapshots=true",
            None,
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{pruned_snapshot_id}"),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    // Sandbox A's snapshot remains untouched.
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{kept_snapshot_id}"),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn keep_last_snapshots_defaults_delete_evicted_honors_expiration_and_clears_on_null_patch() {
    let clock = Arc::new(TestClock::new(20_000));
    let provider = InMemorySandboxProvider::new().with_clock(clock.clone());
    let app = api_router(DaemonState::from_arc(Arc::new(provider)));

    // Unknown field in keepLastSnapshots is rejected with 400 invalid_request.
    let unknown_field = send(
        &app,
        "POST",
        "/v4/sandboxes",
        Some(json!({
            "keepLastSnapshots": { "count": 1, "extra": true }
        })),
    )
    .await;
    assert_eq!(unknown_field.status(), StatusCode::BAD_REQUEST);

    // Omitting deleteEvicted defaults to true (evicts older snapshots).
    let created = json_body(
        send(
            &app,
            "POST",
            "/v4/sandboxes",
            Some(json!({
                "name": "default-evict-box",
                "persistent": true,
                "snapshotExpiration": 5_000,
                "keepLastSnapshots": { "count": 1, "expiration": 60_000 }
            })),
        )
        .await,
    )
    .await;
    assert_eq!(
        created["sandbox"]["keepLastSnapshots"],
        json!({ "count": 1, "expiration": 60_000, "deleteEvicted": true })
    );
    let session1 = created["session"]["id"].as_str().unwrap();

    // First snapshot uses keepLastSnapshots.expiration (60_000) rather than snapshotExpiration (5_000).
    let snap1 = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session1}/snapshot"),
            Some(json!({})),
        )
        .await,
    )
    .await;
    let snap1_id = snap1["snapshot"]["id"].as_str().unwrap().to_string();
    assert_eq!(snap1["snapshot"]["expiresAt"], json!(80_000));

    // Second snapshot evicts snap1 immediately because deleteEvicted defaulted to true.
    clock.set(21_000);
    let resumed1 = json_body(
        send(
            &app,
            "GET",
            "/v2/sandboxes/default-evict-box?resume=true",
            None,
        )
        .await,
    )
    .await;
    let session2 = resumed1["session"]["id"].as_str().unwrap();
    let snap2 = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session2}/snapshot"),
            Some(json!({})),
        )
        .await,
    )
    .await;
    let snap2_id = snap2["snapshot"]["id"].as_str().unwrap().to_string();
    assert_eq!(snap2["snapshot"]["expiresAt"], json!(81_000));
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{snap1_id}"),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Switching deleteEvicted to false preserves evicted snapshots with their existing expiration
    // even if the clock has already passed created_at + sandbox.snapshotExpiration (21_000 + 5_000).
    let patched_non_delete = json_body(
        send(
            &app,
            "PATCH",
            "/v2/sandboxes/default-evict-box",
            Some(json!({
                "keepLastSnapshots": { "count": 1, "expiration": 60_000, "deleteEvicted": false }
            })),
        )
        .await,
    )
    .await;
    assert_eq!(
        patched_non_delete["sandbox"]["keepLastSnapshots"],
        json!({ "count": 1, "expiration": 60_000, "deleteEvicted": false })
    );

    clock.set(30_000);
    let resumed2 = json_body(
        send(
            &app,
            "GET",
            "/v2/sandboxes/default-evict-box?resume=true",
            None,
        )
        .await,
    )
    .await;
    let session3 = resumed2["session"]["id"].as_str().unwrap();
    let snap3 = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session3}/snapshot"),
            Some(json!({})),
        )
        .await,
    )
    .await;
    let snap3_id = snap3["snapshot"]["id"].as_str().unwrap().to_string();
    assert_eq!(snap3["snapshot"]["expiresAt"], json!(90_000));

    // snap2 was evicted with deleteEvicted=false: not deleted and retains its promised expiresAt (81_000).
    let snap2_after = json_body(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{snap2_id}"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(snap2_after["snapshot"]["expiresAt"], json!(81_000));

    // PATCH with keepLastSnapshots: null clears the policy completely.
    let cleared = json_body(
        send(
            &app,
            "PATCH",
            "/v2/sandboxes/default-evict-box",
            Some(json!({ "keepLastSnapshots": null })),
        )
        .await,
    )
    .await;
    assert!(cleared["sandbox"].get("keepLastSnapshots").is_none());

    // Subsequent snapshot after clearing uses sandbox snapshotExpiration (5_000) and does not evict snap3.
    clock.set(31_000);
    let resumed3 = json_body(
        send(
            &app,
            "GET",
            "/v2/sandboxes/default-evict-box?resume=true",
            None,
        )
        .await,
    )
    .await;
    let session4 = resumed3["session"]["id"].as_str().unwrap();
    let snap4 = json_body(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{session4}/snapshot"),
            Some(json!({})),
        )
        .await,
    )
    .await;
    assert_eq!(snap4["snapshot"]["expiresAt"], json!(36_000));
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/v2/sandboxes/snapshots/{snap3_id}"),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
}
