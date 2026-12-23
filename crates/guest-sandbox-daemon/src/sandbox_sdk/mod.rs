//! `/v2/sandboxes` (plus `/v3` and `/v4` create) HTTP API handlers.

mod files;
mod timeouts;
mod wire;

#[cfg(test)]
pub(crate) use files::SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES;
pub(crate) use timeouts::SdkCommandTimeouts;
pub(crate) use wire::{sdk_create_command_request, SdkCreateCommandRequest};

use crate::{
    session::{
        resolve_sdk_sandbox_id, resolve_sdk_session, run_admitted_pinned_session_operation,
        ActiveSessionGuard, PinnedSession,
    },
    DaemonError, DaemonState,
};
use axum::{
    body::Body,
    extract::{rejection::JsonRejection, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use files::{sdk_mkdir, sdk_read_file, sdk_write_files};
use guest_sandbox_core::{
    validate_route_requests, CommandWait, CreateSnapshotRequest, ExtendSandboxTimeoutRequest,
    KeepLastSnapshotsUpdate, ListSandboxesRequest, ListSnapshotsRequest, NetworkPolicy,
    ResolvedSession, SandboxError, SandboxId, SandboxServiceBinding, SandboxServiceProtocol,
    ServiceRegistrationSpec, SessionId, SetSandboxServicesRequest, UpdateSandboxRequest,
    MAX_SANDBOX_SERVICES,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use timeouts::{sdk_command_wait_duration, validate_sdk_command_timeout, wait_for_sdk_command};
use wire::{
    browser_resume_allowed, command_response_default_cwd, parse_sdk_command_id,
    parse_sdk_keep_last_snapshots, parse_sdk_snapshot_id, read_optional_sdk_json,
    sdk_command_finished_response, sdk_command_response, sdk_command_stream_response,
    sdk_create_sandbox_request, sdk_fork_sandbox_request, sdk_logs_response,
    sdk_network_policy_request, sdk_policy_lease_expiry, sdk_retired_session_value,
    sdk_route_request, sdk_routes_value, sdk_sandbox_and_session_response, sdk_sandbox_value,
    sdk_session_value, sdk_snapshot_value, sdk_snapshot_value_with_status,
    validate_sandbox_timeout, SdkCommandQuery, SdkCreateSandboxRequest, SdkCreateSnapshotRequest,
    SdkExtendTimeoutRequest, SdkForkSandboxRequest, SdkKillCommandRequest, SdkSetServicesRequest,
    SdkUpdateSandboxRequest, SDK_DEFAULT_REGION,
};

pub(crate) const SDK_DEFAULT_CWD: &str = "/vercel/sandbox";
pub(crate) const SDK_DEFAULT_VCPUS: u16 = 2;
pub(crate) const SDK_DEFAULT_MEMORY_MIB: u64 = 4096;

pub(crate) fn add_routes(router: Router<DaemonState>) -> Router<DaemonState> {
    router
        .route("/v4/sandboxes", post(sdk_create_sandbox))
        .route("/v3/sandboxes", post(sdk_create_sandbox))
        .route(
            "/v2/sandboxes",
            post(sdk_create_sandbox).get(sdk_list_sandboxes),
        )
        .route("/v2/sandboxes/snapshots", get(sdk_list_snapshots))
        .route(
            "/v2/sandboxes/snapshots/tree",
            get(sdk_snapshot_tree_unsupported),
        )
        .route(
            "/v2/sandboxes/snapshots/{snapshot_id}",
            get(sdk_get_snapshot).delete(sdk_delete_snapshot),
        )
        .route("/v2/sandboxes/sessions", get(sdk_list_sessions))
        .route("/v2/sandboxes/sessions/{session_id}", get(sdk_get_session))
        .route(
            "/v2/sandboxes/sessions/{session_id}/cmd",
            post(sdk_create_command),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/cmd/{command_id}",
            get(sdk_get_command),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/cmd/{command_id}/kill",
            post(sdk_kill_command),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/cmd/{command_id}/stdin",
            post(sdk_command_stdin_unsupported),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/cmd/{command_id}/logs",
            get(sdk_get_command_logs),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/interactive",
            post(sdk_interactive_unsupported),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/fs/read",
            post(sdk_read_file),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/fs/write",
            post(sdk_write_files),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/fs/mkdir",
            post(sdk_mkdir),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/extend-timeout",
            post(sdk_extend_timeout),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/stop",
            post(sdk_stop_session),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/snapshot",
            post(sdk_create_snapshot),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/network-policy",
            post(sdk_update_network_policy),
        )
        .route(
            "/v2/sandboxes/sessions/{session_id}/services",
            get(sdk_get_services).post(sdk_set_services),
        )
        .route("/v2/sandboxes/{sandbox_name}/fork", post(sdk_fork_sandbox))
        .route(
            "/v2/sandboxes/{sandbox_name}",
            get(sdk_get_sandbox)
                .patch(sdk_update_sandbox)
                .delete(sdk_delete_sandbox),
        )
}

async fn sdk_create_sandbox(
    State(state): State<DaemonState>,
    Json(request): Json<SdkCreateSandboxRequest>,
) -> Result<impl IntoResponse, DaemonError> {
    let mut create_request = sdk_create_sandbox_request(request)?;
    if create_request.network_policy.is_none() {
        create_request.network_policy = Some(NetworkPolicy::deny_all());
    }
    let sandbox = state.create_sandbox(create_request).await?;
    Ok((
        StatusCode::CREATED,
        Json(sdk_sandbox_and_session_response(&sandbox, None, false)),
    ))
}

#[derive(Deserialize, Default)]
struct SdkGetSandboxQuery {
    #[serde(default)]
    resume: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SdkListSnapshotsQuery {
    #[serde(rename = "sandboxName", alias = "name")]
    sandbox_name: Option<String>,
    sort_order: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SdkListSessionsQuery {
    name: Option<String>,
    sort_order: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

async fn sdk_get_sandbox(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(sandbox_name): Path<String>,
    Query(query): Query<SdkGetSandboxQuery>,
) -> Result<Response, DaemonError> {
    if query.resume && !browser_resume_allowed(&headers) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "forbidden",
                "message": "cross-site browser resume is not allowed",
                "error": {
                    "code": "forbidden",
                    "message": "cross-site browser resume is not allowed",
                },
            })),
        )
            .into_response());
    }
    let sandbox_id = resolve_sdk_sandbox_id(&state, &sandbox_name).await?;
    let (sandbox, resumed) = if query.resume {
        state.resume_sandbox(sandbox_id).await?
    } else {
        (state.provider.get_sandbox(sandbox_id).await?, false)
    };
    Ok(Json(sdk_sandbox_and_session_response(&sandbox, None, resumed)).into_response())
}

async fn sdk_list_sandboxes(
    State(state): State<DaemonState>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, DaemonError> {
    let request = parse_sdk_list_sandboxes_query(&params)?;
    let response = state.provider.list_sandboxes(request).await?;
    let count = response.sandboxes.len();
    Ok(Json(json!({
        "sandboxes": response
            .sandboxes
            .iter()
            .map(|sandbox| sdk_sandbox_value(sandbox, None))
            .collect::<Vec<_>>(),
        "pagination": {
            "count": count,
            "next": response.next_cursor,
        },
    })))
}

fn parse_sdk_list_sandboxes_query(
    params: &[(String, String)],
) -> Result<ListSandboxesRequest, SandboxError> {
    let mut request = ListSandboxesRequest::default();
    for (key, value) in params {
        match key.as_str() {
            "namePrefix" | "name_prefix" => request.name_prefix = Some(value.clone()),
            "sortBy" | "sort_by" => request.sort_by = Some(value.clone()),
            "sortOrder" | "sort_order" => request.sort_order = Some(value.clone()),
            "cursor" => request.cursor = Some(value.clone()),
            "limit" => {
                let parsed = value.parse::<usize>().map_err(|_| {
                    SandboxError::invalid_request(format!("invalid list limit: {value}"))
                })?;
                request.limit = Some(parsed);
            }
            "tags" => {
                let (tag_key, tag_value) = value.split_once(':').ok_or_else(|| {
                    SandboxError::invalid_request(format!(
                        "invalid tag filter {value:?}: expected key:value"
                    ))
                })?;
                if tag_key.is_empty() {
                    return Err(SandboxError::invalid_request(format!(
                        "invalid tag filter {value:?}: tag key must not be empty"
                    )));
                }
                request
                    .labels
                    .insert(tag_key.to_string(), tag_value.to_string());
            }
            _ => {}
        }
    }
    Ok(request)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SdkDeleteSandboxQuery {
    #[serde(default)]
    delete_orphan_snapshots: bool,
}

async fn sdk_delete_sandbox(
    State(state): State<DaemonState>,
    Path(sandbox_name): Path<String>,
    Query(query): Query<SdkDeleteSandboxQuery>,
) -> Result<impl IntoResponse, DaemonError> {
    let sandbox_id = resolve_sdk_sandbox_id(&state, &sandbox_name).await?;
    let sandbox = state
        .delete_sandbox(sandbox_id, query.delete_orphan_snapshots)
        .await?;
    Ok(Json(json!({
        "sandbox": sdk_sandbox_value(&sandbox, None),
    })))
}

async fn sdk_list_snapshots(
    State(state): State<DaemonState>,
    Query(query): Query<SdkListSnapshotsQuery>,
) -> Result<impl IntoResponse, DaemonError> {
    let response = state
        .provider
        .list_snapshots(ListSnapshotsRequest {
            sandbox_name: query.sandbox_name,
            sort_order: query.sort_order,
            limit: query.limit,
            cursor: query.cursor,
            ..Default::default()
        })
        .await?;
    let count = response.snapshots.len();
    Ok(Json(json!({
        "snapshots": response
            .snapshots
            .iter()
            .map(sdk_snapshot_value)
            .collect::<Vec<_>>(),
        "pagination": {
            "count": count,
            "next": response.next_cursor,
        },
    })))
}

async fn sdk_get_snapshot(
    State(state): State<DaemonState>,
    Path(snapshot_id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let snapshot_id = parse_sdk_snapshot_id(&snapshot_id)?;
    let snapshot = state.provider.get_snapshot(snapshot_id).await?;
    Ok(Json(json!({
        "snapshot": sdk_snapshot_value(&snapshot),
    })))
}

async fn sdk_delete_snapshot(
    State(state): State<DaemonState>,
    Path(snapshot_id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let snapshot_id = parse_sdk_snapshot_id(&snapshot_id)?;
    let snapshot = state
        .run_admitted_provider_operation("delete snapshot", move |provider| async move {
            let existing = match provider.get_snapshot(snapshot_id).await {
                Ok(snapshot) => Some(snapshot),
                Err(SandboxError::SnapshotNotFound { .. } | SandboxError::Unsupported { .. }) => {
                    None
                }
                Err(error) => return Err(error),
            };
            provider.delete_snapshot(snapshot_id).await?;
            Ok(existing)
        })
        .await?;
    let snapshot_value = match snapshot {
        Some(snapshot) => sdk_snapshot_value_with_status(&snapshot, "deleted"),
        None => json!({
            "id": snapshot_id.to_string(),
            "sourceSessionId": "",
            "region": SDK_DEFAULT_REGION,
            "status": "deleted",
            "sizeBytes": 0,
            "createdAt": 0,
            "updatedAt": 0,
        }),
    };
    Ok(Json(json!({ "snapshot": snapshot_value })))
}

async fn sdk_list_sessions(
    State(state): State<DaemonState>,
    Query(query): Query<SdkListSessionsQuery>,
) -> Result<impl IntoResponse, DaemonError> {
    if let Some(name) = query.name.as_deref() {
        let sandbox_id = match resolve_sdk_sandbox_id(&state, name).await {
            Ok(sandbox_id) => sandbox_id,
            Err(
                SandboxError::SandboxNameNotFound { .. } | SandboxError::SandboxNotFound { .. },
            ) => {
                return Ok(Json(json!({
                    "sessions": [],
                    "pagination": { "count": 0, "next": null },
                })));
            }
            Err(error) => return Err(error.into()),
        };
        let sandbox = match state.provider.get_sandbox(sandbox_id).await {
            Ok(sandbox) => sandbox,
            Err(SandboxError::SandboxNotFound { .. }) => {
                return Ok(Json(json!({
                    "sessions": [],
                    "pagination": { "count": 0, "next": null },
                })));
            }
            Err(error) => return Err(error.into()),
        };
        let page = guest_sandbox_core::list_sandboxes_page(
            std::iter::once(sandbox),
            &ListSandboxesRequest {
                sort_order: query.sort_order,
                limit: query.limit,
                cursor: query.cursor,
                ..Default::default()
            },
        )?;
        let count = page.sandboxes.len();
        return Ok(Json(json!({
            "sessions": page
                .sandboxes
                .iter()
                .map(|sandbox| sdk_session_value(sandbox, None))
                .collect::<Vec<_>>(),
            "pagination": {
                "count": count,
                "next": page.next_cursor,
            },
        })));
    }
    let response = state
        .provider
        .list_sandboxes(ListSandboxesRequest {
            sort_order: query.sort_order,
            limit: query.limit,
            cursor: query.cursor,
            ..Default::default()
        })
        .await?;
    let count = response.sandboxes.len();
    Ok(Json(json!({
        "sessions": response
            .sandboxes
            .iter()
            .map(|sandbox| sdk_session_value(sandbox, None))
            .collect::<Vec<_>>(),
        "pagination": {
            "count": count,
            "next": response.next_cursor,
        },
    })))
}

async fn sdk_snapshot_tree_unsupported() -> Result<Response, DaemonError> {
    Err(SandboxError::unsupported("snapshot_tree").into())
}

async fn sdk_command_stdin_unsupported() -> Result<Response, DaemonError> {
    Err(SandboxError::unsupported("command_stdin").into())
}

async fn sdk_interactive_unsupported() -> Result<Response, DaemonError> {
    Err(SandboxError::unsupported("interactive_session").into())
}

async fn sdk_fork_sandbox(
    State(state): State<DaemonState>,
    Path(sandbox_name): Path<String>,
    body: Body,
) -> Result<impl IntoResponse, DaemonError> {
    let source_id = resolve_sdk_sandbox_id(&state, &sandbox_name).await?;
    let raw = read_optional_sdk_json::<SdkForkSandboxRequest>(body).await?;
    let fork_request = sdk_fork_sandbox_request(raw)?;
    let sandbox = state.fork_sandbox(source_id, fork_request).await?;
    Ok((
        StatusCode::CREATED,
        Json(sdk_sandbox_and_session_response(&sandbox, None, false)),
    ))
}

async fn sdk_update_sandbox(
    State(state): State<DaemonState>,
    Path(sandbox_name): Path<String>,
    Json(request): Json<SdkUpdateSandboxRequest>,
) -> Result<impl IntoResponse, DaemonError> {
    let sandbox_id = resolve_sdk_sandbox_id(&state, &sandbox_name).await?;
    if request.resources.is_some()
        || request.runtime.is_some()
        || request.image.is_some()
        || request.network_id.is_some()
        || request.persistent.is_some()
        || request.tags.is_some()
        || request.current_snapshot_id.is_some()
        || request.expiry_notification_lead_time.is_some()
        || request.region.is_some()
        || request.failover_regions.is_some()
        || request.mounts.is_some()
    {
        return Err(SandboxError::unsupported("sandbox_metadata_update").into());
    }
    let routes = request
        .ports
        .map(|ports| ports.into_iter().map(sdk_route_request).collect::<Vec<_>>());
    if let Some(routes) = routes.as_deref() {
        validate_route_requests(routes)?;
    }
    let timeout_ms = request.timeout;
    if let Some(timeout_ms) = timeout_ms {
        validate_sandbox_timeout(timeout_ms)?;
    }
    let keep_last_snapshots = request
        .keep_last_snapshots
        .as_ref()
        .map(parse_sdk_keep_last_snapshots)
        .transpose()?
        .map(|parsed| match parsed {
            Some(rule) => KeepLastSnapshotsUpdate::Set(rule),
            None => KeepLastSnapshotsUpdate::Clear,
        });
    let snapshot_expiration_ms = request.snapshot_expiration;
    let network_policy = request
        .network_policy
        .as_ref()
        .map(sdk_network_policy_request)
        .transpose()?;
    let lifecycle_state = state.clone();
    let sandbox = state
        .run_admitted_provider_operation("update sandbox", move |provider| async move {
            let _lifecycle = lifecycle_state.sandbox_lifecycle.lock(sandbox_id).await;
            provider
                .update_sandbox(
                    sandbox_id,
                    UpdateSandboxRequest {
                        routes,
                        timeout_ms,
                        network_policy,
                        snapshot_expiration_ms,
                        keep_last_snapshots,
                    },
                )
                .await
        })
        .await?;
    Ok(Json(json!({
        "sandbox": sdk_sandbox_value(&sandbox, None),
        "routes": sdk_routes_value(&sandbox),
    })))
}

async fn sdk_get_session(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    match resolve_sdk_session(&state, &session_id).await? {
        ResolvedSession::Current(sandbox) => Ok(Json(json!({
            "session": sdk_session_value(&sandbox, None),
            "routes": sdk_routes_value(&sandbox),
        }))),
        ResolvedSession::Retired { sandbox, retired } => Ok(Json(json!({
            "session": sdk_retired_session_value(&sandbox, &retired),
            "routes": [],
        }))),
    }
}

async fn sdk_create_command(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    Json(request): Json<SdkCreateCommandRequest>,
) -> Result<Response, DaemonError> {
    if request.sudo {
        return Err(SandboxError::unsupported("sudo_command").into());
    }
    if request.attach_stdin {
        return Err(SandboxError::unsupported("command_stdin").into());
    }
    if let Some(timeout_ms) = request.timeout {
        validate_sdk_command_timeout(timeout_ms)?;
    }
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let should_wait = request.wait.unwrap_or(false);
    let include_logs = request.logs;
    let explicit_timeout_ms = request.timeout;
    let timeout_reservation = explicit_timeout_ms
        .map(|timeout_ms| {
            state
                .sdk_timeouts
                .reserve(&state, Duration::from_millis(timeout_ms))
        })
        .transpose()?;
    let mut request = sdk_create_command_request(request);
    let mut command = observe_sdk_provider_result(
        "create_command",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "create command",
            pinned,
            move |state, _sandbox| async move {
                let grant_env = state.scb.merged_env(pinned.session_id).await;
                for (key, value) in grant_env {
                    request.env.entry(key).or_insert(value);
                }
                let command = state
                    .provider
                    .create_command(pinned.sandbox_id, request)
                    .await?;
                if let Some(reservation) = timeout_reservation {
                    if command.exit_code.is_none() {
                        reservation.commit(pinned, command.id);
                    }
                }
                Ok(command)
            },
        )
        .await,
    )?;
    let default_cwd = command_response_default_cwd(&state, pinned.sandbox_id, &command).await?;
    if should_wait {
        if command.exit_code.is_none() {
            command = wait_for_sdk_command(
                &state,
                pinned,
                command.id,
                sdk_command_wait_duration(explicit_timeout_ms),
            )
            .await?;
        }
        if command.exit_code.is_some() {
            state
                .sdk_timeouts
                .cancel_command(pinned.sandbox_id, command.id);
            state
                .sdk_timeouts
                .normalize_exit_code(pinned.sandbox_id, &mut command);
        }
        sdk_command_stream_response(&command, pinned.session_id, include_logs, &default_cwd)
    } else {
        Ok((
            StatusCode::CREATED,
            Json(sdk_command_response(
                &command,
                pinned.session_id,
                &default_cwd,
            )),
        )
            .into_response())
    }
}

async fn sdk_get_command(
    State(state): State<DaemonState>,
    Path((session_id, command_id)): Path<(String, String)>,
    Query(query): Query<SdkCommandQuery>,
) -> Result<Response, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let command_id = parse_sdk_command_id(&command_id)?;
    let mut command = if query.wait {
        wait_for_sdk_command(&state, pinned, command_id, sdk_command_wait_duration(None)).await?
    } else {
        // Command readback refreshes provider command state and health, so it
        // participates in shutdown quiescence even without long polling.
        observe_sdk_provider_result(
            "get_command",
            pinned.sandbox_id,
            run_admitted_pinned_session_operation(
                &state,
                "get command",
                pinned,
                move |state, _sandbox| async move {
                    state
                        .provider
                        .get_command(pinned.sandbox_id, command_id, CommandWait::default())
                        .await
                },
            )
            .await,
        )?
    };
    if command.exit_code.is_some() {
        state
            .sdk_timeouts
            .cancel_command(pinned.sandbox_id, command_id);
        state
            .sdk_timeouts
            .normalize_exit_code(pinned.sandbox_id, &mut command);
    }
    let default_cwd = command_response_default_cwd(&state, pinned.sandbox_id, &command).await?;
    if query.wait {
        Ok(Json(sdk_command_finished_response(
            &command,
            pinned.session_id,
            &default_cwd,
        )?)
        .into_response())
    } else {
        Ok(Json(sdk_command_response(
            &command,
            pinned.session_id,
            &default_cwd,
        ))
        .into_response())
    }
}

async fn sdk_kill_command(
    State(state): State<DaemonState>,
    Path((session_id, command_id)): Path<(String, String)>,
    Json(request): Json<SdkKillCommandRequest>,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let command_id = parse_sdk_command_id(&command_id)?;
    let mut command = observe_sdk_provider_result(
        "kill_command",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "cancel command",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .signal_command(pinned.sandbox_id, command_id, request.signal.unwrap_or(15))
                    .await
            },
        )
        .await,
    )?;
    if command.exit_code.is_some() {
        state
            .sdk_timeouts
            .cancel_command(pinned.sandbox_id, command_id);
        state
            .sdk_timeouts
            .normalize_exit_code(pinned.sandbox_id, &mut command);
    }
    let default_cwd = command_response_default_cwd(&state, pinned.sandbox_id, &command).await?;
    Ok(Json(sdk_command_response(
        &command,
        pinned.session_id,
        &default_cwd,
    )))
}

async fn sdk_get_command_logs(
    State(state): State<DaemonState>,
    Path((session_id, command_id)): Path<(String, String)>,
) -> Result<Response, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let command_id = parse_sdk_command_id(&command_id)?;
    let command =
        wait_for_sdk_command(&state, pinned, command_id, sdk_command_wait_duration(None)).await?;
    sdk_logs_response(&command)
}

async fn sdk_extend_timeout(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    Json(request): Json<SdkExtendTimeoutRequest>,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let request = ExtendSandboxTimeoutRequest {
        additional_ms: request.duration,
    };
    let sandbox = run_admitted_pinned_session_operation(
        &state,
        "extend timeout",
        pinned,
        move |state, _sandbox| async move {
            state
                .provider
                .extend_timeout(pinned.sandbox_id, request)
                .await?;
            state.provider.get_sandbox(pinned.sandbox_id).await
        },
    )
    .await?;
    Ok(Json(
        json!({ "session": sdk_session_value(&sandbox, None) }),
    ))
}

async fn sdk_stop_session(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    match resolve_sdk_session(&state, &session_id).await? {
        ResolvedSession::Current(sandbox) => {
            match state
                .stop_session(sandbox.id, sandbox.current_session_id)
                .await?
            {
                ResolvedSession::Current(stopped) => Ok(Json(json!({
                    "session": sdk_session_value(&stopped, None),
                    "sandbox": sdk_sandbox_value(&stopped, None),
                }))),
                ResolvedSession::Retired { sandbox, retired } => Ok(Json(json!({
                    "session": sdk_retired_session_value(&sandbox, &retired),
                    "sandbox": sdk_sandbox_value(&sandbox, None),
                }))),
            }
        }
        ResolvedSession::Retired { sandbox, retired } => Ok(Json(json!({
            "session": sdk_retired_session_value(&sandbox, &retired),
            "sandbox": sdk_sandbox_value(&sandbox, None),
        }))),
    }
}

async fn sdk_create_snapshot(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    body: Body,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let request = read_optional_sdk_json::<SdkCreateSnapshotRequest>(body).await?;
    let request = CreateSnapshotRequest {
        label: None,
        expiration_ms: request.expiration,
    };
    let (snapshot, sandbox) = observe_sdk_provider_result(
        "create_snapshot",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "create snapshot",
            pinned,
            move |state, _sandbox| async move {
                let snapshot = state
                    .provider
                    .create_snapshot(pinned.sandbox_id, request)
                    .await?;
                crate::schedule_snapshot_expiry(
                    state.clone(),
                    snapshot.id,
                    snapshot.expires_at_unix_ms,
                );
                let sandbox = state.provider.get_sandbox(pinned.sandbox_id).await?;
                Ok((snapshot, sandbox))
            },
        )
        .await,
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "snapshot": sdk_snapshot_value(&snapshot),
            "session": sdk_session_value(&sandbox, Some(&snapshot)),
        })),
    ))
}

async fn sdk_update_network_policy(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let mut request = sdk_network_policy_request(&request)?;
    request.expires_at_unix_ms = sdk_policy_lease_expiry(&headers)?;
    let sandbox = run_admitted_pinned_session_operation(
        &state,
        "set network policy",
        pinned,
        move |state, _sandbox| async move {
            state
                .provider
                .set_network_policy(pinned.sandbox_id, request)
                .await?;
            state.provider.get_sandbox(pinned.sandbox_id).await
        },
    )
    .await?;
    Ok(Json(json!({
        "session": sdk_session_value(&sandbox, None),
    })))
}

async fn sdk_get_services(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let active = ActiveSessionGuard::acquire_pinned(&state, pinned).await?;
    let bindings = state
        .provider
        .get_sandbox_services(active.sandbox_id())
        .await?;
    Ok(Json(sdk_services_response(active.session_id(), &bindings)))
}

async fn sdk_set_services(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    request: Result<Json<SdkSetServicesRequest>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let parsed = match request {
        Ok(Json(parsed)) => parsed,
        Err(JsonRejection::JsonDataError(error)) => {
            return Err(SandboxError::invalid_request(format!(
                "invalid services request: {error}"
            ))
            .into());
        }
        // Preserve JSON syntax and body-limit errors from the HTTP boundary.
        Err(error) => return Ok(error.into_response()),
    };
    // Enforce the shared limit before building the provider request. The provider also
    // validates it so callers of either interface retain the same service-count contract.
    if parsed.services.len() > MAX_SANDBOX_SERVICES {
        return Err(SandboxError::invalid_request(format!(
            "too many services: {} exceeds maximum {MAX_SANDBOX_SERVICES}",
            parsed.services.len()
        ))
        .into());
    }
    let mut specs = Vec::new();
    for entry in parsed.services {
        let protocol = match entry.protocol.as_deref() {
            None | Some("http") => SandboxServiceProtocol::Http,
            Some(other) => {
                return Err(SandboxError::invalid_request(format!(
                    "unsupported service protocol: {other}"
                ))
                .into());
            }
        };
        specs.push(ServiceRegistrationSpec {
            host: entry.host,
            target_sandbox: entry.target_sandbox,
            target_port: entry.target_port,
            protocol,
        });
    }
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let request = SetSandboxServicesRequest { services: specs };
    let bindings = run_admitted_pinned_session_operation(
        &state,
        "set services",
        pinned,
        move |state, _sandbox| async move {
            state
                .provider
                .set_sandbox_services(pinned.sandbox_id, request)
                .await
        },
    )
    .await?;
    Ok(Json(sdk_services_response(pinned.session_id, &bindings)).into_response())
}

fn sdk_services_response(session_id: SessionId, bindings: &[SandboxServiceBinding]) -> Value {
    json!({
        "sessionId": session_id.to_string(),
        "services": bindings
            .iter()
            .map(|binding| {
                json!({
                    "host": binding.host,
                    "targetSandboxId": binding.target_sandbox_id.to_string(),
                    "targetSandboxName": binding
                        .target_sandbox_name
                        .clone()
                        .unwrap_or_else(|| binding.target_sandbox_id.to_string()),
                    "targetPort": binding.target_port,
                    "protocol": binding.protocol,
                    "guestPort": binding.guest_port,
                })
            })
            .collect::<Vec<_>>(),
    })
}

pub(super) fn observe_sdk_provider_result<T>(
    operation: &str,
    sandbox_id: SandboxId,
    result: Result<T, SandboxError>,
) -> Result<T, DaemonError> {
    if let Err(error) = &result {
        tracing::error!(
            operation,
            %sandbox_id,
            error = %error,
            "sandbox SDK facade provider error"
        );
    }
    result.map_err(DaemonError::from)
}
