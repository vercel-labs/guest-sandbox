//! `/v2/sandboxes` HTTP API handlers.

use crate::{
    poll_command_until_terminal, DaemonError, DaemonState, COMMAND_READBACK_DEFAULT_TIMEOUT,
};
use axum::{
    body::Body,
    extract::{rejection::JsonRejection, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use flate2::read::GzDecoder;
use guest_sandbox_core::{
    normalize_sandbox_identity, parse_sandbox_uuid, validate_default_env, validate_file_path,
    validate_route_requests, CommandId, CommandInfo, CommandWait, CreateCommandRequest,
    CreateSandboxRequest, CreateSandboxRouteRequest, CreateSnapshotRequest,
    ExtendSandboxTimeoutRequest, FileWrite, HostMountSpec, KeepLastSnapshots,
    KeepLastSnapshotsUpdate, ListSandboxesRequest, ListSnapshotsRequest, NetworkPolicy,
    NetworkPolicyMode, ReadFileRequest, ResolvedSession, RetiredSessionInfo, SandboxArchitecture,
    SandboxError, SandboxErrorCode, SandboxId, SandboxInfo, SandboxProvider, SandboxResources,
    SandboxResult, SandboxRoute, SandboxRouteProtocol, SandboxServiceBinding,
    SandboxServiceProtocol, SandboxStatus, ServiceRegistrationSpec, SessionId,
    SetNetworkPolicyRequest, SetSandboxServicesRequest, SnapshotId, SnapshotInfo, SnapshotStatus,
    UpdateSandboxRequest, WriteFilesRequest, MAX_SANDBOX_SERVICES, MAX_SANDBOX_TIMEOUT_MS,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    future::Future,
    io::Read,
    sync::Mutex,
    time::Duration,
};
use tokio::sync::{Notify, OwnedMutexGuard};

pub(crate) const SDK_DEFAULT_CWD: &str = "/vercel/sandbox";
const SDK_DEFAULT_REGION: &str = "local";
const SDK_DEFAULT_RUNTIME: &str = "node24";
const SDK_DEFAULT_TIMEOUT_MS: u64 = 15 * 60 * 1000;
pub(crate) const SDK_DEFAULT_VCPUS: u16 = 2;
pub(crate) const SDK_DEFAULT_MEMORY_MIB: u64 = 4096;
const SDK_FILE_WRITE_BODY_LIMIT_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
const SDK_FILE_WRITE_MAX_ENTRIES: usize = 4_096;
const SDK_WRITE_CWD_HEADER: &str = "x-cwd";
const SDK_WRITE_DEFAULT_CWD: &str = "/";
const SDK_COMMAND_WAIT_GRACE: Duration = Duration::from_secs(5);
const SDK_COMMAND_WAIT_CEILING: Duration =
    Duration::from_millis(MAX_SANDBOX_TIMEOUT_MS).saturating_add(SDK_COMMAND_WAIT_GRACE);
const SDK_COMMAND_TIMEOUT_EXIT_CODE: i32 = 124;
const SDK_COMMAND_TIMEOUT_TERM_GRACE: Duration = Duration::from_millis(500);
const SDK_COMMAND_TIMEOUT_KILL_WAIT: Duration = Duration::from_secs(2);
const MAX_PENDING_SDK_COMMAND_TIMEOUTS: usize = 1_024;
const MAX_TIMED_OUT_SDK_COMMAND_RECORDS: usize = 4_096;

#[derive(Clone, Copy)]
struct PendingSdkCommandTimeout {
    deadline: tokio::time::Instant,
    pinned: PinnedSession,
}

#[derive(Default)]
struct SdkCommandTimeoutState {
    pending: HashMap<(SandboxId, CommandId), PendingSdkCommandTimeout>,
    in_flight: HashSet<(SandboxId, CommandId)>,
    reserved: usize,
    timed_out_set: HashSet<(SandboxId, CommandId)>,
    timed_out_order: VecDeque<(SandboxId, CommandId)>,
    worker_active: bool,
}

/// Bounded scheduler and exit-code tracker for daemon-enforced SDK command timeouts.
#[derive(Default)]
pub(crate) struct SdkCommandTimeouts {
    inner: Mutex<SdkCommandTimeoutState>,
    notify: Notify,
}

struct SdkCommandTimeoutReservation {
    state: DaemonState,
    timeout: Duration,
    committed: bool,
}

impl SdkCommandTimeoutReservation {
    fn commit(mut self, pinned: PinnedSession, command_id: CommandId) {
        self.committed = true;
        let deadline = tokio::time::Instant::now() + self.timeout;
        let should_spawn = {
            let mut guard = self
                .state
                .sdk_timeouts
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.reserved = guard.reserved.saturating_sub(1);
            guard.pending.insert(
                (pinned.sandbox_id, command_id),
                PendingSdkCommandTimeout { deadline, pinned },
            );
            if guard.worker_active {
                false
            } else {
                guard.worker_active = true;
                true
            }
        };
        if should_spawn {
            let worker_state = self.state.clone();
            tokio::spawn(async move {
                run_sdk_command_timeout_worker(worker_state).await;
            });
        } else {
            self.state.sdk_timeouts.notify.notify_one();
        }
    }
}

impl Drop for SdkCommandTimeoutReservation {
    fn drop(&mut self) {
        if !self.committed {
            let mut guard = self
                .state
                .sdk_timeouts
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.reserved = guard.reserved.saturating_sub(1);
        }
    }
}

struct InFlightTimeoutGuard {
    state: DaemonState,
    key: (SandboxId, CommandId),
}

impl Drop for InFlightTimeoutGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .sdk_timeouts
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight.remove(&self.key);
    }
}

impl SdkCommandTimeouts {
    fn reserve(
        &self,
        state: &DaemonState,
        timeout: Duration,
    ) -> Result<SdkCommandTimeoutReservation, SandboxError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard.pending.len() + guard.in_flight.len() + guard.reserved;
        if active >= MAX_PENDING_SDK_COMMAND_TIMEOUTS {
            return Err(SandboxError::invalid_request(format!(
                "too many active command timeouts (limit {MAX_PENDING_SDK_COMMAND_TIMEOUTS})"
            )));
        }
        guard.reserved += 1;
        Ok(SdkCommandTimeoutReservation {
            state: state.clone(),
            timeout,
            committed: false,
        })
    }

    fn mark_timed_out(&self, sandbox_id: SandboxId, command_id: CommandId) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pending.remove(&(sandbox_id, command_id));
        if guard.timed_out_set.insert((sandbox_id, command_id)) {
            guard.timed_out_order.push_back((sandbox_id, command_id));
            while guard.timed_out_order.len() > MAX_TIMED_OUT_SDK_COMMAND_RECORDS {
                if let Some(evicted) = guard.timed_out_order.pop_front() {
                    guard.timed_out_set.remove(&evicted);
                }
            }
        }
    }

    fn normalize_exit_code(&self, sandbox_id: SandboxId, command: &mut CommandInfo) {
        if command.exit_code.is_none() {
            return;
        }
        let timed_out = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.timed_out_set.contains(&(sandbox_id, command.id))
        };
        if timed_out {
            command.exit_code = Some(SDK_COMMAND_TIMEOUT_EXIT_CODE);
        }
    }

    pub(crate) fn cancel_command(&self, sandbox_id: SandboxId, command_id: CommandId) {
        let removed = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending.remove(&(sandbox_id, command_id)).is_some()
        };
        if removed {
            self.notify.notify_one();
        }
    }

    pub(crate) fn cancel_sandbox(&self, sandbox_id: SandboxId) {
        let removed = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.pending.len();
            guard.pending.retain(|(id, _), _| *id != sandbox_id);
            guard.timed_out_set.retain(|(id, _)| *id != sandbox_id);
            guard.timed_out_order.retain(|(id, _)| *id != sandbox_id);
            guard.pending.len() != before
        };
        if removed {
            self.notify.notify_one();
        }
    }
}

async fn run_sdk_command_timeout_worker(state: DaemonState) {
    loop {
        let next = {
            let mut guard = state
                .sdk_timeouts
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.shutdown_token.is_cancelled() {
                guard.pending.clear();
                guard.worker_active = false;
                return;
            }
            let now = tokio::time::Instant::now();
            let mut due = Vec::new();
            let mut earliest: Option<tokio::time::Instant> = None;
            for (&key, &entry) in &guard.pending {
                if entry.deadline <= now {
                    due.push((key, entry));
                } else {
                    earliest = Some(match earliest {
                        Some(current) => current.min(entry.deadline),
                        None => entry.deadline,
                    });
                }
            }
            if !due.is_empty() {
                for &(key, _) in &due {
                    guard.pending.remove(&key);
                    guard.in_flight.insert(key);
                }
                Ok(due)
            } else if let Some(deadline) = earliest {
                Err(deadline)
            } else {
                guard.worker_active = false;
                return;
            }
        };

        match next {
            Ok(due) => {
                for ((sandbox_id, command_id), entry) in due {
                    let in_flight = InFlightTimeoutGuard {
                        state: state.clone(),
                        key: (sandbox_id, command_id),
                    };
                    let task_state = state.clone();
                    tokio::spawn(async move {
                        let _in_flight = in_flight;
                        let _ =
                            terminate_timed_out_sdk_command(&task_state, entry.pinned, command_id)
                                .await;
                    });
                }
            }
            Err(deadline) => {
                tokio::select! {
                    () = state.shutdown_token.cancelled() => {
                        let mut guard = state
                            .sdk_timeouts
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.pending.clear();
                        guard.worker_active = false;
                        return;
                    }
                    () = tokio::time::sleep_until(deadline) => {}
                    () = state.sdk_timeouts.notify.notified() => {}
                }
            }
        }
    }
}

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

#[derive(Deserialize)]
#[serde(untagged)]
enum SdkPersistent {
    Bool(bool),
    Mode(String),
}

#[derive(Deserialize)]
struct SdkCreateSandboxRequest {
    name: Option<String>,
    persistent: Option<SdkPersistent>,
    #[serde(default)]
    ports: Vec<u16>,
    timeout: Option<u64>,
    runtime: Option<String>,
    image: Option<String>,
    architecture: Option<String>,
    resources: Option<SdkSandboxResources>,
    source: Option<SdkSandboxSource>,
    #[serde(default, rename = "networkPolicy", alias = "network_policy")]
    network_policy: Option<Value>,
    #[serde(default, rename = "networkId")]
    network_id: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    region: Option<String>,
    #[serde(default, rename = "failoverRegions")]
    failover_regions: Vec<String>,
    #[serde(default)]
    mounts: BTreeMap<String, Value>,
    #[serde(default, rename = "localMounts")]
    local_mounts: Vec<SdkHostMountSpec>,
    credentials: Option<Value>,
    #[serde(rename = "snapshotExpiration")]
    snapshot_expiration: Option<u64>,
    #[serde(rename = "expiryNotificationLeadTime")]
    expiry_notification_lead_time: Option<u64>,
    #[serde(rename = "keepLastSnapshots")]
    keep_last_snapshots: Option<Value>,
    #[serde(default, rename = "__userlandSpawning")]
    userland_spawning: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SdkHostMountSpec {
    host_path: String,
    guest_path: String,
    #[serde(default = "default_mount_read_only")]
    read_only: bool,
}

const fn default_mount_read_only() -> bool {
    true
}

#[derive(Clone, Copy, Deserialize)]
struct SdkSandboxResources {
    vcpus: Option<u16>,
    memory: Option<u64>,
    #[serde(rename = "memoryMib")]
    memory_mib: Option<u64>,
    #[serde(rename = "diskMib")]
    disk_mib: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SdkSandboxSource {
    #[serde(rename = "type")]
    kind: String,
    snapshot_id: Option<String>,
}

#[derive(Default)]
struct PresentField;

fn deserialize_present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PresentField>, D::Error> {
    let _ = Value::deserialize(deserializer)?;
    Ok(Some(PresentField))
}

fn deserialize_optional_nullable_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SdkUpdateSandboxRequest {
    ports: Option<Vec<u16>>,
    timeout: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_present")]
    resources: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    runtime: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    image: Option<PresentField>,
    network_policy: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present")]
    network_id: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    persistent: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    tags: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    current_snapshot_id: Option<PresentField>,
    snapshot_expiration: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_present")]
    expiry_notification_lead_time: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_value")]
    keep_last_snapshots: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present")]
    region: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    failover_regions: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    mounts: Option<PresentField>,
}

#[derive(Deserialize)]
pub(crate) struct SdkCreateCommandRequest {
    pub(crate) command: String,
    #[serde(default)]
    pub(crate) args: Vec<String>,
    pub(crate) cwd: Option<String>,
    #[serde(default)]
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) wait: Option<bool>,
    #[serde(default)]
    pub(crate) logs: bool,
    pub(crate) timeout: Option<u64>,
    #[serde(default)]
    pub(crate) sudo: bool,
    #[serde(default, rename = "attachStdin")]
    pub(crate) attach_stdin: bool,
}

#[derive(Deserialize)]
struct SdkCommandQuery {
    #[serde(default)]
    wait: bool,
}

#[derive(Deserialize)]
struct SdkKillCommandRequest {
    signal: Option<i32>,
}

#[derive(Deserialize)]
struct SdkExtendTimeoutRequest {
    duration: u64,
}

#[derive(Deserialize)]
struct SdkReadFileRequest {
    path: String,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Deserialize)]
struct SdkMkdirRequest {
    path: String,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Deserialize, Default)]
struct SdkCreateSnapshotRequest {
    expiration: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SdkSetServicesRequest {
    services: Vec<SdkServiceRegistrationSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SdkServiceRegistrationSpec {
    host: String,
    target_sandbox: String,
    target_port: u16,
    #[serde(default)]
    protocol: Option<String>,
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

fn browser_resume_allowed(headers: &HeaderMap) -> bool {
    let allowed_origin = parse_loopback_host_header(headers);
    header_values_all(headers, "sec-fetch-site", |value| {
        is_one_of(value, &["same-origin", "none"])
    }) && header_values_all(headers, "sec-fetch-mode", |value| {
        !is_one_of(value, &["navigate", "nested-navigate", "no-cors"])
    }) && header_values_all(headers, "origin", |value| {
        allowed_origin.as_ref().is_some_and(|allowed| {
            LoopbackOrigin::parse_serialized(value).as_ref() == Some(allowed)
        })
    }) && header_values_all(headers, "referer", |value| {
        allowed_origin
            .as_ref()
            .is_some_and(|allowed| LoopbackOrigin::parse(value).as_ref() == Some(allowed))
    })
}

fn parse_loopback_host_header(headers: &HeaderMap) -> Option<LoopbackOrigin> {
    let mut values = headers.get_all(header::HOST).iter();
    let host_value = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() || host_value.is_empty() {
        return None;
    }
    LoopbackOrigin::parse_authority("http", host_value)
}

fn header_values_all(headers: &HeaderMap, name: &str, accept: impl Fn(&str) -> bool) -> bool {
    headers
        .get_all(name)
        .iter()
        .all(|value| value.to_str().is_ok_and(|value| accept(value.trim())))
}

fn is_one_of(value: &str, allowed: &[&str]) -> bool {
    allowed
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

#[derive(Debug, PartialEq, Eq)]
struct LoopbackOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl LoopbackOrigin {
    fn parse(value: &str) -> Option<Self> {
        let (scheme, rest) = value.split_once("://")?;
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        Self::parse_authority(scheme, &rest[..authority_end])
    }

    fn parse_serialized(value: &str) -> Option<Self> {
        let (scheme, rest) = value.split_once("://")?;
        if rest.contains(['?', '#']) {
            return None;
        }
        let authority = match rest.split_once('/') {
            Some((authority, "")) => authority,
            Some(_) => return None,
            None => rest,
        };
        Self::parse_authority(scheme, authority)
    }

    fn parse_authority(scheme: &str, authority: &str) -> Option<Self> {
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return None,
        };
        if authority.is_empty()
            || authority.contains(['@', '\\'])
            || authority
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return None;
        }
        let (raw_host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
            let end = rest.find(']')?;
            let host = &rest[..end];
            let tail = &rest[end + 1..];
            if tail.is_empty() {
                (host, None)
            } else if let Some(port) = tail.strip_prefix(':') {
                (host, Some(port))
            } else {
                return None;
            }
        } else if let Some((host, port)) = authority.split_once(':') {
            if port.contains(':') {
                return None;
            }
            (host, Some(port))
        } else {
            (authority, None)
        };
        let port = match port_str {
            None => default_port,
            Some(raw_port) => {
                if raw_port.is_empty() || !raw_port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                let parsed = raw_port.parse::<u16>().ok()?;
                if parsed == 0 {
                    return None;
                }
                parsed
            }
        };
        let lowered = raw_host.to_ascii_lowercase();
        let host = if lowered == "localhost" {
            lowered
        } else {
            let address = lowered.parse::<std::net::IpAddr>().ok()?;
            if !address.is_loopback() {
                return None;
            }
            address.to_string()
        };
        Some(Self { scheme, host, port })
    }
}

fn rewrite_http_url_to_ws(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    if scheme.eq_ignore_ascii_case("http") {
        Some(format!("ws://{rest}"))
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(format!("wss://{rest}"))
    } else {
        None
    }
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

#[derive(Deserialize, Default)]
struct SdkForkSandboxRequest {
    name: Option<String>,
    persistent: Option<SdkPersistent>,
    ports: Option<Vec<u16>>,
    timeout: Option<u64>,
    image: Option<String>,
    resources: Option<SdkSandboxResources>,
    #[serde(default, rename = "networkPolicy", alias = "network_policy")]
    network_policy: Option<Value>,
    #[serde(default, rename = "networkId")]
    network_id: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    tags: Option<BTreeMap<String, String>>,
    region: Option<String>,
    #[serde(default, rename = "failoverRegions")]
    failover_regions: Vec<String>,
    #[serde(default)]
    mounts: BTreeMap<String, Value>,
    #[serde(rename = "snapshotExpiration")]
    snapshot_expiration: Option<u64>,
    #[serde(rename = "expiryNotificationLeadTime")]
    expiry_notification_lead_time: Option<u64>,
    #[serde(rename = "keepLastSnapshots")]
    keep_last_snapshots: Option<Value>,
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

fn sdk_fork_sandbox_request(
    request: SdkForkSandboxRequest,
) -> Result<guest_sandbox_core::ForkSandboxRequest, SandboxError> {
    if request.image.is_some() {
        return Err(SandboxError::unsupported("fork_image_override"));
    }
    validate_default_env(&request.env)?;
    if request.network_id.is_some() {
        return Err(SandboxError::unsupported("network_id"));
    }
    if !request.mounts.is_empty() {
        return Err(SandboxError::unsupported("mounts"));
    }
    if request.expiry_notification_lead_time.is_some() {
        return Err(SandboxError::unsupported("expiry_notification_lead_time"));
    }
    let keep_last_snapshots = request
        .keep_last_snapshots
        .as_ref()
        .map(parse_sdk_keep_last_snapshots)
        .transpose()?
        .flatten();
    if request
        .region
        .as_deref()
        .is_some_and(|region| region != SDK_DEFAULT_REGION)
    {
        return Err(SandboxError::unsupported("region"));
    }
    if !request.failover_regions.is_empty() {
        return Err(SandboxError::unsupported("failover_regions"));
    }

    let persistence = match request.persistent {
        Some(raw) => {
            let (persistent, persist_processes) = parse_sdk_persistent(Some(raw))?;
            Some(guest_sandbox_core::PersistenceMode::from_flags(
                persistent,
                persist_processes,
            ))
        }
        None => None,
    };
    let (id, name) = normalize_sandbox_identity(None, request.name.as_deref())?;
    let routes = request
        .ports
        .map(|ports| ports.into_iter().map(sdk_route_request).collect::<Vec<_>>());
    if let Some(routes) = routes.as_deref() {
        validate_route_requests(routes)?;
    }
    if let Some(timeout_ms) = request.timeout {
        validate_sandbox_timeout(timeout_ms)?;
    }
    let network_policy = request
        .network_policy
        .as_ref()
        .map(NetworkPolicy::parse_sdk_value)
        .transpose()?;
    let resources = request.resources.map(sdk_sandbox_resources);
    Ok(guest_sandbox_core::ForkSandboxRequest {
        id,
        name,
        persistence,
        resources,
        routes,
        labels: request.tags,
        network_policy,
        timeout_ms: request.timeout,
        snapshot_expiration_ms: request.snapshot_expiration,
        keep_last_snapshots,
        env: request.env,
    })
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

fn sdk_command_wait_duration(explicit_timeout_ms: Option<u64>) -> Duration {
    explicit_timeout_ms
        .map_or(COMMAND_READBACK_DEFAULT_TIMEOUT, |timeout_ms| {
            Duration::from_millis(timeout_ms).saturating_add(SDK_COMMAND_WAIT_GRACE)
        })
        .min(SDK_COMMAND_WAIT_CEILING)
}

fn validate_sdk_command_timeout(timeout_ms: u64) -> Result<(), SandboxError> {
    if timeout_ms == 0 || timeout_ms > MAX_SANDBOX_TIMEOUT_MS {
        return Err(SandboxError::invalid_request(format!(
            "timeout must be between 1 and {MAX_SANDBOX_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

async fn signal_sdk_command(
    state: &DaemonState,
    pinned: PinnedSession,
    command_id: CommandId,
    signal: i32,
) -> Result<CommandInfo, DaemonError> {
    observe_sdk_provider_result(
        "cancel command",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            state,
            "cancel command",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .signal_command(pinned.sandbox_id, command_id, signal)
                    .await
            },
        )
        .await,
    )
}

async fn terminate_timed_out_sdk_command(
    state: &DaemonState,
    pinned: PinnedSession,
    command_id: CommandId,
) -> Result<CommandInfo, DaemonError> {
    let current = observe_sdk_provider_result(
        "get_command",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            state,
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
    )?;
    if current.exit_code.is_some() {
        return Ok(current);
    }

    state
        .sdk_timeouts
        .mark_timed_out(pinned.sandbox_id, command_id);
    let term_started = tokio::time::Instant::now();
    let signaled = signal_sdk_command(state, pinned, command_id, 15).await?;
    let mut finished = if signaled.exit_code.is_some() {
        signaled
    } else {
        let remaining_grace = SDK_COMMAND_TIMEOUT_TERM_GRACE.saturating_sub(term_started.elapsed());
        let after_grace = if remaining_grace.is_zero() {
            Err(DaemonError::Sandbox(SandboxError::timeout("term grace")))
        } else {
            wait_for_sdk_command(state, pinned, command_id, remaining_grace).await
        };
        match after_grace {
            Ok(finished) => finished,
            Err(DaemonError::Sandbox(error)) if error.code() == SandboxErrorCode::Timeout => {
                let killed = signal_sdk_command(state, pinned, command_id, 9).await?;
                if killed.exit_code.is_some() {
                    killed
                } else {
                    wait_for_sdk_command(state, pinned, command_id, SDK_COMMAND_TIMEOUT_KILL_WAIT)
                        .await?
                }
            }
            Err(error) => return Err(error),
        }
    };
    finished.exit_code = Some(SDK_COMMAND_TIMEOUT_EXIT_CODE);
    Ok(finished)
}

async fn wait_for_sdk_command(
    state: &DaemonState,
    pinned: PinnedSession,
    command_id: CommandId,
    wait: Duration,
) -> Result<CommandInfo, DaemonError> {
    let deadline = tokio::time::Instant::now() + wait;
    let result =
        poll_command_until_terminal(pinned.sandbox_id, command_id, deadline, |command_wait| {
            state.run_admitted_provider_operation("get command", move |provider| async move {
                pinned.ensure_active(provider.as_ref()).await?;
                provider
                    .get_command(pinned.sandbox_id, command_id, command_wait)
                    .await
            })
        })
        .await;
    observe_sdk_provider_result("wait_for_command", pinned.sandbox_id, result)
}

async fn sdk_read_file(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    Json(request): Json<SdkReadFileRequest>,
) -> Result<Response, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let resolved_cwd = match request.cwd.as_deref() {
        Some(cwd) => Some(cwd.to_string()),
        None if !request.path.starts_with('/') => {
            Some(resolve_sandbox_default_cwd(&state, pinned.sandbox_id).await?)
        }
        None => None,
    };
    let path = resolve_sdk_read_path(&request.path, resolved_cwd.as_deref())?;
    let response = observe_sdk_provider_result(
        "read_file",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "read file",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .read_file(pinned.sandbox_id, ReadFileRequest { path })
                    .await
            },
        )
        .await,
    )?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        )],
        response.content,
    )
        .into_response())
}

async fn sdk_write_files(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let cwd = sdk_write_cwd(&headers)?;
    let files = decode_sdk_file_write_body(body, &cwd).await?;
    let request = WriteFilesRequest { files };
    observe_sdk_provider_result(
        "write_files",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "write files",
            pinned,
            move |state, _sandbox| async move {
                state.provider.write_files(pinned.sandbox_id, request).await
            },
        )
        .await,
    )?;
    Ok(Json(json!({})))
}

async fn sdk_mkdir(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    Json(request): Json<SdkMkdirRequest>,
) -> Result<impl IntoResponse, DaemonError> {
    let pinned = PinnedSession::resolve_active(&state, &session_id).await?;
    let resolved_cwd = match request.cwd.as_deref() {
        Some(cwd) => Some(cwd.to_string()),
        None if !request.path.starts_with('/') => {
            Some(resolve_sandbox_default_cwd(&state, pinned.sandbox_id).await?)
        }
        None => None,
    };
    let path = resolve_sdk_read_path(&request.path, resolved_cwd.as_deref())?;
    let command_request = CreateCommandRequest {
        argv: vec![
            "mkdir".to_string(),
            "-p".to_string(),
            "--".to_string(),
            path,
        ],
        detached: true,
        ..CreateCommandRequest::default()
    };
    let command = observe_sdk_provider_result(
        "mkdir",
        pinned.sandbox_id,
        run_admitted_pinned_session_operation(
            &state,
            "mkdir",
            pinned,
            move |state, _sandbox| async move {
                state
                    .provider
                    .create_command(pinned.sandbox_id, command_request)
                    .await
            },
        )
        .await,
    )?;
    let command = if command.exit_code.is_some() {
        command
    } else {
        wait_for_sdk_command(&state, pinned, command.id, sdk_command_wait_duration(None)).await?
    };
    if command.exit_code != Some(0) {
        let stderr = BASE64_STANDARD
            .decode(&command.output.stderr_base64)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .filter(|detail| !detail.is_empty());
        let detail =
            stderr.unwrap_or_else(|| format!("mkdir exited with status {:?}", command.exit_code));
        return Err(SandboxError::invalid_request(detail).into());
    }
    Ok(Json(json!({})))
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

fn observe_sdk_provider_result<T>(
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

fn sdk_create_sandbox_request(
    request: SdkCreateSandboxRequest,
) -> Result<CreateSandboxRequest, SandboxError> {
    let (persistent, persist_processes) = parse_sdk_persistent(request.persistent)?;
    if request.network_id.is_some() {
        return Err(SandboxError::unsupported("network_id"));
    }
    if !request.mounts.is_empty() {
        return Err(SandboxError::unsupported("mounts"));
    }
    if request
        .credentials
        .as_ref()
        .is_some_and(|value| !value.is_null())
    {
        return Err(SandboxError::unsupported("credentials"));
    }
    if request.expiry_notification_lead_time.is_some() {
        return Err(SandboxError::unsupported("expiry_notification_lead_time"));
    }
    let keep_last_snapshots = request
        .keep_last_snapshots
        .as_ref()
        .map(parse_sdk_keep_last_snapshots)
        .transpose()?
        .flatten();
    if request
        .region
        .as_deref()
        .is_some_and(|region| region != SDK_DEFAULT_REGION)
    {
        return Err(SandboxError::unsupported("region"));
    }
    if !request.failover_regions.is_empty() {
        return Err(SandboxError::unsupported("failover_regions"));
    }
    validate_default_env(&request.env)?;
    let (runtime, image) = resolve_sdk_create_image_or_runtime(request.runtime, request.image)?;
    let architecture = parse_sdk_architecture(request.architecture.as_deref())?;
    let (id, name) = normalize_sandbox_identity(None, request.name.as_deref())?;
    let snapshot_id = request
        .source
        .as_ref()
        .map(sdk_snapshot_source_id)
        .transpose()?;
    let network_policy = request
        .network_policy
        .as_ref()
        .map(NetworkPolicy::parse_sdk_value)
        .transpose()?;
    let resources = request.resources.map(sdk_sandbox_resources);
    let local_mounts = request
        .local_mounts
        .into_iter()
        .map(|mount| HostMountSpec {
            host_path: mount.host_path,
            guest_path: mount.guest_path,
            read_only: mount.read_only,
        })
        .collect();
    Ok(CreateSandboxRequest {
        id,
        name,
        persistent,
        persist_processes,
        architecture,
        runtime,
        image,
        snapshot_id,
        routes: request.ports.into_iter().map(sdk_route_request).collect(),
        resources,
        userland_spawning: request.userland_spawning,
        timeout_ms: request.timeout,
        snapshot_expiration_ms: request.snapshot_expiration,
        keep_last_snapshots,
        network_policy,
        env: request.env,
        labels: request.tags,
        local_mounts,
    })
}

fn parse_sdk_keep_last_snapshots(value: &Value) -> Result<Option<KeepLastSnapshots>, SandboxError> {
    if value.is_null() {
        return Ok(None);
    }
    let Some(map) = value.as_object() else {
        return Err(SandboxError::invalid_request(
            "invalid keepLastSnapshots: expected an object",
        ));
    };
    for key in map.keys() {
        if !matches!(key.as_str(), "count" | "expiration" | "deleteEvicted") {
            return Err(SandboxError::invalid_request(format!(
                "invalid keepLastSnapshots: unknown field {key:?}"
            )));
        }
    }
    let count_u64 = map.get("count").and_then(Value::as_u64).ok_or_else(|| {
        SandboxError::invalid_request(
            "invalid keepLastSnapshots.count: expected a positive integer",
        )
    })?;
    let count = usize::try_from(count_u64).map_err(|_| {
        SandboxError::invalid_request("invalid keepLastSnapshots.count: value out of range")
    })?;
    let expiration = match map.get("expiration") {
        None | Some(Value::Null) => None,
        Some(raw) => Some(raw.as_u64().ok_or_else(|| {
            SandboxError::invalid_request(
                "invalid keepLastSnapshots.expiration: expected a non-negative integer",
            )
        })?),
    };
    let delete_evicted = match map.get("deleteEvicted") {
        None => true,
        Some(raw) => raw.as_bool().ok_or_else(|| {
            SandboxError::invalid_request(
                "invalid keepLastSnapshots.deleteEvicted: expected a boolean",
            )
        })?,
    };
    let rule = KeepLastSnapshots {
        count,
        expiration,
        delete_evicted,
    };
    rule.validate()?;
    Ok(Some(rule))
}

fn parse_sdk_persistent(persistent: Option<SdkPersistent>) -> Result<(bool, bool), SandboxError> {
    match persistent {
        None => Ok((false, false)),
        Some(SdkPersistent::Bool(value)) => Ok((value, false)),
        Some(SdkPersistent::Mode(mode)) if mode == "processes" => Ok((true, true)),
        Some(SdkPersistent::Mode(other)) => Err(SandboxError::invalid_request(format!(
            "invalid persistent mode: {other}"
        ))),
    }
}

fn resolve_sdk_create_image_or_runtime(
    runtime: Option<String>,
    image: Option<String>,
) -> Result<(Option<String>, Option<String>), SandboxError> {
    match (runtime, image) {
        (Some(_), Some(_)) => Err(SandboxError::invalid_request(
            "image and runtime cannot both be specified",
        )),
        (runtime, None) => Ok((runtime, None)),
        (None, Some(image)) => {
            let trimmed = image.trim();
            if trimmed.is_empty() {
                return Err(SandboxError::invalid_request("image must not be empty"));
            }
            if trimmed == "vercel/sandbox/node:24" {
                Ok((Some(SDK_DEFAULT_RUNTIME.to_string()), None))
            } else {
                Ok((None, Some(trimmed.to_string())))
            }
        }
    }
}

fn parse_sdk_architecture(
    architecture: Option<&str>,
) -> Result<Option<SandboxArchitecture>, SandboxError> {
    match architecture {
        None => Ok(None),
        Some("arm64") => Ok(Some(SandboxArchitecture::Arm64)),
        Some("amd64" | "x86_64") => Ok(Some(SandboxArchitecture::X86_64)),
        Some(other) => Err(SandboxError::invalid_request(format!(
            "invalid architecture: {other}"
        ))),
    }
}

fn sdk_architecture(architecture: SandboxArchitecture) -> &'static str {
    match architecture {
        SandboxArchitecture::Arm64 => "arm64",
        SandboxArchitecture::X86_64 => "amd64",
    }
}

pub(crate) fn sdk_create_command_request(request: SdkCreateCommandRequest) -> CreateCommandRequest {
    let mut argv = Vec::with_capacity(request.args.len() + 1);
    argv.push(request.command);
    argv.extend(request.args);
    CreateCommandRequest {
        argv,
        // The SDK's `wait` flag is an HTTP facade behavior: start the command,
        // then wait/poll until it is terminal. Keeping provider commands
        // detached avoids holding a guest-agent RunCommand RPC open for slow
        // setup work such as package installs.
        detached: true,
        cwd: request.cwd,
        env: request.env,
        // Do not forward the SDK `timeout` field to the guest agent's hermetic
        // `timeout_ms`: the guest agent enforces `timeout_ms` across the entire
        // process group and leaf cgroup even after the command leader exits and
        // closes stdout/stderr, which would wait for and kill background daemons
        // intentionally launched by the command (e.g. `nohup server &`, `tmux -d`).
        // `sdk_create_command` enforces `request.timeout` on the daemon side only
        // while the command itself has not yet reached a terminal state.
        timeout_ms: None,
        ..CreateCommandRequest::default()
    }
}

fn sdk_sandbox_resources(resources: SdkSandboxResources) -> SandboxResources {
    SandboxResources {
        vcpus: resources.vcpus,
        memory_mib: resources.memory_mib.or(resources.memory),
        disk_mib: resources.disk_mib,
    }
}

fn sdk_route_request(port: u16) -> CreateSandboxRouteRequest {
    CreateSandboxRouteRequest {
        name: format!("port-{port}"),
        protocol: SandboxRouteProtocol::Http,
        target_port: port,
    }
}

/// Reject timeouts the provider would refuse, before any PATCH field is applied.
fn validate_sandbox_timeout(timeout_ms: u64) -> Result<(), SandboxError> {
    if timeout_ms == 0 || timeout_ms > MAX_SANDBOX_TIMEOUT_MS {
        return Err(SandboxError::invalid_request(format!(
            "timeout_ms must be between 1 and {MAX_SANDBOX_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

fn sdk_snapshot_source_id(source: &SdkSandboxSource) -> Result<SnapshotId, SandboxError> {
    if source.kind != "snapshot" {
        return Err(SandboxError::unsupported(format!(
            "sandbox_source_{}",
            source.kind
        )));
    }
    let snapshot_id = source
        .snapshot_id
        .as_deref()
        .ok_or_else(|| SandboxError::invalid_request("snapshot source requires snapshotId"))?;
    parse_sdk_snapshot_id(snapshot_id)
}

fn sdk_sandbox_and_session_response(
    sandbox: &SandboxInfo,
    snapshot: Option<&SnapshotInfo>,
    resumed: bool,
) -> Value {
    let mut value = json!({
        "sandbox": sdk_sandbox_value(sandbox, snapshot),
        "session": sdk_session_value(sandbox, snapshot),
        "routes": sdk_routes_value(sandbox),
    });
    if resumed {
        value["resumed"] = json!(true);
    }
    value
}

fn sdk_vcpus(sandbox: &SandboxInfo) -> u16 {
    sandbox
        .resources
        .vcpus
        .filter(|value| *value > 0)
        .unwrap_or(SDK_DEFAULT_VCPUS)
}

fn sdk_memory_mib(sandbox: &SandboxInfo) -> u64 {
    sandbox
        .resources
        .memory_mib
        .filter(|value| *value > 0)
        .unwrap_or(SDK_DEFAULT_MEMORY_MIB)
}

fn sandbox_default_cwd(sandbox: &SandboxInfo) -> &str {
    sandbox.default_cwd.as_deref().unwrap_or(SDK_DEFAULT_CWD)
}

async fn resolve_sandbox_default_cwd(
    state: &DaemonState,
    sandbox_id: SandboxId,
) -> Result<String, DaemonError> {
    let sandbox = state.provider.get_sandbox(sandbox_id).await?;
    Ok(sandbox_default_cwd(&sandbox).to_string())
}

async fn command_response_default_cwd(
    state: &DaemonState,
    sandbox_id: SandboxId,
    command: &CommandInfo,
) -> Result<String, DaemonError> {
    if command.cwd.is_some() {
        return Ok(SDK_DEFAULT_CWD.to_string());
    }
    resolve_sandbox_default_cwd(state, sandbox_id).await
}

fn sdk_sandbox_value(sandbox: &SandboxInfo, snapshot: Option<&SnapshotInfo>) -> Value {
    let vcpus = sdk_vcpus(sandbox);
    let memory_mib = sdk_memory_mib(sandbox);
    let ports: Vec<u16> = sandbox
        .routes
        .iter()
        .map(|route| route.target_port)
        .collect();
    let mut value = json!({
        "name": sandbox.name.clone().unwrap_or_else(|| sandbox.id.to_string()),
        "persistent": sandbox.persistent,
        "region": SDK_DEFAULT_REGION,
        "vcpus": vcpus,
        "memory": memory_mib,
        "ports": ports,
        "resources": {
            "vcpus": vcpus,
            "memoryMib": memory_mib,
            "diskMib": sandbox.resources.disk_mib,
        },
        "tags": sandbox.labels,
        "runtime": SDK_DEFAULT_RUNTIME,
        "architecture": sdk_architecture(sandbox.architecture),
        "timeout": sdk_timeout_ms(sandbox),
        "createdAt": sandbox.created_at_unix_ms,
        "updatedAt": sdk_updated_at(sandbox),
        "currentSessionId": sandbox.current_session_id.to_string(),
        "status": sdk_session_status(sandbox.status),
        "statusUpdatedAt": sandbox.status_updated_at_unix_ms,
        "cwd": sandbox_default_cwd(sandbox),
    });
    if sandbox.persist_processes {
        value["persistenceMode"] = json!("processes");
    }
    if let Some(image) = &sandbox.image {
        value["image"] = json!(image);
    }
    if let Some(snapshot) = snapshot {
        value["currentSnapshotId"] = json!(snapshot.id.to_string());
    }
    if let Some(snapshot_expiration) = sandbox.snapshot_expiration_ms {
        value["snapshotExpiration"] = json!(snapshot_expiration);
    }
    if let Some(keep_last_snapshots) = sandbox.keep_last_snapshots {
        value["keepLastSnapshots"] = json!(keep_last_snapshots);
    }
    if let Some(policy) = &sandbox.network_policy {
        value["networkPolicy"] = json!(policy);
    }
    value
}

fn sdk_session_value(sandbox: &SandboxInfo, snapshot: Option<&SnapshotInfo>) -> Value {
    let session_created_at = if sandbox.current_session_created_at_unix_ms > 0 {
        sandbox.current_session_created_at_unix_ms
    } else {
        sandbox.created_at_unix_ms
    };
    let sandbox_name = sandbox
        .name
        .clone()
        .unwrap_or_else(|| sandbox.id.to_string());
    let mut value = json!({
        "id": sandbox.current_session_id.to_string(),
        "sourceSandboxName": sandbox_name,
        "memory": sdk_memory_mib(sandbox),
        "vcpus": sdk_vcpus(sandbox),
        "region": SDK_DEFAULT_REGION,
        "runtime": SDK_DEFAULT_RUNTIME,
        "timeout": sdk_timeout_ms(sandbox),
        "status": sdk_session_status(sandbox.status),
        "requestedAt": session_created_at,
        "startedAt": session_created_at,
        "createdAt": session_created_at,
        "cwd": sandbox_default_cwd(sandbox),
        "updatedAt": sdk_updated_at(sandbox),
    });
    if matches!(sandbox.status, SandboxStatus::Stopped) {
        value["stoppedAt"] = json!(sdk_updated_at(sandbox));
    }
    if let Some(snapshot) = snapshot {
        value["sourceSnapshotId"] = json!(snapshot.id.to_string());
        value["snapshottedAt"] = json!(snapshot.created_at_unix_ms);
    }
    if let Some(policy) = &sandbox.network_policy {
        value["networkPolicy"] = json!(policy);
    }
    value
}

fn sdk_retired_session_value(sandbox: &SandboxInfo, retired: &RetiredSessionInfo) -> Value {
    let sandbox_name = sandbox
        .name
        .clone()
        .unwrap_or_else(|| sandbox.id.to_string());
    json!({
        "id": retired.id.to_string(),
        "sourceSandboxName": sandbox_name,
        "memory": sdk_memory_mib(sandbox),
        "vcpus": sdk_vcpus(sandbox),
        "region": SDK_DEFAULT_REGION,
        "runtime": SDK_DEFAULT_RUNTIME,
        "timeout": sdk_timeout_ms(sandbox),
        "status": sdk_session_status(retired.status),
        "requestedAt": retired.created_at_unix_ms,
        "startedAt": retired.created_at_unix_ms,
        "createdAt": retired.created_at_unix_ms,
        "cwd": sandbox_default_cwd(sandbox),
        "updatedAt": retired.stopped_at_unix_ms,
        "stoppedAt": retired.stopped_at_unix_ms,
    })
}

fn sdk_routes_value(sandbox: &SandboxInfo) -> Vec<Value> {
    sandbox.routes.iter().map(sdk_route_value).collect()
}

fn sdk_route_value(route: &SandboxRoute) -> Value {
    let mut value = serde_json::Map::new();
    value.insert("url".to_string(), json!(route.url));
    value.insert(
        "subdomain".to_string(),
        json!(sdk_route_subdomain(&route.url)),
    );
    value.insert("port".to_string(), json!(route.target_port));
    if let Some(websocket_url) = sdk_route_websocket_url(route) {
        value.insert("webSocketUrl".to_string(), json!(websocket_url));
    }
    Value::Object(value)
}

fn sdk_route_websocket_url(route: &SandboxRoute) -> Option<String> {
    if route.protocol != SandboxRouteProtocol::Http {
        return None;
    }
    rewrite_http_url_to_ws(&route.url)
}

fn sdk_command_response(command: &CommandInfo, session_id: SessionId, default_cwd: &str) -> Value {
    json!({ "command": sdk_command_value(command, session_id, false, default_cwd) })
}

fn sdk_command_finished_response(
    command: &CommandInfo,
    session_id: SessionId,
    default_cwd: &str,
) -> Result<Value, DaemonError> {
    if command.exit_code.is_none() {
        return Err(
            SandboxError::conflict(format!("command is not finished: {}", command.id)).into(),
        );
    }
    Ok(json!({ "command": sdk_command_value(command, session_id, false, default_cwd) }))
}

fn sdk_command_stream_response(
    command: &CommandInfo,
    session_id: SessionId,
    include_logs: bool,
    default_cwd: &str,
) -> Result<Response, DaemonError> {
    if command.exit_code.is_none() {
        return Err(
            SandboxError::conflict(format!("command is not finished: {}", command.id)).into(),
        );
    }
    // Every waited command stream starts with the pending command and ends with
    // the finished command. Clients that negotiate `logs` accept captured
    // output records between those framing records.
    let mut lines = vec![
        serde_json::to_string(
            &json!({ "command": sdk_command_value(command, session_id, true, default_cwd) }),
        )
        .map_err(|error| SandboxError::provider(format!("failed to encode command: {error}")))?,
        "\n".to_string(),
    ];
    if include_logs {
        push_sdk_log_lines(&mut lines, "stdout", &command.output.stdout_base64)?;
        push_sdk_log_lines(&mut lines, "stderr", &command.output.stderr_base64)?;
        push_sdk_output_status(&mut lines, command)?;
    }
    lines.push(
        serde_json::to_string(
            &json!({ "command": sdk_command_value(command, session_id, false, default_cwd) }),
        )
        .map_err(|error| SandboxError::provider(format!("failed to encode command: {error}")))?,
    );
    lines.push("\n".to_string());
    Ok(ndjson_response(lines.join("")))
}

fn sdk_logs_response(command: &CommandInfo) -> Result<Response, DaemonError> {
    let mut lines = Vec::new();
    push_sdk_log_lines(&mut lines, "stdout", &command.output.stdout_base64)?;
    push_sdk_log_lines(&mut lines, "stderr", &command.output.stderr_base64)?;
    push_sdk_output_status(&mut lines, command)?;
    Ok(ndjson_response(lines.join("")))
}

fn push_sdk_output_status(
    lines: &mut Vec<String>,
    command: &CommandInfo,
) -> Result<(), DaemonError> {
    if command.output.incomplete {
        lines.push(
            serde_json::to_string(&json!({
                "stream": "error",
                "data": {
                    "code": "output_incomplete",
                    "message": "Guest output capture was incomplete",
                }
            }))
            .map_err(|error| SandboxError::provider(error.to_string()))?,
        );
        lines.push("\n".to_string());
    }
    Ok(())
}

fn push_sdk_log_lines(
    lines: &mut Vec<String>,
    stream: &str,
    contents_base64: &str,
) -> Result<(), DaemonError> {
    if contents_base64.is_empty() {
        return Ok(());
    }
    let bytes = BASE64_STANDARD.decode(contents_base64).map_err(|error| {
        SandboxError::provider(format!("failed to decode command {stream}: {error}"))
    })?;
    let data = String::from_utf8_lossy(&bytes);
    lines.push(
        serde_json::to_string(&json!({ "stream": stream, "data": data })).map_err(|error| {
            SandboxError::provider(format!("failed to encode log line: {error}"))
        })?,
    );
    lines.push("\n".to_string());
    Ok(())
}

fn sdk_command_value(
    command: &CommandInfo,
    session_id: SessionId,
    pending_exit_code: bool,
    default_cwd: &str,
) -> Value {
    let (name, args) = command.argv.split_first().map_or_else(
        || (String::new(), Vec::new()),
        |(name, args)| (name.clone(), args.to_vec()),
    );
    let exit_code = if pending_exit_code {
        Value::Null
    } else {
        command.exit_code.map_or(Value::Null, Value::from)
    };
    let mut value = json!({
        "id": command.id.to_string(),
        "name": name,
        "args": args,
        "cwd": command.cwd.as_deref().unwrap_or(default_cwd),
        "sessionId": session_id.to_string(),
        "exitCode": exit_code,
        "startedAt": command.started_at_unix_ms.unwrap_or(0),
    });
    if !pending_exit_code {
        if let (Some(started), Some(finished)) =
            (command.started_at_unix_ms, command.finished_at_unix_ms)
        {
            value["durationMs"] = json!(finished.saturating_sub(started));
        }
    }
    value
}

fn sdk_snapshot_value(snapshot: &SnapshotInfo) -> Value {
    sdk_snapshot_value_with_status(snapshot, sdk_snapshot_status(snapshot.status))
}

fn sdk_snapshot_value_with_status(snapshot: &SnapshotInfo, status: &str) -> Value {
    let source_session_id = snapshot
        .source_session_id
        .unwrap_or_else(|| SessionId::from_legacy_sandbox_id(snapshot.sandbox_id));
    let mut value = json!({
        "id": snapshot.id.to_string(),
        "sourceSessionId": source_session_id.to_string(),
        "region": SDK_DEFAULT_REGION,
        "status": status,
        "sizeBytes": 0,
        "createdAt": snapshot.created_at_unix_ms,
        "updatedAt": snapshot.created_at_unix_ms,
    });
    if let Some(expires_at) = snapshot.expires_at_unix_ms {
        value["expiresAt"] = json!(expires_at);
    }
    value
}

fn sdk_session_status(status: SandboxStatus) -> &'static str {
    match status {
        SandboxStatus::Created | SandboxStatus::Starting => "pending",
        SandboxStatus::Running => "running",
        SandboxStatus::Stopping => "stopping",
        SandboxStatus::Stopped => "stopped",
        SandboxStatus::Failed => "failed",
    }
}

fn sdk_snapshot_status(status: SnapshotStatus) -> &'static str {
    match status {
        SnapshotStatus::Created | SnapshotStatus::Creating | SnapshotStatus::Ready => "created",
        SnapshotStatus::Failed => "failed",
    }
}

fn sdk_timeout_ms(sandbox: &SandboxInfo) -> u64 {
    sandbox
        .timeout_ms
        .filter(|timeout| *timeout > 0)
        .or_else(|| {
            sandbox
                .expires_at_unix_ms
                .map(|expires| expires.saturating_sub(sandbox.created_at_unix_ms))
                .filter(|timeout| *timeout > 0)
        })
        .unwrap_or(SDK_DEFAULT_TIMEOUT_MS)
}

fn sdk_updated_at(sandbox: &SandboxInfo) -> u64 {
    sandbox.status_updated_at_unix_ms
}

fn sdk_route_subdomain(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

pub(crate) async fn resolve_sdk_sandbox_id(
    state: &DaemonState,
    name_or_id: &str,
) -> Result<SandboxId, SandboxError> {
    match parse_sandbox_uuid(name_or_id) {
        Some(sandbox_id) => Ok(sandbox_id),
        None => state.provider.resolve_sandbox_id(name_or_id).await,
    }
}

pub(crate) async fn resolve_sdk_session(
    state: &DaemonState,
    raw_session_id: &str,
) -> Result<ResolvedSession, SandboxError> {
    let session_id = raw_session_id
        .parse::<SessionId>()
        .map_err(|_| SandboxError::session_not_found(raw_session_id))?;
    state.provider.resolve_session(session_id).await
}

/// Active runtime session pinned to its owning sandbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PinnedSession {
    pub(crate) sandbox_id: SandboxId,
    pub(crate) session_id: SessionId,
}

impl PinnedSession {
    /// Resolve a `se_...` session reference and require that it is still the sandbox's
    /// current session (returning `410 sandbox_stopped` if retired).
    pub(crate) async fn resolve_active(
        state: &DaemonState,
        raw_session_id: &str,
    ) -> Result<Self, SandboxError> {
        match resolve_sdk_session(state, raw_session_id).await? {
            ResolvedSession::Current(sandbox) => Ok(Self {
                sandbox_id: sandbox.id,
                session_id: sandbox.current_session_id,
            }),
            ResolvedSession::Retired { sandbox, .. } => {
                Err(SandboxError::sandbox_stopped(sandbox.id))
            }
        }
    }

    /// Re-verify under the provider that this pinned session is still the sandbox's
    /// active session, returning the latest [`SandboxInfo`] or `410 sandbox_stopped`.
    pub(crate) async fn ensure_active(
        self,
        provider: &dyn SandboxProvider,
    ) -> Result<SandboxInfo, SandboxError> {
        match provider.resolve_session(self.session_id).await? {
            ResolvedSession::Current(sandbox) if sandbox.id == self.sandbox_id => Ok(sandbox),
            ResolvedSession::Current(_) | ResolvedSession::Retired { .. } => {
                Err(SandboxError::sandbox_stopped(self.sandbox_id))
            }
        }
    }
}

/// Target for local endpoints that accept either a strict `SessionId` or a legacy
/// sandbox name/UUID alias pointing at the sandbox's current session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionTarget {
    /// Targets whatever session is currently active for `sandbox_id`.
    CurrentByName(SandboxId),
    /// Strictly pinned to one session; fails with `410 sandbox_stopped` if retired.
    PinnedSession(PinnedSession),
}

impl SessionTarget {
    /// Resolve a strict `SessionId` reference into [`SessionTarget::PinnedSession`].
    pub(crate) async fn resolve_pinned(
        state: &DaemonState,
        raw_session_id: &str,
    ) -> Result<Self, SandboxError> {
        Ok(Self::PinnedSession(
            PinnedSession::resolve_active(state, raw_session_id).await?,
        ))
    }

    /// Resolve a `/v1/local/sandboxes/{id}/*` alias target.
    ///
    /// A `se_...` session ID resolves with strict pinning; a sandbox UUID or name
    /// resolves to [`SessionTarget::CurrentByName`].
    pub(crate) async fn resolve_alias(
        state: &DaemonState,
        raw_id: &str,
    ) -> Result<Self, SandboxError> {
        if raw_id.parse::<SessionId>().is_ok() {
            Self::resolve_pinned(state, raw_id).await
        } else {
            Ok(Self::CurrentByName(
                resolve_sdk_sandbox_id(state, raw_id).await?,
            ))
        }
    }

    #[must_use]
    pub(crate) const fn sandbox_id(self) -> SandboxId {
        match self {
            Self::CurrentByName(sandbox_id) => sandbox_id,
            Self::PinnedSession(pinned) => pinned.sandbox_id,
        }
    }

    #[must_use]
    pub(crate) const fn is_pinned(self) -> bool {
        matches!(self, Self::PinnedSession(_))
    }

    /// Verify that `sandbox` still satisfies this target's session fence and return the
    /// resolved [`PinnedSession`].
    pub(crate) fn verify_current(
        self,
        sandbox: &SandboxInfo,
    ) -> Result<PinnedSession, SandboxError> {
        match self {
            Self::CurrentByName(_) => Ok(PinnedSession {
                sandbox_id: sandbox.id,
                session_id: sandbox.current_session_id,
            }),
            Self::PinnedSession(pinned) => {
                if sandbox.id != pinned.sandbox_id
                    || sandbox.current_session_id != pinned.session_id
                {
                    return Err(SandboxError::sandbox_stopped(pinned.sandbox_id));
                }
                Ok(pinned)
            }
        }
    }
}

/// RAII guard holding a sandbox's lifecycle lock after proving its targeted session
/// is still active.
pub(crate) struct ActiveSessionGuard {
    _lifecycle: OwnedMutexGuard<()>,
    sandbox: SandboxInfo,
}

impl ActiveSessionGuard {
    /// Acquire the sandbox lifecycle lock and verify `pinned` is still active.
    pub(crate) async fn acquire_pinned(
        state: &DaemonState,
        pinned: PinnedSession,
    ) -> Result<Self, SandboxError> {
        let lifecycle = state.sandbox_lifecycle.lock(pinned.sandbox_id).await;
        let sandbox = pinned.ensure_active(state.provider.as_ref()).await?;
        Ok(Self {
            _lifecycle: lifecycle,
            sandbox,
        })
    }

    /// Wrap an already-held lifecycle lock after verifying `target` against `sandbox`.
    pub(crate) fn from_locked(
        lifecycle: OwnedMutexGuard<()>,
        target: SessionTarget,
        sandbox: SandboxInfo,
    ) -> Result<Self, SandboxError> {
        target.verify_current(&sandbox)?;
        Ok(Self {
            _lifecycle: lifecycle,
            sandbox,
        })
    }

    #[must_use]
    pub(crate) const fn sandbox(&self) -> &SandboxInfo {
        &self.sandbox
    }

    #[must_use]
    pub(crate) const fn sandbox_id(&self) -> SandboxId {
        self.sandbox.id
    }

    #[must_use]
    pub(crate) const fn session_id(&self) -> SessionId {
        self.sandbox.current_session_id
    }
}

/// Run an admitted provider operation serialized under the sandbox lifecycle lock after
/// proving `pinned` is still the sandbox's active session.
async fn run_admitted_pinned_session_operation<T, F, Fut>(
    state: &DaemonState,
    operation: &'static str,
    pinned: PinnedSession,
    f: F,
) -> Result<T, SandboxError>
where
    F: FnOnce(DaemonState, SandboxInfo) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, SandboxError>> + Send,
    T: Send + 'static,
{
    let lifecycle_state = state.clone();
    state
        .run_admitted_provider_operation(operation, move |_provider| async move {
            let active = ActiveSessionGuard::acquire_pinned(&lifecycle_state, pinned).await?;
            let sandbox = active.sandbox().clone();
            let result = f(lifecycle_state.clone(), sandbox).await;
            drop(active);
            result
        })
        .await
}

fn parse_sdk_command_id(value: &str) -> Result<CommandId, SandboxError> {
    value.parse::<CommandId>().map_err(|error| {
        SandboxError::invalid_request(format!("invalid command id {value}: {error}"))
    })
}

fn parse_sdk_snapshot_id(value: &str) -> Result<SnapshotId, SandboxError> {
    value.parse::<SnapshotId>().map_err(|error| {
        SandboxError::invalid_request(format!("invalid snapshot id {value}: {error}"))
    })
}

fn sdk_network_policy_request(value: &Value) -> Result<SetNetworkPolicyRequest, SandboxError> {
    let policy = NetworkPolicy::parse_sdk_value(value)?;
    let mut request = SetNetworkPolicyRequest::from_policy(policy);
    if request.mode != NetworkPolicyMode::AllowList {
        request.allowed_hosts.clear();
    }
    Ok(request)
}

/// Keep the SDK policy shape unchanged while allowing its local owner to bound authority.
fn sdk_policy_lease_expiry(headers: &HeaderMap) -> SandboxResult<Option<u64>> {
    let mut values = headers.get_all("x-guest-sandbox-lease-expires-at").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let invalid = || {
        SandboxError::invalid_request(
            "X-Guest-Sandbox-Lease-Expires-At requires one positive decimal timestamp",
        )
    };
    if values.next().is_some() {
        return Err(invalid());
    }
    let value = value.to_str().map_err(|_| invalid())?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let expiry = value.parse::<u64>().map_err(|_| invalid())?;
    if expiry == 0 || expiry > (u64::MAX >> 1) {
        return Err(invalid());
    }
    Ok(Some(expiry))
}

struct CappedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> CappedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0_u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    file_write_size_message(),
                )),
            };
        }
        let max_read = usize::try_from(self.remaining).map_or(buf.len(), |rem| buf.len().min(rem));
        let read = self.inner.read(&mut buf[..max_read])?;
        self.remaining = self.remaining.saturating_sub(read as u64);
        Ok(read)
    }
}

fn file_write_size_message() -> String {
    format!("file write archive exceeds uncompressed size limit of {SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES} bytes")
}

fn file_write_read_error(part: &str, error: &std::io::Error) -> SandboxError {
    if error.kind() == std::io::ErrorKind::FileTooLarge {
        SandboxError::invalid_request(file_write_size_message())
    } else {
        SandboxError::invalid_request(format!("failed to read file write {part}: {error}"))
    }
}

async fn decode_sdk_file_write_body(body: Body, cwd: &str) -> Result<Vec<FileWrite>, DaemonError> {
    let bytes = axum::body::to_bytes(body, SDK_FILE_WRITE_BODY_LIMIT_BYTES)
        .await
        .map_err(|error| {
            SandboxError::invalid_request(format!("failed to read file write body: {error}"))
        })?;
    let cwd = cwd.to_string();
    tokio::task::spawn_blocking(move || decode_sdk_file_write_archive(bytes.as_ref(), &cwd))
        .await
        .map_err(|error| {
            SandboxError::provider(format!("file write archive decode task failed: {error}"))
        })?
}

fn decode_sdk_file_write_archive(bytes: &[u8], cwd: &str) -> Result<Vec<FileWrite>, DaemonError> {
    let decoder = CappedReader::new(
        GzDecoder::new(bytes),
        SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES,
    );
    let mut archive = tar::Archive::new(decoder);
    let mut files = Vec::new();
    let mut entry_count = 0_usize;
    let mut uncompressed_size = 0_u64;
    for entry in archive
        .entries()
        .map_err(|error| file_write_read_error("archive", &error))?
    {
        entry_count += 1;
        if entry_count > SDK_FILE_WRITE_MAX_ENTRIES {
            return Err(SandboxError::invalid_request(format!(
                "file write archive exceeds {SDK_FILE_WRITE_MAX_ENTRIES} entries"
            ))
            .into());
        }
        let entry = entry.map_err(|error| file_write_read_error("entry", &error))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = sdk_archive_entry_path(&entry, cwd)?;
        let mode = entry.header().mode().ok();
        let remaining = SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES.saturating_sub(uncompressed_size);
        let mut contents = Vec::new();
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut contents)
            .map_err(|error| file_write_read_error("contents", &error))?;
        if contents.len() as u64 > remaining {
            return Err(SandboxError::invalid_request(file_write_size_message()).into());
        }
        uncompressed_size += contents.len() as u64;
        files.push(FileWrite {
            path,
            contents_base64: BASE64_STANDARD.encode(contents),
            mode,
        });
    }
    Ok(files)
}

fn resolve_sdk_read_path(path: &str, cwd: Option<&str>) -> Result<String, SandboxError> {
    validate_file_path(path)?;
    if let Some(cwd) = cwd {
        validate_sdk_absolute_path(cwd, "cwd")?;
    }
    if path.starts_with('/') {
        return Ok(path.to_string());
    }
    let base = cwd.unwrap_or(SDK_DEFAULT_CWD);
    Ok(format!("{}/{path}", base.trim_end_matches('/')))
}

fn sdk_write_cwd(headers: &HeaderMap) -> Result<String, SandboxError> {
    let Some(value) = headers.get(SDK_WRITE_CWD_HEADER) else {
        return Ok(SDK_WRITE_DEFAULT_CWD.to_string());
    };
    let cwd = value
        .to_str()
        .map_err(|_| SandboxError::invalid_request("x-cwd header must be valid UTF-8"))?;
    validate_sdk_absolute_path(cwd, SDK_WRITE_CWD_HEADER)?;
    Ok(cwd.to_string())
}

fn validate_sdk_absolute_path(path: &str, label: &str) -> Result<(), SandboxError> {
    if !path.starts_with('/') {
        return Err(SandboxError::invalid_request(format!(
            "{label} must be an absolute path: {path}"
        )));
    }
    validate_file_path(path)
}

fn sdk_archive_entry_path<R: Read>(
    entry: &tar::Entry<'_, R>,
    cwd: &str,
) -> Result<String, SandboxError> {
    let path = entry.path().map_err(|error| {
        SandboxError::invalid_request(format!("invalid file write path: {error}"))
    })?;
    let path = path.to_string_lossy().replace('\\', "/");
    validate_file_path(&path).map_err(|error| match error {
        SandboxError::InvalidRequest { ref message }
            if message == "file path must not contain .. segments" =>
        {
            SandboxError::invalid_request(format!(
                "file write path may not contain parent directory segments: {path}"
            ))
        }
        error => error,
    })?;
    if path.starts_with('/') {
        Ok(path)
    } else {
        Ok(format!("{}/{path}", cwd.trim_end_matches('/')))
    }
}

async fn read_optional_sdk_json<T>(body: Body) -> Result<T, DaemonError>
where
    T: DeserializeOwned + Default,
{
    let bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .map_err(|error| {
            SandboxError::invalid_request(format!("failed to read request body: {error}"))
        })?;
    if bytes.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        SandboxError::invalid_request(format!("failed to parse request body: {error}")).into()
    })
}

fn ndjson_response(body: String) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        )],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guest_sandbox_core::{
        CommandOutput, CommandStatus, NetworkPolicyDemands, SandboxErrorCode,
    };
    use serde_json::json;

    fn create_request(value: Value) -> Result<CreateSandboxRequest, SandboxError> {
        let request: SdkCreateSandboxRequest = serde_json::from_value(value).unwrap();
        sdk_create_sandbox_request(request)
    }

    #[test]
    fn websocket_url_rewrite_maps_http_and_https_cleanly() {
        assert_eq!(
            rewrite_http_url_to_ws("http://127.0.0.1:3000"),
            Some("ws://127.0.0.1:3000".to_string())
        );
        assert_eq!(
            rewrite_http_url_to_ws("https://127.0.0.1:3443/app"),
            Some("wss://127.0.0.1:3443/app".to_string())
        );
        assert_eq!(rewrite_http_url_to_ws("ftp://127.0.0.1:21"), None);
        assert_eq!(rewrite_http_url_to_ws("http://"), None);
    }

    #[test]
    fn loopback_origin_parser_enforces_loopback_and_rejects_malformed_inputs() {
        assert_eq!(
            LoopbackOrigin::parse_serialized("HTTP://LocalHost:3001/"),
            Some(LoopbackOrigin {
                scheme: "http".to_string(),
                host: "localhost".to_string(),
                port: 3001,
            })
        );
        assert_eq!(
            LoopbackOrigin::parse("http://[::1]:3001/apps/x?y=1"),
            Some(LoopbackOrigin {
                scheme: "http".to_string(),
                host: "::1".to_string(),
                port: 3001,
            })
        );
        for rejected in [
            "null",
            "http://evil.example",
            "http://user@127.0.0.1:3001",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:30o1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:3001/path",
        ] {
            assert_eq!(
                LoopbackOrigin::parse_serialized(rejected),
                None,
                "{rejected}"
            );
        }
    }

    #[test]
    fn lease_header_is_optional_and_requires_one_positive_decimal_timestamp() {
        let mut headers = HeaderMap::new();
        assert_eq!(sdk_policy_lease_expiry(&headers).unwrap(), None);
        headers.insert(
            "x-guest-sandbox-lease-expires-at",
            HeaderValue::from_static("4000000000000"),
        );
        assert_eq!(
            sdk_policy_lease_expiry(&headers).unwrap(),
            Some(4_000_000_000_000)
        );
        headers.append(
            "x-guest-sandbox-lease-expires-at",
            HeaderValue::from_static("4000000000001"),
        );
        assert!(sdk_policy_lease_expiry(&headers).is_err());
        for invalid in [
            "",
            "0",
            "-1",
            "+1000",
            "1.5",
            " 123",
            "123 ",
            "1,2",
            "18446744073709551616",
            "9223372036854775808",
        ] {
            headers.insert(
                "x-guest-sandbox-lease-expires-at",
                HeaderValue::from_str(invalid).unwrap(),
            );
            assert!(sdk_policy_lease_expiry(&headers).is_err(), "{invalid}");
        }
    }

    #[test]
    fn sdk_create_maps_a_network_policy() {
        let request = create_request(json!({
            "networkPolicy": {
                "allow": {
                    "api.github.com": [{
                        "transform": [{ "headers": { "authorization": "Bearer x" } }]
                    }]
                }
            }
        }))
        .unwrap();

        let policy = request.network_policy.expect("network policy");
        assert_eq!(policy.mode, NetworkPolicyMode::AllowList);
        assert_eq!(policy.rules.len(), 1);
        assert!(policy.demands().transforms);
        assert!(policy.requires_inspection());
    }

    #[test]
    fn sdk_create_accepts_a_snake_case_network_policy_field() {
        let request = create_request(json!({
            "network_policy": { "mode": "deny-all" }
        }))
        .unwrap();

        let policy = request.network_policy.expect("network policy");
        assert_eq!(policy.mode, NetworkPolicyMode::DenyAll);
        assert!(policy.demands().is_empty());
    }

    #[test]
    fn sdk_network_policy_keeps_legacy_fields_in_sync() {
        let request = sdk_network_policy_request(&json!({ "mode": "allow-all" })).unwrap();

        assert_eq!(request.mode, NetworkPolicyMode::AllowAll);
        assert!(request.allowed_hosts.is_empty());
        assert!(request.policy.is_some());
    }

    #[test]
    fn sdk_explicit_long_wait_includes_the_requested_timeout_and_grace() {
        let timeout = Duration::from_hours(48);
        assert_eq!(
            sdk_command_wait_duration(Some(u64::try_from(timeout.as_millis()).unwrap())),
            timeout + SDK_COMMAND_WAIT_GRACE
        );
    }

    fn running_command(sandbox_id: SandboxId, command_id: CommandId) -> CommandInfo {
        CommandInfo {
            id: command_id,
            sandbox_id,
            status: CommandStatus::Running,
            argv: Vec::new(),
            cwd: None,
            started_at_unix_ms: Some(0),
            finished_at_unix_ms: None,
            exit_code: None,
            output: CommandOutput::default(),
        }
    }

    #[tokio::test]
    async fn command_wait_expiry_reports_one_typed_timeout() {
        let sandbox_id = SandboxId::new();
        let command_id = CommandId::new();

        for pending_poll in [true, false] {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                poll_command_until_terminal(sandbox_id, command_id, deadline, |_| async move {
                    if pending_poll {
                        std::future::pending::<()>().await;
                    }
                    Ok(running_command(sandbox_id, command_id))
                }),
            )
            .await
            .expect("wait must return at its deadline instead of hanging");
            let error = outcome.expect_err("a running command must expire at the deadline");
            assert_eq!(error.code(), SandboxErrorCode::Timeout);
            assert!(tokio::time::Instant::now() >= deadline);
        }
    }

    #[test]
    fn sdk_network_policy_preserves_demands_on_explicit_modes() {
        let allow_list = sdk_network_policy_request(&json!({
            "mode": "allow-list",
            "allow": {
                "api.vercel.com": [{
                    "transform": [{ "headers": { "authorization": "Bearer x" } }],
                    "match": { "method": ["GET"] },
                    "forwardURL": "https://proxy.example.test"
                }]
            },
            "subnets": { "allow": ["10.0.0.0/8"] }
        }))
        .unwrap();
        assert_eq!(allow_list.mode, NetworkPolicyMode::AllowList);
        assert_eq!(
            allow_list.demands,
            NetworkPolicyDemands {
                transforms: true,
                request_matching: true,
                forwarding: true,
                subnets: true,
            }
        );

        let deny_all = sdk_network_policy_request(&json!({ "mode": "deny-all" })).unwrap();
        assert_eq!(deny_all.mode, NetworkPolicyMode::DenyAll);
        assert!(deny_all.demands.is_empty());
    }

    #[test]
    fn sdk_network_policy_treats_missing_allow_as_deny_all() {
        let request = sdk_network_policy_request(&json!({})).unwrap();
        assert_eq!(request.mode, NetworkPolicyMode::DenyAll);
        assert!(request.allowed_hosts.is_empty());
        assert!(request.demands.is_empty());
    }

    #[test]
    fn sdk_network_policy_ignores_empty_subnet_shapes() {
        for subnets in [
            json!(null),
            json!([]),
            json!({}),
            json!({
                "allow": [],
                "deny": []
            }),
        ] {
            let request = sdk_network_policy_request(&json!({
                "allow": { "*": [] },
                "subnets": subnets
            }))
            .unwrap();
            assert!(!request.demands.subnets, "subnets={subnets}");
            assert!(request.is_satisfied_by_unrestricted_egress());
        }
    }

    #[test]
    fn sdk_network_policy_detects_nonempty_subnet_rules() {
        for subnets in [
            json!(["10.0.0.0/8"]),
            json!({ "allow": ["10.0.0.0/8"] }),
            json!({ "deny": ["169.254.0.0/16"] }),
        ] {
            let request = sdk_network_policy_request(&json!({
                "allow": { "*": [] },
                "subnets": subnets
            }))
            .unwrap();
            assert!(request.demands.subnets, "subnets={subnets}");
            assert!(!request.is_satisfied_by_unrestricted_egress());
        }
    }
}
