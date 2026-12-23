//! `@vercel/sandbox` v2/v3/v4 wire DTOs, request mappers, and JSON/NDJSON serializers.

use super::{SDK_DEFAULT_CWD, SDK_DEFAULT_MEMORY_MIB, SDK_DEFAULT_VCPUS};
use crate::{DaemonError, DaemonState};
use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use guest_sandbox_core::{
    normalize_sandbox_identity, validate_default_env, validate_route_requests, CommandId,
    CommandInfo, CreateCommandRequest, CreateSandboxRequest, CreateSandboxRouteRequest,
    HostMountSpec, KeepLastSnapshots, NetworkPolicy, NetworkPolicyMode, RetiredSessionInfo,
    SandboxArchitecture, SandboxError, SandboxId, SandboxInfo, SandboxResources, SandboxResult,
    SandboxRoute, SandboxRouteProtocol, SandboxStatus, SessionId, SetNetworkPolicyRequest,
    SnapshotId, SnapshotInfo, SnapshotStatus, MAX_SANDBOX_TIMEOUT_MS,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) const SDK_DEFAULT_REGION: &str = "local";
const SDK_DEFAULT_RUNTIME: &str = "node24";
const SDK_DEFAULT_TIMEOUT_MS: u64 = 15 * 60 * 1000;

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum SdkPersistent {
    Bool(bool),
    Mode(String),
}

#[derive(Deserialize)]
pub(super) struct SdkCreateSandboxRequest {
    pub(super) name: Option<String>,
    persistent: Option<SdkPersistent>,
    #[serde(default)]
    ports: Vec<u16>,
    pub(super) timeout: Option<u64>,
    runtime: Option<String>,
    image: Option<String>,
    architecture: Option<String>,
    resources: Option<SdkSandboxResources>,
    source: Option<SdkSandboxSource>,
    #[serde(default, rename = "networkPolicy", alias = "network_policy")]
    pub(super) network_policy: Option<Value>,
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
    pub(super) keep_last_snapshots: Option<Value>,
    #[serde(default, rename = "__userlandSpawning")]
    userland_spawning: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SdkHostMountSpec {
    host_path: String,
    guest_path: String,
    #[serde(default = "default_mount_read_only")]
    read_only: bool,
}

const fn default_mount_read_only() -> bool {
    true
}

#[derive(Clone, Copy, Deserialize)]
pub(super) struct SdkSandboxResources {
    vcpus: Option<u16>,
    memory: Option<u64>,
    #[serde(rename = "memoryMib")]
    memory_mib: Option<u64>,
    #[serde(rename = "diskMib")]
    disk_mib: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SdkSandboxSource {
    #[serde(rename = "type")]
    kind: String,
    snapshot_id: Option<String>,
}

#[derive(Default)]
pub(super) struct PresentField;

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
pub(super) struct SdkUpdateSandboxRequest {
    pub(super) ports: Option<Vec<u16>>,
    pub(super) timeout: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) resources: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) runtime: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) image: Option<PresentField>,
    pub(super) network_policy: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) network_id: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) persistent: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) tags: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) current_snapshot_id: Option<PresentField>,
    pub(super) snapshot_expiration: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) expiry_notification_lead_time: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_value")]
    pub(super) keep_last_snapshots: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) region: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) failover_regions: Option<PresentField>,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) mounts: Option<PresentField>,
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
pub(super) struct SdkCommandQuery {
    #[serde(default)]
    pub(super) wait: bool,
}

#[derive(Deserialize)]
pub(super) struct SdkKillCommandRequest {
    pub(super) signal: Option<i32>,
}

#[derive(Deserialize)]
pub(super) struct SdkExtendTimeoutRequest {
    pub(super) duration: u64,
}

#[derive(Deserialize, Default)]
pub(super) struct SdkCreateSnapshotRequest {
    pub(super) expiration: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SdkSetServicesRequest {
    pub(super) services: Vec<SdkServiceRegistrationSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct SdkServiceRegistrationSpec {
    pub(super) host: String,
    pub(super) target_sandbox: String,
    pub(super) target_port: u16,
    #[serde(default)]
    pub(super) protocol: Option<String>,
}

pub(super) fn browser_resume_allowed(headers: &HeaderMap) -> bool {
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
    pub(super) port: u16,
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

#[derive(Deserialize, Default)]
pub(super) struct SdkForkSandboxRequest {
    pub(super) name: Option<String>,
    persistent: Option<SdkPersistent>,
    ports: Option<Vec<u16>>,
    pub(super) timeout: Option<u64>,
    image: Option<String>,
    resources: Option<SdkSandboxResources>,
    #[serde(default, rename = "networkPolicy", alias = "network_policy")]
    pub(super) network_policy: Option<Value>,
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
    pub(super) keep_last_snapshots: Option<Value>,
}

pub(super) fn sdk_fork_sandbox_request(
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

pub(super) fn sdk_create_sandbox_request(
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

pub(super) fn parse_sdk_keep_last_snapshots(
    value: &Value,
) -> Result<Option<KeepLastSnapshots>, SandboxError> {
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

pub(super) fn parse_sdk_persistent(
    persistent: Option<SdkPersistent>,
) -> Result<(bool, bool), SandboxError> {
    match persistent {
        None => Ok((false, false)),
        Some(SdkPersistent::Bool(value)) => Ok((value, false)),
        Some(SdkPersistent::Mode(mode)) if mode == "processes" => Ok((true, true)),
        Some(SdkPersistent::Mode(other)) => Err(SandboxError::invalid_request(format!(
            "invalid persistent mode: {other}"
        ))),
    }
}

pub(super) fn resolve_sdk_create_image_or_runtime(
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

pub(super) fn parse_sdk_architecture(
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

pub(super) fn sdk_architecture(architecture: SandboxArchitecture) -> &'static str {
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

pub(super) fn sdk_sandbox_resources(resources: SdkSandboxResources) -> SandboxResources {
    SandboxResources {
        vcpus: resources.vcpus,
        memory_mib: resources.memory_mib.or(resources.memory),
        disk_mib: resources.disk_mib,
    }
}

pub(super) fn sdk_route_request(port: u16) -> CreateSandboxRouteRequest {
    CreateSandboxRouteRequest {
        name: format!("port-{port}"),
        protocol: SandboxRouteProtocol::Http,
        target_port: port,
    }
}

/// Reject timeouts the provider would refuse, before any PATCH field is applied.
pub(super) fn validate_sandbox_timeout(timeout_ms: u64) -> Result<(), SandboxError> {
    if timeout_ms == 0 || timeout_ms > MAX_SANDBOX_TIMEOUT_MS {
        return Err(SandboxError::invalid_request(format!(
            "timeout_ms must be between 1 and {MAX_SANDBOX_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

pub(super) fn sdk_snapshot_source_id(
    source: &SdkSandboxSource,
) -> Result<SnapshotId, SandboxError> {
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

pub(super) fn sdk_sandbox_and_session_response(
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

pub(super) fn sdk_vcpus(sandbox: &SandboxInfo) -> u16 {
    sandbox
        .resources
        .vcpus
        .filter(|value| *value > 0)
        .unwrap_or(SDK_DEFAULT_VCPUS)
}

pub(super) fn sdk_memory_mib(sandbox: &SandboxInfo) -> u64 {
    sandbox
        .resources
        .memory_mib
        .filter(|value| *value > 0)
        .unwrap_or(SDK_DEFAULT_MEMORY_MIB)
}

pub(super) fn sandbox_default_cwd(sandbox: &SandboxInfo) -> &str {
    sandbox.default_cwd.as_deref().unwrap_or(SDK_DEFAULT_CWD)
}

pub(super) async fn resolve_sandbox_default_cwd(
    state: &DaemonState,
    sandbox_id: SandboxId,
) -> Result<String, DaemonError> {
    let sandbox = state.provider.get_sandbox(sandbox_id).await?;
    Ok(sandbox_default_cwd(&sandbox).to_string())
}

pub(super) async fn command_response_default_cwd(
    state: &DaemonState,
    sandbox_id: SandboxId,
    command: &CommandInfo,
) -> Result<String, DaemonError> {
    if command.cwd.is_some() {
        return Ok(SDK_DEFAULT_CWD.to_string());
    }
    resolve_sandbox_default_cwd(state, sandbox_id).await
}

pub(super) fn sdk_sandbox_value(sandbox: &SandboxInfo, snapshot: Option<&SnapshotInfo>) -> Value {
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

pub(super) fn sdk_session_value(sandbox: &SandboxInfo, snapshot: Option<&SnapshotInfo>) -> Value {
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

pub(super) fn sdk_retired_session_value(
    sandbox: &SandboxInfo,
    retired: &RetiredSessionInfo,
) -> Value {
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

pub(super) fn sdk_routes_value(sandbox: &SandboxInfo) -> Vec<Value> {
    sandbox.routes.iter().map(sdk_route_value).collect()
}

pub(super) fn sdk_route_value(route: &SandboxRoute) -> Value {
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

pub(super) fn sdk_route_websocket_url(route: &SandboxRoute) -> Option<String> {
    if route.protocol != SandboxRouteProtocol::Http {
        return None;
    }
    rewrite_http_url_to_ws(&route.url)
}

pub(super) fn sdk_command_response(
    command: &CommandInfo,
    session_id: SessionId,
    default_cwd: &str,
) -> Value {
    json!({ "command": sdk_command_value(command, session_id, false, default_cwd) })
}

pub(super) fn sdk_command_finished_response(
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

pub(super) fn sdk_command_stream_response(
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

pub(super) fn sdk_logs_response(command: &CommandInfo) -> Result<Response, DaemonError> {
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

pub(super) fn sdk_command_value(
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

pub(super) fn sdk_snapshot_value(snapshot: &SnapshotInfo) -> Value {
    sdk_snapshot_value_with_status(snapshot, sdk_snapshot_status(snapshot.status))
}

pub(super) fn sdk_snapshot_value_with_status(snapshot: &SnapshotInfo, status: &str) -> Value {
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

pub(super) fn sdk_session_status(status: SandboxStatus) -> &'static str {
    match status {
        SandboxStatus::Created | SandboxStatus::Starting => "pending",
        SandboxStatus::Running => "running",
        SandboxStatus::Stopping => "stopping",
        SandboxStatus::Stopped => "stopped",
        SandboxStatus::Failed => "failed",
    }
}

pub(super) fn sdk_snapshot_status(status: SnapshotStatus) -> &'static str {
    match status {
        SnapshotStatus::Created | SnapshotStatus::Creating | SnapshotStatus::Ready => "created",
        SnapshotStatus::Failed => "failed",
    }
}

pub(super) fn sdk_timeout_ms(sandbox: &SandboxInfo) -> u64 {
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

pub(super) fn sdk_updated_at(sandbox: &SandboxInfo) -> u64 {
    sandbox.status_updated_at_unix_ms
}

pub(super) fn sdk_route_subdomain(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

pub(super) fn parse_sdk_command_id(value: &str) -> Result<CommandId, SandboxError> {
    value.parse::<CommandId>().map_err(|error| {
        SandboxError::invalid_request(format!("invalid command id {value}: {error}"))
    })
}

pub(super) fn parse_sdk_snapshot_id(value: &str) -> Result<SnapshotId, SandboxError> {
    value.parse::<SnapshotId>().map_err(|error| {
        SandboxError::invalid_request(format!("invalid snapshot id {value}: {error}"))
    })
}

pub(super) fn sdk_network_policy_request(
    value: &Value,
) -> Result<SetNetworkPolicyRequest, SandboxError> {
    let policy = NetworkPolicy::parse_sdk_value(value)?;
    let mut request = SetNetworkPolicyRequest::from_policy(policy);
    if request.mode != NetworkPolicyMode::AllowList {
        request.allowed_hosts.clear();
    }
    Ok(request)
}

/// Keep the SDK policy shape unchanged while allowing its local owner to bound authority.
pub(super) fn sdk_policy_lease_expiry(headers: &HeaderMap) -> SandboxResult<Option<u64>> {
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

pub(super) async fn read_optional_sdk_json<T>(body: Body) -> Result<T, DaemonError>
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

pub(super) fn ndjson_response(body: String) -> Response {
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
    use super::super::timeouts::{sdk_command_wait_duration, SDK_COMMAND_WAIT_GRACE};
    use super::*;
    use crate::poll_command_until_terminal;
    use guest_sandbox_core::{
        CommandOutput, CommandStatus, NetworkPolicyDemands, SandboxErrorCode,
    };
    use serde_json::json;
    use std::time::Duration;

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
