//! High-level developer CLI commands (`daemon`, `env`, `create`, `fork`, `ls`, `exec`, `connect`,
//! `stop`, `rm`, `cp`, `snapshot`) backed by `guest-sandbox-daemon` (RFC 0015 / RFC 0016).

use crate::{
    daemon_client::{
        default_daemon_instance_dir, ensure_default_daemon, read_owner_record, request_json,
        request_ndjson_stream, request_raw, resolve_existing_daemon, resolve_or_start_daemon,
        runtime_config_path, stop_default_daemon, validate_path_segment, verify_owned_daemon,
        DaemonConnection, DaemonTargetArgs,
    },
    pty_client::{
        attach_interactive_tty, ensure_stdio_is_tty, validate_interactive_flags, PtyAttachOptions,
    },
    run_cmd::compile_cli_grants_and_domains,
};
use anyhow::{bail, Context};
use bytes::Bytes;
use clap::{Args, Subcommand, ValueEnum};
use flate2::{write::GzEncoder, Compression};
use http::Method;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

/// Typed response from `POST /v3/sandboxes` and `GET /v2/sandboxes/{name}`.
#[derive(Debug, Deserialize)]
pub(crate) struct SdkCreateSandboxResponse {
    pub(crate) sandbox: SdkSandboxSummary,
}

/// Typed sandbox summary returned by `sandbox_sdk.rs` (`sdk_sandbox_value`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SdkSandboxSummary {
    pub(crate) name: String,
    pub(crate) status: String,
    pub(crate) persistent: bool,
    #[serde(default)]
    pub(crate) persistence_mode: Option<String>,
    pub(crate) current_session_id: String,
}

#[derive(Debug, Deserialize)]
struct SdkListSandboxesResponse {
    sandboxes: Vec<SdkSandboxSummary>,
}

#[derive(Debug, Deserialize)]
struct SdkSessionSummary {
    id: String,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SdkListSessionsResponse {
    sessions: Vec<SdkSessionSummary>,
}

#[derive(Debug, Deserialize)]
struct SdkRouteSummary {
    port: u16,
    url: String,
}

#[derive(Debug, Deserialize)]
struct SdkSessionDetailResponse {
    session: SdkSessionSummary,
    #[serde(default)]
    routes: Vec<SdkRouteSummary>,
}

#[derive(Debug, Deserialize)]
struct SdkSnapshotSummary {
    id: String,
    status: String,
    #[serde(default, rename = "sourceSessionId")]
    source_session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SdkCreateSnapshotResponse {
    snapshot: SdkSnapshotSummary,
}

#[derive(Debug, Deserialize)]
struct SdkListSnapshotsResponse {
    snapshots: Vec<SdkSnapshotSummary>,
}

/// Shared options for building a `POST /v3/sandboxes` JSON payload.
pub(crate) struct CreateOptions {
    pub(crate) name: Option<String>,
    pub(crate) image: String,
    pub(crate) vcpus: Option<u16>,
    pub(crate) memory_mib: Option<u64>,
    pub(crate) timeout_secs: Option<u64>,
    pub(crate) ports: Vec<u16>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) snapshot: Option<String>,
    pub(crate) persistent: bool,
    pub(crate) persistent_processes: bool,
    pub(crate) network_policy: Option<Value>,
    pub(crate) local_mounts: Vec<guest_sandbox_core::HostMountSpec>,
}

/// `guest-sandbox daemon` subcommands.
#[derive(Args, Debug)]
pub(crate) struct DaemonArgs {
    /// Custom instance directory (defaults to `~/.cache/guest-sandbox/daemon`).
    #[arg(long)]
    pub(crate) instance_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: DaemonCommand,
}

#[derive(Subcommand, Debug)]
pub(crate) enum DaemonCommand {
    /// Ensure the per-user default daemon is running.
    Start {
        /// Also listen on loopback TCP (`127.0.0.1:0`) alongside the owner-only Unix domain socket
        /// (needed for raw `VERCEL_SANDBOX_API_URL` callers).
        #[arg(long)]
        tcp: bool,
        /// Start in `--in-memory` mode (no VMs; for SDK/CLI testing).
        #[arg(long, hide = true)]
        in_memory: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Show whether the default daemon is running and healthy.
    Status {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Stop the running default daemon.
    Stop,
}

/// Shell syntax for `guest-sandbox env`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum EnvShellArg {
    Sh,
    Fish,
    Powershell,
}

impl EnvShellArg {
    fn platform_default() -> Self {
        if cfg!(windows) {
            Self::Powershell
        } else {
            Self::Sh
        }
    }
}

/// Target variable set for `guest-sandbox env`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnvExportTarget {
    #[cfg(test)]
    GuestSandbox,
    VercelSandbox,
}

impl EnvExportTarget {
    const fn var_names(self) -> (&'static str, &'static str) {
        match self {
            #[cfg(test)]
            Self::GuestSandbox => ("GUEST_SANDBOX_ENDPOINT", "GUEST_SANDBOX_TOKEN"),
            Self::VercelSandbox => ("VERCEL_SANDBOX_API_URL", "VERCEL_SANDBOX_API_TOKEN"),
        }
    }
}

/// `guest-sandbox env` arguments.
#[derive(Args, Debug)]
pub(crate) struct EnvArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Start the default daemon if it is not already running.
    #[arg(long)]
    pub(crate) start: bool,
    /// Emit `VERCEL_SANDBOX_API_URL` and `VERCEL_SANDBOX_API_TOKEN` for `@vercel/sandbox`.
    #[arg(long)]
    pub(crate) vercel: bool,
    /// Output shell syntax (`sh`, `fish`, or `powershell`; defaults to `powershell` on Windows and `sh` on Unix).
    #[arg(long, value_enum)]
    pub(crate) shell: Option<EnvShellArg>,
}

/// Network policy preset for `create`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum NetworkPolicyArg {
    AllowAll,
    DenyAll,
    AllowList,
}

/// `guest-sandbox create` arguments.
#[derive(Args, Debug)]
pub(crate) struct CreateArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Optional sandbox name (enables resuming by name).
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// OCI image or runtime alias (e.g. `node24`, `alpine:3.21`).
    #[arg(long, default_value = "node24")]
    pub(crate) image: String,
    /// Number of vCPUs to allocate.
    #[arg(long)]
    pub(crate) vcpus: Option<u16>,
    /// Memory in MiB to allocate.
    #[arg(long)]
    pub(crate) memory_mib: Option<u64>,
    /// Timeout in seconds.
    #[arg(long)]
    pub(crate) timeout_secs: Option<u64>,
    /// Guest port(s) to publish onto host loopback (repeatable).
    #[arg(short = 'p', long = "publish-port")]
    pub(crate) ports: Vec<u16>,
    /// Environment variables (`KEY=VALUE`, repeatable).
    #[arg(short = 'e', long = "env")]
    pub(crate) env: Vec<String>,
    /// Start from an existing snapshot ID.
    #[arg(short = 's', long)]
    pub(crate) snapshot: Option<String>,
    /// Persist sandbox disk across stops (`--persistent`).
    #[arg(long)]
    pub(crate) persistent: bool,
    /// Persist live guest processes across stops (`persistent: "processes"`).
    #[arg(long, conflicts_with = "persistent")]
    pub(crate) persistent_processes: bool,
    /// Mount a host directory into the guest (`<HOST>:<GUEST>[:ro|rw]`, default `:ro`, repeatable).
    #[arg(long = "mount", value_name = "HOST:GUEST[:ro|rw]")]
    pub(crate) mounts: Vec<String>,
    /// Bind a built-in SCB credential preset (`ai-gateway`, `anthropic`, `openai`, `github`),
    /// optionally overriding its secret source (`<preset>=env://VAR` or `<preset>=op://...`).
    #[arg(long = "grant", value_name = "PRESET[=URI]")]
    pub(crate) grants: Vec<String>,
    /// Path to a custom SCB v0.1 authoring grants JSON array file.
    #[arg(long = "grants-file", value_name = "PATH")]
    pub(crate) grants_file: Option<PathBuf>,
    /// Network policy mode (`allow-all`, `deny-all`, `allow-list`).
    #[arg(long, value_enum)]
    pub(crate) network_policy: Option<NetworkPolicyArg>,
    /// Allowed egress domains (repeatable; implies `allow-list` if `--network-policy` is omitted).
    #[arg(long = "allowed-domain")]
    pub(crate) allowed_domains: Vec<String>,
    /// Emit full JSON response.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `guest-sandbox fork` arguments.
#[derive(Args, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ForkArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Source sandbox ID or name to fork from (may be running or stopped).
    pub(crate) source: String,
    /// Optional unique name for the forked sandbox.
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Number of vCPUs to allocate (inherits source resources if omitted).
    #[arg(long)]
    pub(crate) vcpus: Option<u16>,
    /// Memory in MiB to allocate (inherits source resources if omitted).
    #[arg(long)]
    pub(crate) memory_mib: Option<u64>,
    /// Timeout in seconds (inherits source timeout if omitted).
    #[arg(long)]
    pub(crate) timeout_secs: Option<u64>,
    /// Guest port(s) to publish onto host loopback (repeatable; overrides source ports).
    #[arg(short = 'p', long = "publish-port")]
    pub(crate) ports: Vec<u16>,
    /// Persist forked sandbox disk across stops (`persistent: true`).
    #[arg(long, conflicts_with_all = ["persistent_processes", "ephemeral"])]
    pub(crate) persistent: bool,
    /// Persist live guest processes across stops (`persistent: "processes"`).
    #[arg(long, conflicts_with_all = ["persistent", "ephemeral"])]
    pub(crate) persistent_processes: bool,
    /// Force the forked sandbox to be ephemeral (`persistent: false`), overriding source persistence.
    #[arg(long, conflicts_with_all = ["persistent", "persistent_processes"])]
    pub(crate) ephemeral: bool,
    /// Bind a built-in SCB credential preset (`ai-gateway`, `anthropic`, `openai`, `github`),
    /// optionally overriding its secret source (`<preset>=env://VAR` or `<preset>=op://...`).
    #[arg(long = "grant", value_name = "PRESET[=URI]")]
    pub(crate) grants: Vec<String>,
    /// Path to a custom SCB v0.1 authoring grants JSON array file.
    #[arg(long = "grants-file", value_name = "PATH")]
    pub(crate) grants_file: Option<PathBuf>,
    /// Network policy mode (`allow-all`, `deny-all`, `allow-list`; defaults to fail-closed `deny-all`).
    #[arg(long, value_enum)]
    pub(crate) network_policy: Option<NetworkPolicyArg>,
    /// Allowed egress domains (repeatable; implies `allow-list` if `--network-policy` is omitted).
    #[arg(long = "allowed-domain")]
    pub(crate) allowed_domains: Vec<String>,
    /// Emit full JSON response.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `guest-sandbox list` / `ls` arguments.
#[derive(Args, Debug)]
pub(crate) struct ListArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `guest-sandbox exec` arguments.
#[derive(Args, Debug)]
pub(crate) struct ExecArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Sandbox ID or name.
    pub(crate) sandbox: String,
    /// Working directory inside the sandbox.
    #[arg(long)]
    pub(crate) cwd: Option<String>,
    /// Environment variables (`KEY=VALUE`, repeatable).
    #[arg(short = 'e', long = "env")]
    pub(crate) env: Vec<String>,
    /// Command timeout in seconds.
    #[arg(long)]
    pub(crate) timeout_secs: Option<u64>,
    /// Keep stdin open for interactive PTY mode.
    #[arg(short = 'i', long = "interactive")]
    pub(crate) interactive: bool,
    /// Allocate a pseudo-TTY for interactive mode.
    #[arg(short = 't', long = "tty")]
    pub(crate) tty: bool,
    /// Command and arguments to execute (optional with `-i` / `-it`, which launches a login shell).
    #[arg(last = true)]
    pub(crate) command: Vec<String>,
}

/// `guest-sandbox connect` arguments.
#[derive(Args, Debug)]
pub(crate) struct ConnectArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Sandbox ID or name.
    pub(crate) sandbox: String,
    /// Working directory inside the sandbox.
    #[arg(long)]
    pub(crate) cwd: Option<String>,
    /// Environment variables (`KEY=VALUE`, repeatable).
    #[arg(short = 'e', long = "env")]
    pub(crate) env: Vec<String>,
    /// Optional command and arguments to run instead of the default login shell.
    #[arg(last = true)]
    pub(crate) command: Vec<String>,
}

/// `guest-sandbox stop` / `rm` arguments.
#[derive(Args, Debug)]
pub(crate) struct SandboxIdArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Sandbox ID or name.
    pub(crate) sandbox: String,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `guest-sandbox cp` arguments.
#[derive(Args, Debug)]
pub(crate) struct CpArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Source path (`<local-path>` or `<sandbox>:<remote-path>`).
    pub(crate) src: String,
    /// Destination path (`<sandbox>:<remote-path>` or `<local-path>`).
    pub(crate) dst: String,
}

/// `guest-sandbox snapshot` arguments (`create`, `ls`/`list`, `rm`).
#[derive(Args, Debug)]
pub(crate) struct SnapshotArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    #[command(subcommand)]
    pub(crate) command: SnapshotCommand,
}

#[derive(Subcommand, Debug)]
pub(crate) enum SnapshotCommand {
    /// Create a snapshot of an existing sandbox.
    Create {
        /// Sandbox ID or name to snapshot.
        sandbox: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List snapshots.
    #[command(alias = "list")]
    Ls {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Delete a snapshot by ID.
    Rm {
        /// Snapshot ID to delete.
        snapshot_id: String,
    },
}

pub(crate) async fn run_daemon(args: DaemonArgs, offline: bool) -> anyhow::Result<()> {
    let instance_dir = args
        .instance_dir
        .unwrap_or_else(default_daemon_instance_dir);
    match args.command {
        DaemonCommand::Start {
            tcp,
            in_memory,
            json,
        } => {
            let conn = ensure_default_daemon(&instance_dir, offline, in_memory, tcp).await?;
            let owner = read_owner_record(&instance_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "running",
                        "socket": conn.socket_path(),
                        "endpoint": conn.endpoint_url(),
                        "instanceDir": instance_dir,
                        "runtimeConfig": runtime_config_path(&instance_dir),
                        "pid": owner.and_then(|o| o.pid),
                    }))?
                );
            } else {
                println!("daemon running at {}", conn.display_target());
                if let (Some(_), Some(ep)) = (conn.socket_path(), conn.endpoint_url()) {
                    println!("tcp endpoint: {ep}");
                }
                println!(
                    "runtime config: {}",
                    runtime_config_path(&instance_dir).display()
                );
            }
            Ok(())
        }
        DaemonCommand::Status { json } => {
            let config_path = runtime_config_path(&instance_dir);
            let owner = read_owner_record(&instance_dir);
            let conn = verify_owned_daemon(&instance_dir, None).await;
            let healthy = conn.is_some();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "running": healthy,
                        "socket": if healthy { conn.as_ref().and_then(DaemonConnection::socket_path) } else { None },
                        "endpoint": if healthy { conn.as_ref().and_then(DaemonConnection::endpoint_url) } else { None },
                        "instanceDir": instance_dir,
                        "runtimeConfig": config_path,
                        "pid": owner.as_ref().and_then(|o| o.pid),
                        "ownerState": owner.as_ref().and_then(|o| o.state.clone()),
                    }))?
                );
            } else if let Some(conn) = conn {
                let target = conn.display_target();
                let pid_note = owner
                    .and_then(|o| o.pid)
                    .map_or_else(String::new, |p| format!(" (pid {p})"));
                if let (Some(_), Some(ep)) = (conn.socket_path(), conn.endpoint_url()) {
                    println!("running at {target} (tcp {ep}){pid_note}");
                } else {
                    println!("running at {target}{pid_note}");
                }
            } else {
                println!("stopped ({})", instance_dir.display());
            }
            Ok(())
        }
        DaemonCommand::Stop => {
            if stop_default_daemon(&instance_dir).await? {
                println!("daemon stopped");
            } else {
                println!("daemon is not running");
            }
            Ok(())
        }
    }
}

pub(crate) async fn run_env(args: EnvArgs, offline: bool) -> anyhow::Result<()> {
    let conn = if args.start {
        if args.target.socket.is_some()
            || args.target.endpoint.is_some()
            || args.target.runtime_config.is_some()
        {
            resolve_or_start_daemon(&args.target, offline).await?
        } else {
            ensure_default_daemon(&default_daemon_instance_dir(), offline, false, args.vercel)
                .await?
        }
    } else {
        resolve_existing_daemon(&args.target).await?.context(
            "default daemon is not running; run `guest-sandbox daemon start` or pass `--start`",
        )?
    };
    let shell = args.shell.unwrap_or_else(EnvShellArg::platform_default);
    let token = conn.token.as_deref().map(String::as_str);
    if args.vercel {
        let endpoint = conn.endpoint_url().context(
            "daemon is running in UDS-only mode without a loopback TCP endpoint; restart with `guest-sandbox daemon stop && guest-sandbox daemon start --tcp` (or pass `--start` when idle/stopped) to export VERCEL_SANDBOX_API_URL",
        )?;
        print!(
            "{}",
            render_env_exports(shell, EnvExportTarget::VercelSandbox, endpoint, token)
        );
    } else {
        let socket = conn.socket_path().map(|p| p.to_string_lossy().into_owned());
        print!(
            "{}",
            render_guest_sandbox_env_exports(shell, socket.as_deref(), conn.endpoint_url(), token,)
        );
    }
    Ok(())
}

fn write_shell_export(out: &mut String, shell: EnvShellArg, var: &str, value: &str) {
    use std::fmt::Write as _;

    match shell {
        EnvShellArg::Sh => {
            let _ = writeln!(out, "export {var}={}", shell_quote(value));
        }
        EnvShellArg::Fish => {
            let _ = writeln!(out, "set -gx {var} {}", shell_quote(value));
        }
        EnvShellArg::Powershell => {
            let _ = writeln!(out, "$env:{var} = {}", powershell_quote(value));
        }
    }
}

fn render_guest_sandbox_env_exports(
    shell: EnvShellArg,
    socket: Option<&str>,
    endpoint: Option<&str>,
    token: Option<&str>,
) -> String {
    let mut out = String::new();
    if let Some(sock) = socket {
        write_shell_export(&mut out, shell, "GUEST_SANDBOX_SOCKET", sock);
    }
    if let Some(ep) = endpoint {
        write_shell_export(&mut out, shell, "GUEST_SANDBOX_ENDPOINT", ep);
    }
    if let Some(tok) = token {
        write_shell_export(&mut out, shell, "GUEST_SANDBOX_TOKEN", tok);
    }
    out
}

fn render_env_exports(
    shell: EnvShellArg,
    target: EnvExportTarget,
    endpoint: &str,
    token: Option<&str>,
) -> String {
    let (endpoint_var, token_var) = target.var_names();
    let mut out = String::new();
    write_shell_export(&mut out, shell, endpoint_var, endpoint);
    if let Some(tok) = token {
        write_shell_export(&mut out, shell, token_var, tok);
    }
    out
}

pub(crate) async fn run_create(args: CreateArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let (all_grants, allowed_domains) = compile_cli_grants_and_domains(
        &args.grants,
        args.grants_file.as_deref(),
        args.timeout_secs,
        args.network_policy,
        &args.allowed_domains,
    )?;
    let env = parse_env_pairs(&args.env)?;
    let local_mounts = parse_and_resolve_mount_specs(&args.mounts)?;
    let network_policy = build_network_policy_json(args.network_policy, &allowed_domains)?;
    let body = build_create_payload_from_parts(&CreateOptions {
        name: args.name.clone(),
        image: args.image.clone(),
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        timeout_secs: args.timeout_secs,
        ports: args.ports.clone(),
        env,
        snapshot: args.snapshot.clone(),
        persistent: args.persistent,
        persistent_processes: args.persistent_processes,
        network_policy,
        local_mounts,
    });
    let resp = request_json(
        &conn,
        Method::POST,
        "/v3/sandboxes",
        Some(Bytes::from(body.to_string())),
    )
    .await?;
    let parsed: SdkCreateSandboxResponse =
        serde_json::from_value(resp.clone()).context("parse create sandbox response")?;
    if !all_grants.is_empty() {
        let grants_path = format!(
            "/v1/local/sessions/{}/grants",
            parsed.sandbox.current_session_id
        );
        let payload = serde_json::to_vec(&all_grants).context("serialize SCB grants")?;
        let _ = request_json(&conn, Method::PUT, &grants_path, Some(Bytes::from(payload)))
            .await
            .context("install SCB credential grants")?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{}", parsed.sandbox.name);
    }
    Ok(())
}

pub(crate) async fn run_fork(args: ForkArgs, offline: bool) -> anyhow::Result<()> {
    validate_path_segment(&args.source, "source")?;
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let (all_grants, allowed_domains) = compile_cli_grants_and_domains(
        &args.grants,
        args.grants_file.as_deref(),
        args.timeout_secs,
        args.network_policy,
        &args.allowed_domains,
    )?;
    let network_policy = build_network_policy_json(args.network_policy, &allowed_domains)?;
    let body = build_fork_payload(&args, network_policy);
    let path = format!("/v2/sandboxes/{}/fork", args.source);
    let resp = request_json(
        &conn,
        Method::POST,
        &path,
        Some(Bytes::from(body.to_string())),
    )
    .await?;
    let parsed: SdkCreateSandboxResponse =
        serde_json::from_value(resp.clone()).context("parse fork sandbox response")?;
    if !all_grants.is_empty() {
        let grants_path = format!(
            "/v1/local/sessions/{}/grants",
            parsed.sandbox.current_session_id
        );
        let payload = serde_json::to_vec(&all_grants).context("serialize SCB grants")?;
        let _ = request_json(&conn, Method::PUT, &grants_path, Some(Bytes::from(payload)))
            .await
            .context("install SCB credential grants")?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{}", parsed.sandbox.name);
    }
    Ok(())
}

fn build_fork_payload(args: &ForkArgs, network_policy: Option<Value>) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(name) = &args.name {
        obj.insert("name".to_owned(), Value::String(name.clone()));
    }
    if !args.ports.is_empty() {
        obj.insert("ports".to_owned(), json!(args.ports));
    }
    if let Some(timeout_secs) = args.timeout_secs {
        obj.insert(
            "timeout".to_owned(),
            Value::Number(timeout_secs.saturating_mul(1000).into()),
        );
    }
    if args.vcpus.is_some() || args.memory_mib.is_some() {
        let mut resources = serde_json::Map::new();
        if let Some(vcpus) = args.vcpus {
            resources.insert("vcpus".to_owned(), Value::Number(vcpus.into()));
        }
        if let Some(mem) = args.memory_mib {
            resources.insert("memoryMib".to_owned(), Value::Number(mem.into()));
        }
        obj.insert("resources".to_owned(), Value::Object(resources));
    }
    if args.persistent_processes {
        obj.insert(
            "persistent".to_owned(),
            Value::String("processes".to_owned()),
        );
    } else if args.persistent {
        obj.insert("persistent".to_owned(), Value::Bool(true));
    } else if args.ephemeral {
        obj.insert("persistent".to_owned(), Value::Bool(false));
    }
    if let Some(policy) = network_policy {
        obj.insert("networkPolicy".to_owned(), policy);
    }
    Value::Object(obj)
}

async fn fetch_routes_by_sandbox(conn: &DaemonConnection) -> BTreeMap<String, String> {
    let mut routes_by_sandbox = BTreeMap::new();
    let Ok(raw) = request_json(conn, Method::GET, "/v2/sandboxes/sessions", None).await else {
        return routes_by_sandbox;
    };
    let Ok(sessions_resp) = serde_json::from_value::<SdkListSessionsResponse>(raw) else {
        return routes_by_sandbox;
    };
    for sess in sessions_resp.sessions {
        let detail_path = format!("/v2/sandboxes/sessions/{}", sess.id);
        let Ok(raw_detail) = request_json(conn, Method::GET, &detail_path, None).await else {
            continue;
        };
        let Ok(detail) = serde_json::from_value::<SdkSessionDetailResponse>(raw_detail) else {
            continue;
        };
        let route_str = detail
            .routes
            .iter()
            .map(|r| format!("{}->{}", r.port, r.url))
            .collect::<Vec<_>>()
            .join(", ");
        if !route_str.is_empty() {
            routes_by_sandbox.insert(detail.session.id, route_str);
        }
    }
    routes_by_sandbox
}

pub(crate) async fn run_list(args: ListArgs, offline: bool) -> anyhow::Result<()> {
    let _ = offline;
    let Some(conn) = resolve_existing_daemon(&args.target).await? else {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "sandboxes": [] }))?
            );
        } else {
            println!("no sandboxes (default daemon is not running)");
        }
        return Ok(());
    };
    let resp = request_json(&conn, Method::GET, "/v2/sandboxes", None).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }
    let parsed: SdkListSandboxesResponse =
        serde_json::from_value(resp).context("parse list sandboxes response")?;
    if parsed.sandboxes.is_empty() {
        println!("no sandboxes");
        return Ok(());
    }
    let routes_by_sandbox = fetch_routes_by_sandbox(&conn).await;
    println!(
        "{:<38} {:<10} {:<16} ROUTES",
        "ID / NAME", "STATUS", "PERSISTENCE"
    );
    for sbx in parsed.sandboxes {
        let persist = sbx
            .persistence_mode
            .as_deref()
            .unwrap_or(if sbx.persistent { "disk" } else { "ephemeral" });
        let routes = routes_by_sandbox
            .get(&sbx.current_session_id)
            .map_or("", String::as_str);
        println!(
            "{:<38} {:<10} {:<16} {routes}",
            sbx.name, sbx.status, persist
        );
    }
    Ok(())
}

pub(crate) async fn run_exec(args: ExecArgs, offline: bool) -> anyhow::Result<i32> {
    let interactive_pty =
        validate_interactive_flags(args.interactive, args.tty, &args.command, "exec")?;
    if interactive_pty {
        if args.timeout_secs.is_some() {
            bail!("--timeout-secs is not supported with interactive `exec -it`");
        }
        ensure_stdio_is_tty("exec")?;
    }

    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let session_id = resolve_session_id(&conn, &args.sandbox).await?;
    let env = parse_env_pairs(&args.env)?;

    if interactive_pty {
        let (cmd, cmd_args) = match args.command.split_first() {
            Some((c, rest)) => (Some(c.clone()), rest.to_vec()),
            None => (None, Vec::new()),
        };
        return attach_interactive_tty(
            &conn,
            &session_id,
            &PtyAttachOptions {
                cmd,
                args: cmd_args,
                cwd: args.cwd.clone(),
                env,
                term: None,
            },
            "exec",
        )
        .await;
    }

    let (cmd, cmd_args) = args
        .command
        .split_first()
        .context("command must not be empty")?;

    let mut payload = json!({
        "command": cmd,
        "args": cmd_args,
        "env": env,
        "wait": true,
        "logs": true,
    });
    if let Some(cwd) = &args.cwd {
        payload["cwd"] = Value::String(cwd.clone());
    }
    if let Some(timeout_secs) = args.timeout_secs {
        payload["timeout"] = Value::Number(timeout_secs.saturating_mul(1000).into());
    }

    let transport_timeout = args.timeout_secs.map_or_else(
        // Match the daemon's 10-minute default wait ceiling plus grace.
        || std::time::Duration::from_mins(11),
        |secs| std::time::Duration::from_secs(secs.saturating_add(60)),
    );

    let path = format!("/v2/sandboxes/sessions/{session_id}/cmd");
    let mut emitter = NdjsonCommandEmitter::new();
    request_ndjson_stream(
        &conn,
        Method::POST,
        &path,
        Some(Bytes::from(payload.to_string())),
        Some("application/json"),
        &[],
        transport_timeout,
        |line| {
            emitter.handle_line(line);
            Ok(())
        },
    )
    .await?;

    emitter.finish()
}

pub(crate) async fn run_connect(args: ConnectArgs, offline: bool) -> anyhow::Result<i32> {
    ensure_stdio_is_tty("connect")?;
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let session_id = resolve_session_id(&conn, &args.sandbox).await?;
    let env = parse_env_pairs(&args.env)?;
    let (cmd, cmd_args) = match args.command.split_first() {
        Some((c, rest)) => (Some(c.clone()), rest.to_vec()),
        None => (None, Vec::new()),
    };
    attach_interactive_tty(
        &conn,
        &session_id,
        &PtyAttachOptions {
            cmd,
            args: cmd_args,
            cwd: args.cwd,
            env,
            term: None,
        },
        "connect",
    )
    .await
}

pub(crate) async fn run_stop(args: SandboxIdArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let session_id = resolve_session_id(&conn, &args.sandbox).await?;
    let path = format!("/v2/sandboxes/sessions/{session_id}/stop");
    let resp = request_json(&conn, Method::POST, &path, Some(Bytes::from_static(b"{}"))).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("stopped {}", args.sandbox);
    }
    Ok(())
}

pub(crate) async fn run_rm(args: SandboxIdArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    validate_path_segment(&args.sandbox, "sandbox")?;
    let path = format!("/v2/sandboxes/{}", args.sandbox);
    let resp = request_json(&conn, Method::DELETE, &path, None).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("removed {}", args.sandbox);
    }
    Ok(())
}

pub(crate) async fn run_cp(args: CpArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let src_remote = parse_remote_spec(&args.src);
    let dst_remote = parse_remote_spec(&args.dst);
    match (src_remote, dst_remote) {
        (None, Some((sandbox, remote_path))) => {
            let session_id = resolve_session_id(&conn, sandbox).await?;
            upload_path(&conn, &session_id, Path::new(&args.src), remote_path).await?;
            println!("copied {} -> {sandbox}:{remote_path}", args.src);
            Ok(())
        }
        (Some((sandbox, remote_path)), None) => {
            let session_id = resolve_session_id(&conn, sandbox).await?;
            download_file(&conn, &session_id, remote_path, Path::new(&args.dst)).await?;
            println!("copied {sandbox}:{remote_path} -> {}", args.dst);
            Ok(())
        }
        (Some(_), Some(_)) => bail!("copying directly between two sandboxes is not supported"),
        (None, None) => {
            bail!("either source or destination must specify <sandbox>:<path>")
        }
    }
}

pub(crate) async fn run_snapshot(args: SnapshotArgs, offline: bool) -> anyhow::Result<()> {
    match args.command {
        SnapshotCommand::Create { sandbox, json } => {
            let conn = resolve_or_start_daemon(&args.target, offline).await?;
            let session_id = resolve_session_id(&conn, &sandbox).await?;
            let path = format!("/v2/sandboxes/sessions/{session_id}/snapshot");
            let resp =
                request_json(&conn, Method::POST, &path, Some(Bytes::from_static(b"{}"))).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let parsed: SdkCreateSnapshotResponse =
                    serde_json::from_value(resp).context("parse create snapshot response")?;
                println!("{}", parsed.snapshot.id);
            }
            Ok(())
        }
        SnapshotCommand::Ls { json } => {
            let Some(conn) = resolve_existing_daemon(&args.target).await? else {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "snapshots": [] }))?
                    );
                } else {
                    println!("no snapshots (default daemon is not running)");
                }
                return Ok(());
            };
            let resp = request_json(&conn, Method::GET, "/v2/sandboxes/snapshots", None).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            let parsed: SdkListSnapshotsResponse =
                serde_json::from_value(resp).context("parse list snapshots response")?;
            if parsed.snapshots.is_empty() {
                println!("no snapshots");
                return Ok(());
            }
            println!("{:<38} {:<10} SOURCE", "SNAPSHOT ID", "STATUS");
            for snap in parsed.snapshots {
                let source = snap.source_session_id.as_deref().unwrap_or("-");
                println!("{:<38} {:<10} {source}", snap.id, snap.status);
            }
            Ok(())
        }
        SnapshotCommand::Rm { snapshot_id } => {
            let conn = resolve_or_start_daemon(&args.target, offline).await?;
            validate_path_segment(&snapshot_id, "snapshot_id")?;
            let path = format!("/v2/sandboxes/snapshots/{snapshot_id}");
            let _ = request_json(&conn, Method::DELETE, &path, None).await?;
            println!("removed snapshot {snapshot_id}");
            Ok(())
        }
    }
}

/// Resolve a sandbox name or session ID to the session ID accepted by `/v2/sandboxes/sessions/{id}`.
pub(crate) async fn resolve_session_id(
    conn: &DaemonConnection,
    sandbox_ref: &str,
) -> anyhow::Result<String> {
    validate_path_segment(sandbox_ref, "sandbox")?;
    let path = format!("/v2/sandboxes/{sandbox_ref}");
    if let Ok(resp) = request_json(conn, Method::GET, &path, None).await {
        if let Ok(parsed) = serde_json::from_value::<SdkCreateSandboxResponse>(resp) {
            return Ok(parsed.sandbox.current_session_id);
        }
    }
    Ok(sandbox_ref.to_owned())
}

pub(crate) fn build_create_payload_from_parts(opts: &CreateOptions) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(name) = &opts.name {
        obj.insert("name".to_owned(), Value::String(name.clone()));
    }
    if let Some(snapshot_id) = &opts.snapshot {
        obj.insert(
            "source".to_owned(),
            json!({ "type": "snapshot", "snapshotId": snapshot_id }),
        );
    } else if opts.image == "node24" {
        obj.insert("runtime".to_owned(), Value::String("node24".to_owned()));
    } else {
        obj.insert("image".to_owned(), Value::String(opts.image.clone()));
    }
    if !opts.ports.is_empty() {
        obj.insert("ports".to_owned(), json!(opts.ports));
    }
    if !opts.env.is_empty() {
        obj.insert("env".to_owned(), json!(opts.env));
    }
    if let Some(timeout_secs) = opts.timeout_secs {
        obj.insert(
            "timeout".to_owned(),
            Value::Number(timeout_secs.saturating_mul(1000).into()),
        );
    }
    if opts.vcpus.is_some() || opts.memory_mib.is_some() {
        let mut resources = serde_json::Map::new();
        if let Some(vcpus) = opts.vcpus {
            resources.insert("vcpus".to_owned(), Value::Number(vcpus.into()));
        }
        if let Some(mem) = opts.memory_mib {
            resources.insert("memoryMib".to_owned(), Value::Number(mem.into()));
        }
        obj.insert("resources".to_owned(), Value::Object(resources));
    }
    if opts.persistent_processes {
        obj.insert(
            "persistent".to_owned(),
            Value::String("processes".to_owned()),
        );
    } else if opts.persistent {
        obj.insert("persistent".to_owned(), Value::Bool(true));
    }
    if let Some(policy) = &opts.network_policy {
        obj.insert("networkPolicy".to_owned(), policy.clone());
    }
    if !opts.local_mounts.is_empty() {
        obj.insert("localMounts".to_owned(), json!(opts.local_mounts));
    }
    Value::Object(obj)
}

pub(crate) fn build_network_policy_json(
    mode: Option<NetworkPolicyArg>,
    allowed_domains: &[String],
) -> anyhow::Result<Option<Value>> {
    match (mode, allowed_domains.is_empty()) {
        (None, true) => Ok(None),
        (Some(NetworkPolicyArg::AllowAll), true) => Ok(Some(json!({ "mode": "allow-all" }))),
        (Some(NetworkPolicyArg::DenyAll), true) => Ok(Some(json!({ "mode": "deny-all" }))),
        (Some(NetworkPolicyArg::AllowAll | NetworkPolicyArg::DenyAll), false) => {
            bail!("--allowed-domain cannot be combined with allow-all or deny-all")
        }
        (Some(NetworkPolicyArg::AllowList) | None, false) => {
            let mut allow = serde_json::Map::new();
            for domain in allowed_domains {
                allow.insert(domain.clone(), json!([]));
            }
            Ok(Some(json!({ "mode": "allow-list", "allow": allow })))
        }
        (Some(NetworkPolicyArg::AllowList), true) => {
            bail!("--network-policy allow-list requires at least one --allowed-domain")
        }
    }
}

pub(crate) fn parse_env_pairs(pairs: &[String]) -> anyhow::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for pair in pairs {
        let Some((key, value)) = pair.split_once('=') else {
            bail!("invalid --env {pair:?}: expected KEY=VALUE");
        };
        if key.is_empty() {
            bail!("invalid --env {pair:?}: variable name must not be empty");
        }
        map.insert(key.to_owned(), value.to_owned());
    }
    Ok(map)
}

/// Parse `<sandbox>:<remote-path>` while avoiding Windows drive letters like `C:\foo`.
pub(crate) fn parse_remote_spec(spec: &str) -> Option<(&str, &str)> {
    let (left, right) = spec.split_once(':')?;
    if left.len() <= 1 || left.contains('/') || left.contains('\\') {
        return None;
    }
    Some((left, right))
}

/// Raw parsed components of a `--mount <HOST>:<GUEST>[:ro|rw]` flag before host path canonicalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RawMountSpec {
    pub(crate) host_path: String,
    pub(crate) guest_path: String,
    pub(crate) read_only: bool,
}

/// Parse `<HOST>:<GUEST>[:ro|rw]`, handling Windows drive letters (`C:\foo:/mnt/foo:ro`)
/// and defaulting to read-only (`read_only = true`) when the mode suffix is omitted.
pub(crate) fn parse_mount_spec(raw: &str) -> anyhow::Result<RawMountSpec> {
    if raw.trim().is_empty() {
        bail!("invalid --mount {raw:?}: expected <HOST>:<GUEST>[:ro|rw]");
    }
    // Skip a leading Windows drive prefix (`C:\...` or `C:/...`) when finding the
    // separator between `<HOST>` and `<GUEST>`.
    let bytes = raw.as_bytes();
    let search_start = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        2
    } else {
        0
    };
    let Some(rel_colon) = raw[search_start..].find(':') else {
        bail!("invalid --mount {raw:?}: expected <HOST>:<GUEST>[:ro|rw]");
    };
    let first_colon = search_start + rel_colon;
    let host_path = &raw[..first_colon];
    if host_path.is_empty() {
        bail!("invalid --mount {raw:?}: host path must not be empty");
    }
    let rest = &raw[first_colon + 1..];
    if rest.is_empty() {
        bail!("invalid --mount {raw:?}: guest path must not be empty");
    }

    let (guest_raw, read_only) = if let Some((guest, mode)) = rest.rsplit_once(':') {
        let ro = match mode {
            "ro" => true,
            "rw" => false,
            other => {
                bail!("invalid --mount mode {other:?} in {raw:?}: expected `ro` or `rw`");
            }
        };
        (guest, ro)
    } else {
        (rest, true)
    };

    if guest_raw.is_empty() {
        bail!("invalid --mount {raw:?}: guest path must not be empty");
    }
    let guest_path = guest_sandbox_core::validate_host_mount_guest_path(guest_raw)
        .map_err(|err| anyhow::anyhow!("invalid --mount {raw:?}: {err}"))?;

    Ok(RawMountSpec {
        host_path: host_path.to_owned(),
        guest_path,
        read_only,
    })
}

/// Parse repeatable `--mount <HOST>:<GUEST>[:ro|rw]` flags, resolve relative host paths
/// against the CLI's current working directory, canonicalize them, and validate against
/// overlaps and reserved guest system paths.
pub(crate) fn parse_and_resolve_mount_specs(
    raw_specs: &[String],
) -> anyhow::Result<Vec<guest_sandbox_core::HostMountSpec>> {
    if raw_specs.is_empty() {
        return Ok(Vec::new());
    }
    let cwd = std::env::current_dir().context("resolve current working directory for --mount")?;
    parse_and_resolve_mount_specs_from(raw_specs, &cwd)
}

pub(crate) fn parse_and_resolve_mount_specs_from(
    raw_specs: &[String],
    base_dir: &Path,
) -> anyhow::Result<Vec<guest_sandbox_core::HostMountSpec>> {
    let mut specs = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        let parsed = parse_mount_spec(raw)?;
        let candidate = Path::new(&parsed.host_path);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            base_dir.join(candidate)
        };
        let canonical = std::fs::canonicalize(&resolved).with_context(|| {
            format!(
                "resolve --mount host path {:?} (resolved to {})",
                parsed.host_path,
                resolved.display()
            )
        })?;
        let host_path = canonical
            .to_str()
            .with_context(|| {
                format!(
                    "--mount host path {} is not valid UTF-8",
                    canonical.display()
                )
            })?
            .to_owned();
        specs.push(guest_sandbox_core::HostMountSpec {
            host_path,
            guest_path: parsed.guest_path,
            read_only: parsed.read_only,
        });
    }
    guest_sandbox_core::validate_host_mount_specs(&specs)
        .map_err(|err| anyhow::anyhow!("invalid --mount configuration: {err}"))
}

/// Normalize an absolute POSIX path lexically (collapsing `//`, `.`, `..`, and trailing `/`)
/// so unnormalized `--cwd` values like `/mnt/data/./sub` or `/tmp/../mnt/data` cannot bypass
/// `--copy` / `--mount` collision checks.
fn normalize_posix_abs_path(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        bail!("--cwd must be an absolute path when combined with --copy and --mount (got {raw:?})");
    }
    if trimmed.contains('\0') {
        bail!("--cwd must not contain NUL bytes");
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Reject `--copy` + `--mount` combinations where any mountpoint collides with
/// (equals, contains, or sits inside) the `--copy` destination directory.
pub(crate) fn ensure_mounts_do_not_collide_with_copy(
    mounts: &[guest_sandbox_core::HostMountSpec],
    copy_target_dir: &str,
) -> anyhow::Result<()> {
    if mounts.is_empty() {
        return Ok(());
    }
    let normalized_target = normalize_posix_abs_path(copy_target_dir)?;
    for mount in mounts {
        if guest_sandbox_core::guest_paths_overlap(&mount.guest_path, &normalized_target) {
            bail!(
                "--mount guest path {:?} collides with --copy destination {:?}; choose a non-overlapping mount path (for example /mnt/data)",
                mount.guest_path,
                normalized_target
            );
        }
    }
    Ok(())
}

pub(crate) struct NdjsonCommandEmitter {
    exit_code: Option<i32>,
    stream_error: Option<String>,
}

impl NdjsonCommandEmitter {
    pub(crate) fn new() -> Self {
        Self {
            exit_code: None,
            stream_error: None,
        }
    }

    pub(crate) fn handle_line(&mut self, line: &str) {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        self.handle_line_to(line, &mut stdout, &mut stderr);
        let _ = stdout.flush();
        let _ = stderr.flush();
    }

    fn handle_line_to<WOut: io::Write, WErr: io::Write>(
        &mut self,
        line: &str,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };
        if let Some(stream) = value.get("stream").and_then(Value::as_str) {
            match stream {
                "stdout" => {
                    if let Some(data) = value.get("data").and_then(Value::as_str) {
                        let _ = stdout.write_all(data.as_bytes());
                    }
                }
                "stderr" => {
                    if let Some(data) = value.get("data").and_then(Value::as_str) {
                        let _ = stderr.write_all(data.as_bytes());
                    }
                }
                "error" => {
                    let msg = value
                        .get("data")
                        .and_then(|d| {
                            d.get("message")
                                .and_then(Value::as_str)
                                .or_else(|| d.get("code").and_then(Value::as_str))
                                .or_else(|| d.as_str())
                        })
                        .unwrap_or("command output stream reported an error");
                    self.stream_error = Some(msg.to_owned());
                }
                _ => {}
            }
        }
        if let Some(code) = value
            .get("command")
            .and_then(|c| c.get("exitCode"))
            .and_then(Value::as_i64)
            .or_else(|| value.get("exitCode").and_then(Value::as_i64))
        {
            self.exit_code = i32::try_from(code).ok();
        }
    }

    pub(crate) fn finish(self) -> anyhow::Result<i32> {
        if let Some(err) = self.stream_error {
            bail!("{err}");
        }
        Ok(self.exit_code.unwrap_or(0))
    }
}

/// Directory names skipped as a fallback when a copied workspace has no `.gitignore`
/// (or when generated build trees are not ignored) so uploads stay well under daemon
/// archive limits. `.git` is handled separately via `include_git`.
const WORKSPACE_COPY_SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".next",
    ".turbo",
    ".venv",
    "__pycache__",
];

#[derive(Clone, Copy, Debug)]
struct UploadWalkOptions {
    workspace_copy: bool,
    include_git: bool,
}

pub(crate) async fn upload_path(
    conn: &DaemonConnection,
    session_id: &str,
    local_path: &Path,
    remote_path: &str,
) -> anyhow::Result<()> {
    upload_path_with_options(
        conn,
        session_id,
        local_path,
        remote_path,
        UploadWalkOptions {
            workspace_copy: false,
            include_git: true,
        },
    )
    .await
}

pub(crate) async fn upload_workspace_copy(
    conn: &DaemonConnection,
    session_id: &str,
    local_path: &Path,
    target_dir: &str,
    include_git: bool,
) -> anyhow::Result<()> {
    let normalized = strip_trailing_path_separators(local_path);
    let meta = std::fs::symlink_metadata(&normalized)
        .with_context(|| format!("stat --copy path {}", local_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to upload symlink {}: pass a regular file or directory",
            local_path.display()
        );
    }
    let remote_path = if meta.is_file() {
        let name = normalized
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid --copy filename")?;
        format!("{}/{name}", target_dir.trim_end_matches('/'))
    } else {
        target_dir.to_owned()
    };
    upload_path_with_options(
        conn,
        session_id,
        &normalized,
        &remote_path,
        UploadWalkOptions {
            workspace_copy: true,
            include_git,
        },
    )
    .await
}

async fn upload_path_with_options(
    conn: &DaemonConnection,
    session_id: &str,
    local_path: &Path,
    remote_path: &str,
    walk_opts: UploadWalkOptions,
) -> anyhow::Result<()> {
    let cwd = if remote_path.starts_with('/') {
        "/".to_owned()
    } else {
        resolve_session_cwd(conn, session_id).await
    };
    let local_owned = local_path.to_path_buf();
    let remote_owned = remote_path.to_owned();
    let tar_gz = tokio::task::spawn_blocking(move || {
        build_upload_tar_gz(&local_owned, &remote_owned, walk_opts)
    })
    .await
    .context("upload archive task panicked")??;
    let path = format!("/v2/sandboxes/sessions/{session_id}/fs/write");
    let _ = request_raw(
        conn,
        Method::POST,
        &path,
        Some(Bytes::from(tar_gz)),
        Some("application/gzip"),
        &[("x-cwd", cwd.as_str())],
    )
    .await?;
    Ok(())
}

pub(crate) async fn resolve_session_cwd(conn: &DaemonConnection, session_id: &str) -> String {
    let path = format!("/v2/sandboxes/sessions/{session_id}");
    if let Ok(resp) = request_json(conn, Method::GET, &path, None).await {
        if let Ok(detail) = serde_json::from_value::<SdkSessionDetailResponse>(resp) {
            if let Some(cwd) = detail.session.cwd {
                if cwd.starts_with('/') {
                    return cwd;
                }
            }
        }
    }
    "/vercel/sandbox".to_owned()
}

/// Strip trailing `/` and `/.` segments from a non-root path so Unix `lstat` /
/// `O_NOFOLLOW` inspect the link itself rather than dereferencing a directory
/// symlink when the caller writes `input/` or `input/.`.
fn strip_trailing_path_separators(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut components: Vec<Component<'_>> = path.components().collect();
    while components.len() > 1 && matches!(components.last(), Some(Component::CurDir)) {
        components.pop();
    }
    let mut rebuilt = PathBuf::new();
    for component in components {
        rebuilt.push(component.as_os_str());
    }
    if rebuilt.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        rebuilt
    }
}

fn open_file_nofollow(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        opts.open(path)
    }
    #[cfg(windows)]
    {
        guest_sandbox_win32::open_regular_file_nofollow(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to open non-regular or symlink path {}",
                    path.display()
                ),
            ));
        }
        std::fs::File::open(path)
    }
}

/// Append a regular file from an already-opened handle (never reopening by pathname),
/// verifying `fstat` confirms a regular file before copying bytes into `tar`.
fn append_opened_regular_file<W: io::Write>(
    tar: &mut tar::Builder<W>,
    file: &mut std::fs::File,
    display_path: &Path,
    dst: &Path,
) -> anyhow::Result<()> {
    let fmeta = file
        .metadata()
        .with_context(|| format!("fstat file {}", display_path.display()))?;
    if !fmeta.is_file() {
        bail!(
            "refusing to upload non-regular file {}",
            display_path.display()
        );
    }
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(fmeta.len());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        header.set_mode(fmeta.mode() & 0o7777);
        header.set_mtime(u64::try_from(fmeta.mtime()).unwrap_or(0));
    }
    #[cfg(not(unix))]
    {
        header.set_mode(0o644);
        if let Ok(modified) = fmeta.modified() {
            if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                header.set_mtime(dur.as_secs());
            }
        }
    }
    header.set_cksum();
    tar.append_data(&mut header, dst, file)
        .with_context(|| format!("archive file {}", display_path.display()))?;
    Ok(())
}

/// Append a directory header from verified metadata without calling `tar::Builder::append_dir`
/// on an untrusted pathname.
fn append_dir_header_from_meta<W: io::Write>(
    tar: &mut tar::Builder<W>,
    dst: &Path,
    display_path: &Path,
    mode: u32,
    mtime: u64,
) -> anyhow::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(mode);
    header.set_mtime(mtime);
    header.set_cksum();
    tar.append_data(&mut header, dst, io::empty())
        .with_context(|| format!("archive dir {}", display_path.display()))?;
    Ok(())
}

fn build_upload_tar_gz(
    local_path: &Path,
    remote_path: &str,
    walk_opts: UploadWalkOptions,
) -> anyhow::Result<Vec<u8>> {
    let local_path = strip_trailing_path_separators(local_path);
    let meta = std::fs::symlink_metadata(&local_path)
        .with_context(|| format!("stat local path {}", local_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to upload symlink {}: pass a regular file or directory",
            local_path.display()
        );
    }
    let rel_remote = remote_path.trim_start_matches('/');
    if rel_remote.is_empty() {
        bail!("remote destination path must not be empty");
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut encoder);
        tar.follow_symlinks(false);
        if meta.is_file() {
            let mut file = open_file_nofollow(&local_path)
                .with_context(|| format!("open file {}", local_path.display()))?;
            let fmeta = file
                .metadata()
                .with_context(|| format!("fstat file {}", local_path.display()))?;
            if !fmeta.is_file() {
                bail!("unsupported local file type: {}", local_path.display());
            }
            tar.append_file(rel_remote, &mut file)
                .with_context(|| format!("archive file {}", local_path.display()))?;
        } else if meta.is_dir() {
            if walk_opts.workspace_copy {
                append_workspace_dir(
                    &mut tar,
                    &local_path,
                    Path::new(rel_remote),
                    walk_opts.include_git,
                )?;
            } else {
                append_dir_no_symlinks(&mut tar, &local_path, Path::new(rel_remote))?;
            }
        } else {
            bail!("unsupported local file type: {}", local_path.display());
        }
        tar.finish().context("finish tar archive")?;
    }
    encoder.finish().context("finish gzip stream")
}

/// `.gitignore`-aware directory archival for `guest-sandbox run --copy`.
///
/// - Respects `.gitignore`, `.ignore`, and git exclude files (`ignore::WalkBuilder`).
/// - Preserves `.git` by default so `git status`/`git diff` work inside the sandbox
///   (unless `--no-git` is passed).
/// - Skips fallback heavy generated directories (`node_modules`, `target`, etc.).
/// - Safely skips and warns on symlinks (including out-of-tree symlinks) rather than
///   aborting the entire workspace upload or exfiltrating host files outside `src_dir`.
#[allow(clippy::too_many_lines)]
fn append_workspace_dir<W: io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    dst_prefix: &Path,
    include_git: bool,
) -> anyhow::Result<()> {
    let canonical_root = std::fs::canonicalize(src_dir)
        .with_context(|| format!("canonicalize workspace root {}", src_dir.display()))?;
    #[cfg(unix)]
    let root_fd = open_dir_nofollow(src_dir)?;
    #[cfg(windows)]
    guest_sandbox_win32::verify_non_reparse_dir(src_dir)
        .with_context(|| format!("verify workspace root {}", src_dir.display()))?;

    let mut builder = ignore::WalkBuilder::new(src_dir);
    builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_exclude(true)
        .git_global(false)
        .ignore(true)
        .parents(true)
        .require_git(false);

    let root_owned = src_dir.to_path_buf();
    builder.filter_entry(move |entry| {
        if entry.path() == root_owned {
            return true;
        }
        let Some(name) = entry.file_name().to_str() else {
            return true;
        };
        if entry.file_type().is_some_and(|ft| ft.is_dir()) {
            if name == ".git" {
                return false;
            }
            if WORKSPACE_COPY_SKIP_DIRS.contains(&name) {
                return false;
            }
        }
        true
    });

    let mut skipped_symlinks = Vec::new();
    for result in builder.build() {
        let entry = result.with_context(|| format!("walk workspace {}", src_dir.display()))?;
        let path = entry.path();
        if path == src_dir {
            continue;
        }
        let Ok(rel) = path.strip_prefix(src_dir) else {
            continue;
        };
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            let reason = match std::fs::canonicalize(path) {
                Ok(target) if !target.starts_with(&canonical_root) => {
                    format!("{} (points outside workspace)", rel.display())
                }
                Ok(_) => format!("{} (symlink)", rel.display()),
                Err(_) => format!("{} (dangling symlink)", rel.display()),
            };
            skipped_symlinks.push(reason);
            continue;
        }
        let dst = dst_prefix.join(rel);
        #[cfg(unix)]
        {
            if file_type.is_dir() {
                match open_rel_dir_nofollow_unix(&root_fd, rel) {
                    Ok(Some(dir_fd)) => {
                        let st = rustix::fs::fstat(&dir_fd)
                            .map_err(io::Error::from)
                            .with_context(|| format!("fstat dir {}", path.display()))?;
                        #[allow(clippy::useless_conversion)]
                        let mode = u32::from(st.st_mode) & 0o7777;
                        let mtime = u64::try_from(st.st_mtime).unwrap_or(0);
                        append_dir_header_from_meta(tar, &dst, path, mode, mtime)?;
                    }
                    Ok(None) => {
                        skipped_symlinks.push(format!("{} (symlink)", rel.display()));
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("open dir {}", path.display()));
                    }
                }
            } else if file_type.is_file() {
                match open_rel_file_nofollow_unix(&root_fd, rel) {
                    Ok(Some(mut file)) => {
                        append_opened_regular_file(tar, &mut file, path, &dst)?;
                    }
                    Ok(None) => {
                        skipped_symlinks.push(format!("{} (symlink)", rel.display()));
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("open file {}", path.display()));
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            if file_type.is_dir() {
                if !verify_dir_no_reparse_non_unix(path) {
                    skipped_symlinks.push(format!("{} (symlink)", rel.display()));
                    continue;
                }
                append_dir_header_from_meta(tar, &dst, path, 0o755, 0)?;
            } else if file_type.is_file() {
                match open_file_nofollow(path) {
                    Ok(mut file) => {
                        append_opened_regular_file(tar, &mut file, path, &dst)?;
                    }
                    Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
                        skipped_symlinks.push(format!("{} (symlink)", rel.display()));
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("open file {}", path.display()));
                    }
                }
            }
        }
    }

    if include_git {
        #[cfg(unix)]
        {
            let git_cstr = std::ffi::CString::new(".git").expect("static cstr");
            if let Ok(st) = rustix::fs::statat(
                &root_fd,
                git_cstr.as_c_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            ) {
                let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                if ft == rustix::fs::FileType::Directory {
                    let git_dir = src_dir.join(".git");
                    match rustix::fs::openat(
                        &root_fd,
                        git_cstr.as_c_str(),
                        rustix::fs::OFlags::RDONLY
                            | rustix::fs::OFlags::DIRECTORY
                            | rustix::fs::OFlags::NOFOLLOW
                            | rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty(),
                    ) {
                        Ok(git_fd) => {
                            let git_dst = dst_prefix.join(".git");
                            let git_stat = rustix::fs::fstat(&git_fd)
                                .map_err(io::Error::from)
                                .with_context(|| format!("fstat dir {}", git_dir.display()))?;
                            #[allow(clippy::useless_conversion)]
                            let mode = u32::from(git_stat.st_mode) & 0o7777;
                            let mtime = u64::try_from(git_stat.st_mtime).unwrap_or(0);
                            append_dir_header_from_meta(tar, &git_dst, &git_dir, mode, mtime)?;
                            append_git_dir_skipping_symlinks_unix(
                                tar,
                                &git_fd,
                                &git_dir,
                                &git_dst,
                                Path::new(""),
                                &canonical_root,
                                &mut skipped_symlinks,
                            )?;
                        }
                        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                            skipped_symlinks.push(".git (symlink)".to_owned());
                        }
                        Err(err) => {
                            return Err(io::Error::from(err))
                                .with_context(|| format!("open dir {}", git_dir.display()));
                        }
                    }
                } else if ft == rustix::fs::FileType::RegularFile {
                    // Git worktree `.git` file (points to host gitdir outside the workspace).
                    // Skip rather than copying a broken host path into the guest.
                    skipped_symlinks.push(".git (worktree gitfile)".to_owned());
                } else if ft == rustix::fs::FileType::Symlink {
                    skipped_symlinks.push(".git (symlink)".to_owned());
                }
            }
        }
        #[cfg(not(unix))]
        {
            let git_dir = src_dir.join(".git");
            if let Ok(meta) = std::fs::symlink_metadata(&git_dir) {
                if meta.file_type().is_symlink() {
                    skipped_symlinks.push(".git (symlink)".to_owned());
                } else if meta.is_dir() && verify_dir_no_reparse_non_unix(&git_dir) {
                    let git_dst = dst_prefix.join(".git");
                    append_dir_header_from_meta(tar, &git_dst, &git_dir, 0o755, 0)?;
                    append_git_dir_skipping_symlinks_non_unix(
                        tar,
                        &git_dir,
                        &git_dst,
                        Path::new(""),
                        &canonical_root,
                        &mut skipped_symlinks,
                    )?;
                } else if meta.is_file() {
                    // Git worktree `.git` file (points to host gitdir outside the workspace).
                    // Skip rather than copying a broken host path into the guest.
                    skipped_symlinks.push(".git (worktree gitfile)".to_owned());
                }
            }
        }
    }

    if !skipped_symlinks.is_empty() {
        let preview: Vec<&str> = skipped_symlinks
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        let extra = skipped_symlinks.len().saturating_sub(preview.len());
        if extra > 0 {
            eprintln!(
                "warning: skipped {} symlink(s) during --copy: {}, ... (+{extra} more)",
                skipped_symlinks.len(),
                preview.join(", ")
            );
        } else {
            eprintln!(
                "warning: skipped {} symlink(s) during --copy: {}",
                skipped_symlinks.len(),
                preview.join(", ")
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_rel_dir_nofollow_unix(
    root_fd: &rustix::fd::OwnedFd,
    rel_path: &Path,
) -> io::Result<Option<rustix::fd::OwnedFd>> {
    use rustix::fs::{Mode, OFlags};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let mut cur = rustix::io::fcntl_dupfd_cloexec(root_fd, 0).map_err(io::Error::from)?;
    for comp in rel_path.components() {
        let Component::Normal(seg) = comp else {
            return Ok(None);
        };
        let c_seg = CString::new(seg.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path component"))?;
        match rustix::fs::openat(
            &cur,
            c_seg.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next) => cur = next,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::NOENT) => {
                return Ok(None);
            }
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    Ok(Some(cur))
}

#[cfg(unix)]
fn open_rel_file_nofollow_unix(
    root_fd: &rustix::fd::OwnedFd,
    rel_path: &Path,
) -> io::Result<Option<std::fs::File>> {
    use rustix::fs::{Mode, OFlags};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Some(file_name) = rel_path.file_name() else {
        return Ok(None);
    };
    let parent_fd = match rel_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let Some(fd) = open_rel_dir_nofollow_unix(root_fd, parent)? else {
                return Ok(None);
            };
            fd
        }
        _ => rustix::io::fcntl_dupfd_cloexec(root_fd, 0).map_err(io::Error::from)?,
    };
    let c_name = CString::new(file_name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in filename"))?;
    match rustix::fs::openat(
        &parent_fd,
        c_name.as_c_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = std::fs::File::from(fd);
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Ok(None);
            }
            Ok(Some(file))
        }
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOENT | rustix::io::Errno::ISDIR) => {
            Ok(None)
        }
        Err(err) => Err(io::Error::from(err)),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn append_git_dir_skipping_symlinks_unix<W: io::Write>(
    tar: &mut tar::Builder<W>,
    dir_fd: &rustix::fd::OwnedFd,
    display_dir: &Path,
    dst_prefix: &Path,
    git_rel_prefix: &Path,
    canonical_root: &Path,
    skipped_symlinks: &mut Vec<String>,
) -> anyhow::Result<()> {
    use io::Read as _;
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dup_fd = rustix::io::fcntl_dupfd_cloexec(dir_fd, 0)
        .map_err(io::Error::from)
        .with_context(|| format!("dup directory fd {}", display_dir.display()))?;
    let mut dir = Dir::new(dup_fd)
        .map_err(io::Error::from)
        .with_context(|| format!("read directory {}", display_dir.display()))?;

    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry
            .map_err(io::Error::from)
            .with_context(|| format!("read entry in {}", display_dir.display()))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(entry.file_name().to_owned());
    }
    drop(dir);

    for c_name in names {
        let file_name = OsStr::from_bytes(c_name.as_bytes());
        let child_display = display_dir.join(file_name);
        let child_dst = dst_prefix.join(file_name);
        let child_git_rel = git_rel_prefix.join(file_name);

        let st = match rustix::fs::statat(dir_fd, &c_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(err) => {
                return Err(io::Error::from(err))
                    .with_context(|| format!("stat entry {}", child_display.display()));
            }
        };
        let file_type = FileType::from_raw_mode(st.st_mode);
        if file_type == FileType::Symlink {
            let reason = match std::fs::canonicalize(&child_display) {
                Ok(target) if !target.starts_with(canonical_root) => {
                    format!("{} (points outside workspace)", child_display.display())
                }
                _ => format!("{} (symlink)", child_display.display()),
            };
            skipped_symlinks.push(reason);
        } else if file_type == FileType::Directory {
            let child_fd = match rustix::fs::openat(
                dir_fd,
                &c_name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    skipped_symlinks.push(format!("{} (symlink)", child_display.display()));
                    continue;
                }
                Err(rustix::io::Errno::NOENT) => continue,
                Err(err) => {
                    return Err(io::Error::from(err))
                        .with_context(|| format!("open directory {}", child_display.display()));
                }
            };
            let dir_stat = rustix::fs::fstat(&child_fd)
                .map_err(io::Error::from)
                .with_context(|| format!("fstat dir {}", child_display.display()))?;
            #[allow(clippy::useless_conversion)]
            let dir_mode = u32::from(dir_stat.st_mode) & 0o7777;
            let dir_mtime = u64::try_from(dir_stat.st_mtime).unwrap_or(0);
            append_dir_header_from_meta(tar, &child_dst, &child_display, dir_mode, dir_mtime)?;
            append_git_dir_skipping_symlinks_unix(
                tar,
                &child_fd,
                &child_display,
                &child_dst,
                &child_git_rel,
                canonical_root,
                skipped_symlinks,
            )?;
        } else if file_type == FileType::RegularFile {
            // Skip files inside `.git/` that can carry host credentials or worktree-local
            // host paths (`config.worktree`, `FETCH_HEAD`), and allowlist-sanitize every
            // `.git/config` (including worktree/submodule configs) so host auth headers,
            // credential helpers, and userinfo-bearing remote URLs never enter guests.
            if file_name == "config.worktree" || file_name == "FETCH_HEAD" {
                continue;
            }
            let child_fd = match rustix::fs::openat(
                dir_fd,
                &c_name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::ISDIR) => {
                    skipped_symlinks.push(format!("{} (symlink)", child_display.display()));
                    continue;
                }
                Err(rustix::io::Errno::NOENT) => continue,
                Err(err) => {
                    return Err(io::Error::from(err))
                        .with_context(|| format!("open file {}", child_display.display()));
                }
            };
            let mut file = std::fs::File::from(child_fd);
            let fmeta = file
                .metadata()
                .with_context(|| format!("fstat file {}", child_display.display()))?;
            if !fmeta.is_file() {
                skipped_symlinks.push(format!("{} (non-regular)", child_display.display()));
                continue;
            }
            let is_git_config = file_name == "config"
                && (child_git_rel == Path::new("config")
                    || child_git_rel.starts_with(Path::new("modules"))
                    || child_git_rel.starts_with(Path::new("worktrees")));
            if is_git_config {
                let mut raw = String::new();
                file.read_to_string(&mut raw)
                    .with_context(|| format!("read git config {}", child_display.display()))?;
                let sanitized = sanitize_git_config(&raw);
                let mut header = tar::Header::new_gnu();
                header.set_size(sanitized.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, &child_dst, sanitized.as_bytes())
                    .with_context(|| format!("archive sanitized {}", child_display.display()))?;
            } else {
                append_opened_regular_file(tar, &mut file, &child_display, &child_dst)?;
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_dir_no_reparse_non_unix(path: &Path) -> bool {
    #[cfg(windows)]
    {
        guest_sandbox_win32::verify_non_reparse_dir(path).is_ok()
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(path)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
    }
}

#[cfg(not(unix))]
fn append_git_dir_skipping_symlinks_non_unix<W: io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    dst_prefix: &Path,
    git_rel_prefix: &Path,
    canonical_root: &Path,
    skipped_symlinks: &mut Vec<String>,
) -> anyhow::Result<()> {
    use io::Read as _;
    for entry in std::fs::read_dir(src_dir)
        .with_context(|| format!("read directory {}", src_dir.display()))?
    {
        let entry = entry.with_context(|| format!("read entry in {}", src_dir.display()))?;
        let file_name = entry.file_name();
        let file_type = entry
            .file_type()
            .with_context(|| format!("inspect entry {}", entry.path().display()))?;
        let child_src = entry.path();
        if file_type.is_symlink() {
            let reason = match std::fs::canonicalize(&child_src) {
                Ok(target) if !target.starts_with(canonical_root) => {
                    format!("{} (points outside workspace)", child_src.display())
                }
                _ => format!("{} (symlink)", child_src.display()),
            };
            skipped_symlinks.push(reason);
            continue;
        }
        let child_dst = dst_prefix.join(&file_name);
        let child_git_rel = git_rel_prefix.join(&file_name);
        if file_type.is_dir() {
            if !verify_dir_no_reparse_non_unix(&child_src) {
                skipped_symlinks.push(format!("{} (symlink)", child_src.display()));
                continue;
            }
            append_dir_header_from_meta(tar, &child_dst, &child_src, 0o755, 0)?;
            append_git_dir_skipping_symlinks_non_unix(
                tar,
                &child_src,
                &child_dst,
                &child_git_rel,
                canonical_root,
                skipped_symlinks,
            )?;
        } else if file_type.is_file() {
            if file_name == "config.worktree" || file_name == "FETCH_HEAD" {
                continue;
            }
            let mut file = match open_file_nofollow(&child_src) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
                    skipped_symlinks.push(format!("{} (symlink)", child_src.display()));
                    continue;
                }
                Err(err) => {
                    return Err(err).with_context(|| format!("open file {}", child_src.display()));
                }
            };
            let is_git_config = file_name == "config"
                && (child_git_rel == Path::new("config")
                    || child_git_rel.starts_with(Path::new("modules"))
                    || child_git_rel.starts_with(Path::new("worktrees")));
            if is_git_config {
                let mut raw = String::new();
                file.read_to_string(&mut raw)
                    .with_context(|| format!("read git config {}", child_src.display()))?;
                let sanitized = sanitize_git_config(&raw);
                let mut header = tar::Header::new_gnu();
                header.set_size(sanitized.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, &child_dst, sanitized.as_bytes())
                    .with_context(|| format!("archive sanitized {}", child_src.display()))?;
            } else {
                append_opened_regular_file(tar, &mut file, &child_src, &child_dst)?;
            }
        }
    }
    Ok(())
}

/// Allowlist-sanitize a `.git/config` file before copying it into a guest sandbox.
///
/// Only retains non-sensitive repository structure keys needed for local `git status`,
/// `git diff`, `git log`, and `git branch` (`[core]` format keys, `[branch "..."]`,
/// and `[remote "..."]` with `fetch` plus userinfo-stripped `url`). Everything else
/// (including `[http*]`, `[credential*]`, `[url*]`, `[include*]`, `extraHeader`,
/// `sshCommand`, `askPass`, and line continuations) is dropped fail-closed.
#[allow(clippy::too_many_lines)]
fn sanitize_git_config(raw: &str) -> String {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Section {
        Other,
        Core,
        Branch,
        Remote,
    }

    let mut out = String::with_capacity(raw.len());
    let mut section = Section::Other;
    let mut skipping_continuation = false;

    for line in raw.lines() {
        if skipping_continuation {
            skipping_continuation = line.ends_with('\\');
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            if let Some(close_idx) = trimmed.find(']') {
                let header = &trimmed[..=close_idx];
                let header_lower = header.to_ascii_lowercase();
                section = if header_lower == "[core]" {
                    Section::Core
                } else if header_lower.starts_with("[branch ") {
                    Section::Branch
                } else if header_lower.starts_with("[remote ") {
                    Section::Remote
                } else {
                    Section::Other
                };
                if section != Section::Other {
                    out.push_str(header);
                    out.push('\n');
                }
            } else {
                section = Section::Other;
            }
            continue;
        }
        if section == Section::Other {
            skipping_continuation = line.ends_with('\\');
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if line.ends_with('\\') {
            // Drop multi-line values fail-closed rather than parsing git continuation escapes.
            skipping_continuation = true;
            continue;
        }
        let key_trimmed = key.trim();
        let key_lower = key_trimmed.to_ascii_lowercase();
        let val_trimmed = val.trim();
        match section {
            Section::Core => {
                if matches!(
                    key_lower.as_str(),
                    "repositoryformatversion"
                        | "filemode"
                        | "bare"
                        | "logallrefupdates"
                        | "ignorecase"
                        | "precomposeunicode"
                        | "autocrlf"
                        | "eol"
                        | "safecrlf"
                ) {
                    out.push('\t');
                    out.push_str(key_trimmed);
                    out.push_str(" = ");
                    out.push_str(val_trimmed);
                    out.push('\n');
                }
            }
            Section::Branch => {
                if matches!(key_lower.as_str(), "remote" | "merge") {
                    out.push('\t');
                    out.push_str(key_trimmed);
                    out.push_str(" = ");
                    out.push_str(val_trimmed);
                    out.push('\n');
                }
            }
            Section::Remote => {
                if key_lower == "fetch" {
                    out.push('\t');
                    out.push_str(key_trimmed);
                    out.push_str(" = ");
                    out.push_str(val_trimmed);
                    out.push('\n');
                } else if key_lower == "url" {
                    let cleaned = strip_url_userinfo(val_trimmed);
                    out.push('\t');
                    out.push_str(key_trimmed);
                    out.push_str(" = ");
                    out.push_str(&cleaned);
                    out.push('\n');
                }
            }
            Section::Other => {}
        }
    }
    out
}

/// Remove `userinfo@` from `scheme://userinfo@host/...` URLs while preserving `git@host:repo`
/// SSH remotes and plain HTTPS URLs.
fn strip_url_userinfo(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = &url[scheme_end + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if let Some(at_pos) = authority.rfind('@') {
        let mut cleaned = String::with_capacity(url.len());
        cleaned.push_str(&url[..scheme_end + 3]);
        cleaned.push_str(&after_scheme[at_pos + 1..]);
        cleaned
    } else {
        url.to_string()
    }
}

/// Recursively archive `src_dir` into `tar` under `dst_prefix` for explicit `cp`, refusing
/// any symlink entries so a malicious tree cannot exfiltrate host files outside `src_dir`.
///
/// On Unix, walks and opens every directory and regular file relative to verified directory
/// file descriptors (`openat(..., O_NOFOLLOW)`) so a concurrent symlink swap cannot redirect
/// archiving outside the verified directory tree.
fn append_dir_no_symlinks<W: io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    dst_prefix: &Path,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let root_fd = open_dir_nofollow(src_dir)?;
        append_dir_no_symlinks_unix(tar, &root_fd, src_dir, dst_prefix)
    }
    #[cfg(not(unix))]
    {
        if !verify_dir_no_reparse_non_unix(src_dir) {
            bail!(
                "refusing to upload symlink {}: pass a regular file or directory",
                src_dir.display()
            );
        }
        for entry in std::fs::read_dir(src_dir)
            .with_context(|| format!("read directory {}", src_dir.display()))?
        {
            let entry = entry.with_context(|| format!("read entry in {}", src_dir.display()))?;
            let file_name = entry.file_name();
            let file_type = entry
                .file_type()
                .with_context(|| format!("inspect entry {}", entry.path().display()))?;
            if file_type.is_symlink() {
                bail!(
                    "refusing to upload symlink {} inside {}",
                    entry.path().display(),
                    src_dir.display()
                );
            }
            let child_src = entry.path();
            let child_dst = dst_prefix.join(&file_name);
            if file_type.is_dir() {
                if !verify_dir_no_reparse_non_unix(&child_src) {
                    bail!(
                        "refusing to upload symlink {} inside {}",
                        child_src.display(),
                        src_dir.display()
                    );
                }
                append_dir_header_from_meta(tar, &child_dst, &child_src, 0o755, 0)?;
                append_dir_no_symlinks(tar, &child_src, &child_dst)?;
            } else if file_type.is_file() {
                let mut file = open_file_nofollow(&child_src).map_err(|err| {
                    if err.kind() == io::ErrorKind::InvalidInput {
                        anyhow::anyhow!(
                            "refusing to upload symlink {} inside {}",
                            child_src.display(),
                            src_dir.display()
                        )
                    } else {
                        anyhow::Error::from(err)
                            .context(format!("open file {}", child_src.display()))
                    }
                })?;
                append_opened_regular_file(tar, &mut file, &child_src, &child_dst)?;
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> anyhow::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::LOOP) => {
            bail!(
                "refusing to upload symlink {}: pass a regular file or directory",
                path.display()
            );
        }
        Err(err) => {
            Err(io::Error::from(err)).with_context(|| format!("open directory {}", path.display()))
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn append_dir_no_symlinks_unix<W: io::Write>(
    tar: &mut tar::Builder<W>,
    dir_fd: &rustix::fd::OwnedFd,
    display_dir: &Path,
    dst_prefix: &Path,
) -> anyhow::Result<()> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let dup_fd = rustix::io::fcntl_dupfd_cloexec(dir_fd, 0)
        .map_err(io::Error::from)
        .with_context(|| format!("dup directory fd {}", display_dir.display()))?;
    let mut dir = Dir::new(dup_fd)
        .map_err(io::Error::from)
        .with_context(|| format!("read directory {}", display_dir.display()))?;

    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry
            .map_err(io::Error::from)
            .with_context(|| format!("read entry in {}", display_dir.display()))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(entry.file_name().to_owned());
    }
    drop(dir);

    for c_name in names {
        let file_name = OsStr::from_bytes(c_name.as_bytes());
        let child_display = display_dir.join(file_name);
        let child_dst = dst_prefix.join(file_name);

        let st = rustix::fs::statat(dir_fd, &c_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)
            .with_context(|| format!("stat entry {}", child_display.display()))?;
        let file_type = FileType::from_raw_mode(st.st_mode);
        if file_type == FileType::Symlink {
            bail!(
                "refusing to upload symlink {} inside {}",
                child_display.display(),
                display_dir.display()
            );
        } else if file_type == FileType::Directory {
            let child_fd = match rustix::fs::openat(
                dir_fd,
                &c_name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::LOOP) => {
                    bail!(
                        "refusing to upload symlink {} inside {}",
                        child_display.display(),
                        display_dir.display()
                    );
                }
                Err(err) => {
                    return Err(io::Error::from(err))
                        .with_context(|| format!("open directory {}", child_display.display()));
                }
            };
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            #[allow(clippy::useless_conversion)]
            let dir_mode = u32::from(st.st_mode) & 0o7777;
            header.set_mode(dir_mode);
            header.set_mtime(u64::try_from(st.st_mtime).unwrap_or(0));
            header.set_cksum();
            tar.append_data(&mut header, &child_dst, io::empty())
                .with_context(|| format!("archive dir {}", child_display.display()))?;
            append_dir_no_symlinks_unix(tar, &child_fd, &child_display, &child_dst)?;
        } else if file_type == FileType::RegularFile {
            let child_fd = match rustix::fs::openat(
                dir_fd,
                &c_name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::LOOP) => {
                    bail!(
                        "refusing to upload symlink {} inside {}",
                        child_display.display(),
                        display_dir.display()
                    );
                }
                Err(err) => {
                    return Err(io::Error::from(err))
                        .with_context(|| format!("open file {}", child_display.display()));
                }
            };
            let mut file = std::fs::File::from(child_fd);
            let fmeta = file
                .metadata()
                .with_context(|| format!("fstat file {}", child_display.display()))?;
            if !fmeta.is_file() {
                bail!(
                    "refusing to upload non-regular file {} inside {}",
                    child_display.display(),
                    display_dir.display()
                );
            }
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(fmeta.size());
            header.set_mode(fmeta.mode() & 0o7777);
            header.set_mtime(u64::try_from(fmeta.mtime()).unwrap_or(0));
            header.set_cksum();
            tar.append_data(&mut header, &child_dst, &mut file)
                .with_context(|| format!("archive file {}", child_display.display()))?;
        }
    }
    Ok(())
}

async fn download_file(
    conn: &DaemonConnection,
    session_id: &str,
    remote_path: &str,
    local_path: &Path,
) -> anyhow::Result<()> {
    let path = format!("/v2/sandboxes/sessions/{session_id}/fs/read");
    let body = json!({ "path": remote_path });
    let bytes = request_raw(
        conn,
        Method::POST,
        &path,
        Some(Bytes::from(body.to_string())),
        Some("application/json"),
        &[],
    )
    .await?;
    if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }
    std::fs::write(local_path, &bytes)
        .with_context(|| format!("write downloaded file {}", local_path.display()))?;
    Ok(())
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b':' | b'.' | b'-' | b'_'))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::collections::BTreeSet;

    fn extract_tar_gz_paths(bytes: &[u8]) -> BTreeSet<String> {
        let mut archive = tar::Archive::new(GzDecoder::new(bytes));
        archive
            .entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    #[test]
    fn parses_remote_specs_without_confusing_windows_drive_letters() {
        assert_eq!(
            parse_remote_spec("sbx-123:/vercel/sandbox/app.js"),
            Some(("sbx-123", "/vercel/sandbox/app.js"))
        );
        assert_eq!(parse_remote_spec("C:\\Users\\alice\\file.txt"), None);
        assert_eq!(parse_remote_spec("./local/path"), None);
        assert_eq!(parse_remote_spec("/abs/path:with:colon"), None);
    }

    #[test]
    fn builds_network_policy_json_variants() {
        assert_eq!(build_network_policy_json(None, &[]).unwrap(), None);
        assert_eq!(
            build_network_policy_json(Some(NetworkPolicyArg::AllowAll), &[]).unwrap(),
            Some(json!({ "mode": "allow-all" }))
        );
        assert_eq!(
            build_network_policy_json(None, &["ai-gateway.vercel.sh".to_owned()]).unwrap(),
            Some(json!({ "mode": "allow-list", "allow": { "ai-gateway.vercel.sh": [] } }))
        );
        assert!(build_network_policy_json(
            Some(NetworkPolicyArg::DenyAll),
            &["example.com".to_owned()]
        )
        .is_err());
    }

    #[test]
    fn parses_env_pairs_and_rejects_malformed_entries() {
        let map = parse_env_pairs(&[
            "FOO=bar".to_owned(),
            "EMPTY=".to_owned(),
            "A=b=c".to_owned(),
        ])
        .unwrap();
        assert_eq!(map.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(map.get("EMPTY").map(String::as_str), Some(""));
        assert_eq!(map.get("A").map(String::as_str), Some("b=c"));
        assert!(parse_env_pairs(&["NOEQUALS".to_owned()]).is_err());
        assert!(parse_env_pairs(&["=val".to_owned()]).is_err());
    }

    #[test]
    fn shell_quote_and_render_env_exports_handle_sh_fish_and_powershell() {
        assert_eq!(
            shell_quote("http://127.0.0.1:4321"),
            "http://127.0.0.1:4321"
        );
        assert_eq!(shell_quote("tok'en with space"), "'tok'\\''en with space'");

        let sh = render_env_exports(
            EnvShellArg::Sh,
            EnvExportTarget::GuestSandbox,
            "http://127.0.0.1:4321",
            Some("tok'1"),
        );
        assert_eq!(
            sh,
            "export GUEST_SANDBOX_ENDPOINT=http://127.0.0.1:4321\nexport GUEST_SANDBOX_TOKEN='tok'\\''1'\n"
        );

        let fish = render_env_exports(
            EnvShellArg::Fish,
            EnvExportTarget::GuestSandbox,
            "http://127.0.0.1:4321",
            Some("tok1"),
        );
        assert_eq!(
            fish,
            "set -gx GUEST_SANDBOX_ENDPOINT http://127.0.0.1:4321\nset -gx GUEST_SANDBOX_TOKEN tok1\n"
        );

        let ps = render_env_exports(
            EnvShellArg::Powershell,
            EnvExportTarget::GuestSandbox,
            "http://127.0.0.1:4321",
            Some("tok'1"),
        );
        assert_eq!(
            ps,
            "$env:GUEST_SANDBOX_ENDPOINT = 'http://127.0.0.1:4321'\n$env:GUEST_SANDBOX_TOKEN = 'tok''1'\n"
        );
    }

    #[test]
    fn render_env_exports_vercel_emits_vercel_sandbox_api_variables() {
        let sh = render_env_exports(
            EnvShellArg::Sh,
            EnvExportTarget::VercelSandbox,
            "http://127.0.0.1:4321",
            Some("tok$1 'quote'"),
        );
        assert_eq!(
            sh,
            "export VERCEL_SANDBOX_API_URL=http://127.0.0.1:4321\nexport VERCEL_SANDBOX_API_TOKEN='tok$1 '\\''quote'\\'''\n"
        );

        let fish = render_env_exports(
            EnvShellArg::Fish,
            EnvExportTarget::VercelSandbox,
            "http://127.0.0.1:4321",
            Some("tok1"),
        );
        assert_eq!(
            fish,
            "set -gx VERCEL_SANDBOX_API_URL http://127.0.0.1:4321\nset -gx VERCEL_SANDBOX_API_TOKEN tok1\n"
        );

        let ps = render_env_exports(
            EnvShellArg::Powershell,
            EnvExportTarget::VercelSandbox,
            "http://127.0.0.1:4321",
            Some("tok'1"),
        );
        assert_eq!(
            ps,
            "$env:VERCEL_SANDBOX_API_URL = 'http://127.0.0.1:4321'\n$env:VERCEL_SANDBOX_API_TOKEN = 'tok''1'\n"
        );

        let no_token = render_env_exports(
            EnvShellArg::Sh,
            EnvExportTarget::VercelSandbox,
            "http://127.0.0.1:4321",
            None,
        );
        assert_eq!(
            no_token,
            "export VERCEL_SANDBOX_API_URL=http://127.0.0.1:4321\n"
        );
    }

    #[test]
    fn ndjson_command_emitter_streams_stdout_stderr_and_exit_code() {
        let mut emitter = NdjsonCommandEmitter::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        emitter.handle_line_to(r#"{"stream":"stdout","data":"hello "}"#, &mut out, &mut err);
        emitter.handle_line_to(r#"{"stream":"stderr","data":"warn\n"}"#, &mut out, &mut err);
        emitter.handle_line_to(
            r#"{"stream":"stdout","data":"world\n"}"#,
            &mut out,
            &mut err,
        );
        emitter.handle_line_to(r#"{"command":{"exitCode":42}}"#, &mut out, &mut err);
        assert_eq!(String::from_utf8(out).unwrap(), "hello world\n");
        assert_eq!(String::from_utf8(err).unwrap(), "warn\n");
        assert_eq!(emitter.finish().unwrap(), 42);
    }

    #[test]
    fn ndjson_command_emitter_surfaces_stream_errors() {
        let mut emitter = NdjsonCommandEmitter::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        emitter.handle_line_to(
            r#"{"stream":"error","data":{"message":"sandbox timed out"}}"#,
            &mut out,
            &mut err,
        );
        let failure = emitter.finish().unwrap_err().to_string();
        assert!(failure.contains("sandbox timed out"), "{failure}");
    }

    #[test]
    fn workspace_copy_respects_gitignore_preserves_git_and_honors_no_git() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("dist")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();

        std::fs::write(root.join(".gitignore"), b"dist/\n*.log\n").unwrap();
        std::fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join("src/main.rs"), b"fn main() {}\n").unwrap();
        std::fs::write(root.join("dist/bundle.js"), b"ignored").unwrap();
        std::fs::write(root.join("debug.log"), b"ignored").unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), b"skipped").unwrap();

        let with_git = build_upload_tar_gz(
            &root,
            "/vercel/sandbox",
            UploadWalkOptions {
                workspace_copy: true,
                include_git: true,
            },
        )
        .unwrap();
        let paths = extract_tar_gz_paths(&with_git);
        assert!(paths.contains("vercel/sandbox/src/main.rs"), "{paths:?}");
        assert!(paths.contains("vercel/sandbox/.gitignore"), "{paths:?}");
        assert!(paths.contains("vercel/sandbox/.git/HEAD"), "{paths:?}");
        assert!(
            !paths.contains("vercel/sandbox/dist/bundle.js"),
            "{paths:?}"
        );
        assert!(!paths.contains("vercel/sandbox/debug.log"), "{paths:?}");
        assert!(
            !paths.contains("vercel/sandbox/node_modules/pkg/index.js"),
            "{paths:?}"
        );

        let without_git = build_upload_tar_gz(
            &root,
            "/vercel/sandbox",
            UploadWalkOptions {
                workspace_copy: true,
                include_git: false,
            },
        )
        .unwrap();
        let paths_no_git = extract_tar_gz_paths(&without_git);
        assert!(
            paths_no_git.contains("vercel/sandbox/src/main.rs"),
            "{paths_no_git:?}"
        );
        assert!(
            !paths_no_git.iter().any(|p| p.contains(".git/")),
            "{paths_no_git:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_copy_skips_out_of_tree_symlinks_without_aborting_upload() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside-secret.txt");
        std::fs::write(&outside, b"top-secret").unwrap();

        let root = tmp.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("keep.txt"), b"ok\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape-link.txt")).unwrap();

        let archive = build_upload_tar_gz(
            &root,
            "/vercel/sandbox",
            UploadWalkOptions {
                workspace_copy: true,
                include_git: true,
            },
        )
        .unwrap();
        let paths = extract_tar_gz_paths(&archive);
        assert!(paths.contains("vercel/sandbox/keep.txt"), "{paths:?}");
        assert!(
            !paths.contains("vercel/sandbox/escape-link.txt"),
            "{paths:?}"
        );
    }

    #[test]
    fn parses_mount_specs_with_default_ro_explicit_rw_windows_drives_and_bad_modes() {
        let default_ro = parse_mount_spec("./data:/mnt/data").unwrap();
        assert_eq!(default_ro.host_path, "./data");
        assert_eq!(default_ro.guest_path, "/mnt/data");
        assert!(default_ro.read_only);

        let explicit_ro = parse_mount_spec("/tmp/in:/mnt/in:ro").unwrap();
        assert_eq!(explicit_ro.host_path, "/tmp/in");
        assert_eq!(explicit_ro.guest_path, "/mnt/in");
        assert!(explicit_ro.read_only);

        let read_write = parse_mount_spec("/tmp/out:/workspace/out:rw").unwrap();
        assert_eq!(read_write.host_path, "/tmp/out");
        assert_eq!(read_write.guest_path, "/workspace/out");
        assert!(!read_write.read_only);

        let win_ro = parse_mount_spec(r"C:\Users\dev\repo:/mnt/repo:ro").unwrap();
        assert_eq!(win_ro.host_path, r"C:\Users\dev\repo");
        assert_eq!(win_ro.guest_path, "/mnt/repo");
        assert!(win_ro.read_only);

        let win_default = parse_mount_spec(r"D:\data:/mnt/data").unwrap();
        assert_eq!(win_default.host_path, r"D:\data");
        assert_eq!(win_default.guest_path, "/mnt/data");
        assert!(win_default.read_only);

        assert!(parse_mount_spec("./data:/mnt/data:rw2").is_err());
        assert!(parse_mount_spec("./data:/mnt/data:read").is_err());
        assert!(parse_mount_spec("./data").is_err());
        assert!(parse_mount_spec(":/mnt/data").is_err());
        assert!(parse_mount_spec("./data:/etc/passwd:ro").is_err());
        assert!(parse_mount_spec("./data:/:ro").is_err());
    }

    #[test]
    fn resolves_relative_mount_host_paths_and_detects_copy_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let expected_canonical = std::fs::canonicalize(&data_dir)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();

        let resolved =
            parse_and_resolve_mount_specs_from(&["./data:/mnt/data".to_owned()], tmp.path())
                .unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].host_path, expected_canonical);
        assert_eq!(resolved[0].guest_path, "/mnt/data");
        assert!(resolved[0].read_only);

        // Non-colliding --copy target passes.
        assert!(ensure_mounts_do_not_collide_with_copy(&resolved, "/vercel/sandbox").is_ok());

        // Exact, child, and parent collisions with --copy target fail.
        assert!(ensure_mounts_do_not_collide_with_copy(&resolved, "/mnt/data").is_err());
        assert!(ensure_mounts_do_not_collide_with_copy(&resolved, "/mnt/data/sub").is_err());
        assert!(ensure_mounts_do_not_collide_with_copy(&resolved, "/mnt").is_err());

        // Create payload includes localMounts when non-empty.
        let payload = build_create_payload_from_parts(&CreateOptions {
            name: None,
            image: "node24".to_owned(),
            vcpus: None,
            memory_mib: None,
            timeout_secs: None,
            ports: Vec::new(),
            env: BTreeMap::new(),
            snapshot: None,
            persistent: false,
            persistent_processes: false,
            network_policy: None,
            local_mounts: resolved,
        });
        assert_eq!(
            payload["localMounts"],
            json!([{
                "hostPath": expected_canonical,
                "guestPath": "/mnt/data",
                "readOnly": true,
            }])
        );
    }

    #[test]
    fn builds_fork_payload_omitting_inherited_fields_and_encoding_overrides() {
        let minimal = ForkArgs {
            target: DaemonTargetArgs::default(),
            source: "demo".to_owned(),
            name: None,
            vcpus: None,
            memory_mib: None,
            timeout_secs: None,
            ports: Vec::new(),
            persistent: false,
            persistent_processes: false,
            ephemeral: false,
            grants: Vec::new(),
            grants_file: None,
            network_policy: None,
            allowed_domains: Vec::new(),
            json: false,
        };
        assert_eq!(build_fork_payload(&minimal, None), json!({}));

        let overridden = ForkArgs {
            name: Some("demo-fork".to_owned()),
            vcpus: Some(4),
            memory_mib: Some(2048),
            timeout_secs: Some(600),
            ports: vec![3000, 8080],
            ephemeral: true,
            ..minimal
        };
        let policy = Some(json!({ "mode": "allow-all" }));
        assert_eq!(
            build_fork_payload(&overridden, policy),
            json!({
                "name": "demo-fork",
                "ports": [3000, 8080],
                "timeout": 600_000,
                "resources": { "vcpus": 4, "memoryMib": 2048 },
                "persistent": false,
                "networkPolicy": { "mode": "allow-all" },
            })
        );
    }

    #[test]
    fn workspace_copy_sanitizes_git_config_under_destination_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://user:supersecret@github.com/acme/demo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[http]\n\textraHeader = Authorization: Basic c2VjcmV0\n",
        )
        .unwrap();
        std::fs::write(git_dir.join("FETCH_HEAD"), "secret-fetch-head\n").unwrap();
        std::fs::write(tmp.path().join("README.md"), "hello\n").unwrap();

        let gz = build_upload_tar_gz(
            tmp.path(),
            "/vercel/sandbox",
            UploadWalkOptions {
                workspace_copy: true,
                include_git: true,
            },
        )
        .unwrap();
        let decoder = flate2::read::GzDecoder::new(gz.as_slice());
        let mut archive = tar::Archive::new(decoder);
        let mut git_config = None;
        let mut saw_fetch_head = false;
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            if path == "vercel/sandbox/.git/config" {
                let mut contents = String::new();
                std::io::Read::read_to_string(&mut entry, &mut contents).unwrap();
                git_config = Some(contents);
            }
            if path.ends_with("FETCH_HEAD") {
                saw_fetch_head = true;
            }
        }
        assert!(!saw_fetch_head, "FETCH_HEAD must be omitted");
        let cfg = git_config.expect("sanitized .git/config must be present");
        assert!(cfg.contains("https://github.com/acme/demo.git"), "{cfg}");
        assert!(!cfg.contains("supersecret"), "{cfg}");
        assert!(!cfg.contains("extraHeader"), "{cfg}");
        assert!(!cfg.contains("c2VjcmV0"), "{cfg}");
    }

    #[cfg(unix)]
    #[test]
    fn cp_upload_rejects_directory_symlink_with_trailing_slash_or_dot() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret\n").unwrap();

        let link = tmp.path().join("input");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        for suffix in ["", "/", "//", "/.", "/./"] {
            let candidate = PathBuf::from(format!("{}{suffix}", link.display()));
            let err = build_upload_tar_gz(
                &candidate,
                "/vercel/sandbox/input",
                UploadWalkOptions {
                    workspace_copy: false,
                    include_git: true,
                },
            )
            .expect_err(&format!("expected symlink rejection for {candidate:?}"));
            assert!(
                err.to_string().contains("refusing to upload symlink"),
                "unexpected error for {candidate:?}: {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cp_upload_archives_nested_regular_dir_and_rejects_nested_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let sub = src.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("hello.txt"), "world\n").unwrap();

        let gz = build_upload_tar_gz(
            &PathBuf::from(format!("{}/", src.display())),
            "/vercel/sandbox/dst",
            UploadWalkOptions {
                workspace_copy: false,
                include_git: true,
            },
        )
        .unwrap();
        let decoder = flate2::read::GzDecoder::new(gz.as_slice());
        let mut archive = tar::Archive::new(decoder);
        let mut found = None;
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            if path == "vercel/sandbox/dst/sub/hello.txt" {
                let mut buf = String::new();
                std::io::Read::read_to_string(&mut entry, &mut buf).unwrap();
                found = Some(buf);
            }
        }
        assert_eq!(found.as_deref(), Some("world\n"));

        // Adding a nested symlink must fail closed.
        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, "secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, sub.join("leak.txt")).unwrap();
        let err = build_upload_tar_gz(
            &src,
            "/vercel/sandbox/dst",
            UploadWalkOptions {
                workspace_copy: false,
                include_git: true,
            },
        )
        .expect_err("expected nested symlink rejection");
        assert!(
            err.to_string().contains("refusing to upload symlink"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_copy_uses_nofollow_and_skips_git_dir_and_config_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret\n").unwrap();

        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join(".git/refs/heads")).unwrap();
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/app.rs"), "fn main() {}\n").unwrap();
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), repo.join(".git/config")).unwrap();
        std::os::unix::fs::symlink(&outside, repo.join(".git/leak_dir")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), repo.join("src/leak.txt")).unwrap();

        let gz = build_upload_tar_gz(
            &repo,
            "/vercel/sandbox",
            UploadWalkOptions {
                workspace_copy: true,
                include_git: true,
            },
        )
        .unwrap();
        let paths = extract_tar_gz_paths(&gz);
        assert!(paths.contains("vercel/sandbox/src/app.rs"), "{paths:?}");
        assert!(paths.contains("vercel/sandbox/.git/HEAD"), "{paths:?}");
        assert!(
            !paths.contains("vercel/sandbox/.git/config"),
            "symlinked .git/config must be skipped: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.contains("leak_dir")
                || p.contains("secret.txt")
                || p.contains("leak.txt")),
            "symlinked targets must never enter workspace tar: {paths:?}"
        );
    }
}
