//! High-level developer CLI commands (`daemon`, `env`, `create`, `list`/`ls`, `exec`, `stop`,
//! `rm`, `cp`, `snapshot`, `snapshots`) backed by `guest-sandbox-daemon` (RFC 0015 Phase 1).

use crate::daemon_client::{
    default_daemon_instance_dir, ensure_default_daemon, read_owner_record, request_json,
    request_raw, request_raw_with_timeout, resolve_existing_daemon, resolve_or_start_daemon,
    runtime_config_path, stop_default_daemon, validate_path_segment, verify_owned_daemon,
    DaemonConnection, DaemonTargetArgs,
};
use anyhow::{bail, Context};
use bytes::Bytes;
use clap::{Args, Subcommand, ValueEnum};
use flate2::{write::GzEncoder, Compression};
use http::Method;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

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
        /// Start in `--in-memory` mode (no VMs; for SDK/CLI testing).
        #[arg(long)]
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

/// `guest-sandbox env` arguments.
#[derive(Args, Debug)]
pub(crate) struct EnvArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Start the default daemon if it is not already running.
    #[arg(long)]
    pub(crate) start: bool,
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
    /// Command and arguments to execute.
    #[arg(required = true, last = true)]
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

/// `guest-sandbox snapshot` arguments.
#[derive(Args, Debug)]
pub(crate) struct SnapshotCreateArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Sandbox ID or name to snapshot.
    pub(crate) sandbox: String,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `guest-sandbox snapshots` arguments.
#[derive(Args, Debug)]
pub(crate) struct SnapshotsArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    #[command(subcommand)]
    pub(crate) command: Option<SnapshotsCommand>,
    /// Emit machine-readable JSON output (when listing).
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Subcommand, Debug)]
pub(crate) enum SnapshotsCommand {
    /// List snapshots.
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
        DaemonCommand::Start { in_memory, json } => {
            let conn = ensure_default_daemon(&instance_dir, offline, in_memory).await?;
            let owner = read_owner_record(&instance_dir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "running",
                        "endpoint": conn.endpoint_url(),
                        "instanceDir": instance_dir,
                        "runtimeConfig": runtime_config_path(&instance_dir),
                        "pid": owner.and_then(|o| o.pid),
                    }))?
                );
            } else {
                println!("daemon running at {}", conn.endpoint_url());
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
                        "endpoint": if healthy { conn.as_ref().map(DaemonConnection::endpoint_url) } else { None },
                        "instanceDir": instance_dir,
                        "runtimeConfig": config_path,
                        "pid": owner.as_ref().and_then(|o| o.pid),
                        "ownerState": owner.as_ref().and_then(|o| o.state.clone()),
                    }))?
                );
            } else if healthy {
                let ep = conn
                    .as_ref()
                    .map(DaemonConnection::endpoint_url)
                    .unwrap_or_default();
                let pid_note = owner
                    .and_then(|o| o.pid)
                    .map_or_else(String::new, |p| format!(" (pid {p})"));
                println!("running at {ep}{pid_note}");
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
        resolve_or_start_daemon(&args.target, offline).await?
    } else {
        resolve_existing_daemon(&args.target).await?.context(
            "default daemon is not running; run `guest-sandbox daemon start` or pass `--start`",
        )?
    };
    println!(
        "export GUEST_SANDBOX_ENDPOINT={}",
        shell_quote(&conn.endpoint_url())
    );
    if let Some(token) = &conn.token {
        println!("export GUEST_SANDBOX_TOKEN={}", shell_quote(token.as_str()));
    }
    Ok(())
}

pub(crate) async fn run_create(args: CreateArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let body = build_create_payload(&args)?;
    let resp = request_json(
        &conn,
        Method::POST,
        "/v3/sandboxes",
        Some(Bytes::from(body.to_string())),
    )
    .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        let id = extract_sandbox_id(&resp);
        println!("{id}");
    }
    Ok(())
}

async fn fetch_routes_by_sandbox(conn: &DaemonConnection) -> BTreeMap<String, String> {
    let mut routes_by_sandbox = BTreeMap::new();
    let Ok(sessions_resp) = request_json(conn, Method::GET, "/v2/sandboxes/sessions", None).await
    else {
        return routes_by_sandbox;
    };
    let Some(sessions) = sessions_resp.get("sessions").and_then(Value::as_array) else {
        return routes_by_sandbox;
    };
    for sess in sessions {
        let Some(sess_id) = sess.get("id").and_then(Value::as_str) else {
            continue;
        };
        let detail_path = format!("/v2/sandboxes/sessions/{sess_id}");
        let Ok(detail) = request_json(conn, Method::GET, &detail_path, None).await else {
            continue;
        };
        let route_str = detail
            .get("routes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|r| {
                        let port = r.get("port")?.as_u64()?;
                        let url = r.get("url")?.as_str()?;
                        Some(format!("{port}->{url}"))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        if route_str.is_empty() {
            continue;
        }
        routes_by_sandbox.insert(sess_id.to_owned(), route_str.clone());
        if let Some(name) = sess.get("name").and_then(Value::as_str) {
            routes_by_sandbox.insert(name.to_owned(), route_str);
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
    let routes_by_sandbox = fetch_routes_by_sandbox(&conn).await;
    let sandboxes = resp
        .get("sandboxes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if sandboxes.is_empty() {
        println!("no sandboxes");
        return Ok(());
    }
    println!(
        "{:<38} {:<10} {:<16} ROUTES",
        "ID / NAME", "STATUS", "PERSISTENCE"
    );
    for sbx in sandboxes {
        let id = sbx
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| sbx.get("id").and_then(Value::as_str))
            .unwrap_or("-");
        let status = sbx.get("status").and_then(Value::as_str).unwrap_or("-");
        let persist = sbx
            .get("persistenceMode")
            .and_then(Value::as_str)
            .or_else(|| {
                sbx.get("persistent").and_then(Value::as_bool).map(|b| {
                    if b {
                        "disk"
                    } else {
                        "ephemeral"
                    }
                })
            })
            .unwrap_or("ephemeral");
        let routes = sbx
            .get("currentSessionId")
            .and_then(Value::as_str)
            .and_then(|k| routes_by_sandbox.get(k))
            .or_else(|| {
                sbx.get("sessionId")
                    .and_then(Value::as_str)
                    .and_then(|k| routes_by_sandbox.get(k))
            })
            .or_else(|| routes_by_sandbox.get(id))
            .or_else(|| {
                sbx.get("id")
                    .and_then(Value::as_str)
                    .and_then(|k| routes_by_sandbox.get(k))
            })
            .map_or("", String::as_str);
        println!("{id:<38} {status:<10} {persist:<16} {routes}");
    }
    Ok(())
}

pub(crate) async fn run_exec(args: ExecArgs, offline: bool) -> anyhow::Result<i32> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let session_id = resolve_session_id(&conn, &args.sandbox).await?;
    let (cmd, cmd_args) = args
        .command
        .split_first()
        .context("command must not be empty")?;
    let env = parse_env_pairs(&args.env)?;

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
    let raw = request_raw_with_timeout(
        &conn,
        Method::POST,
        &path,
        Some(Bytes::from(payload.to_string())),
        Some("application/json"),
        &[],
        transport_timeout,
    )
    .await?;

    emit_ndjson_command_output(&raw)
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

pub(crate) async fn run_snapshot_create(
    args: SnapshotCreateArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let session_id = resolve_session_id(&conn, &args.sandbox).await?;
    let path = format!("/v2/sandboxes/sessions/{session_id}/snapshot");
    let resp = request_json(&conn, Method::POST, &path, Some(Bytes::from_static(b"{}"))).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        let snap_id = resp
            .get("snapshot")
            .and_then(|s| s.get("id"))
            .and_then(Value::as_str)
            .or_else(|| resp.get("id").and_then(Value::as_str))
            .unwrap_or("unknown");
        println!("{snap_id}");
    }
    Ok(())
}

pub(crate) async fn run_snapshots(args: SnapshotsArgs, offline: bool) -> anyhow::Result<()> {
    match args.command {
        None | Some(SnapshotsCommand::Ls { .. }) => {
            let json_out = match args.command {
                Some(SnapshotsCommand::Ls { json }) => json || args.json,
                _ => args.json,
            };
            let Some(conn) = resolve_existing_daemon(&args.target).await? else {
                if json_out {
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
            if json_out {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            let snaps = resp
                .get("snapshots")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if snaps.is_empty() {
                println!("no snapshots");
                return Ok(());
            }
            println!("{:<38} {:<10} SOURCE", "SNAPSHOT ID", "STATUS");
            for snap in snaps {
                let id = snap.get("id").and_then(Value::as_str).unwrap_or("-");
                let status = snap.get("status").and_then(Value::as_str).unwrap_or("-");
                let source = snap
                    .get("sourceSandboxId")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                println!("{id:<38} {status:<10} {source}");
            }
            Ok(())
        }
        Some(SnapshotsCommand::Rm { snapshot_id }) => {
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
        if let Some(session_id) = resp
            .get("sandbox")
            .and_then(|s| s.get("currentSessionId").or_else(|| s.get("sessionId")))
            .and_then(Value::as_str)
            .or_else(|| {
                resp.get("currentSessionId")
                    .or_else(|| resp.get("sessionId"))
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                resp.get("sandbox")
                    .and_then(|s| s.get("id"))
                    .and_then(Value::as_str)
            })
            .or_else(|| resp.get("id").and_then(Value::as_str))
        {
            return Ok(session_id.to_owned());
        }
    }
    Ok(sandbox_ref.to_owned())
}

fn extract_sandbox_id(resp: &Value) -> String {
    resp.get("sandbox")
        .and_then(|s| s.get("name").or_else(|| s.get("id")))
        .and_then(Value::as_str)
        .or_else(|| {
            resp.get("name")
                .or_else(|| resp.get("id"))
                .and_then(Value::as_str)
        })
        .unwrap_or("unknown")
        .to_owned()
}

fn build_create_payload(args: &CreateArgs) -> anyhow::Result<Value> {
    let env = parse_env_pairs(&args.env)?;
    let mut obj = serde_json::Map::new();
    if let Some(name) = &args.name {
        obj.insert("name".to_owned(), Value::String(name.clone()));
    }
    if let Some(snapshot_id) = &args.snapshot {
        obj.insert(
            "source".to_owned(),
            json!({ "type": "snapshot", "snapshotId": snapshot_id }),
        );
    } else if args.image == "node24" {
        obj.insert("runtime".to_owned(), Value::String("node24".to_owned()));
    } else {
        obj.insert("image".to_owned(), Value::String(args.image.clone()));
    }
    if !args.ports.is_empty() {
        obj.insert("ports".to_owned(), json!(args.ports));
    }
    if !env.is_empty() {
        obj.insert("env".to_owned(), json!(env));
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
    }

    if let Some(policy) = build_network_policy_json(args.network_policy, &args.allowed_domains)? {
        obj.insert("networkPolicy".to_owned(), policy);
    }

    Ok(Value::Object(obj))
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

fn emit_ndjson_command_output(raw: &[u8]) -> anyhow::Result<i32> {
    let text = String::from_utf8_lossy(raw);
    let mut exit_code: Option<i32> = None;
    let mut stream_error: Option<String> = None;
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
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
                    stream_error = Some(msg.to_owned());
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
            exit_code = i32::try_from(code).ok();
        }
    }
    let _ = stdout.flush();
    let _ = stderr.flush();
    if let Some(err) = stream_error {
        bail!("{err}");
    }
    Ok(exit_code.unwrap_or(0))
}

async fn upload_path(
    conn: &DaemonConnection,
    session_id: &str,
    local_path: &Path,
    remote_path: &str,
) -> anyhow::Result<()> {
    let cwd = if remote_path.starts_with('/') {
        "/".to_owned()
    } else {
        resolve_session_cwd(conn, session_id).await
    };
    let tar_gz = build_upload_tar_gz(local_path, remote_path)?;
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

async fn resolve_session_cwd(conn: &DaemonConnection, session_id: &str) -> String {
    let path = format!("/v2/sandboxes/sessions/{session_id}");
    if let Ok(resp) = request_json(conn, Method::GET, &path, None).await {
        if let Some(cwd) = resp
            .get("session")
            .and_then(|s| s.get("cwd"))
            .and_then(Value::as_str)
            .or_else(|| {
                resp.get("sandbox")
                    .and_then(|s| s.get("cwd"))
                    .and_then(Value::as_str)
            })
            .or_else(|| resp.get("cwd").and_then(Value::as_str))
        {
            if cwd.starts_with('/') {
                return cwd.to_owned();
            }
        }
    }
    "/vercel/sandbox".to_owned()
}

fn build_upload_tar_gz(local_path: &Path, remote_path: &str) -> anyhow::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(local_path)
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
            tar.append_path_with_name(local_path, rel_remote)
                .with_context(|| format!("archive file {}", local_path.display()))?;
        } else if meta.is_dir() {
            append_dir_no_symlinks(&mut tar, local_path, Path::new(rel_remote))?;
        } else {
            bail!("unsupported local file type: {}", local_path.display());
        }
        tar.finish().context("finish tar archive")?;
    }
    encoder.finish().context("finish gzip stream")
}

/// Recursively archive `src_dir` into `tar` under `dst_prefix`, refusing any symlink
/// entries so a malicious tree cannot exfiltrate host files outside `src_dir`.
fn append_dir_no_symlinks<W: io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    dst_prefix: &Path,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(src_dir)
        .with_context(|| format!("read directory {}", src_dir.display()))?
    {
        let entry = entry.with_context(|| format!("read entry in {}", src_dir.display()))?;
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
        let child_dst = dst_prefix.join(entry.file_name());
        if file_type.is_dir() {
            tar.append_dir(&child_dst, &child_src)
                .with_context(|| format!("archive dir {}", child_src.display()))?;
            append_dir_no_symlinks(tar, &child_src, &child_dst)?;
        } else if file_type.is_file() {
            tar.append_path_with_name(&child_src, &child_dst)
                .with_context(|| format!("archive file {}", child_src.display()))?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn shell_quote_handles_safe_and_special_characters() {
        assert_eq!(
            shell_quote("http://127.0.0.1:4321"),
            "http://127.0.0.1:4321"
        );
        assert_eq!(shell_quote("tok'en with space"), "'tok'\\''en with space'");
    }
}
