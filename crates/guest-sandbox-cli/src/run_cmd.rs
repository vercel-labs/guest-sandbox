//! High-level `guest-sandbox run` command and built-in SCB v0.1 credential presets (RFC 0015 Phase 1).

use crate::{
    daemon_client::{
        request_json, request_ndjson_stream, request_raw, resolve_or_start_daemon, DaemonTargetArgs,
    },
    pty_client::{
        attach_interactive_tty, ensure_stdio_is_tty, validate_interactive_flags, PtyAttachOptions,
    },
    sandbox_cmd::{
        build_create_payload_from_parts, build_network_policy_json,
        ensure_mounts_do_not_collide_with_copy, parse_and_resolve_mount_specs, parse_env_pairs,
        resolve_session_cwd, upload_workspace_copy, CreateOptions, NdjsonCommandEmitter,
        NetworkPolicyArg, SdkCreateSandboxResponse,
    },
};
use anyhow::{bail, Context};
use bytes::Bytes;
use clap::Args;
use http::Method;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::Zeroizing;

const MAX_GRANTS_FILE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_GRANT_TTL_SECS: u64 = 3600;
const MAX_GRANT_TTL_SECS: u64 = 30 * 24 * 3600;

/// Built-in SCB v0.1 credential provider preset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GrantPreset {
    pub(crate) id: &'static str,
    pub(crate) default_env_var: &'static str,
    pub(crate) fallback_env_var: Option<&'static str>,
    pub(crate) guest_env_var: &'static str,
    pub(crate) host: &'static str,
    pub(crate) placement: GrantPlacement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantPlacement {
    BearerAuth,
    Header(&'static str),
}

pub(crate) const GRANT_PRESETS: &[GrantPreset] = &[
    GrantPreset {
        id: "ai-gateway",
        default_env_var: "AI_GATEWAY_API_KEY",
        fallback_env_var: None,
        guest_env_var: "AI_GATEWAY_API_KEY",
        host: "ai-gateway.vercel.sh",
        placement: GrantPlacement::BearerAuth,
    },
    GrantPreset {
        id: "anthropic",
        default_env_var: "ANTHROPIC_API_KEY",
        fallback_env_var: None,
        guest_env_var: "ANTHROPIC_API_KEY",
        host: "api.anthropic.com",
        placement: GrantPlacement::Header("x-api-key"),
    },
    GrantPreset {
        id: "openai",
        default_env_var: "OPENAI_API_KEY",
        fallback_env_var: None,
        guest_env_var: "OPENAI_API_KEY",
        host: "api.openai.com",
        placement: GrantPlacement::BearerAuth,
    },
    GrantPreset {
        id: "github",
        default_env_var: "GH_TOKEN",
        fallback_env_var: Some("GITHUB_TOKEN"),
        guest_env_var: "GH_TOKEN",
        host: "api.github.com",
        placement: GrantPlacement::BearerAuth,
    },
];

/// `guest-sandbox run` arguments.
#[derive(Args, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    /// Optional sandbox name. Named sandboxes persist after the command exits unless `--rm` is passed.
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Remove the sandbox when the command exits (default for unnamed sandboxes).
    #[arg(long)]
    pub(crate) rm: bool,
    /// Keep an unnamed sandbox alive after the command exits (prints its ID to stderr).
    #[arg(long, conflicts_with = "rm")]
    pub(crate) keep: bool,
    /// OCI image or runtime alias (e.g. `node24`, `alpine:3.21`).
    #[arg(long, default_value = "node24")]
    pub(crate) image: String,
    /// Number of vCPUs to allocate.
    #[arg(long)]
    pub(crate) vcpus: Option<u16>,
    /// Memory in MiB to allocate.
    #[arg(long)]
    pub(crate) memory_mib: Option<u64>,
    /// Sandbox and command timeout in seconds.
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
    /// Copy a local file or directory into the sandbox's working directory before running.
    #[arg(long = "copy", value_name = "PATH")]
    pub(crate) copy: Option<PathBuf>,
    /// Exclude `.git` when copying a local directory with `--copy` (`.git` is preserved by default).
    #[arg(long = "no-git")]
    pub(crate) no_git: bool,
    /// Mount a host directory into the guest (`<HOST>:<GUEST>[:ro|rw]`, default `:ro`, repeatable).
    #[arg(long = "mount", value_name = "HOST:GUEST[:ro|rw]")]
    pub(crate) mounts: Vec<String>,
    /// Working directory inside the sandbox.
    #[arg(long)]
    pub(crate) cwd: Option<String>,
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
    /// Keep stdin open for interactive PTY mode.
    #[arg(short = 'i', long = "interactive")]
    pub(crate) interactive: bool,
    /// Allocate a pseudo-TTY for interactive mode.
    #[arg(short = 't', long = "tty")]
    pub(crate) tty: bool,
    /// Command and arguments to execute inside the sandbox (optional with `-i` / `-it`, which launches a login shell).
    #[arg(last = true)]
    pub(crate) command: Vec<String>,
}

/// Parsed `--grant` specification ready to compile into an SCB v0.1 authoring grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParsedGrantSpec {
    pub(crate) preset: GrantPreset,
    pub(crate) secret_uri: String,
    pub(crate) explicit_source: bool,
}

pub(crate) fn parse_grant_spec(raw: &str) -> anyhow::Result<ParsedGrantSpec> {
    let (name, explicit_uri) = match raw.split_once('=') {
        Some((n, u)) => (n.trim(), Some(u.trim())),
        None => (raw.trim(), None),
    };
    let Some(preset) = GRANT_PRESETS.iter().copied().find(|p| p.id == name) else {
        let valid: Vec<&str> = GRANT_PRESETS.iter().map(|p| p.id).collect();
        bail!(
            "unknown --grant preset {name:?} (expected one of: {})",
            valid.join(", ")
        );
    };
    let (secret_uri, explicit_source) = match explicit_uri {
        Some(uri) => {
            if let Some(var) = uri.strip_prefix("env://") {
                if var.trim().is_empty() {
                    bail!(
                        "invalid --grant source {uri:?} for {name}: env:// requires a variable name"
                    );
                }
            } else if let Some(rest) = uri.strip_prefix("op://") {
                if rest.trim().is_empty() {
                    bail!(
                        "invalid --grant source {uri:?} for {name}: op:// requires a secret reference"
                    );
                }
            } else {
                bail!("invalid --grant source {uri:?} for {name}: expected an env:// or op:// URI");
            }
            (uri.to_owned(), true)
        }
        None => (format!("env://{}", preset.default_env_var), false),
    };
    Ok(ParsedGrantSpec {
        preset,
        secret_uri,
        explicit_source,
    })
}

/// Compile parsed `--grant` presets into SCB v0.1 authoring grant JSON values.
///
/// For `env://VAR`, reads the caller's environment variable in the CLI process and
/// emits an inline secret so `export VAR=... && guest-sandbox run --grant ...` works
/// even when the background default daemon was started earlier in a different shell.
/// For `op://...`, emits a `ref` secret so the daemon resolves and refreshes it directly.
pub(crate) fn build_preset_authoring_grants(
    specs: &[ParsedGrantSpec],
    ttl_secs: u64,
) -> anyhow::Result<Vec<Value>> {
    build_preset_authoring_grants_with_env(specs, ttl_secs, |var| std::env::var(var).ok())
}

pub(crate) fn build_preset_authoring_grants_with_env<F>(
    specs: &[ParsedGrantSpec],
    ttl_secs: u64,
    mut lookup_env: F,
) -> anyhow::Result<Vec<Value>>
where
    F: FnMut(&str) -> Option<String>,
{
    let clamped_ttl = ttl_secs.clamp(1, MAX_GRANT_TTL_SECS);
    let expires_at = OffsetDateTime::now_utc()
        .checked_add(time::Duration::seconds(
            i64::try_from(clamped_ttl).unwrap_or(i64::MAX),
        ))
        .context("compute grant expires_at timestamp")?
        .format(&Rfc3339)
        .context("format grant expires_at timestamp")?;

    let mut grants = Vec::with_capacity(specs.len());
    for spec in specs {
        let placement = match spec.preset.placement {
            GrantPlacement::BearerAuth => json!({ "kind": "authorization", "scheme": "bearer" }),
            GrantPlacement::Header(name) => json!({ "kind": "header", "name": name }),
        };
        let secret_json = if let Some(var) = spec.secret_uri.strip_prefix("env://") {
            let resolved = lookup_env(var).filter(|v| !v.is_empty()).or_else(|| {
                if spec.explicit_source {
                    None
                } else {
                    spec.preset
                        .fallback_env_var
                        .and_then(&mut lookup_env)
                        .filter(|v| !v.is_empty())
                }
            });
            let val = Zeroizing::new(resolved.with_context(|| {
                if !spec.explicit_source {
                    if let Some(fallback) = spec.preset.fallback_env_var {
                        return format!(
                            "--grant {} requires non-empty environment variable {var} (or {fallback}) to be set",
                            spec.preset.id
                        );
                    }
                }
                format!(
                    "--grant {} requires non-empty environment variable {var} to be set",
                    spec.preset.id
                )
            })?);
            json!({ "kind": "inline", "value": val.as_str() })
        } else {
            json!({ "kind": "ref", "uri": spec.secret_uri })
        };
        grants.push(json!({
            "spec_version": "0.1",
            "grant_id": spec.preset.id,
            "expires_at": expires_at,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": format!("profile-{}", spec.preset.id),
                "credentials": [{
                    "id": "token",
                    "env": [spec.preset.guest_env_var],
                    "files": [],
                    "placements": [placement],
                }],
                "endpoints": [{
                    "host": spec.preset.host,
                    "port": 443,
                    "rules": [{
                        "action": "allow",
                        "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                        "paths": ["/**"],
                    }],
                }],
            },
            "bindings": {
                "token": {
                    "secret": secret_json,
                },
            },
        }));
    }
    Ok(grants)
}

fn load_custom_grants_file(path: &Path) -> anyhow::Result<Vec<Value>> {
    let raw =
        std::fs::read(path).with_context(|| format!("read --grants-file {}", path.display()))?;
    if raw.len() > MAX_GRANTS_FILE_BYTES {
        bail!(
            "--grants-file {} exceeds {MAX_GRANTS_FILE_BYTES} bytes",
            path.display()
        );
    }
    let parsed: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("parse --grants-file {} as JSON", path.display()))?;
    parsed
        .as_array()
        .cloned()
        .with_context(|| format!("--grants-file {} must contain a JSON array", path.display()))
}

pub(crate) fn compile_cli_grants_and_domains(
    grants: &[String],
    grants_file: Option<&Path>,
    timeout_secs: Option<u64>,
    network_policy: Option<NetworkPolicyArg>,
    explicit_allowed_domains: &[String],
) -> anyhow::Result<(Vec<Value>, Vec<String>)> {
    let parsed_grants: Vec<ParsedGrantSpec> = grants
        .iter()
        .map(|s| parse_grant_spec(s))
        .collect::<anyhow::Result<_>>()?;

    let mut all_grants = build_preset_authoring_grants(
        &parsed_grants,
        timeout_secs.unwrap_or(DEFAULT_GRANT_TTL_SECS),
    )?;
    if let Some(path) = grants_file {
        all_grants.extend(load_custom_grants_file(path)?);
    }

    // Merge grant target hosts (from both --grant presets and --grants-file) into
    // allowed_domains when network_policy is None or AllowList.
    let mut allowed_domains: Vec<String> = Vec::new();
    let mut seen_domains: BTreeSet<String> = BTreeSet::new();
    for d in explicit_allowed_domains {
        if seen_domains.insert(d.clone()) {
            allowed_domains.push(d.clone());
        }
    }
    if !matches!(
        network_policy,
        Some(NetworkPolicyArg::AllowAll | NetworkPolicyArg::DenyAll)
    ) {
        for grant in &all_grants {
            if let Some(endpoints) = grant
                .get("profile")
                .and_then(|p| p.get("endpoints"))
                .and_then(Value::as_array)
            {
                for ep in endpoints {
                    if let Some(host) = ep.get("host").and_then(Value::as_str) {
                        if seen_domains.insert(host.to_owned()) {
                            allowed_domains.push(host.to_owned());
                        }
                    }
                }
            }
        }
    }
    Ok((all_grants, allowed_domains))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn run_command(args: RunArgs, offline: bool) -> anyhow::Result<i32> {
    let interactive_pty =
        validate_interactive_flags(args.interactive, args.tty, &args.command, "run")?;
    if interactive_pty {
        ensure_stdio_is_tty("run")?;
    }

    let conn = resolve_or_start_daemon(&args.target, offline).await?;

    let (all_grants, allowed_domains) = compile_cli_grants_and_domains(
        &args.grants,
        args.grants_file.as_deref(),
        args.timeout_secs,
        args.network_policy,
        &args.allowed_domains,
    )?;

    let network_policy = build_network_policy_json(args.network_policy, &allowed_domains)?;
    let env = parse_env_pairs(&args.env)?;
    let local_mounts = parse_and_resolve_mount_specs(&args.mounts)?;
    if args.copy.is_some() && !local_mounts.is_empty() {
        // Only run the pre-create collision check when the copy target is known upfront
        // (explicit `--cwd`, or the default `node24` image whose WORKDIR is `/vercel/sandbox`).
        // Custom images with a different WORKDIR are checked after create once `session.cwd`
        // is known in `setup_sandbox_grants_and_workspace`.
        if let Some(known_target) = args
            .cwd
            .as_deref()
            .or_else(|| (args.image == "node24").then_some("/vercel/sandbox"))
        {
            ensure_mounts_do_not_collide_with_copy(&local_mounts, known_target)?;
        }
    }

    let default_keep_for_interactive_copy =
        interactive_pty && args.copy.is_some() && args.name.is_none();
    let auto_remove =
        args.rm || !(args.keep || args.name.is_some() || default_keep_for_interactive_copy);

    // Note: `POST /v3/sandboxes` does not accept `env`; per-command env vars are
    // passed on `POST /v2/sandboxes/sessions/{id}/cmd` inside `execute_in_sandbox`.
    let create_body = build_create_payload_from_parts(&CreateOptions {
        name: args.name.clone(),
        image: args.image.clone(),
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        timeout_secs: args.timeout_secs,
        ports: args.ports.clone(),
        env: BTreeMap::new(),
        snapshot: args.snapshot.clone(),
        persistent: args.name.is_some() && !auto_remove,
        persistent_processes: false,
        network_policy,
        local_mounts: local_mounts.clone(),
    });

    let created_val = request_json(
        &conn,
        Method::POST,
        "/v3/sandboxes",
        Some(Bytes::from(create_body.to_string())),
    )
    .await?;
    let created: SdkCreateSandboxResponse =
        serde_json::from_value(created_val).context("parse create sandbox response")?;
    let sandbox_name = created.sandbox.name;
    let session_id = created.sandbox.current_session_id;

    let mut copy_target_dir: Option<String> = None;
    let run_result = if interactive_pty {
        let setup_res = tokio::select! {
            res = setup_sandbox_grants_and_workspace(&conn, &session_id, &all_grants, &args, &local_mounts) => Some(res),
            _ = tokio::signal::ctrl_c() => None,
        };
        match setup_res {
            None => Ok(130),
            Some(Err(err)) => Err(err),
            Some(Ok(resolved_dir)) => {
                copy_target_dir = resolved_dir;
                if auto_remove {
                    if let Some(ref target_dir) = copy_target_dir {
                        eprintln!(
                            "ephemeral sandbox: edits inside {target_dir} will be discarded on exit (pass --keep or --name to preserve)"
                        );
                    }
                }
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
                        cwd: args.cwd.clone(),
                        env: env.clone(),
                        term: None,
                    },
                    "run",
                )
                .await
            }
        }
    } else {
        tokio::select! {
            res = execute_in_sandbox(&conn, &session_id, &all_grants, &args, &env, &local_mounts) => res,
            _ = tokio::signal::ctrl_c() => Ok(130),
        }
    };

    if auto_remove {
        let stop_path = format!("/v2/sandboxes/sessions/{session_id}/stop");
        let _ = request_raw(
            &conn,
            Method::POST,
            &stop_path,
            Some(Bytes::from_static(b"{}")),
            Some("application/json"),
            &[],
        )
        .await;
        let del_path = format!("/v2/sandboxes/{sandbox_name}");
        let _ = request_raw(&conn, Method::DELETE, &del_path, None, None, &[]).await;
    } else if args.name.is_none() {
        eprintln!("sandbox kept: {sandbox_name}");
        if let Some(target_dir) = copy_target_dir {
            eprintln!("  copy files out: guest-sandbox cp {sandbox_name}:{target_dir} ./out");
            eprintln!("  remove when done: guest-sandbox rm {sandbox_name}");
        }
    }

    run_result
}

async fn setup_sandbox_grants_and_workspace(
    conn: &crate::daemon_client::DaemonConnection,
    session_id: &str,
    all_grants: &[Value],
    args: &RunArgs,
    local_mounts: &[guest_sandbox_core::HostMountSpec],
) -> anyhow::Result<Option<String>> {
    if !all_grants.is_empty() {
        let grants_path = format!("/v1/local/sandboxes/{session_id}/grants");
        let payload = serde_json::to_vec(all_grants).context("serialize SCB grants")?;
        let _ = request_json(conn, Method::PUT, &grants_path, Some(Bytes::from(payload)))
            .await
            .context("install SCB credential grants")?;
    }

    if let Some(copy_src) = &args.copy {
        let target_dir = match &args.cwd {
            Some(cwd) => cwd.clone(),
            None => resolve_session_cwd(conn, session_id).await,
        };
        ensure_mounts_do_not_collide_with_copy(local_mounts, &target_dir)?;
        upload_workspace_copy(conn, session_id, copy_src, &target_dir, !args.no_git).await?;
        return Ok(Some(target_dir));
    }
    Ok(None)
}

async fn execute_in_sandbox(
    conn: &crate::daemon_client::DaemonConnection,
    session_id: &str,
    all_grants: &[Value],
    args: &RunArgs,
    env: &std::collections::BTreeMap<String, String>,
    local_mounts: &[guest_sandbox_core::HostMountSpec],
) -> anyhow::Result<i32> {
    let _ = setup_sandbox_grants_and_workspace(conn, session_id, all_grants, args, local_mounts)
        .await?;

    let (cmd, cmd_args) = args
        .command
        .split_first()
        .context("command must not be empty")?;
    let mut cmd_payload = json!({
        "command": cmd,
        "args": cmd_args,
        "env": env,
        "wait": true,
        "logs": true,
    });
    if let Some(cwd) = &args.cwd {
        cmd_payload["cwd"] = Value::String(cwd.clone());
    }
    if let Some(timeout_secs) = args.timeout_secs {
        cmd_payload["timeout"] = Value::Number(timeout_secs.saturating_mul(1000).into());
    }

    let transport_timeout = args.timeout_secs.map_or_else(
        || Duration::from_mins(11),
        |secs| Duration::from_secs(secs.saturating_add(60)),
    );
    let cmd_path = format!("/v2/sandboxes/sessions/{session_id}/cmd");
    let mut emitter = NdjsonCommandEmitter::new();
    request_ndjson_stream(
        conn,
        Method::POST,
        &cmd_path,
        Some(Bytes::from(cmd_payload.to_string())),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_builtin_grant_presets_and_source_overrides() {
        let gw = parse_grant_spec("ai-gateway").unwrap();
        assert_eq!(gw.preset.id, "ai-gateway");
        assert_eq!(gw.preset.host, "ai-gateway.vercel.sh");
        assert_eq!(gw.secret_uri, "env://AI_GATEWAY_API_KEY");

        let op = parse_grant_spec("anthropic=op://Private/Anthropic/api_key").unwrap();
        assert_eq!(op.preset.id, "anthropic");
        assert_eq!(op.preset.host, "api.anthropic.com");
        assert_eq!(op.secret_uri, "op://Private/Anthropic/api_key");

        assert!(parse_grant_spec("unknown-provider").is_err());
        assert!(parse_grant_spec("openai=http://bad").is_err());
    }

    #[test]
    fn builds_valid_scb_authoring_grant_json_for_presets() {
        let specs = vec![
            parse_grant_spec("ai-gateway").unwrap(),
            parse_grant_spec("anthropic=op://Private/Anthropic/key").unwrap(),
        ];
        let grants = build_preset_authoring_grants_with_env(&specs, 1800, |var| {
            (var == "AI_GATEWAY_API_KEY").then(|| "vck_test_secret".to_owned())
        })
        .unwrap();
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0]["spec_version"], "0.1");
        assert_eq!(grants[0]["grant_id"], "ai-gateway");
        assert_eq!(grants[0]["mode"], "placeholder");
        assert_eq!(
            grants[0]["profile"]["endpoints"][0]["host"],
            "ai-gateway.vercel.sh"
        );
        assert_eq!(
            grants[0]["profile"]["credentials"][0]["placements"][0]["kind"],
            "authorization"
        );
        assert_eq!(grants[0]["bindings"]["token"]["secret"]["kind"], "inline");
        assert_eq!(
            grants[0]["bindings"]["token"]["secret"]["value"],
            "vck_test_secret"
        );

        assert_eq!(
            grants[1]["profile"]["credentials"][0]["placements"][0]["kind"],
            "header"
        );
        assert_eq!(
            grants[1]["profile"]["credentials"][0]["placements"][0]["name"],
            "x-api-key"
        );
        assert_eq!(grants[1]["bindings"]["token"]["secret"]["kind"], "ref");
        assert_eq!(
            grants[1]["bindings"]["token"]["secret"]["uri"],
            "op://Private/Anthropic/key"
        );
    }

    #[test]
    fn github_preset_falls_back_to_github_token_when_gh_token_unset() {
        let spec = parse_grant_spec("github").unwrap();
        let grants = build_preset_authoring_grants_with_env(&[spec], 600, |var| {
            (var == "GITHUB_TOKEN").then(|| "ghp_fallback_123".to_owned())
        })
        .unwrap();
        assert_eq!(
            grants[0]["bindings"]["token"]["secret"]["value"],
            "ghp_fallback_123"
        );

        // Explicit override must NOT silently fall back to GITHUB_TOKEN.
        let explicit = parse_grant_spec("github=env://CUSTOM_GH").unwrap();
        assert!(
            build_preset_authoring_grants_with_env(&[explicit], 600, |var| {
                (var == "GITHUB_TOKEN").then(|| "ghp_fallback_123".to_owned())
            })
            .is_err()
        );
    }
}
