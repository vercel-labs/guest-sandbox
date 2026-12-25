//! Temporary, opt-in `vercel` CLI compatibility shim for local `guest-sandbox-daemon` routing.
//!
//! # Lifecycle & Removal Trigger
//!
//! This module exists **solely as a temporary compatibility bridge** for CLI callers that talk to
//! Vercel Sandboxes through `vercel api` and `vercel sandbox {read,write,copy}` before upstream
//! `vercel` CLI natively supports `VERCEL_SANDBOX_API_URL` / `VERCEL_SANDBOX_API_TOKEN` and
//! `vercel sandbox api`.
//!
//! **Removal trigger:** delete this module and its dispatch hooks in `main.rs` once upstream
//! `vercel` CLI ships native `VERCEL_SANDBOX_API_URL` routing.
//!
//! # Activation & Security Model
//!
//! The shim is **never active by default**. It activates only when invoked either:
//! - through a symlink or binary named `guest-sandbox-vercel-shim` (`argv[0]`), or
//! - via the hidden subcommand `guest-sandbox vercel-shim <args...>`.
//!
//! Routing rules when `VERCEL_SANDBOX_API_URL` is set:
//! - `vercel api /v{2,3,4}/sandboxes/drives*` -> refused locally (`501`, never forwarded to cloud).
//! - `vercel api /v{2,3,4}/sandboxes*` -> routed exclusively to the loopback daemon; flag or
//!   request errors fail closed locally and **never** fall through to real `vercel`.
//! - `vercel sandbox {read,write,copy,cp}` -> routed exclusively to the loopback daemon.
//! - Any other `vercel sandbox <subcmd>` -> refused locally, never forwarded to cloud.
//! - All other commands and non-sandbox API paths -> `exec` real `vercel` with local sandbox
//!   environment variables scrubbed (`VERCEL_SANDBOX_API_URL`, `VERCEL_SANDBOX_API_TOKEN`,
//!   `GUEST_SANDBOX_RUNTIME_CONFIG`, `MAINTAINER_VERCEL_CLI`).
//!
//! Note: like the rest of `guest-sandbox-cli`, this shim talks to `guest-sandbox-daemon` over
//! loopback HTTP with bearer-token auth until an owner-only local Unix socket listener lands.

/// Symlink / `argv[0]` basename that triggers direct `vercel` CLI shim dispatch.
pub(crate) const SHIM_BINARY_NAME: &str = "guest-sandbox-vercel-shim";

#[cfg(not(unix))]
#[allow(clippy::unused_async)]
pub(crate) async fn run(_args: &[String]) -> i32 {
    eprintln!("Error: vercel CLI compatibility shim is only supported on Unix");
    1
}

#[cfg(unix)]
pub(crate) use unix_impl::run;

#[cfg(unix)]
mod unix_impl {
    use crate::daemon_client::{
        request_http_response, resolve_explicit_connection, validate_path_segment,
        DaemonConnection, DaemonHttpResponse,
    };
    use anyhow::{bail, Context};
    use bytes::Bytes;
    use flate2::{write::GzEncoder, Compression};
    use http::{Method, StatusCode};
    use serde_json::{json, Value};
    use std::{
        ffi::OsString,
        fmt::Write as _,
        io::{self, Read as _, Write as _},
        os::unix::{fs::MetadataExt as _, process::CommandExt as _},
        path::{Path, PathBuf},
        process::Command,
        time::Duration,
    };

    const ENV_VERCEL_SANDBOX_API_URL: &str = "VERCEL_SANDBOX_API_URL";
    const ENV_VERCEL_SANDBOX_API_TOKEN: &str = "VERCEL_SANDBOX_API_TOKEN";
    const ENV_GUEST_SANDBOX_RUNTIME_CONFIG: &str = "GUEST_SANDBOX_RUNTIME_CONFIG";
    const ENV_GUEST_SANDBOX_REAL_VERCEL: &str = "GUEST_SANDBOX_REAL_VERCEL";
    const ENV_MAINTAINER_VERCEL_CLI: &str = "MAINTAINER_VERCEL_CLI";

    const MAX_STDIN_BODY_BYTES: usize = 64 * 1024 * 1024;
    /// Generous daemon HTTP timeout so caller-owned SIGTERM timers control long `/cmd` waits.
    const SHIM_REQUEST_TIMEOUT: Duration = Duration::from_hours(2);

    #[derive(Clone, Debug, Default)]
    struct ShimEnv {
        api_url: Option<String>,
        api_token: Option<String>,
        runtime_config: Option<PathBuf>,
        real_vercel: Option<PathBuf>,
        path_env: Option<OsString>,
    }

    impl ShimEnv {
        fn from_env() -> Self {
            Self {
                api_url: non_empty_env(ENV_VERCEL_SANDBOX_API_URL),
                api_token: non_empty_env(ENV_VERCEL_SANDBOX_API_TOKEN),
                runtime_config: non_empty_env(ENV_GUEST_SANDBOX_RUNTIME_CONFIG).map(PathBuf::from),
                real_vercel: non_empty_env(ENV_GUEST_SANDBOX_REAL_VERCEL).map(PathBuf::from),
                path_env: std::env::var_os("PATH"),
            }
        }
    }

    fn non_empty_env(name: &str) -> Option<String> {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }

    #[derive(Debug, Eq, PartialEq)]
    struct ShimOutcome {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: String,
    }

    impl ShimOutcome {
        fn ok(stdout: Vec<u8>) -> Self {
            Self {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            }
        }

        fn err(message: impl Into<String>) -> Self {
            let msg = message.into();
            let trimmed = msg.trim();
            Self {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: format!("Error: {trimmed}\n"),
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum ApiPathClass {
        LocalSandbox,
        UnsupportedDrives,
        Passthrough,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum RouteDecision<'a> {
        Passthrough,
        LocalApi {
            leading_scope: Option<String>,
            api_args: &'a [String],
        },
        LocalSandboxCmd {
            leading_scope: Option<String>,
            sandbox_args: &'a [String],
        },
        LocalError(String),
    }

    /// Run the `vercel` CLI compatibility shim for `args` (everything after `argv[0]`).
    pub(crate) async fn run(args: &[String]) -> i32 {
        let env = ShimEnv::from_env();
        match classify_command(args, env.api_url.is_some()) {
            RouteDecision::Passthrough => exec_real_vercel(args, &env),
            decision => {
                let outcome = execute_local_decision(decision, &env, None).await;
                if !outcome.stdout.is_empty() {
                    if let Err(err) = io::stdout().write_all(&outcome.stdout) {
                        eprintln!("Error: write stdout failed: {err}");
                        return 1;
                    }
                    let _ = io::stdout().flush();
                }
                if !outcome.stderr.is_empty() {
                    let _ = io::stderr().write_all(outcome.stderr.as_bytes());
                }
                outcome.exit_code
            }
        }
    }

    fn exec_real_vercel(args: &[String], env: &ShimEnv) -> i32 {
        let mut cmd = match build_passthrough_command(args, env) {
            Ok(cmd) => cmd,
            Err(err) => {
                eprintln!("Error: {err:#}");
                return 1;
            }
        };
        let err = cmd.exec();
        eprintln!("Error: failed to exec real vercel CLI: {err}");
        1
    }

    fn build_passthrough_command(args: &[String], env: &ShimEnv) -> anyhow::Result<Command> {
        let current_exe = std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::canonicalize(p).ok());
        let real_vercel = resolve_real_vercel(env, current_exe.as_deref())?;
        let mut cmd = Command::new(real_vercel);
        cmd.args(args)
            .env_remove(ENV_VERCEL_SANDBOX_API_URL)
            .env_remove(ENV_VERCEL_SANDBOX_API_TOKEN)
            .env_remove(ENV_GUEST_SANDBOX_RUNTIME_CONFIG)
            .env_remove(ENV_MAINTAINER_VERCEL_CLI);
        Ok(cmd)
    }

    fn resolve_real_vercel(
        env: &ShimEnv,
        current_exe_canonical: Option<&Path>,
    ) -> anyhow::Result<PathBuf> {
        if let Some(explicit) = env.real_vercel.as_deref() {
            if !is_executable_file(explicit) {
                bail!(
                    "{ENV_GUEST_SANDBOX_REAL_VERCEL} does not point to an executable file: {}",
                    explicit.display()
                );
            }
            if is_same_canonical_file(explicit, current_exe_canonical) {
                bail!(
                    "{ENV_GUEST_SANDBOX_REAL_VERCEL} points back to guest-sandbox itself (refusing self-exec loop)"
                );
            }
            return Ok(explicit.to_path_buf());
        }

        let Some(path_env) = env.path_env.as_ref() else {
            bail!(
                "could not locate real 'vercel' CLI (PATH is unset; set {ENV_GUEST_SANDBOX_REAL_VERCEL})"
            );
        };
        for dir in std::env::split_paths(path_env) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join("vercel");
            if !is_executable_file(&candidate) {
                continue;
            }
            if is_same_canonical_file(&candidate, current_exe_canonical) {
                continue;
            }
            return Ok(candidate);
        }
        bail!(
            "could not locate real 'vercel' CLI on PATH (install vercel or set {ENV_GUEST_SANDBOX_REAL_VERCEL})"
        )
    }

    fn is_executable_file(path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        meta.is_file() && (meta.mode() & 0o111) != 0
    }

    fn is_same_canonical_file(candidate: &Path, current_exe_canonical: Option<&Path>) -> bool {
        let Some(current) = current_exe_canonical else {
            return false;
        };
        std::fs::canonicalize(candidate)
            .ok()
            .is_some_and(|resolved| resolved == current)
    }

    fn classify_command(args: &[String], local_enabled: bool) -> RouteDecision<'_> {
        if !local_enabled {
            return RouteDecision::Passthrough;
        }

        // Scan past leading global flags before the top-level subcommand.
        let mut idx = 0;
        let mut leading_scope: Option<String> = None;
        while idx < args.len() {
            let arg = args[idx].as_str();
            if arg == "--" {
                idx += 1;
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                break;
            }
            if let Some(val) = take_inline_flag_value(arg, &["--scope", "--team"]) {
                leading_scope = Some(val.to_owned());
                idx += 1;
                continue;
            }
            if matches!(arg, "--scope" | "-S" | "--team" | "-T") {
                if let Some(next) = args.get(idx + 1) {
                    leading_scope = Some(next.clone());
                    idx += 2;
                    continue;
                }
                return RouteDecision::Passthrough;
            }
            if is_leading_value_flag(arg) {
                idx += if arg.contains('=') { 1 } else { 2 };
                continue;
            }
            if is_leading_bool_flag(arg) {
                idx += 1;
                continue;
            }
            // Unknown global flag before any subcommand: allow `--version`/`--help` passthrough,
            // but never allow an unknown leading option to bypass local sandbox routing.
            if contains_local_sandbox_target(&args[idx + 1..]) {
                return RouteDecision::LocalError(format!(
                    "unsupported leading flag '{arg}' before local sandbox command while {ENV_VERCEL_SANDBOX_API_URL} is set"
                ));
            }
            return RouteDecision::Passthrough;
        }

        let Some(subcmd) = args.get(idx).map(String::as_str) else {
            return RouteDecision::Passthrough;
        };
        let rest = &args[idx + 1..];

        match subcmd {
            "api" => classify_api_subcommand(leading_scope, rest),
            "sandbox" => {
                let sub = first_sandbox_subcommand(rest);
                match sub {
                    Some("read" | "write" | "copy" | "cp") => RouteDecision::LocalSandboxCmd {
                        leading_scope,
                        sandbox_args: rest,
                    },
                    Some(other) => RouteDecision::LocalError(format!(
                        "local guest-sandbox shim does not support 'vercel sandbox {other}' while {ENV_VERCEL_SANDBOX_API_URL} is set"
                    )),
                    None => RouteDecision::LocalError(format!(
                        "missing 'vercel sandbox' subcommand while {ENV_VERCEL_SANDBOX_API_URL} is set"
                    )),
                }
            }
            _ => RouteDecision::Passthrough,
        }
    }

    fn classify_api_subcommand(
        leading_scope: Option<String>,
        rest: &[String],
    ) -> RouteDecision<'_> {
        if let Some(path) = find_api_positional_path(rest) {
            match classify_api_path(path) {
                ApiPathClass::LocalSandbox => {
                    return RouteDecision::LocalApi {
                        leading_scope,
                        api_args: rest,
                    };
                }
                ApiPathClass::UnsupportedDrives => {
                    return RouteDecision::LocalError(
                        "local guest-sandbox daemon does not support sandbox drives yet (501)"
                            .to_owned(),
                    );
                }
                ApiPathClass::Passthrough => {}
            }
        }
        // Defense in depth: if any argument in `vercel api ...` targets a sandbox path
        // (for example after an unrecognized value-taking option), never fall through to
        // Vercel Cloud.
        for tok in rest {
            match classify_api_path(tok) {
                ApiPathClass::UnsupportedDrives => {
                    return RouteDecision::LocalError(
                        "local guest-sandbox daemon does not support sandbox drives yet (501)"
                            .to_owned(),
                    );
                }
                ApiPathClass::LocalSandbox => {
                    return RouteDecision::LocalApi {
                        leading_scope,
                        api_args: rest,
                    };
                }
                ApiPathClass::Passthrough => {}
            }
        }
        RouteDecision::Passthrough
    }

    fn contains_local_sandbox_target(remaining: &[String]) -> bool {
        for (i, arg) in remaining.iter().enumerate() {
            if arg == "sandbox" {
                return true;
            }
            if arg == "api" {
                return remaining[i + 1..].iter().any(|tok| {
                    matches!(
                        classify_api_path(tok),
                        ApiPathClass::LocalSandbox | ApiPathClass::UnsupportedDrives
                    )
                });
            }
            if matches!(
                classify_api_path(arg),
                ApiPathClass::LocalSandbox | ApiPathClass::UnsupportedDrives
            ) {
                return true;
            }
        }
        false
    }

    fn first_sandbox_subcommand(rest: &[String]) -> Option<&str> {
        find_sandbox_subcommand_index(rest).map(|i| rest[i].as_str())
    }

    fn is_leading_bool_flag(arg: &str) -> bool {
        matches!(
            arg,
            "--non-interactive"
                | "--no-color"
                | "--debug"
                | "-d"
                | "--yes"
                | "-y"
                | "--confirm"
                | "--dangerously-skip-permissions"
        )
    }

    fn is_leading_value_flag(arg: &str) -> bool {
        let name = arg.split_once('=').map_or(arg, |(head, _)| head);
        matches!(
            name,
            "--token"
                | "-t"
                | "--project"
                | "-p"
                | "--cwd"
                | "--local-config"
                | "-A"
                | "--global-config"
                | "-Q"
                | "--api"
        )
    }

    fn take_inline_flag_value<'a>(arg: &'a str, names: &[&str]) -> Option<&'a str> {
        let (head, tail) = arg.split_once('=')?;
        names.contains(&head).then_some(tail)
    }

    /// Locate the first positional endpoint argument after `vercel api` without failing on flags.
    fn find_api_positional_path(api_args: &[String]) -> Option<&str> {
        let mut idx = 0;
        let mut after_double_dash = false;
        while idx < api_args.len() {
            let arg = api_args[idx].as_str();
            if after_double_dash {
                return Some(arg);
            }
            if arg == "--" {
                after_double_dash = true;
                idx += 1;
                continue;
            }
            if !arg.starts_with('-') || arg == "-" {
                return Some(arg);
            }
            if arg.contains('=') {
                idx += 1;
                continue;
            }
            if is_api_value_flag(arg) {
                idx += 2;
                continue;
            }
            idx += 1;
        }
        None
    }

    fn is_api_value_flag(arg: &str) -> bool {
        matches!(
            arg,
            "-X" | "--method"
                | "-H"
                | "--header"
                | "--input"
                | "--generate"
                | "--spec-url"
                | "--project"
                | "-p"
                | "--scope"
                | "-S"
                | "--team"
                | "-T"
                | "--token"
                | "-t"
                | "-F"
                | "--field"
                | "-f"
                | "--raw-field"
                | "--cwd"
                | "--local-config"
                | "-A"
                | "--global-config"
                | "-Q"
                | "--api"
        )
    }

    fn classify_api_path(raw_path: &str) -> ApiPathClass {
        let trimmed = raw_path.trim();
        let path_only = trimmed.split(['?', '#']).next().unwrap_or("");
        let stripped = path_only.trim_start_matches('/');
        let mut segments = stripped.split('/');
        let Some(version) = segments.next() else {
            return ApiPathClass::Passthrough;
        };
        let Some(resource) = segments.next() else {
            return ApiPathClass::Passthrough;
        };
        if !matches!(version, "v2" | "v3" | "v4") || resource != "sandboxes" {
            return ApiPathClass::Passthrough;
        }
        if segments.next() == Some("drives") {
            return ApiPathClass::UnsupportedDrives;
        }
        ApiPathClass::LocalSandbox
    }

    fn resolve_shim_connection(env: &ShimEnv) -> anyhow::Result<DaemonConnection> {
        let api_url = env
            .api_url
            .as_deref()
            .context("VERCEL_SANDBOX_API_URL is required for local routing")?;
        let mut conn = resolve_explicit_connection(Some(api_url), env.api_token.as_deref(), None)
            .with_context(|| format!("invalid {ENV_VERCEL_SANDBOX_API_URL}"))?;

        if let Some(cfg_path) = env.runtime_config.as_deref() {
            let cfg_conn = resolve_explicit_connection(None, None, Some(cfg_path))
                .with_context(|| format!("invalid {ENV_GUEST_SANDBOX_RUNTIME_CONFIG}"))?;
            let api_ep = conn
                .endpoint_url()
                .context("VERCEL_SANDBOX_API_URL must resolve to an HTTP endpoint")?;
            let Some(cfg_ep) = cfg_conn.endpoint_url() else {
                bail!(
                    "{ENV_GUEST_SANDBOX_RUNTIME_CONFIG} ({}) points to a UDS-only daemon without a loopback TCP endpoint matching {ENV_VERCEL_SANDBOX_API_URL} ({api_ep}); restart with `guest-sandbox daemon start --tcp`",
                    cfg_path.display()
                );
            };
            if api_ep.trim_end_matches('/') != cfg_ep.trim_end_matches('/') {
                bail!(
                    "{ENV_VERCEL_SANDBOX_API_URL} ({api_ep}) does not match {ENV_GUEST_SANDBOX_RUNTIME_CONFIG} ({cfg_ep}); the daemon may have restarted on a new port"
                );
            }
            // Prefer the owner-only Unix domain socket when advertised by the matching daemon.
            if cfg_conn.socket_path().is_some() {
                let token = conn.token.or(cfg_conn.token);
                return Ok(DaemonConnection {
                    transport: cfg_conn.transport,
                    http_endpoint: cfg_conn.http_endpoint.or(conn.http_endpoint),
                    token,
                });
            }
            if conn.token.is_none() {
                conn.token = cfg_conn.token;
            }
        }
        Ok(conn)
    }

    async fn execute_local_decision(
        decision: RouteDecision<'_>,
        env: &ShimEnv,
        stdin_override: Option<Bytes>,
    ) -> ShimOutcome {
        match decision {
            RouteDecision::Passthrough => {
                ShimOutcome::err("internal error: passthrough reached local executor")
            }
            RouteDecision::LocalError(msg) => ShimOutcome::err(msg),
            RouteDecision::LocalApi {
                leading_scope,
                api_args,
            } => {
                let conn = match resolve_shim_connection(env) {
                    Ok(conn) => conn,
                    Err(err) => return ShimOutcome::err(sanitize_expired(&format!("{err:#}"))),
                };
                handle_local_api(&conn, leading_scope, api_args, stdin_override).await
            }
            RouteDecision::LocalSandboxCmd {
                leading_scope,
                sandbox_args,
            } => {
                let conn = match resolve_shim_connection(env) {
                    Ok(conn) => conn,
                    Err(err) => return ShimOutcome::err(sanitize_expired(&format!("{err:#}"))),
                };
                handle_local_sandbox_cmd(&conn, leading_scope, sandbox_args, stdin_override).await
            }
        }
    }

    #[derive(Debug)]
    struct ParsedApiArgs {
        path: String,
        method: Method,
        include_headers: bool,
        scope: Option<String>,
        input_source: Option<String>,
        headers: Vec<(String, String)>,
        has_content_type: bool,
    }

    #[allow(clippy::too_many_lines)]
    fn parse_api_args(
        leading_scope: Option<String>,
        args: &[String],
    ) -> anyhow::Result<ParsedApiArgs> {
        let mut path: Option<String> = None;
        let mut method: Option<Method> = None;
        let mut include_headers = false;
        let mut scope = leading_scope;
        let mut input_source: Option<String> = None;
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut has_content_type = false;

        let mut idx = 0;
        let mut after_double_dash = false;
        while idx < args.len() {
            let arg = args[idx].as_str();
            if after_double_dash {
                if path.is_some() {
                    bail!("unexpected extra positional argument {arg:?}");
                }
                path = Some(arg.to_owned());
                idx += 1;
                continue;
            }
            if arg == "--" {
                after_double_dash = true;
                idx += 1;
                continue;
            }
            if !arg.starts_with('-') || arg == "-" {
                if path.is_some() {
                    bail!("unexpected extra positional argument {arg:?}");
                }
                path = Some(arg.to_owned());
                idx += 1;
                continue;
            }

            if arg == "-i" || arg == "--include" {
                include_headers = true;
                idx += 1;
            } else if arg == "-X" || arg == "--method" {
                let raw = take_next_value(args, &mut idx, arg)?;
                method = Some(parse_http_method(raw)?);
            } else if let Some(raw) = arg.strip_prefix("--method=") {
                method = Some(parse_http_method(raw)?);
                idx += 1;
            } else if let Some(raw) = arg.strip_prefix("-X").filter(|s| !s.is_empty()) {
                method = Some(parse_http_method(raw)?);
                idx += 1;
            } else if arg == "-H" || arg == "--header" {
                let raw = take_next_value(args, &mut idx, arg)?;
                push_sanitized_header(raw, &mut headers, &mut has_content_type)?;
            } else if let Some(raw) = arg.strip_prefix("--header=") {
                push_sanitized_header(raw, &mut headers, &mut has_content_type)?;
                idx += 1;
            } else if arg == "--input" {
                let raw = take_next_value(args, &mut idx, arg)?;
                input_source = Some(raw.to_owned());
            } else if let Some(raw) = arg.strip_prefix("--input=") {
                input_source = Some(raw.to_owned());
                idx += 1;
            } else if matches!(arg, "--scope" | "-S" | "--team" | "-T") {
                let raw = take_next_value(args, &mut idx, arg)?;
                scope = Some(raw.to_owned());
            } else if let Some(raw) = take_inline_flag_value(arg, &["--scope", "--team"]) {
                scope = Some(raw.to_owned());
                idx += 1;
            } else if matches!(
                arg,
                "--raw"
                    | "--dangerously-skip-permissions"
                    | "--non-interactive"
                    | "--no-color"
                    | "--yes"
                    | "-y"
                    | "--confirm"
                    | "--debug"
                    | "-d"
                    | "--silent"
                    | "-s"
            ) {
                idx += 1;
            } else if matches!(
                arg,
                "--token"
                    | "-t"
                    | "--cwd"
                    | "--local-config"
                    | "-A"
                    | "--global-config"
                    | "-Q"
                    | "--api"
            ) {
                // Intentionally ignored on local paths: daemon token comes only from
                // VERCEL_SANDBOX_API_TOKEN or GUEST_SANDBOX_RUNTIME_CONFIG.
                let _ = take_next_value(args, &mut idx, arg)?;
            } else if take_inline_flag_value(
                arg,
                &[
                    "--token",
                    "--cwd",
                    "--local-config",
                    "--global-config",
                    "--api",
                ],
            )
            .is_some()
            {
                idx += 1;
            } else {
                bail!("unsupported vercel api flag '{arg}' in local guest-sandbox shim");
            }
        }

        let raw_path = path.context("missing API endpoint path")?;
        let normalized_path = normalize_local_api_path(&raw_path)?;
        let resolved_method = method.unwrap_or_else(|| {
            if input_source.is_some() {
                Method::POST
            } else {
                Method::GET
            }
        });

        Ok(ParsedApiArgs {
            path: normalized_path,
            method: resolved_method,
            include_headers,
            scope,
            input_source,
            headers,
            has_content_type,
        })
    }

    fn take_next_value<'a>(
        args: &'a [String],
        idx: &mut usize,
        flag: &str,
    ) -> anyhow::Result<&'a str> {
        let Some(val) = args.get(*idx + 1) else {
            bail!("flag '{flag}' requires a value");
        };
        *idx += 2;
        Ok(val.as_str())
    }

    fn parse_http_method(raw: &str) -> anyhow::Result<Method> {
        let upper = raw.trim().to_ascii_uppercase();
        if upper.is_empty() {
            bail!("HTTP method cannot be empty");
        }
        Method::from_bytes(upper.as_bytes()).with_context(|| format!("invalid HTTP method {raw:?}"))
    }

    fn push_sanitized_header(
        raw: &str,
        out: &mut Vec<(String, String)>,
        has_content_type: &mut bool,
    ) -> anyhow::Result<()> {
        let Some((name_raw, value_raw)) = raw.split_once(':') else {
            bail!("malformed header {raw:?}: expected 'Name: Value'");
        };
        let name = name_raw.trim();
        let value = value_raw.trim();
        if name.is_empty()
            || name.contains(['\r', '\n'])
            || value.contains(['\r', '\n'])
            || http::header::HeaderName::from_bytes(name.as_bytes()).is_err()
            || http::header::HeaderValue::from_str(value).is_err()
        {
            bail!("invalid HTTP header {raw:?}");
        }
        // Strip auth and framing headers so callers cannot override daemon bearer auth or framing.
        if name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            return Ok(());
        }
        if name.eq_ignore_ascii_case("content-type") {
            *has_content_type = true;
        }
        out.push((name.to_owned(), value.to_owned()));
        Ok(())
    }

    fn normalize_local_api_path(raw: &str) -> anyhow::Result<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.contains("://")
            || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            bail!("invalid local API path {raw:?}");
        }
        let path_part = trimmed.split(['?', '#']).next().unwrap_or("");
        if path_part.split('/').any(|seg| seg == "..") {
            bail!("path traversal is not allowed in API path {raw:?}");
        }
        let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
        if without_fragment.starts_with('/') {
            Ok(without_fragment.to_owned())
        } else {
            Ok(format!("/{without_fragment}"))
        }
    }

    fn append_team_id(path: &str, scope: Option<&str>) -> String {
        let Some(team_id) = scope.map(str::trim).filter(|s| !s.is_empty()) else {
            return path.to_owned();
        };
        if let Some((_, query)) = path.split_once('?') {
            let already_has_team_id = query
                .split('&')
                .any(|pair| pair.split_once('=').map_or(pair, |(k, _)| k) == "teamId");
            if already_has_team_id {
                return path.to_owned();
            }
            let sep = if query.is_empty() || query.ends_with('&') {
                ""
            } else {
                "&"
            };
            format!("{path}{sep}teamId={}", percent_encode_query(team_id))
        } else {
            format!("{path}?teamId={}", percent_encode_query(team_id))
        }
    }

    fn percent_encode_query(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for &byte in input.as_bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
        }
        out
    }

    async fn handle_local_api(
        conn: &DaemonConnection,
        leading_scope: Option<String>,
        api_args: &[String],
        stdin_override: Option<Bytes>,
    ) -> ShimOutcome {
        let parsed = match parse_api_args(leading_scope, api_args) {
            Ok(parsed) => parsed,
            Err(err) => return ShimOutcome::err(sanitize_expired(&format!("{err:#}"))),
        };

        let request_path = append_team_id(&parsed.path, parsed.scope.as_deref());
        let body = match parsed.input_source.as_deref() {
            None => None,
            Some("-") => match read_body_from_stdin(stdin_override) {
                Ok(bytes) => Some(bytes),
                Err(err) => return ShimOutcome::err(format!("{err:#}")),
            },
            Some(file_path) => match read_bounded_file(Path::new(file_path)) {
                Ok((bytes, _mode)) => Some(bytes),
                Err(err) => return ShimOutcome::err(format!("{err:#}")),
            },
        };

        let content_type = if body.is_some() && !parsed.has_content_type {
            Some("application/json")
        } else {
            None
        };
        let header_refs: Vec<(&str, &str)> = parsed
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let resp = match request_http_response(
            conn,
            parsed.method,
            &request_path,
            body,
            content_type,
            &header_refs,
            SHIM_REQUEST_TIMEOUT,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => return ShimOutcome::err(sanitize_expired(&format!("{err:#}"))),
        };

        if !resp.status.is_success() {
            return format_http_error(&resp);
        }

        let mut stdout = Vec::new();
        if parsed.include_headers {
            let reason = resp.status.canonical_reason().unwrap_or("");
            if reason.is_empty() {
                let _ = writeln!(stdout, "HTTP {}", resp.status.as_u16());
            } else {
                let _ = writeln!(stdout, "HTTP {} {reason}", resp.status.as_u16());
            }
            for (name, value) in &resp.headers {
                let val_str = String::from_utf8_lossy(value.as_bytes());
                let _ = writeln!(stdout, "{}: {val_str}", name.as_str());
            }
            stdout.push(b'\n');
        }
        stdout.extend_from_slice(&resp.body);
        ShimOutcome::ok(stdout)
    }

    async fn handle_local_sandbox_cmd(
        conn: &DaemonConnection,
        leading_scope: Option<String>,
        sandbox_args: &[String],
        stdin_override: Option<Bytes>,
    ) -> ShimOutcome {
        let Some(sub_idx) = find_sandbox_subcommand_index(sandbox_args) else {
            return ShimOutcome::err("missing 'vercel sandbox' subcommand");
        };
        let subcmd = sandbox_args[sub_idx].as_str();
        let mut combined = Vec::with_capacity(sandbox_args.len().saturating_sub(1));
        combined.extend_from_slice(&sandbox_args[..sub_idx]);
        combined.extend_from_slice(&sandbox_args[sub_idx + 1..]);
        match subcmd {
            "read" => handle_sandbox_read(conn, leading_scope, &combined).await,
            "write" => handle_sandbox_write(conn, leading_scope, &combined, stdin_override).await,
            "copy" | "cp" => handle_sandbox_copy(conn, leading_scope, &combined).await,
            other => ShimOutcome::err(format!(
                "local guest-sandbox shim does not support 'vercel sandbox {other}'"
            )),
        }
    }

    fn find_sandbox_subcommand_index(rest: &[String]) -> Option<usize> {
        let mut idx = 0;
        while idx < rest.len() {
            let arg = rest[idx].as_str();
            if !arg.starts_with('-') || arg == "-" {
                return Some(idx);
            }
            if arg.contains('=') {
                idx += 1;
                continue;
            }
            if matches!(
                arg,
                "--scope"
                    | "-S"
                    | "--team"
                    | "-T"
                    | "--project"
                    | "-p"
                    | "--token"
                    | "-t"
                    | "--cwd"
                    | "--local-config"
                    | "-A"
                    | "--global-config"
                    | "-Q"
                    | "--api"
            ) {
                idx += 2;
                continue;
            }
            idx += 1;
        }
        None
    }

    struct ParsedSandboxFlags {
        positionals: Vec<String>,
        scope: Option<String>,
        mode: Option<String>,
    }

    fn parse_sandbox_subcommand_args(
        leading_scope: Option<String>,
        args: &[String],
        allow_mode: bool,
    ) -> anyhow::Result<ParsedSandboxFlags> {
        let mut positionals = Vec::new();
        let mut scope = leading_scope;
        let mut mode: Option<String> = None;

        let mut idx = 0;
        let mut after_double_dash = false;
        while idx < args.len() {
            let arg = args[idx].as_str();
            if after_double_dash {
                positionals.push(arg.to_owned());
                idx += 1;
                continue;
            }
            if arg == "--" {
                after_double_dash = true;
                idx += 1;
                continue;
            }
            if !arg.starts_with('-') || arg == "-" {
                positionals.push(arg.to_owned());
                idx += 1;
                continue;
            }

            if matches!(arg, "--scope" | "-S" | "--team" | "-T") {
                scope = Some(take_next_value(args, &mut idx, arg)?.to_owned());
            } else if let Some(raw) = take_inline_flag_value(arg, &["--scope", "--team"]) {
                scope = Some(raw.to_owned());
                idx += 1;
            } else if allow_mode && (arg == "--mode" || arg == "-m") {
                mode = Some(take_next_value(args, &mut idx, arg)?.to_owned());
            } else if allow_mode && arg.starts_with("--mode=") {
                mode = arg.strip_prefix("--mode=").map(str::to_owned);
                idx += 1;
            } else if matches!(
                arg,
                "--project"
                    | "-p"
                    | "--token"
                    | "-t"
                    | "--cwd"
                    | "--local-config"
                    | "-A"
                    | "--global-config"
                    | "-Q"
                    | "--api"
            ) {
                let _ = take_next_value(args, &mut idx, arg)?;
            } else if take_inline_flag_value(
                arg,
                &[
                    "--project",
                    "--token",
                    "--cwd",
                    "--local-config",
                    "--global-config",
                    "--api",
                ],
            )
            .is_some()
                || matches!(
                    arg,
                    "--non-interactive"
                        | "--no-color"
                        | "--debug"
                        | "-d"
                        | "--yes"
                        | "-y"
                        | "--confirm"
                )
            {
                idx += 1;
            } else {
                bail!("unsupported 'vercel sandbox' flag '{arg}' in local guest-sandbox shim");
            }
        }

        Ok(ParsedSandboxFlags {
            positionals,
            scope,
            mode,
        })
    }

    async fn resolve_session_id(
        conn: &DaemonConnection,
        sandbox_or_session: &str,
        scope: Option<&str>,
    ) -> Result<String, ShimOutcome> {
        if let Err(err) = validate_path_segment(sandbox_or_session, "sandbox") {
            return Err(ShimOutcome::err(format!("{err:#}")));
        }
        if sandbox_or_session.starts_with("se_") {
            return Ok(sandbox_or_session.to_owned());
        }
        let path = append_team_id(&format!("/v2/sandboxes/{sandbox_or_session}"), scope);
        let resp = match request_http_response(
            conn,
            Method::GET,
            &path,
            None,
            None,
            &[],
            SHIM_REQUEST_TIMEOUT,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => return Err(ShimOutcome::err(sanitize_expired(&format!("{err:#}")))),
        };
        if !resp.status.is_success() {
            return Err(format_http_error(&resp));
        }
        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|err| {
            ShimOutcome::err(format!("parse sandbox lookup response failed: {err}"))
        })?;
        let session_id = parsed
            .pointer("/session/id")
            .and_then(Value::as_str)
            .or_else(|| {
                parsed
                    .pointer("/sandbox/currentSessionId")
                    .and_then(Value::as_str)
            })
            .or_else(|| parsed.get("currentSessionId").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(sid) = session_id else {
            return Err(ShimOutcome::err(format!(
                "sandbox {sandbox_or_session} has no active session"
            )));
        };
        if let Err(err) = validate_path_segment(sid, "session_id") {
            return Err(ShimOutcome::err(format!("{err:#}")));
        }
        Ok(sid.to_owned())
    }

    async fn read_remote_file(
        conn: &DaemonConnection,
        sandbox_or_session: &str,
        remote_path: &str,
        scope: Option<&str>,
    ) -> Result<Bytes, ShimOutcome> {
        if !remote_path.starts_with('/') {
            return Err(ShimOutcome::err(format!(
                "remote path must be absolute (got {remote_path:?})"
            )));
        }
        let session_id = resolve_session_id(conn, sandbox_or_session, scope).await?;
        let url_path = append_team_id(
            &format!("/v2/sandboxes/sessions/{session_id}/fs/read"),
            scope,
        );
        let payload = Bytes::from(
            serde_json::to_vec(&json!({ "path": remote_path })).expect("serialize fs/read request"),
        );
        let resp = match request_http_response(
            conn,
            Method::POST,
            &url_path,
            Some(payload),
            Some("application/json"),
            &[],
            SHIM_REQUEST_TIMEOUT,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => return Err(ShimOutcome::err(sanitize_expired(&format!("{err:#}")))),
        };
        if !resp.status.is_success() {
            return Err(format_http_error(&resp));
        }
        Ok(resp.body)
    }

    async fn write_remote_file(
        conn: &DaemonConnection,
        sandbox_or_session: &str,
        remote_path: &str,
        contents: &[u8],
        mode: u32,
        scope: Option<&str>,
    ) -> Result<(), ShimOutcome> {
        if !remote_path.starts_with('/') {
            return Err(ShimOutcome::err(format!(
                "remote path must be absolute (got {remote_path:?})"
            )));
        }
        let archive = match build_single_file_tar_gz(remote_path, contents, mode) {
            Ok(archive) => archive,
            Err(err) => return Err(ShimOutcome::err(format!("{err:#}"))),
        };
        let session_id = resolve_session_id(conn, sandbox_or_session, scope).await?;
        let url_path = append_team_id(
            &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
            scope,
        );
        let resp = match request_http_response(
            conn,
            Method::POST,
            &url_path,
            Some(Bytes::from(archive)),
            Some("application/gzip"),
            &[("x-cwd", "/")],
            SHIM_REQUEST_TIMEOUT,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => return Err(ShimOutcome::err(sanitize_expired(&format!("{err:#}")))),
        };
        if !resp.status.is_success() {
            return Err(format_http_error(&resp));
        }
        Ok(())
    }

    async fn handle_sandbox_read(
        conn: &DaemonConnection,
        leading_scope: Option<String>,
        args: &[String],
    ) -> ShimOutcome {
        let parsed = match parse_sandbox_subcommand_args(leading_scope, args, false) {
            Ok(parsed) => parsed,
            Err(err) => return ShimOutcome::err(format!("{err:#}")),
        };
        if parsed.positionals.len() != 2 {
            return ShimOutcome::err("usage: vercel sandbox read <sandbox> <path>");
        }
        match read_remote_file(
            conn,
            &parsed.positionals[0],
            &parsed.positionals[1],
            parsed.scope.as_deref(),
        )
        .await
        {
            Ok(bytes) => ShimOutcome::ok(bytes.to_vec()),
            Err(outcome) => outcome,
        }
    }

    async fn handle_sandbox_write(
        conn: &DaemonConnection,
        leading_scope: Option<String>,
        args: &[String],
        stdin_override: Option<Bytes>,
    ) -> ShimOutcome {
        let parsed = match parse_sandbox_subcommand_args(leading_scope, args, true) {
            Ok(parsed) => parsed,
            Err(err) => return ShimOutcome::err(format!("{err:#}")),
        };
        if parsed.positionals.len() != 2 {
            return ShimOutcome::err(
                "usage: vercel sandbox write <sandbox> <path> [--mode <octal>]",
            );
        }
        let mode = match parsed.mode.as_deref() {
            None => 0o644,
            Some(raw) => match parse_octal_mode(raw) {
                Ok(mode) => mode,
                Err(err) => return ShimOutcome::err(format!("{err:#}")),
            },
        };
        let body = match read_body_from_stdin(stdin_override) {
            Ok(bytes) => bytes,
            Err(err) => return ShimOutcome::err(format!("{err:#}")),
        };
        match write_remote_file(
            conn,
            &parsed.positionals[0],
            &parsed.positionals[1],
            &body,
            mode,
            parsed.scope.as_deref(),
        )
        .await
        {
            Ok(()) => ShimOutcome::ok(Vec::new()),
            Err(outcome) => outcome,
        }
    }

    async fn handle_sandbox_copy(
        conn: &DaemonConnection,
        leading_scope: Option<String>,
        args: &[String],
    ) -> ShimOutcome {
        let parsed = match parse_sandbox_subcommand_args(leading_scope, args, false) {
            Ok(parsed) => parsed,
            Err(err) => return ShimOutcome::err(format!("{err:#}")),
        };
        if parsed.positionals.len() != 2 {
            return ShimOutcome::err(
                "usage: vercel sandbox copy <sandbox>:<path> <local> | <local> <sandbox>:<path>",
            );
        }
        let src = parsed.positionals[0].as_str();
        let dst = parsed.positionals[1].as_str();
        match (split_remote_spec(src), split_remote_spec(dst)) {
            (Some((sandbox, remote_path)), None) => {
                let bytes =
                    match read_remote_file(conn, sandbox, remote_path, parsed.scope.as_deref())
                        .await
                    {
                        Ok(bytes) => bytes,
                        Err(outcome) => return outcome,
                    };
                let target_path = resolve_copy_target_path(Path::new(dst), remote_path);
                if let Err(err) = write_local_copy_target(&target_path, &bytes) {
                    return ShimOutcome::err(format!(
                        "write local copy target {}: {err:#}",
                        target_path.display()
                    ));
                }
                ShimOutcome::ok(Vec::new())
            }
            (None, Some((sandbox, remote_path))) => {
                let local_path = Path::new(src);
                let (bytes, mode) = match read_bounded_file(local_path) {
                    Ok(read) => read,
                    Err(err) => return ShimOutcome::err(format!("{err:#}")),
                };
                match write_remote_file(
                    conn,
                    sandbox,
                    remote_path,
                    &bytes,
                    mode,
                    parsed.scope.as_deref(),
                )
                .await
                {
                    Ok(()) => ShimOutcome::ok(Vec::new()),
                    Err(outcome) => outcome,
                }
            }
            (Some(_), Some(_)) => {
                ShimOutcome::err("sandbox-to-sandbox copy is not supported by local shim")
            }
            (None, None) => {
                ShimOutcome::err("one of <src> or <dst> must specify <sandbox>:<absolute-path>")
            }
        }
    }

    fn split_remote_spec(spec: &str) -> Option<(&str, &str)> {
        let (sandbox, remote) = spec.split_once(':')?;
        if sandbox.is_empty()
            || sandbox.starts_with('/')
            || sandbox.starts_with('.')
            || !remote.starts_with('/')
        {
            return None;
        }
        Some((sandbox, remote))
    }

    fn resolve_copy_target_path(dst: &Path, remote_path: &str) -> PathBuf {
        if std::fs::symlink_metadata(dst).is_ok_and(|meta| meta.is_dir()) {
            if let Some(name) = Path::new(remote_path).file_name() {
                return dst.join(name);
            }
        }
        dst.to_path_buf()
    }

    fn parse_octal_mode(raw: &str) -> anyhow::Result<u32> {
        let trimmed = raw.trim();
        let digits = trimmed
            .strip_prefix("0o")
            .or_else(|| trimmed.strip_prefix("0O"))
            .unwrap_or(trimmed);
        if digits.is_empty() {
            bail!("invalid file mode {raw:?}");
        }
        let mode = u32::from_str_radix(digits, 8)
            .with_context(|| format!("invalid octal mode {raw:?}"))?;
        if mode > 0o7777 {
            bail!("file mode {raw:?} out of range (max 7777)");
        }
        Ok(mode)
    }

    fn build_single_file_tar_gz(
        remote_path: &str,
        contents: &[u8],
        mode: u32,
    ) -> anyhow::Result<Vec<u8>> {
        let rel = remote_path.trim_start_matches('/');
        if rel.is_empty()
            || rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            bail!("invalid remote file path {remote_path:?}");
        }
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(u64::try_from(contents.len()).context("file size exceeds u64 range")?);
        builder
            .append_data(&mut header, rel, contents)
            .with_context(|| format!("append tar entry {rel:?}"))?;
        let encoder = builder.into_inner().context("finalize tar archive")?;
        encoder.finish().context("finalize gzip stream")
    }

    fn read_body_from_stdin(stdin_override: Option<Bytes>) -> anyhow::Result<Bytes> {
        if let Some(bytes) = stdin_override {
            if bytes.len() > MAX_STDIN_BODY_BYTES {
                bail!("input body exceeds {MAX_STDIN_BODY_BYTES} bytes");
            }
            return Ok(bytes);
        }
        let mut buf = Vec::new();
        io::stdin()
            .take((MAX_STDIN_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .context("read request body from stdin")?;
        if buf.len() > MAX_STDIN_BODY_BYTES {
            bail!("stdin input exceeds {MAX_STDIN_BODY_BYTES} bytes");
        }
        Ok(Bytes::from(buf))
    }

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

    fn write_local_copy_target(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        use rustix::fs::{Mode, OFlags};

        let normalized = strip_trailing_path_separators(path);
        let (dir_fd, leaf) = open_parent_dir_no_symlinks(&normalized)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH;
        let file_res = match &dir_fd {
            Some(fd) => rustix::fs::openat(fd, &leaf, flags, mode),
            None => rustix::fs::openat(rustix::fs::CWD, &leaf, flags, mode),
        };
        let file_fd = match file_res {
            Ok(fd) => fd,
            Err(rustix::io::Errno::LOOP) => {
                bail!(
                    "refusing to follow symlink output path {}",
                    normalized.display()
                );
            }
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("open output path {}", normalized.display()));
            }
        };
        let mut file = std::fs::File::from(file_fd);
        if !file
            .metadata()
            .with_context(|| format!("stat output path {}", normalized.display()))?
            .is_file()
        {
            bail!(
                "output path {} must be a regular file",
                normalized.display()
            );
        }
        file.write_all(bytes)?;
        Ok(())
    }

    fn open_parent_dir_no_symlinks(
        normalized: &Path,
    ) -> anyhow::Result<(Option<rustix::fd::OwnedFd>, OsString)> {
        use rustix::fs::{Mode, OFlags};
        use std::path::Component;

        let components: Vec<Component<'_>> = normalized.components().collect();
        if components.is_empty() {
            bail!("file path cannot be empty");
        }

        let is_absolute = matches!(components.first(), Some(Component::RootDir));
        let mut dir_fd: Option<rustix::fd::OwnedFd> = if is_absolute {
            let root = rustix::fs::open(
                "/",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)
            .context("open filesystem root")?;
            Some(root)
        } else {
            None
        };

        let trail: Vec<&std::ffi::OsStr> = components
            .into_iter()
            .filter_map(|comp| match comp {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
                Component::ParentDir => Some(std::ffi::OsStr::new("..")),
                Component::Normal(name) => Some(name),
            })
            .collect();

        let Some((leaf, parents)) = trail.split_last() else {
            bail!("path {} must name a regular file", normalized.display());
        };

        for (depth, &segment) in parents.iter().enumerate() {
            dir_fd = Some(open_parent_dir_step(
                dir_fd.as_ref(),
                segment,
                is_absolute,
                depth,
                normalized,
            )?);
        }

        Ok((dir_fd, (*leaf).to_os_string()))
    }

    fn open_parent_dir_step(
        dir_fd: Option<&rustix::fd::OwnedFd>,
        segment: &std::ffi::OsStr,
        is_absolute: bool,
        depth: usize,
        full_path: &Path,
    ) -> anyhow::Result<rustix::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};

        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let step_res = match dir_fd {
            Some(fd) => rustix::fs::openat(fd, segment, flags, Mode::empty()),
            None => rustix::fs::openat(rustix::fs::CWD, segment, flags, Mode::empty()),
        };
        match step_res {
            Ok(next_fd) => Ok(next_fd),
            #[cfg(target_os = "macos")]
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
                if is_absolute
                    && depth == 0
                    && matches!(segment.to_str(), Some("tmp" | "var" | "etc")) =>
            {
                let root = dir_fd.expect("root fd opened for absolute path");
                let link_stat =
                    rustix::fs::statat(root, segment, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(std::io::Error::from)
                        .with_context(|| {
                            format!("stat root entry {}", segment.to_string_lossy())
                        })?;
                if link_stat.st_uid != 0
                    || rustix::fs::FileType::from_raw_mode(link_stat.st_mode)
                        != rustix::fs::FileType::Symlink
                {
                    bail!(
                        "refusing to follow symlink directory in input file {}",
                        full_path.display()
                    );
                }
                let private_fd = rustix::fs::openat(root, "private", flags, Mode::empty())
                    .map_err(std::io::Error::from)
                    .context("open /private")?;
                rustix::fs::openat(&private_fd, segment, flags, Mode::empty())
                    .map_err(std::io::Error::from)
                    .with_context(|| format!("open /private/{}", segment.to_string_lossy()))
            }
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                let _ = (is_absolute, depth);
                bail!(
                    "refusing to follow symlink directory in input file {}",
                    full_path.display()
                );
            }
            Err(err) => {
                let _ = (is_absolute, depth);
                Err(std::io::Error::from(err))
                    .with_context(|| format!("open input file {}", full_path.display()))
            }
        }
    }

    /// Open a regular file by walking every directory component with `openat(..., O_NOFOLLOW)` so
    /// neither leaf symlinks nor intermediate directory symlinks can redirect uploads to host
    /// files outside the intended path.
    fn open_regular_file_no_symlinks(path: &Path) -> anyhow::Result<std::fs::File> {
        use rustix::fs::{Mode, OFlags};

        let normalized = strip_trailing_path_separators(path);
        let (dir_fd, leaf) = open_parent_dir_no_symlinks(&normalized)?;
        let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file_res = match &dir_fd {
            Some(fd) => rustix::fs::openat(fd, &leaf, leaf_flags, Mode::empty()),
            None => rustix::fs::openat(rustix::fs::CWD, &leaf, leaf_flags, Mode::empty()),
        };
        let file_fd = match file_res {
            Ok(fd) => fd,
            Err(rustix::io::Errno::LOOP) => {
                bail!(
                    "refusing to follow symlink input file {}",
                    normalized.display()
                );
            }
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("open input file {}", normalized.display()));
            }
        };
        Ok(std::fs::File::from(file_fd))
    }

    fn read_bounded_file(path: &Path) -> anyhow::Result<(Bytes, u32)> {
        let normalized = strip_trailing_path_separators(path);
        let file = open_regular_file_no_symlinks(&normalized)?;
        let meta = file
            .metadata()
            .with_context(|| format!("stat input file {}", normalized.display()))?;
        if !meta.is_file() {
            bail!("input file {} must be a regular file", normalized.display());
        }
        let mode = meta.mode() & 0o777;
        let mut buf = Vec::new();
        file.take((MAX_STDIN_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .with_context(|| format!("read input file {}", normalized.display()))?;
        if buf.len() > MAX_STDIN_BODY_BYTES {
            bail!(
                "input file {} exceeds {MAX_STDIN_BODY_BYTES} bytes",
                normalized.display()
            );
        }
        Ok((Bytes::from(buf), mode))
    }

    fn format_http_error(resp: &DaemonHttpResponse) -> ShimOutcome {
        let code = resp.status.as_u16();
        if resp.status == StatusCode::UNAUTHORIZED {
            return ShimOutcome::err(format!(
                "local guest-sandbox daemon rejected authorization ({code})"
            ));
        }
        let raw_message = extract_error_message(&resp.body, resp.status);
        let sanitized = sanitize_expired(&raw_message);
        ShimOutcome::err(format!("{sanitized} ({code})"))
    }

    fn extract_error_message(body: &[u8], status: StatusCode) -> String {
        if let Ok(value) = serde_json::from_slice::<Value>(body) {
            if let Some(msg) = value
                .pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return msg.to_owned();
            }
        }
        let text = String::from_utf8_lossy(body).trim().to_owned();
        if !text.is_empty() {
            return text;
        }
        status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_owned()
    }

    /// Replace ASCII case-insensitive `"expired"` with `"lapsed"` so callers that classify any
    /// CLI stderr containing `"expired"` as a signed-out Vercel session do not misreport local
    /// daemon errors (such as `network_policy_lease_expired`).
    fn sanitize_expired(input: &str) -> String {
        const NEEDLE: &[u8] = b"expired";
        let bytes = input.as_bytes();
        if bytes.len() < NEEDLE.len() {
            return input.to_owned();
        }
        let mut out = String::with_capacity(input.len());
        let mut i = 0;
        while i < bytes.len() {
            if i + NEEDLE.len() <= bytes.len()
                && bytes[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE)
            {
                out.push_str("lapsed");
                i += NEEDLE.len();
            } else {
                let ch = input[i..].chars().next().expect("valid utf-8 boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use guest_sandbox_core::InMemorySandboxProvider;
        use guest_sandbox_daemon::DaemonState;
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::net::TcpListener;

        fn s(items: &[&str]) -> Vec<String> {
            items.iter().map(|v| (*v).to_owned()).collect()
        }

        async fn spawn_test_daemon(token: &str) -> (String, tokio::task::JoinHandle<()>) {
            let state = DaemonState::new(InMemorySandboxProvider::new());
            let app = guest_sandbox_daemon::router(state, token.to_owned());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), handle)
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn path_first_classification_never_falls_through_on_local_paths() {
            // Disabled env always passes through.
            assert_eq!(
                classify_command(&s(&["api", "/v2/sandboxes"]), false),
                RouteDecision::Passthrough
            );

            // Sandbox paths route locally across v2/v3/v4, including with leading global flags.
            assert!(matches!(
                classify_command(&s(&["api", "/v2/sandboxes", "-X", "GET"]), true),
                RouteDecision::LocalApi { .. }
            ));
            assert!(matches!(
                classify_command(&s(&["--scope", "team_1", "api", "/v4/sandboxes"]), true),
                RouteDecision::LocalApi {
                    leading_scope: Some(ref sc),
                    ..
                } if sc == "team_1"
            ));
            assert!(matches!(
                classify_command(
                    &s(&["api", "/v2/sandboxes/sbx_1", "-X", "DELETE", "--bogus-flag"]),
                    true
                ),
                RouteDecision::LocalApi { .. }
            ));

            // Drives are refused locally with 501, never forwarded to cloud.
            assert!(matches!(
                classify_command(&s(&["api", "/v2/sandboxes/drives"]), true),
                RouteDecision::LocalError(ref msg) if msg.contains("(501)")
            ));
            assert!(matches!(
                classify_command(&s(&["api", "/v3/sandboxes/drives/drv_123?foo=bar"]), true),
                RouteDecision::LocalError(ref msg) if msg.contains("(501)")
            ));

            // Control-plane API paths pass through.
            for path in [
                "/v9/projects/prj_1",
                "/v11/projects",
                "/v2/teams/team_1",
                "/v1/messageboard/threads",
                "/v13/deployments",
                "/v1/vercel-ci/runs",
            ] {
                assert_eq!(
                    classify_command(&s(&["api", path, "-X", "GET"]), true),
                    RouteDecision::Passthrough,
                    "expected passthrough for {path}"
                );
            }

            // Supported sandbox subcommands route locally; unsupported ones refuse locally.
            for sub in ["read", "write", "copy", "cp"] {
                assert!(matches!(
                    classify_command(&s(&["sandbox", sub, "sbx_1", "/tmp/a"]), true),
                    RouteDecision::LocalSandboxCmd { .. }
                ));
            }
            assert!(matches!(
                classify_command(&s(&["sandbox", "ssh", "sbx_1"]), true),
                RouteDecision::LocalError(_)
            ));

            // Non-sandbox top-level commands pass through.
            for cmd in ["whoami", "teams", "project", "--version"] {
                assert_eq!(
                    classify_command(&s(&[cmd]), true),
                    RouteDecision::Passthrough
                );
            }

            // Documented or unknown options before command/endpoint must never bypass local routing.
            assert!(matches!(
                classify_command(&s(&["--project", "prj_1", "api", "/v2/sandboxes"]), true),
                RouteDecision::LocalApi { .. }
            ));
            assert!(matches!(
                classify_command(
                    &s(&[
                        "--unknown-flag",
                        "api",
                        "/v2/sandboxes/sbx_1",
                        "-X",
                        "DELETE"
                    ]),
                    true
                ),
                RouteDecision::LocalError(_)
            ));
            assert!(matches!(
                classify_command(
                    &s(&["--unknown-flag", "sandbox", "read", "sbx_1", "/a"]),
                    true
                ),
                RouteDecision::LocalError(_)
            ));
            assert!(matches!(
                classify_command(&s(&["api", "--generate", "curl", "/v2/sandboxes"]), true),
                RouteDecision::LocalApi { .. }
            ));
            assert!(matches!(
                classify_command(
                    &s(&["api", "--spec-url", "https://example.com", "/v2/sandboxes"]),
                    true
                ),
                RouteDecision::LocalApi { .. }
            ));
            assert!(matches!(
                classify_command(&s(&["api", "//v2/sandboxes/sbx_1", "-X", "DELETE"]), true),
                RouteDecision::LocalApi { .. }
            ));
            assert!(matches!(
                classify_command(&s(&["api", "//v2/sandboxes/drives/d1", "-X", "GET"]), true),
                RouteDecision::LocalError(ref msg) if msg.contains("(501)")
            ));
            assert!(matches!(
                classify_command(
                    &s(&["sandbox", "--scope", "team_1", "read", "sbx_1", "/tmp/a"]),
                    true
                ),
                RouteDecision::LocalSandboxCmd { .. }
            ));
        }

        #[test]
        fn sanitize_expired_rewrites_case_insensitively() {
            assert_eq!(
                sanitize_expired("network_policy_lease_expired: Token EXPIRED"),
                "network_policy_lease_lapsed: Token lapsed"
            );
            assert_eq!(sanitize_expired("ok"), "ok");
        }

        #[test]
        fn append_team_id_preserves_existing_query_and_avoids_duplicates() {
            assert_eq!(
                append_team_id("/v2/sandboxes", Some("team_a b")),
                "/v2/sandboxes?teamId=team_a%20b"
            );
            assert_eq!(
                append_team_id("/v2/sandboxes?limit=10", Some("team_a")),
                "/v2/sandboxes?limit=10&teamId=team_a"
            );
            assert_eq!(
                append_team_id("/v2/sandboxes?teamId=existing", Some("team_a")),
                "/v2/sandboxes?teamId=existing"
            );
        }

        #[test]
        fn passthrough_scrubs_local_env_vars_and_guards_self_exec() {
            let dir = tempfile::tempdir().unwrap();
            let fake_vercel = dir.path().join("vercel");
            std::fs::write(
                &fake_vercel,
                "#!/bin/sh\nprintf 'URL=%s|TOK=%s|CFG=%s|CLI=%s|ARGS=%s\\n' \"$VERCEL_SANDBOX_API_URL\" \"$VERCEL_SANDBOX_API_TOKEN\" \"$GUEST_SANDBOX_RUNTIME_CONFIG\" \"$MAINTAINER_VERCEL_CLI\" \"$*\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_vercel, std::fs::Permissions::from_mode(0o755)).unwrap();

            let env = ShimEnv {
                api_url: Some("http://127.0.0.1:9999".to_owned()),
                api_token: Some("secret-tok".to_owned()),
                runtime_config: Some(dir.path().join("runtime.json")),
                real_vercel: Some(fake_vercel),
                path_env: None,
            };

            let mut cmd =
                build_passthrough_command(&s(&["whoami", "--non-interactive"]), &env).unwrap();
            let removed: Vec<&std::ffi::OsStr> = cmd
                .get_envs()
                .filter_map(|(k, v)| v.is_none().then_some(k))
                .collect();
            for key in [
                ENV_VERCEL_SANDBOX_API_URL,
                ENV_VERCEL_SANDBOX_API_TOKEN,
                ENV_GUEST_SANDBOX_RUNTIME_CONFIG,
                ENV_MAINTAINER_VERCEL_CLI,
            ] {
                assert!(
                    removed.contains(&std::ffi::OsStr::new(key)),
                    "expected passthrough command to scrub {key}"
                );
            }
            let output = cmd.output().unwrap();
            assert!(output.status.success());
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                stdout.trim(),
                "URL=|TOK=|CFG=|CLI=|ARGS=whoami --non-interactive"
            );

            // Self-exec guard refuses resolving current_exe.
            let current = std::env::current_exe().unwrap();
            let self_env = ShimEnv {
                real_vercel: Some(current),
                ..ShimEnv::default()
            };
            assert!(build_passthrough_command(&s(&["whoami"]), &self_env).is_err());
        }

        #[tokio::test]
        #[allow(clippy::too_many_lines)]
        async fn local_api_wire_framing_errors_and_ndjson_roundtrip() {
            let token = "test-shim-token";
            let (endpoint, handle) = spawn_test_daemon(token).await;
            let env = ShimEnv {
                api_url: Some(endpoint.clone()),
                api_token: Some(token.to_owned()),
                ..ShimEnv::default()
            };

            // 1. Create sandbox via POST /v2/sandboxes -i --raw --input - --scope --token(ignored)
            let create_args = s(&[
                "api",
                "/v2/sandboxes",
                "-X",
                "POST",
                "-i",
                "--raw",
                "--scope",
                "team_test",
                "--token",
                "wrong-cloud-token-ignored",
                "--input",
                "-",
                "-H",
                "Authorization: Bearer evil-override-stripped",
                "-H",
                "Content-Type: application/json",
                "--non-interactive",
                "--no-color",
            ]);
            let decision = classify_command(&create_args, true);
            let created = execute_local_decision(
                decision,
                &env,
                Some(Bytes::from_static(br#"{"name":"shim-demo"}"#)),
            )
            .await;
            assert_eq!(created.exit_code, 0, "stderr: {}", created.stderr);
            assert!(created.stderr.is_empty());
            let out_text = String::from_utf8(created.stdout).unwrap();
            assert!(
                out_text.starts_with("HTTP 201 Created\n"),
                "got: {out_text}"
            );
            let (_, json_body) = out_text.split_once("\n\n").unwrap();
            let parsed: Value = serde_json::from_str(json_body).unwrap();
            let session_id = parsed["session"]["id"].as_str().unwrap().to_owned();
            let sandbox_name = parsed["sandbox"]["name"].as_str().unwrap().to_owned();
            assert_eq!(sandbox_name, "shim-demo");

            // 2. Run command via NDJSON endpoint with wait=true and verify raw NDJSON body passes verbatim.
            let cmd_path = format!("/v2/sandboxes/sessions/{session_id}/cmd");
            let cmd_args = s(&[
                "api", &cmd_path, "-X", "POST", "-i", "--raw", "--input", "-",
            ]);
            let cmd_out = execute_local_decision(
                classify_command(&cmd_args, true),
                &env,
                Some(Bytes::from_static(
                    br#"{"command":"echo","args":["hello-shim"],"wait":true}"#,
                )),
            )
            .await;
            assert_eq!(cmd_out.exit_code, 0, "stderr: {}", cmd_out.stderr);
            let cmd_text = String::from_utf8(cmd_out.stdout).unwrap();
            assert!(cmd_text.starts_with("HTTP 200 OK\n"));
            let (_, ndjson) = cmd_text.split_once("\n\n").unwrap();
            let lines: Vec<Value> = ndjson
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert!(lines.len() >= 2, "expected NDJSON lines, got: {ndjson}");

            // 3. Non-2xx returns exit 1, empty stdout, and Error: ... (404) on stderr.
            let missing_args = s(&[
                "api",
                "/v2/sandboxes/does-not-exist",
                "-X",
                "GET",
                "-i",
                "--raw",
            ]);
            let missing =
                execute_local_decision(classify_command(&missing_args, true), &env, None).await;
            assert_eq!(missing.exit_code, 1);
            assert!(missing.stdout.is_empty());
            assert!(
                missing.stderr.starts_with("Error: ") && missing.stderr.trim().ends_with("(404)"),
                "unexpected stderr: {}",
                missing.stderr
            );

            // 4. Unknown flag on local path fails closed locally (never falls through).
            let bad_flag_args = s(&[
                "api",
                "/v2/sandboxes/shim-demo",
                "-X",
                "DELETE",
                "--unknown-flag",
            ]);
            let bad_flag =
                execute_local_decision(classify_command(&bad_flag_args, true), &env, None).await;
            assert_eq!(bad_flag.exit_code, 1);
            assert!(bad_flag.stderr.contains("unsupported vercel api flag"));

            // 5. Drives endpoint refuses with (501).
            let drives_args = s(&["api", "/v2/sandboxes/drives", "-X", "GET"]);
            let drives =
                execute_local_decision(classify_command(&drives_args, true), &env, None).await;
            assert_eq!(drives.exit_code, 1);
            assert!(drives.stderr.trim().ends_with("(501)"));

            // 6. Unauthorized token returns (401) without triggering cloud vercel login pattern.
            let bad_tok_env = ShimEnv {
                api_url: Some(endpoint.clone()),
                api_token: Some("wrong-token".to_owned()),
                ..ShimEnv::default()
            };
            let unauth = execute_local_decision(
                classify_command(&s(&["api", "/v2/sandboxes", "-X", "GET"]), true),
                &bad_tok_env,
                None,
            )
            .await;
            assert_eq!(unauth.exit_code, 1);
            assert!(unauth.stderr.trim().ends_with("(401)"));
            assert!(!unauth.stderr.to_ascii_lowercase().contains("expired"));
            assert!(!unauth.stderr.to_ascii_lowercase().contains("vercel login"));

            // 7. DELETE with --dangerously-skip-permissions works locally.
            let del_args = s(&[
                "api",
                "/v2/sandboxes/shim-demo",
                "-X",
                "DELETE",
                "-i",
                "--raw",
                "--dangerously-skip-permissions",
            ]);
            let deleted =
                execute_local_decision(classify_command(&del_args, true), &env, None).await;
            assert_eq!(deleted.exit_code, 0, "stderr: {}", deleted.stderr);

            handle.abort();
        }

        #[tokio::test]
        #[allow(clippy::too_many_lines)]
        async fn sandbox_write_read_and_copy_roundtrip_binary_data() {
            let token = "fs-shim-token";
            let (endpoint, handle) = spawn_test_daemon(token).await;
            let env = ShimEnv {
                api_url: Some(endpoint),
                api_token: Some(token.to_owned()),
                ..ShimEnv::default()
            };

            // Create a named sandbox first.
            let created = execute_local_decision(
                classify_command(
                    &s(&["api", "/v2/sandboxes", "-X", "POST", "--input", "-"]),
                    true,
                ),
                &env,
                Some(Bytes::from_static(br#"{"name":"fs-demo"}"#)),
            )
            .await;
            assert_eq!(created.exit_code, 0, "stderr: {}", created.stderr);

            // Binary payload (includes NUL and non-UTF8 bytes).
            let payload: Vec<u8> = vec![0x00, 0x01, 0xfe, 0xff, b'h', b'i', b'\n', 0x7f];

            // `vercel sandbox write fs-demo /tmp/bin.dat --mode 755 --scope team_1 --project prj_1`
            let write_args = s(&[
                "sandbox",
                "write",
                "fs-demo",
                "/tmp/bin.dat",
                "--mode",
                "755",
                "--scope",
                "team_1",
                "--project",
                "prj_1",
            ]);
            let written = execute_local_decision(
                classify_command(&write_args, true),
                &env,
                Some(Bytes::from(payload.clone())),
            )
            .await;
            assert_eq!(written.exit_code, 0, "stderr: {}", written.stderr);

            // `vercel sandbox read fs-demo /tmp/bin.dat --scope team_1 --project prj_1`
            let read_args = s(&[
                "sandbox",
                "read",
                "fs-demo",
                "/tmp/bin.dat",
                "--scope",
                "team_1",
                "--project",
                "prj_1",
            ]);
            let read_out =
                execute_local_decision(classify_command(&read_args, true), &env, None).await;
            assert_eq!(read_out.exit_code, 0, "stderr: {}", read_out.stderr);
            assert_eq!(read_out.stdout, payload);

            // `vercel sandbox copy fs-demo:/tmp/bin.dat <local>`
            let tmp = tempfile::tempdir().unwrap();
            let downloaded = tmp.path().join("downloaded.bin");
            let copy_down_args = s(&[
                "sandbox",
                "copy",
                "fs-demo:/tmp/bin.dat",
                downloaded.to_str().unwrap(),
                "--scope",
                "team_1",
                "--project",
                "prj_1",
            ]);
            let copied_down =
                execute_local_decision(classify_command(&copy_down_args, true), &env, None).await;
            assert_eq!(copied_down.exit_code, 0, "stderr: {}", copied_down.stderr);
            assert_eq!(std::fs::read(&downloaded).unwrap(), payload);

            // Reverse `vercel sandbox copy <local> fs-demo:/tmp/roundtrip.bin`
            let upload_src = tmp.path().join("upload.bin");
            let payload2 = b"reverse-copy-bytes\x00\xff";
            std::fs::write(&upload_src, payload2).unwrap();
            let copy_up_args = s(&[
                "sandbox",
                "copy",
                upload_src.to_str().unwrap(),
                "fs-demo:/tmp/roundtrip.bin",
            ]);
            let copied_up =
                execute_local_decision(classify_command(&copy_up_args, true), &env, None).await;
            assert_eq!(copied_up.exit_code, 0, "stderr: {}", copied_up.stderr);

            let verify = execute_local_decision(
                classify_command(
                    &s(&["sandbox", "read", "fs-demo", "/tmp/roundtrip.bin"]),
                    true,
                ),
                &env,
                None,
            )
            .await;
            assert_eq!(verify.exit_code, 0, "stderr: {}", verify.stderr);
            assert_eq!(verify.stdout, payload2);

            // Symlink uploads must be rejected (O_NOFOLLOW) so untrusted workspace symlinks cannot
            // exfiltrate host files into the sandbox.
            let secret_host_file = tmp.path().join("host-secret.txt");
            std::fs::write(&secret_host_file, b"host-only-secret").unwrap();
            let evil_link = tmp.path().join("workspace-link.txt");
            std::os::unix::fs::symlink(&secret_host_file, &evil_link).unwrap();
            let symlink_copy_args = s(&[
                "sandbox",
                "copy",
                evil_link.to_str().unwrap(),
                "fs-demo:/tmp/exfil.txt",
            ]);
            let symlink_copy =
                execute_local_decision(classify_command(&symlink_copy_args, true), &env, None)
                    .await;
            assert_eq!(symlink_copy.exit_code, 1);
            assert!(
                symlink_copy.stderr.contains("refusing to follow symlink"),
                "expected symlink rejection, got: {}",
                symlink_copy.stderr
            );

            // Nested directory symlinks must also be rejected (openat component traversal).
            let secret_dir = tmp.path().join("host-secret-dir");
            std::fs::create_dir(&secret_dir).unwrap();
            std::fs::write(secret_dir.join("nested.txt"), b"nested-host-secret").unwrap();
            let dir_link = tmp.path().join("workspace-dir-link");
            std::os::unix::fs::symlink(&secret_dir, &dir_link).unwrap();
            let nested_target = dir_link.join("nested.txt");
            let nested_copy_args = s(&[
                "sandbox",
                "copy",
                nested_target.to_str().unwrap(),
                "fs-demo:/tmp/nested-exfil.txt",
            ]);
            let nested_copy =
                execute_local_decision(classify_command(&nested_copy_args, true), &env, None).await;
            assert_eq!(nested_copy.exit_code, 1);
            assert!(
                nested_copy
                    .stderr
                    .contains("refusing to follow symlink directory"),
                "expected directory symlink rejection, got: {}",
                nested_copy.stderr
            );

            // Download destinations through a parent directory symlink must also be rejected so
            // sandbox copy cannot overwrite host files outside the intended destination.
            let download_via_link = dir_link.join("nested.txt");
            let copy_down_link_args = s(&[
                "sandbox",
                "copy",
                "fs-demo:/tmp/bin.dat",
                download_via_link.to_str().unwrap(),
            ]);
            let copy_down_link =
                execute_local_decision(classify_command(&copy_down_link_args, true), &env, None)
                    .await;
            assert_eq!(copy_down_link.exit_code, 1);
            assert!(
                copy_down_link
                    .stderr
                    .contains("refusing to follow symlink directory"),
                "expected download parent-dir symlink rejection, got: {}",
                copy_down_link.stderr
            );
            assert_eq!(
                std::fs::read(secret_dir.join("nested.txt")).unwrap(),
                b"nested-host-secret",
                "host file inside symlink target must remain untouched"
            );

            handle.abort();
        }

        #[tokio::test]
        async fn daemon_down_and_stale_runtime_config_errors_have_no_http_status_suffix() {
            // 1. Daemon-down: bind and immediately drop a port so connect fails cleanly.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed_addr = listener.local_addr().unwrap();
            drop(listener);

            let down_env = ShimEnv {
                api_url: Some(format!("http://{closed_addr}")),
                api_token: Some("tok".to_owned()),
                ..ShimEnv::default()
            };
            let down = execute_local_decision(
                classify_command(&s(&["api", "/v2/sandboxes", "-X", "GET"]), true),
                &down_env,
                None,
            )
            .await;
            assert_eq!(down.exit_code, 1);
            assert!(down.stdout.is_empty());
            // Must NOT end with `(<3 digits>)` so caller GET retry logic recognizes a transport failure.
            let trimmed = down.stderr.trim();
            let has_http_status_suffix = trimmed
                .strip_suffix(')')
                .and_then(|rest| rest.rsplit_once('('))
                .is_some_and(|(_, inner)| {
                    inner.len() == 3 && inner.bytes().all(|b| b.is_ascii_digit())
                });
            assert!(
                !has_http_status_suffix,
                "transport error should not carry HTTP status suffix: {}",
                down.stderr
            );

            // 2. Stale GUEST_SANDBOX_RUNTIME_CONFIG mismatch fails clearly.
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("runtime.json");
            std::fs::write(
                &cfg_path,
                br#"{"endpoint":"http://127.0.0.1:55555","token":"fresh-tok"}"#,
            )
            .unwrap();
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            let stale_env = ShimEnv {
                api_url: Some("http://127.0.0.1:44444".to_owned()),
                api_token: Some("old-tok".to_owned()),
                runtime_config: Some(cfg_path),
                ..ShimEnv::default()
            };
            let stale = execute_local_decision(
                classify_command(&s(&["api", "/v2/sandboxes", "-X", "GET"]), true),
                &stale_env,
                None,
            )
            .await;
            assert_eq!(stale.exit_code, 1);
            assert!(
                stale.stderr.contains("restarted on a new port"),
                "unexpected stderr: {}",
                stale.stderr
            );
        }
    }
}
