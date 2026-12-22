#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Standalone CLI binary for the Sandbox Credential Binding (SCB v0.1)
//! `HTTP CONNECT` and plaintext-refusal proxy.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const MAX_GRANTS_FILE_BYTES: u64 = 10 * 1024 * 1024;

use clap::{Args, Parser, Subcommand};
use guest_sandbox_scb::{
    parse_authoring_grants_with_options, render_guest_artifacts, AdmissionOptions, CertAuthority,
    ConnectServer, DialPolicy, EnvSecretSource, GrantRefreshManager, GrantStore, GrantSummary,
    OnePasswordSecretSource, PolicyAwareDialer, ScbProxy, SecretResolverRegistry,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use serde_json::Value;
use tokio::net::TcpListener;
use zeroize::{Zeroize as _, Zeroizing};

const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

#[derive(Debug, Parser)]
#[command(name = "guest-sandbox-scb")]
#[command(about = "Standalone Sandbox Credential Binding (SCB v0.1) HTTP CONNECT proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start an HTTP/1.1 CONNECT + plaintext-refusal SCB proxy server.
    Serve(ServeArgs),
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct ServeArgs {
    /// TCP socket address to bind (for example `127.0.0.1:0` or `127.0.0.1:8080`).
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: String,

    /// Path to JSON file containing an array (or single object) of SCB v0.1 grants
    /// (supports both resolved proxy grants and `env://` / `op://` Authoring Grants).
    #[arg(long, value_name = "PATH")]
    grants: PathBuf,

    /// Destination path to write the ephemeral proxy CA public certificate PEM.
    #[arg(long, value_name = "PATH")]
    ca_out: PathBuf,

    /// Allow upstream dials to loopback addresses (`127.0.0.0/8`, `::1`).
    #[arg(long)]
    allow_loopback: bool,

    /// Allow binding `--listen` on non-loopback network interfaces.
    #[arg(long)]
    allow_non_loopback: bool,

    /// Intercept all `CONNECT` tunnels even for hosts/ports without an active grant.
    #[arg(long)]
    inspect_all: bool,

    /// Allow grants with `"expires_at": null` (non-expiring grants; rejected by default per SCB §4.1).
    #[arg(long)]
    allow_non_expiring: bool,

    /// Additional PEM CA bundle file(s) trusted when dialing upstream TLS servers.
    #[arg(long = "upstream-ca", value_name = "PATH")]
    upstream_cas: Vec<PathBuf>,
}

#[derive(Debug, Serialize)]
struct StartupDiagnostics {
    listen_addr: String,
    ca_pem_path: String,
    grant_summaries: Vec<GrantSummary>,
    env: BTreeMap<String, String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => match run_serve(args).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                let _ = writeln!(io::stderr(), "error: {msg}");
                ExitCode::FAILURE
            }
        },
    }
}

async fn run_serve(args: ServeArgs) -> Result<(), String> {
    let resolved_addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&args.listen)
        .await
        .map_err(|err| format!("failed to resolve listen address '{}': {err}", args.listen))?
        .collect();
    if resolved_addrs.is_empty() {
        return Err(format!(
            "listen address '{}' resolved to nothing",
            args.listen
        ));
    }
    if !args.allow_non_loopback && resolved_addrs.iter().any(|addr| !addr.ip().is_loopback()) {
        return Err(format!(
            "refusing to bind non-loopback listen address '{}' without --allow-non-loopback",
            args.listen
        ));
    }

    let admission_options = AdmissionOptions {
        allow_non_expiring: args.allow_non_expiring,
    };
    let authoring_grants = load_and_parse_authoring_grants(&args.grants, admission_options)?;

    let ca = Arc::new(CertAuthority::generate().map_err(|err| err.to_string())?);
    write_public_ca_pem(&args.ca_out, ca.ca_cert_pem())?;

    let roots = load_upstream_roots(&args.upstream_cas)?;
    let mut dial_policy = DialPolicy::allow_all_public();
    dial_policy.allow_loopback = args.allow_loopback;
    let dialer = Arc::new(
        PolicyAwareDialer::new(dial_policy.clone(), roots).map_err(|err| err.to_string())?,
    );

    let mut registry = SecretResolverRegistry::new();
    registry.register(Arc::new(EnvSecretSource::new()));
    registry.register(Arc::new(OnePasswordSecretSource::new()));

    let store = GrantStore::new().with_admission_options(admission_options);
    let proxy = ScbProxy::new(store.clone(), ca, dialer);
    let refresh_manager = GrantRefreshManager::new(proxy.clone(), Arc::new(registry));
    let merged_env = {
        let resolved_grants = refresh_manager
            .set_grants(authoring_grants)
            .await
            .map_err(|err| store.redact_secrets(&err.to_string()))?;
        render_merged_env(resolved_grants)?
    };

    let listener = TcpListener::bind(resolved_addrs.as_slice())
        .await
        .map_err(|err| format!("failed to bind '{}': {err}", args.listen))?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| format!("failed to query bound listen address: {err}"))?;

    let diagnostics = StartupDiagnostics {
        listen_addr: local_addr.to_string(),
        ca_pem_path: args.ca_out.display().to_string(),
        grant_summaries: store.summaries(),
        env: merged_env,
    };
    let line = serde_json::to_string(&diagnostics)
        .map_err(|err| format!("failed to serialize startup diagnostics: {err}"))?;
    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{line}")
            .and_then(|()| stdout.flush())
            .map_err(|err| format!("failed to write startup diagnostics to stdout: {err}"))?;
    }

    let server = ConnectServer::new(proxy, dial_policy).with_inspect_all(args.inspect_all);
    let serve_res = server
        .serve_until(listener, shutdown_signal())
        .await
        .map_err(|err| store.redact_secrets(&err.to_string()));
    refresh_manager.shutdown().await;
    serve_res
}

fn load_and_parse_authoring_grants(
    path: &Path,
    options: AdmissionOptions,
) -> Result<Vec<guest_sandbox_scb::AuthoringGrant>, String> {
    let mut raw_grants = load_grants_json(path)?;
    let parsed =
        parse_authoring_grants_with_options(&raw_grants, options).map_err(|err| err.to_string());
    for val in &mut raw_grants {
        scrub_json_value(val);
    }
    drop(raw_grants);
    parsed
}

fn scrub_json_value(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items {
                scrub_json_value(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                scrub_json_value(v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn render_merged_env(
    resolved_grants: Vec<guest_sandbox_scb::ResolvedGrant>,
) -> Result<BTreeMap<String, String>, String> {
    let mut merged_env = BTreeMap::new();
    for grant in resolved_grants {
        let rendered = render_guest_artifacts(&grant).map_err(|err| err.to_string())?;
        for (k, v) in rendered.env {
            if let Some(prev) = merged_env.insert(k.clone(), v.clone()) {
                if prev != v {
                    return Err(format!("conflicting rendered placeholder env var '{k}'"));
                }
            }
        }
    }
    Ok(merged_env)
}

fn load_grants_json(path: &Path) -> Result<Vec<Value>, String> {
    #[cfg(windows)]
    let file = guest_sandbox_win32::open_regular_file_nofollow(path)
        .map_err(|err| format!("failed to open grants file '{}': {err}", path.display()))?;
    #[cfg(not(windows))]
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(path)
            .map_err(|err| format!("failed to open grants file '{}': {err}", path.display()))?
    };
    let meta = file
        .metadata()
        .map_err(|err| format!("failed to stat grants file '{}': {err}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "grants path '{}' is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_GRANTS_FILE_BYTES {
        return Err(format!(
            "grants file '{}' exceeds {MAX_GRANTS_FILE_BYTES} byte limit",
            path.display()
        ));
    }

    let mut raw_buf = Zeroizing::new(String::new());
    file.take(MAX_GRANTS_FILE_BYTES + 1)
        .read_to_string(&mut raw_buf)
        .map_err(|err| format!("failed to read grants file '{}': {err}", path.display()))?;
    if raw_buf.len() as u64 > MAX_GRANTS_FILE_BYTES {
        return Err(format!(
            "grants file '{}' exceeds {MAX_GRANTS_FILE_BYTES} byte limit",
            path.display()
        ));
    }

    // Avoid printing serde_json parse error details because they can reference file offsets
    // adjacent to secret material.
    let parsed: Value = serde_json::from_str(&raw_buf)
        .map_err(|_| format!("invalid JSON in grants file '{}'", path.display()))?;
    match parsed {
        Value::Array(items) => Ok(items),
        obj @ Value::Object(_) => Ok(vec![obj]),
        _ => Err(format!(
            "grants file '{}' must contain a JSON array or object",
            path.display()
        )),
    }
}

fn write_public_ca_pem(path: &Path, ca_pem: &str) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p).map_err(|err| {
                format!("failed to create parent directory '{}': {err}", p.display())
            })?;
            p
        }
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing to overwrite non-regular or symlink CA output path '{}'",
                path.display()
            ));
        }
    }

    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ca.pem");
    let pid = std::process::id();
    for attempt in 0u32..32 {
        let tmp_path = parent.join(format!(".{base}.tmp.{pid}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o644);
        }
        match opts.open(&tmp_path) {
            Ok(mut f) => {
                let write_res = f.write_all(ca_pem.as_bytes()).and_then(|()| f.sync_all());
                drop(f);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!(
                        "failed to write CA certificate '{}': {err}",
                        path.display()
                    ));
                }
                #[cfg(windows)]
                let rename_res = guest_sandbox_win32::rename_with_retry(&tmp_path, path);
                #[cfg(not(windows))]
                let rename_res = fs::rename(&tmp_path, path);
                if let Err(err) = rename_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!(
                        "failed to rename CA certificate '{}': {err}",
                        path.display()
                    ));
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "failed to create temp CA file '{}': {err}",
                    tmp_path.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted temporary file names while writing CA certificate '{}'",
        path.display()
    ))
}

fn load_upstream_roots(extra_paths: &[PathBuf]) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();

    for path in extra_paths {
        let added = append_pem_bundle(&mut roots, path)?;
        if added == 0 {
            return Err(format!(
                "upstream CA file '{}' contained no valid certificates",
                path.display()
            ));
        }
    }

    for sys_path in SYSTEM_CA_BUNDLE_PATHS {
        let candidate = Path::new(sys_path);
        if candidate.is_file() {
            let _ = append_pem_bundle(&mut roots, candidate);
        }
    }

    Ok(roots)
}

fn append_pem_bundle(roots: &mut rustls::RootCertStore, path: &Path) -> Result<usize, String> {
    let bytes = fs::read(path).map_err(|err| {
        format!(
            "failed to read upstream CA bundle '{}': {err}",
            path.display()
        )
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .filter_map(Result::ok)
        .collect();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    Ok(added)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
