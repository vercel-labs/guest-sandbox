//! `guest-sandbox grants` CLI subcommands (`set`, `list`, `revoke`).

use anyhow::{bail, Context};
use bytes::Bytes;
use clap::{Args, Subcommand};
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::Value;
use std::{
    fmt,
    io::Read as _,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::TcpStream;
use zeroize::{Zeroize as _, Zeroizing};

const MAX_GRANTS_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RUNTIME_CONFIG_BYTES: usize = 64 * 1024;
const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_REQUEST_TIMEOUT: Duration = Duration::from_mins(1);

#[derive(Args)]
pub(crate) struct GrantsArgs {
    /// Daemon HTTP endpoint URL (e.g. `http://127.0.0.1:12345`).
    #[arg(long, env = "GUEST_SANDBOX_ENDPOINT", global = true)]
    pub(crate) endpoint: Option<String>,
    /// Daemon bearer token.
    #[arg(long, env = "GUEST_SANDBOX_TOKEN", global = true)]
    pub(crate) token: Option<String>,
    /// Path to daemon `runtime.json` supplying `endpoint` and `token`.
    #[arg(long, env = "GUEST_SANDBOX_RUNTIME_CONFIG", global = true)]
    pub(crate) runtime_config: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: GrantsCommand,
}

impl fmt::Debug for GrantsArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantsArgs")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("runtime_config", &self.runtime_config)
            .field("command", &self.command)
            .finish()
    }
}

#[derive(Subcommand)]
pub(crate) enum GrantsCommand {
    /// Install or replace active authoring grants (`env://`, `op://`, or inline) for a sandbox.
    Set {
        /// Sandbox ID or name.
        sandbox_id: String,
        /// Path to authoring grants JSON array file (`-` for stdin).
        #[arg(long, value_name = "PATH", conflicts_with = "grants")]
        file: Option<PathBuf>,
        /// Inline authoring grants JSON array string.
        #[arg(long, value_name = "JSON")]
        grants: Option<String>,
    },
    /// List active secret-free grant summaries for a sandbox.
    List {
        /// Sandbox ID or name.
        sandbox_id: String,
    },
    /// Revoke an active grant immediately and retain its tombstone.
    Revoke {
        /// Sandbox ID or name.
        sandbox_id: String,
        /// Grant ID to revoke.
        grant_id: String,
    },
}

impl fmt::Debug for GrantsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set {
                sandbox_id,
                file,
                grants,
            } => f
                .debug_struct("Set")
                .field("sandbox_id", sandbox_id)
                .field("file", file)
                .field("grants", &grants.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::List { sandbox_id } => f
                .debug_struct("List")
                .field("sandbox_id", sandbox_id)
                .finish(),
            Self::Revoke {
                sandbox_id,
                grant_id,
            } => f
                .debug_struct("Revoke")
                .field("sandbox_id", sandbox_id)
                .field("grant_id", grant_id)
                .finish(),
        }
    }
}

#[derive(Deserialize)]
struct RuntimeConfigFile {
    endpoint: Option<String>,
    token: Option<String>,
}

impl Drop for RuntimeConfigFile {
    fn drop(&mut self) {
        if let Some(token) = self.token.as_mut() {
            token.zeroize();
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct DaemonConnection {
    pub(crate) authority: String,
    pub(crate) base_path: String,
    pub(crate) token: Option<Zeroizing<String>>,
}

impl fmt::Debug for DaemonConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConnection")
            .field("authority", &self.authority)
            .field("base_path", &self.base_path)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub(crate) async fn run(args: GrantsArgs) -> anyhow::Result<()> {
    let conn = resolve_connection(
        args.endpoint.as_deref(),
        args.token.as_deref(),
        args.runtime_config.as_deref(),
    )?;
    let response = execute_grants_command(&conn, &args.command).await?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

pub(crate) async fn execute_grants_command(
    conn: &DaemonConnection,
    command: &GrantsCommand,
) -> anyhow::Result<Value> {
    match command {
        GrantsCommand::Set {
            sandbox_id,
            file,
            grants,
        } => {
            validate_path_segment(sandbox_id, "sandbox_id")?;
            let raw = load_grants_json_bytes(file.as_deref(), grants.as_deref())?;
            let parsed: Value = serde_json::from_slice(&raw)
                .context("parse authoring grants JSON (expected a JSON array)")?;
            if !parsed.is_array() {
                bail!("grants payload must be a JSON array");
            }
            let path = format!("/v1/local/sandboxes/{sandbox_id}/grants");
            daemon_request(conn, Method::PUT, &path, Some(Bytes::from(raw.to_vec()))).await
        }
        GrantsCommand::List { sandbox_id } => {
            validate_path_segment(sandbox_id, "sandbox_id")?;
            let path = format!("/v1/local/sandboxes/{sandbox_id}/grants");
            daemon_request(conn, Method::GET, &path, None).await
        }
        GrantsCommand::Revoke {
            sandbox_id,
            grant_id,
        } => {
            validate_path_segment(sandbox_id, "sandbox_id")?;
            validate_path_segment(grant_id, "grant_id")?;
            let path = format!("/v1/local/sandboxes/{sandbox_id}/grants/{grant_id}");
            daemon_request(conn, Method::DELETE, &path, None).await
        }
    }
}

pub(crate) fn resolve_connection(
    endpoint: Option<&str>,
    token: Option<&str>,
    runtime_config: Option<&Path>,
) -> anyhow::Result<DaemonConnection> {
    let mut from_file = match runtime_config {
        Some(path) => {
            let bytes = read_runtime_config_secure(path)?;
            let cfg: RuntimeConfigFile = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse daemon runtime config {}", path.display()))?;
            Some(cfg)
        }
        None => None,
    };

    let endpoint = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            from_file
                .as_ref()
                .and_then(|cfg| cfg.endpoint.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .context(
            "daemon endpoint is required: pass --endpoint, --runtime-config, or set GUEST_SANDBOX_ENDPOINT",
        )?;

    let token = token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()))
        .or_else(|| {
            from_file
                .as_mut()
                .and_then(|cfg| cfg.token.take())
                .map(|mut t| {
                    let trimmed = Zeroizing::new(t.trim().to_owned());
                    t.zeroize();
                    trimmed
                })
                .filter(|s| !s.is_empty())
        });

    let (authority, base_path) = parse_http_endpoint(&endpoint)?;
    Ok(DaemonConnection {
        authority,
        base_path,
        token,
    })
}

fn read_runtime_config_secure(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open daemon runtime config {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("stat daemon runtime config {}", path.display()))?;
        if !meta.is_file() {
            bail!(
                "daemon runtime config {} must be a regular file",
                path.display()
            );
        }
        if (meta.mode() & 0o077) != 0 {
            bail!(
                "daemon runtime config {} has overly permissive mode {:o} (group/world access disallowed)",
                path.display(),
                meta.mode() & 0o777
            );
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        if meta.uid() != expected_uid {
            bail!(
                "daemon runtime config {} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                expected_uid
            );
        }
        file
    };
    #[cfg(windows)]
    let file = guest_sandbox_win32::open_file_verified_owner_only(path)
        .with_context(|| format!("open daemon runtime config {}", path.display()))?;
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path)
        .with_context(|| format!("open daemon runtime config {}", path.display()))?;

    let mut bytes = Zeroizing::new(Vec::new());
    file.take((MAX_RUNTIME_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read daemon runtime config {}", path.display()))?;
    if bytes.len() > MAX_RUNTIME_CONFIG_BYTES {
        bail!(
            "daemon runtime config {} exceeds {MAX_RUNTIME_CONFIG_BYTES} bytes",
            path.display()
        );
    }
    Ok(bytes)
}

fn validate_loopback_authority(authority: &str) -> anyhow::Result<()> {
    let parsed: http::uri::Authority = authority
        .parse()
        .with_context(|| format!("invalid daemon authority {authority:?}"))?;
    let host = parsed.host();
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let is_loopback = unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        bail!("daemon endpoint host must be loopback (got {host:?})");
    }
    Ok(())
}

fn parse_http_endpoint(raw: &str) -> anyhow::Result<(String, String)> {
    let Some(rest) = raw.strip_prefix("http://") else {
        bail!("daemon endpoint must use http:// (got {raw:?})");
    };
    if rest.is_empty() || rest.contains('@') || rest.contains(['?', '#']) {
        bail!("malformed daemon endpoint {raw:?}");
    }
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => {
            let (auth, path) = rest.split_at(idx);
            (auth.to_owned(), path.trim_end_matches('/').to_owned())
        }
        None => (rest.to_owned(), String::new()),
    };
    if authority.is_empty() {
        bail!("daemon endpoint missing host: {raw:?}");
    }
    validate_loopback_authority(&authority)?;
    Ok((authority, base_path))
}

fn validate_path_segment(value: &str, label: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        bail!("invalid {label}: {value:?}");
    }
    Ok(())
}

fn load_grants_json_bytes(
    file: Option<&Path>,
    inline_json: Option<&str>,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    if let Some(json) = inline_json {
        return Ok(Zeroizing::new(json.as_bytes().to_vec()));
    }
    let Some(path) = file else {
        bail!("either --file <PATH> or --grants <JSON> is required");
    };
    if path == Path::new("-") {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .take((MAX_GRANTS_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .context("read grants JSON from stdin")?;
        if buf.len() > MAX_GRANTS_INPUT_BYTES {
            bail!("grants JSON input exceeds {MAX_GRANTS_INPUT_BYTES} bytes");
        }
        return Ok(buf);
    }
    let file = std::fs::File::open(path)
        .with_context(|| format!("open grants file {}", path.display()))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take((MAX_GRANTS_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read grants file {}", path.display()))?;
    if bytes.len() > MAX_GRANTS_INPUT_BYTES {
        bail!(
            "grants file {} exceeds {MAX_GRANTS_INPUT_BYTES} bytes",
            path.display()
        );
    }
    Ok(bytes)
}

async fn daemon_request(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
) -> anyhow::Result<Value> {
    validate_loopback_authority(&conn.authority)?;
    let stream = tokio::time::timeout(DAEMON_CONNECT_TIMEOUT, TcpStream::connect(&conn.authority))
        .await
        .with_context(|| format!("timed out connecting to daemon at {}", conn.authority))?
        .with_context(|| format!("connect to daemon at {}", conn.authority))?;
    let (mut sender, connection) = tokio::time::timeout(
        DAEMON_CONNECT_TIMEOUT,
        http1::handshake(TokioIo::new(stream)),
    )
    .await
    .context("daemon HTTP/1.1 handshake timed out")?
    .context("daemon HTTP/1.1 handshake")?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let full_path = format!("{}{}", conn.base_path, path);
    let mut builder = Request::builder()
        .method(method)
        .uri(&full_path)
        .header(header::HOST, &conn.authority);
    if let Some(token) = &conn.token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()));
    }
    let body_bytes = if let Some(payload) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        payload
    } else {
        Bytes::new()
    };
    let req = builder
        .body(Full::new(body_bytes))
        .context("build daemon HTTP request")?;

    let collected = tokio::time::timeout(DAEMON_REQUEST_TIMEOUT, async {
        let resp = sender
            .send_request(req)
            .await
            .context("send daemon HTTP request")?;
        let status = resp.status();
        let collected = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| {
                anyhow::anyhow!("read daemon HTTP response (max {MAX_RESPONSE_BYTES} bytes): {err}")
            })?
            .to_bytes();
        Ok::<_, anyhow::Error>((status, collected))
    })
    .await
    .context("daemon HTTP request timed out")??;
    let (status, collected) = collected;

    if !status.is_success() {
        let detail = String::from_utf8_lossy(&collected);
        if status == StatusCode::UNAUTHORIZED {
            bail!("daemon rejected authorization (401 Unauthorized)");
        }
        bail!("daemon request failed with {status}: {detail}");
    }

    serde_json::from_slice(&collected).context("parse daemon JSON response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: TestRoot,
    }

    #[derive(Debug, Subcommand)]
    enum TestRoot {
        Grants(GrantsArgs),
    }

    #[test]
    fn parses_grants_set_list_and_revoke_cli_args() {
        let set_file = TestCli::try_parse_from([
            "guest-sandbox",
            "grants",
            "--endpoint",
            "http://127.0.0.1:9999",
            "--token",
            "secret-tok",
            "set",
            "my-box",
            "--file",
            "/tmp/grants.json",
        ])
        .unwrap();
        match set_file.cmd {
            TestRoot::Grants(args) => {
                assert_eq!(args.endpoint.as_deref(), Some("http://127.0.0.1:9999"));
                assert_eq!(args.token.as_deref(), Some("secret-tok"));
                assert!(matches!(
                    args.command,
                    GrantsCommand::Set {
                        ref sandbox_id,
                        file: Some(ref p),
                        grants: None,
                    } if sandbox_id == "my-box" && p == Path::new("/tmp/grants.json")
                ));
            }
        }

        let list = TestCli::try_parse_from([
            "guest-sandbox",
            "grants",
            "list",
            "sbx-1",
            "--runtime-config",
            "/tmp/runtime.json",
        ])
        .unwrap();
        match list.cmd {
            TestRoot::Grants(args) => {
                assert_eq!(
                    args.runtime_config.as_deref(),
                    Some(Path::new("/tmp/runtime.json"))
                );
                assert!(matches!(
                    args.command,
                    GrantsCommand::List { ref sandbox_id } if sandbox_id == "sbx-1"
                ));
            }
        }

        let revoke = TestCli::try_parse_from([
            "guest-sandbox",
            "grants",
            "revoke",
            "sbx-1",
            "gr-1",
            "--endpoint",
            "http://127.0.0.1:9999",
        ])
        .unwrap();
        assert!(matches!(
            revoke.cmd,
            TestRoot::Grants(GrantsArgs {
                command: GrantsCommand::Revoke {
                    ref sandbox_id,
                    ref grant_id,
                },
                ..
            }) if sandbox_id == "sbx-1" && grant_id == "gr-1"
        ));
    }

    #[test]
    fn rejects_invalid_path_segments_and_non_http_endpoints() {
        assert!(validate_path_segment("../evil", "sandbox_id").is_err());
        assert!(validate_path_segment("a/b", "grant_id").is_err());
        assert!(validate_path_segment("a?b", "grant_id").is_err());
        assert!(validate_path_segment("a%2eb", "grant_id").is_err());
        assert!(validate_path_segment("", "sandbox_id").is_err());
        assert!(validate_path_segment("valid_id-1.0", "grant_id").is_ok());
        assert!(parse_http_endpoint("https://127.0.0.1:8080").is_err());
        assert!(parse_http_endpoint("http://user@127.0.0.1:8080").is_err());
        assert!(parse_http_endpoint("http://example.com:8080").is_err());
        assert!(parse_http_endpoint("http://[::1]:8080").is_ok());
    }

    #[test]
    fn resolves_connection_from_runtime_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("runtime.json");
        let payload = br#"{"endpoint":"http://127.0.0.1:4567","token":"tok-123"}"#;
        #[cfg(windows)]
        {
            use std::io::Write as _;
            let mut f = guest_sandbox_win32::create_file_owner_only(&cfg_path).unwrap();
            f.write_all(payload).unwrap();
        }
        #[cfg(not(windows))]
        {
            std::fs::write(&cfg_path, payload).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
        }

        let conn = resolve_connection(None, None, Some(&cfg_path)).unwrap();
        assert_eq!(conn.authority, "127.0.0.1:4567");
        assert_eq!(conn.base_path, "");
        assert_eq!(conn.token.as_deref().map(String::as_str), Some("tok-123"));
        assert!(!format!("{conn:?}").contains("tok-123"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(resolve_connection(None, None, Some(&cfg_path)).is_err());
            let link_path = dir.path().join("runtime-link.json");
            std::os::unix::fs::symlink(&cfg_path, &link_path).unwrap();
            assert!(resolve_connection(None, None, Some(&link_path)).is_err());
        }
    }

    #[tokio::test]
    async fn execute_grants_command_talks_to_daemon_routes_with_bearer_auth() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recorded_srv = std::sync::Arc::clone(&recorded);

        tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                recorded_srv.lock().unwrap().push(req_str.clone());
                let body = if req_str.starts_with("PUT ") {
                    r#"{"grants":[{"grant_id":"g1","profile_id":"p1","mode":"placeholder","credential_count":1,"endpoints":[["api.example.test",443]],"expires_at":null}],"env":{"TOKEN":"scb_ph_v1_aaa"},"files":[]}"#
                } else if req_str.starts_with("GET ") {
                    r#"{"grants":[{"grant_id":"g1","profile_id":"p1","mode":"placeholder","credential_count":1,"endpoints":[["api.example.test",443]],"expires_at":null}]}"#
                } else {
                    r#"{"revoked":true,"grant_id":"g1","grants":[]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let grants_file = dir.path().join("grants.json");
        std::fs::write(&grants_file, r#"[{"grant_id":"g1"}]"#).unwrap();

        let conn = DaemonConnection {
            authority: addr.to_string(),
            base_path: String::new(),
            token: Some(Zeroizing::new("cli-secret-token".to_string())),
        };

        let put_res = execute_grants_command(
            &conn,
            &GrantsCommand::Set {
                sandbox_id: "sbx-1".to_string(),
                file: Some(grants_file),
                grants: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(put_res["env"]["TOKEN"], "scb_ph_v1_aaa");

        let list_res = execute_grants_command(
            &conn,
            &GrantsCommand::List {
                sandbox_id: "sbx-1".to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(list_res["grants"][0]["grant_id"], "g1");

        let del_res = execute_grants_command(
            &conn,
            &GrantsCommand::Revoke {
                sandbox_id: "sbx-1".to_string(),
                grant_id: "g1".to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(del_res["revoked"], true);

        let reqs = recorded.lock().unwrap();
        assert!(reqs[0].starts_with("PUT /v1/local/sandboxes/sbx-1/grants HTTP/1.1"));
        assert!(
            reqs[0].contains("authorization: Bearer cli-secret-token")
                || reqs[0].contains("Authorization: Bearer cli-secret-token")
        );
        assert!(reqs[1].starts_with("GET /v1/local/sandboxes/sbx-1/grants HTTP/1.1"));
        assert!(reqs[2].starts_with("DELETE /v1/local/sandboxes/sbx-1/grants/g1 HTTP/1.1"));
    }

    #[tokio::test]
    async fn grants_set_validates_array_input_and_supports_inline_json() {
        let conn = DaemonConnection {
            authority: "127.0.0.1:1".to_string(),
            base_path: String::new(),
            token: None,
        };
        let missing = execute_grants_command(
            &conn,
            &GrantsCommand::Set {
                sandbox_id: "sbx-1".to_string(),
                file: None,
                grants: None,
            },
        )
        .await
        .unwrap_err();
        assert!(missing.to_string().contains("--file"));

        let non_array = execute_grants_command(
            &conn,
            &GrantsCommand::Set {
                sandbox_id: "sbx-1".to_string(),
                file: None,
                grants: Some(r#"{"not":"an-array"}"#.to_string()),
            },
        )
        .await
        .unwrap_err();
        assert!(non_array.to_string().contains("JSON array"));
    }

    #[tokio::test]
    async fn daemon_request_enforces_limited_response_size_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let oversized = "x".repeat(MAX_RESPONSE_BYTES + 128);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                oversized.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(oversized.as_bytes()).await;
        });

        let conn = DaemonConnection {
            authority: addr.to_string(),
            base_path: String::new(),
            token: None,
        };
        let err = execute_grants_command(
            &conn,
            &GrantsCommand::List {
                sandbox_id: "sbx-1".to_string(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("read daemon HTTP response"));
    }
}
