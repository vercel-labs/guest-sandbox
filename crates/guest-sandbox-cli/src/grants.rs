//! `guest-sandbox grants` CLI subcommands (`set`, `ls`/`list`, `revoke`).

use crate::daemon_client::{
    request_json, resolve_or_start_daemon, validate_path_segment, DaemonConnection,
    DaemonTargetArgs,
};
use anyhow::{bail, Context};
use bytes::Bytes;
use clap::{Args, Subcommand};
use http::Method;
use serde_json::Value;
use std::{
    fmt,
    io::Read as _,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAX_GRANTS_INPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Args, Debug)]
pub(crate) struct GrantsArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    #[command(subcommand)]
    pub(crate) command: GrantsCommand,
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
    #[command(alias = "list")]
    Ls {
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
            Self::Ls { sandbox_id } => f
                .debug_struct("Ls")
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

pub(crate) async fn run(args: GrantsArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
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
            request_json(conn, Method::PUT, &path, Some(Bytes::from(raw.to_vec()))).await
        }
        GrantsCommand::Ls { sandbox_id } => {
            validate_path_segment(sandbox_id, "sandbox_id")?;
            let path = format!("/v1/local/sandboxes/{sandbox_id}/grants");
            request_json(conn, Method::GET, &path, None).await
        }
        GrantsCommand::Revoke {
            sandbox_id,
            grant_id,
        } => {
            validate_path_segment(sandbox_id, "sandbox_id")?;
            validate_path_segment(grant_id, "grant_id")?;
            let path = format!("/v1/local/sandboxes/{sandbox_id}/grants/{grant_id}");
            request_json(conn, Method::DELETE, &path, None).await
        }
    }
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
    fn parses_grants_set_ls_list_alias_and_revoke_cli_args() {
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
                assert_eq!(
                    args.target.endpoint.as_deref(),
                    Some("http://127.0.0.1:9999")
                );
                assert_eq!(args.target.token.as_deref(), Some("secret-tok"));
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

        for sub in ["ls", "list"] {
            let list = TestCli::try_parse_from([
                "guest-sandbox",
                "grants",
                sub,
                "sbx-1",
                "--runtime-config",
                "/tmp/runtime.json",
            ])
            .unwrap();
            match list.cmd {
                TestRoot::Grants(args) => {
                    assert_eq!(
                        args.target.runtime_config.as_deref(),
                        Some(Path::new("/tmp/runtime.json"))
                    );
                    assert!(matches!(
                        args.command,
                        GrantsCommand::Ls { ref sandbox_id } if sandbox_id == "sbx-1"
                    ));
                }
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
            &GrantsCommand::Ls {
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
}
