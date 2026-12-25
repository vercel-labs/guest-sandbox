//! `guest-sandbox token` CLI subcommands (`create`, `ls`/`list`, `revoke`) for RFC 0017 Phase 2
//! session-scoped bearer tokens (`owner`, `exec`, `read`).

use crate::{
    daemon_client::{
        request_json, resolve_or_start_daemon, validate_path_segment, DaemonConnection,
        DaemonTargetArgs,
    },
    sandbox_cmd::resolve_session_id,
};
use anyhow::{bail, Context};
use bytes::Bytes;
use clap::{Args, Subcommand, ValueEnum};
use guest_sandbox_core::SessionId;
use http::Method;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum TokenRoleArg {
    Owner,
    Exec,
    Read,
}

impl TokenRoleArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Exec => "exec",
            Self::Read => "read",
        }
    }
}

#[derive(Args, Debug)]
pub(crate) struct TokenArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTargetArgs,
    #[command(subcommand)]
    pub(crate) command: TokenCommand,
}

#[derive(Subcommand, Debug)]
pub(crate) enum TokenCommand {
    /// Mint a session-scoped bearer token (`owner`, `exec`, or `read`).
    Create {
        /// Sandbox name, UUID, or `se_...` session ID.
        sandbox: String,
        /// Permission role for the minted token (`owner`, `exec`, or `read`).
        #[arg(long, value_enum, default_value = "exec")]
        role: TokenRoleArg,
        /// Optional token TTL in seconds (omit to keep valid until the session stops).
        #[arg(long = "ttl-secs")]
        ttl_secs: Option<u64>,
        /// Optional human-readable label recorded on the token summary.
        #[arg(long)]
        label: Option<String>,
        /// Emit machine-readable JSON output (includes `token`, `tokenId`, `sessionId`, `role`, `expiresAt`).
        #[arg(long)]
        json: bool,
    },
    /// List active secret-free session tokens for a sandbox session.
    #[command(alias = "list")]
    Ls {
        /// Sandbox name, UUID, or `se_...` session ID.
        sandbox: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Revoke an active session token immediately (and any attenuated child tokens it delegated).
    Revoke {
        /// Sandbox name, UUID, or `se_...` session ID.
        sandbox: String,
        /// Public token ID (`st_...`) to revoke.
        token_id: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub(crate) async fn run(args: TokenArgs, offline: bool) -> anyhow::Result<()> {
    let conn = resolve_or_start_daemon(&args.target, offline).await?;
    let response = execute_token_command(&conn, &args.command).await?;
    match &args.command {
        TokenCommand::Create { json: true, .. }
        | TokenCommand::Ls { json: true, .. }
        | TokenCommand::Revoke { json: true, .. } => {
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        TokenCommand::Create { json: false, .. } => {
            let token = response["token"]
                .as_str()
                .context("daemon response missing token")?;
            println!("{token}");
        }
        TokenCommand::Ls { json: false, .. } => {
            let tokens = response["tokens"].as_array().map_or(&[][..], Vec::as_slice);
            if tokens.is_empty() {
                println!("no active session tokens");
            } else {
                println!(
                    "{:<22} {:<8} {:<16} EXPIRES_AT",
                    "TOKEN_ID", "ROLE", "LABEL"
                );
                for item in tokens {
                    let id = item["tokenId"].as_str().unwrap_or("-");
                    let role = item["role"].as_str().unwrap_or("-");
                    let label = item["label"].as_str().unwrap_or("-");
                    let expires = item["expiresAt"]
                        .as_u64()
                        .map_or_else(|| "session".to_string(), |ms| ms.to_string());
                    println!("{id:<22} {role:<8} {label:<16} {expires}");
                }
            }
        }
        TokenCommand::Revoke {
            token_id,
            json: false,
            ..
        } => {
            if response["revoked"].as_bool() == Some(true) {
                println!("revoked token {token_id}");
            } else {
                println!("token {token_id} not found");
            }
        }
    }
    Ok(())
}

async fn resolve_target_session(
    conn: &DaemonConnection,
    sandbox_ref: &str,
) -> anyhow::Result<String> {
    validate_path_segment(sandbox_ref, "sandbox")?;
    if sandbox_ref.parse::<SessionId>().is_ok() {
        return Ok(sandbox_ref.to_owned());
    }
    resolve_session_id(conn, sandbox_ref).await
}

pub(crate) async fn execute_token_command(
    conn: &DaemonConnection,
    command: &TokenCommand,
) -> anyhow::Result<Value> {
    match command {
        TokenCommand::Create {
            sandbox,
            role,
            ttl_secs,
            label,
            ..
        } => {
            if matches!(ttl_secs, Some(0)) {
                bail!("--ttl-secs must be a positive integer");
            }
            let session_id = resolve_target_session(conn, sandbox).await?;
            validate_path_segment(&session_id, "session_id")?;
            let mut body = serde_json::Map::new();
            body.insert("role".to_owned(), json!(role.as_str()));
            if let Some(secs) = ttl_secs {
                let ms = secs
                    .checked_mul(1000)
                    .context("--ttl-secs overflowed milliseconds")?;
                body.insert("expiresInMs".to_owned(), json!(ms));
            }
            if let Some(label) = label {
                body.insert("label".to_owned(), json!(label));
            }
            let payload =
                serde_json::to_vec(&Value::Object(body)).context("encode token create request")?;
            request_json(
                conn,
                Method::POST,
                &format!("/v1/local/sessions/{session_id}/tokens"),
                Some(Bytes::from(payload)),
            )
            .await
        }
        TokenCommand::Ls { sandbox, .. } => {
            let session_id = resolve_target_session(conn, sandbox).await?;
            validate_path_segment(&session_id, "session_id")?;
            request_json(
                conn,
                Method::GET,
                &format!("/v1/local/sessions/{session_id}/tokens"),
                None,
            )
            .await
        }
        TokenCommand::Revoke {
            sandbox, token_id, ..
        } => {
            let session_id = resolve_target_session(conn, sandbox).await?;
            validate_path_segment(&session_id, "session_id")?;
            validate_path_segment(token_id, "token_id")?;
            request_json(
                conn,
                Method::DELETE,
                &format!("/v1/local/sessions/{session_id}/tokens/{token_id}"),
                None,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use guest_sandbox_core::{CreateSandboxRequest, InMemorySandboxProvider, SandboxProvider};
    use guest_sandbox_daemon::{router, DaemonState};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        token: TokenArgs,
    }

    #[test]
    fn parses_token_create_ls_list_and_revoke_args() {
        let create = TestCli::try_parse_from([
            "token",
            "create",
            "demo",
            "--role",
            "read",
            "--ttl-secs",
            "300",
            "--label",
            "ci",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            create.token.command,
            TokenCommand::Create {
                role: TokenRoleArg::Read,
                ttl_secs: Some(300),
                json: true,
                ..
            }
        ));

        let ls = TestCli::try_parse_from(["token", "list", "demo"]).unwrap();
        assert!(matches!(ls.token.command, TokenCommand::Ls { .. }));

        let revoke = TestCli::try_parse_from(["token", "revoke", "demo", "st_1234"]).unwrap();
        assert!(matches!(revoke.token.command, TokenCommand::Revoke { .. }));
    }

    #[tokio::test]
    async fn execute_token_commands_roundtrip_against_in_memory_daemon() {
        let provider = InMemorySandboxProvider::new();
        let sbx = provider
            .create_sandbox(CreateSandboxRequest {
                name: Some("cli-tok-box".to_string()),
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap();
        let state = DaemonState::new(provider);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let admin_tok = "cli-admin-token".to_string();
        let app = router(state, admin_tok.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let admin_conn =
            DaemonConnection::loopback_http(addr.to_string(), "", Some(Zeroizing::new(admin_tok)));

        // Mint an owner token using sandbox name (auto-resolves to currentSessionId).
        let minted = execute_token_command(
            &admin_conn,
            &TokenCommand::Create {
                sandbox: "cli-tok-box".to_string(),
                role: TokenRoleArg::Owner,
                ttl_secs: Some(60),
                label: Some("lead".to_string()),
                json: true,
            },
        )
        .await
        .unwrap();
        let owner_secret = minted["token"].as_str().unwrap().to_owned();
        let session_id = minted["sessionId"].as_str().unwrap().to_owned();
        assert_eq!(session_id, sbx.current_session_id.to_string());

        // Use the owner token directly with the `se_...` session ID to delegate an exec token.
        let owner_conn = DaemonConnection::loopback_http(
            addr.to_string(),
            "",
            Some(Zeroizing::new(owner_secret)),
        );
        let delegated = execute_token_command(
            &owner_conn,
            &TokenCommand::Create {
                sandbox: session_id.clone(),
                role: TokenRoleArg::Exec,
                ttl_secs: None,
                label: Some("worker".to_string()),
                json: true,
            },
        )
        .await
        .unwrap();
        let exec_id = delegated["tokenId"].as_str().unwrap().to_owned();

        let listed = execute_token_command(
            &owner_conn,
            &TokenCommand::Ls {
                sandbox: session_id.clone(),
                json: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(listed["tokens"].as_array().unwrap().len(), 2);

        let revoked = execute_token_command(
            &owner_conn,
            &TokenCommand::Revoke {
                sandbox: session_id,
                token_id: exec_id,
                json: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(revoked["revoked"], true);
        assert_eq!(revoked["tokens"].as_array().unwrap().len(), 1);

        server.abort();
    }
}
